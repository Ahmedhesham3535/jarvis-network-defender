"""Send Jarvis alerts to Splunk through the HTTP Event Collector (HEC).

Why HEC: it is how applications push events into Splunk - one HTTPS POST per batch, with a
token that only allows writing to the `jarvis` index. Once alerts are in Splunk they are
stored, searchable, and can be correlated with Windows logs (e.g. network brute force from
Jarvis + failed logons, event 4625, from the same IP = a confirmed attack).

Design rules:
  1. DETECTION NEVER WAITS FOR SPLUNK. Guardian drops the alert in a queue and moves on;
     a background thread does the sending, in batches.
  2. NOTHING IS LOST WHEN SPLUNK IS DOWN. Failed batches go to output/siem_spool.jsonl
     (size-capped) and are replayed automatically when Splunk answers again.
  3. A HEARTBEAT EVERY 5 MINUTES (sourcetype jarvis:health). An attacker's first move is often
     to kill the sensor (MITRE T1562 Impair Defenses). A Splunk search that fires when the
     heartbeat stops turns "Jarvis went quiet" into an alert instead of silence.
  4. THE TOKEN IS A SECRET. It comes only from the JARVIS_HEC_TOKEN environment variable,
     is never written to settings, logs, the spool, error messages or the HUD.
  5. THE TOKEN NEVER CROSSES A NETWORK IN CLEARTEXT.
       - plain http:// is allowed only to this machine (127.0.0.1 / localhost);
       - https:// to another machine must verify the certificate (system CAs or JARVIS_HEC_CA);
       - https:// to this machine may skip verification: the traffic never leaves the laptop,
         and Splunk's default certificate is self-signed anyway.
     No proxies (the token would be handed to the proxy) and no redirects (a redirect could
     send the token somewhere else).
"""

import json
import os
import queue
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Callable, Dict, List, Optional
from urllib.parse import urlparse

TOKEN_NAME = "JARVIS_HEC_TOKEN"
DEFAULT_URL = "https://127.0.0.1:8088"
DEFAULT_INDEX = "jarvis"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

BATCH_SIZE = 50                 # events per POST
BATCH_WAIT = 2.0                # seconds to wait for a batch to fill up
QUEUE_MAX = 2000                # in memory; beyond this, events go straight to the spool
SPOOL_MAX_BYTES = 5 * 1024 * 1024
HEARTBEAT_EVERY = 300
BACKOFF_MIN, BACKOFF_MAX = 5, 120

# HEC answers with {"text": ..., "code": N}. The codes we turn into plain advice:
HEC_CODES = {
    2: "token missing",
    3: "token rejected",
    4: "token rejected",
    1: "HEC is disabled in Splunk",
    7: "index 'jarvis' missing, or the token isn't allowed to write to it",
    9: "Splunk is busy",
}


def _env(name: str) -> str:
    """Environment variable; on Windows also the saved user variable (works without a restart)."""
    value = os.environ.get(name, "").strip()
    if not value and os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                value = str(winreg.QueryValueEx(k, name)[0]).strip()
        except OSError:
            value = ""
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None                     # never follow: the token must only go where we said


class ConfigError(ValueError):
    pass


def check_url(url: str, ca_file: Optional[str] = None) -> ssl.SSLContext:
    """Validate the HEC address and build the TLS context for it (rule 5)."""
    parts = urlparse(url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        raise ConfigError("JARVIS_HEC_URL must look like https://127.0.0.1:8088")
    local = host in LOCAL_HOSTS
    if parts.scheme == "http":
        if not local:
            raise ConfigError("Refusing plain http:// to another machine: the token would travel in cleartext. Use https://.")
        return None
    if ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
        ctx.check_hostname = not local      # Splunk's default cert is not issued for "127.0.0.1"
        return ctx
    if local:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE     # loopback only - see rule 5
        return ctx
    return ssl.create_default_context()      # remote: full verification, no exceptions


class SplunkHEC:
    def __init__(self, output_dir: str, log: Optional[Callable[[str], None]] = None,
                 token: Optional[str] = None, url: Optional[str] = None, index: Optional[str] = None,
                 ca_file: Optional[str] = None, heartbeat: Optional[Callable[[], Dict]] = None):
        self.output_dir = output_dir
        self.spool_path = os.path.join(output_dir, "siem_spool.jsonl")
        self._log = log or (lambda text: None)
        self._token = token if token is not None else _env(TOKEN_NAME)
        self.url = (url or _env("JARVIS_HEC_URL") or DEFAULT_URL).rstrip("/")
        self.index = index or _env("JARVIS_HEC_INDEX") or DEFAULT_INDEX
        self._heartbeat = heartbeat
        self.host = socket.gethostname()
        self._q: "queue.Queue" = queue.Queue(maxsize=QUEUE_MAX)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._spool_lock = threading.Lock()
        self.sent = 0
        self.dropped = 0
        self.last_ok = 0.0
        self._ca_file = ca_file
        self._token_given = token is not None
        self.state, self.detail = "off", "no JARVIS_HEC_TOKEN set"
        self._opener = None
        self._configure()

    def _configure(self):
        if not self._token:
            self.state, self.detail = "off", "no JARVIS_HEC_TOKEN set"
            return
        try:
            ctx = check_url(self.url, self._ca_file or _env("JARVIS_HEC_CA") or None)
            handlers = [urllib.request.ProxyHandler({}), _NoRedirect()]
            if ctx is not None:
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            self._opener = urllib.request.build_opener(*handlers)
            self.state, self.detail = "connecting", "starting"
        except (ConfigError, OSError, ssl.SSLError) as exc:
            self.state, self.detail = "error", str(exc)

    def reload(self) -> bool:
        """Look for the token again (it may have been added after Jarvis started)."""
        if self.enabled or self._token_given:
            return self.enabled
        self._token = _env(TOKEN_NAME)
        self._configure()
        if self.enabled:
            self._log("SIEM: found JARVIS_HEC_TOKEN - connecting to Splunk.")
            self.start()
        return self.enabled

    # ------------------------------------------------------------------ public

    @property
    def enabled(self) -> bool:
        return self._opener is not None

    def start(self):
        if self.enabled and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="siem", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 3.0, goodbye: Optional[Dict] = None):
        """Stop the sender. With `goodbye`, send a final 'stopping' heartbeat first, so Splunk can
        tell a normal shutdown apart from a sensor that was killed (the T1562 alert ignores it)."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
        if goodbye is not None and self.enabled:
            self.send_health(dict(goodbye, status="stopping"))
            items = self._drain()
            if items and not self._post(items, timeout=3):
                self._spool(items)
        self._spool_queue()                  # anything not sent yet survives the shutdown

    def send_alert(self, alert: Dict, source: str):
        """Queue one alert. Never blocks, never raises."""
        public = {k: v for k, v in alert.items() if not k.startswith("_")}
        self._put(self._wrap(public, "jarvis:alert", source, _epoch(public.get("time"))))

    def send_health(self, info: Dict):
        self._put(self._wrap(info, "jarvis:health", "jarvis:heartbeat", time.time()))

    def status(self) -> Dict:
        spooled = self._spool_count()
        labels = {
            "off": ("off", ""),
            "connecting": ("connecting…", "accent"),
            "connected": (f"Splunk · {self.sent} sent", "green"),
            "offline": (f"offline · {spooled + self._q.qsize()} waiting", "amber"),
            "error": (self.detail, "red"),
        }
        label, level = labels[self.state]
        short = {"connected": f"{self.sent} sent", "error": "check setup"}.get(self.state, label)
        return {"state": self.state, "label": label, "short": short, "level": level, "detail": self.detail,
                "sent": self.sent, "queued": self._q.qsize(), "spooled": spooled, "dropped": self.dropped,
                "index": self.index, "url": self.url, "last_ok": self.last_ok}

    def test(self):
        """HUD 'Test' button: send a heartbeat now and report what happened."""
        if not self.enabled and not self.reload():
            self._log(f"SIEM is off: {self.detail}. Add it in 'Edit environment variables for your account', "
                      "then press Test again. See docs/SPLUNK.md.")
            return
        self.send_health(dict(self._heartbeat() if self._heartbeat else {}, test=True))
        self._log("Sent a test heartbeat to Splunk - search: index=jarvis sourcetype=jarvis:health")

    # ------------------------------------------------------------------ internals

    def _wrap(self, event: Dict, sourcetype: str, source: str, ts: float) -> Dict:
        return {"time": round(ts, 3), "host": self.host, "source": source,
                "sourcetype": sourcetype, "index": self.index, "event": event}

    def _put(self, item: Dict):
        if not self.enabled:
            return
        try:
            self._q.put_nowait(item)
        except queue.Full:
            self._spool([item])              # flood: skip memory, keep it on disk

    def _run(self):
        backoff, retry_at, next_beat = BACKOFF_MIN, 0.0, 0.0
        while not self._stop.is_set():
            now = time.time()
            if self._heartbeat and now >= next_beat:
                next_beat = now + HEARTBEAT_EVERY
                try:
                    self.send_health(self._heartbeat())
                except Exception:
                    pass
            batch = self._take_batch()
            if batch is not None and now >= retry_at:
                ok = self._post(batch)
                if not ok:
                    self._spool(batch)
            elif batch is not None:
                self._spool(batch)           # still backing off: keep it on disk for later
                ok = None
            else:
                ok = None
            if self._spool_count() and time.time() >= retry_at and ok is not False:
                ok = self._replay()
            if ok is False:
                retry_at = time.time() + backoff
                backoff = min(backoff * 2, BACKOFF_MAX)
            elif ok:
                backoff, retry_at = BACKOFF_MIN, 0.0

    def _take_batch(self) -> Optional[List[Dict]]:
        try:
            first = self._q.get(timeout=BATCH_WAIT)
        except queue.Empty:
            return None
        batch = [first]
        deadline = time.time() + 0.25
        while len(batch) < BATCH_SIZE and time.time() < deadline:
            try:
                batch.append(self._q.get(timeout=0.05))
            except queue.Empty:
                break
        return batch

    def _post(self, batch: List[Dict], timeout: float = 10) -> bool:
        body = "".join(json.dumps(item, separators=(",", ":")) for item in batch).encode()
        req = urllib.request.Request(self.url + "/services/collector/event", data=body, method="POST",
                                     headers={"Authorization": "Splunk " + self._token,
                                              "Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                resp.read(4096)
            self.sent += len(batch)
            self.last_ok = time.time()
            if self.state != "connected":
                self._log(f"SIEM connected: alerts are flowing into Splunk (index={self.index}).")
            self.state, self.detail = "connected", "ok"
            return True
        except urllib.error.HTTPError as exc:
            code = _hec_code(exc)
            reason = HEC_CODES.get(code, f"Splunk answered HTTP {exc.code}")
            busy = code == 9 or exc.code >= 500
            self._fail("offline" if busy else "error", reason)
        except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
            why = getattr(exc, "reason", exc)
            self._fail("offline", f"can't reach Splunk at {self.url} ({type(why).__name__})")
        return False

    def _fail(self, state: str, detail: str):
        if (state, detail) != (self.state, self.detail):
            self._log(f"SIEM: {detail}. Alerts are kept on disk and will be sent later.")
        self.state, self.detail = state, detail

    # ---------------------------------------------------------------- spool (disk buffer)

    def _spool(self, items: List[Dict]):
        with self._spool_lock:
            try:
                os.makedirs(self.output_dir, exist_ok=True)
                size = os.path.getsize(self.spool_path) if os.path.exists(self.spool_path) else 0
                with open(self.spool_path, "a", encoding="utf-8") as f:
                    for item in items:
                        line = json.dumps(item, separators=(",", ":")) + "\n"
                        if size + len(line) > SPOOL_MAX_BYTES:
                            self.dropped += 1          # cap reached: count it, never crash
                            continue
                        f.write(line)
                        size += len(line)
            except OSError:
                self.dropped += len(items)

    def _drain(self) -> List[Dict]:
        items = []
        while True:
            try:
                items.append(self._q.get_nowait())
            except queue.Empty:
                return items

    def _spool_queue(self):
        items = self._drain()
        if items:
            self._spool(items)

    def _spool_count(self) -> int:
        try:
            with open(self.spool_path, "rb") as f:
                return sum(1 for _ in f)
        except OSError:
            return 0

    def _replay(self) -> bool:
        """Send the spooled events in batches; keep whatever still fails."""
        with self._spool_lock:
            try:
                with open(self.spool_path, encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()
                os.remove(self.spool_path)
            except OSError:
                return False
        items = []
        for line in lines:
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except ValueError:
                self.dropped += 1            # a damaged line (e.g. power cut mid-write) is skipped
        for i in range(0, len(items), BATCH_SIZE):
            if not self._post(items[i:i + BATCH_SIZE]):
                self._spool(items[i:])
                return False
        if items:
            self._log(f"SIEM: sent {len(items)} saved events to Splunk.")
        return True


def _hec_code(exc: urllib.error.HTTPError) -> Optional[int]:
    try:
        return int(json.loads(exc.read(4096) or b"{}").get("code"))
    except (ValueError, TypeError, OSError, AttributeError):
        return None


def _epoch(iso: Optional[str]) -> float:
    try:
        return datetime.fromisoformat(str(iso)).timestamp()
    except (TypeError, ValueError):
        return time.time()
