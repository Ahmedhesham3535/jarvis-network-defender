"""JarvisCore - everything Jarvis does, with no screen attached.

The interface (the HUD, or any future one) only does two things:
  - reads `snapshot()` / `events_since()` to draw the screen,
  - calls `action(name, args)` when you click or speak.

All the real work - Guardian, detections, the AI brain, voice and ears - lives here.
That separation is why the HUD could be rebuilt without touching the detection engine.

Thread safety: background threads (Guardian, ears, brain, scans) only append to the
event list and update plain fields under a lock. Nothing here touches any GUI.
"""

import datetime
import json
import os
import re
import threading
import time
from collections import deque
from typing import Dict, List, Optional

from . import __version__
from .alerts import SEVERITY_RANK, save_alerts
from .analyzer import analyze_capture
from .assistant import match_intent, respond
from .brain import ALL_MODELS, KEY_NAME, Brain, BrainError, is_cloud
from .domains import describe
from .ears import Ears, ears_status
from .guardian import Guardian
from .siem import SplunkHEC
from .inventory import Inventory, describe_device, scan_network, summarize_scan
from .voice import Voice

# Messages that trigger an action (or need exact numbers) are handled by fixed rules,
# never by the AI model. Everything else is a conversation with the brain.
RULE_INTENTS = {"help", "analyze", "demo", "open_report", "voice_on", "voice_off", "briefing", "stop",
                "scan_network", "guardian_on", "guardian_off"}
DOMAIN_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
CAPTURE_EXT = (".pcap", ".pcapng", ".cap")

# Everything Jarvis can detect, for the MITRE ATT&CK coverage board.
DETECTIONS = [
    {"id": "T1046", "name": "Network Service Discovery", "rule": "Port scan", "tactic": "Discovery"},
    {"id": "T1018", "name": "Remote System Discovery", "rule": "Network sweep", "tactic": "Discovery"},
    {"id": "T1110", "name": "Brute Force", "rule": "Brute force / password guessing", "tactic": "Credential Access"},
    {"id": "T1557.002", "name": "ARP Cache Poisoning", "rule": "ARP spoofing", "tactic": "Credential Access"},
    {"id": "T1200", "name": "Hardware Additions", "rule": "New device", "tactic": "Initial Access"},
    {"id": "T1557.004", "name": "Evil Twin", "rule": "Known Wi-Fi name, unknown router", "tactic": "Credential Access"},
]
THREAT_POINTS = {"high": 45, "medium": 22, "low": 8}
THREAT_WINDOW = 900              # alerts in the last 15 minutes drive the threat level


class JarvisCore:
    def __init__(self, base_dir: str, user: str = "Ahmed"):
        self.base_dir = base_dir
        self.user = user
        self.captures_dir = os.path.join(base_dir, "captures")
        self.output_dir = os.path.join(base_dir, "output")
        self.settings_file = os.path.join(self.output_dir, "settings.json")
        self.settings = self._load_settings()

        self._lock = threading.RLock()
        self._events: deque = deque(maxlen=500)
        self._seq = 0

        self.voice = Voice()
        model = self.settings.get("brain_model")
        self.brain = Brain(user=user, **({"model": model} if model in ALL_MODELS else {}))
        self.brain_state = {"label": "checking…", "level": "muted", "ready": False}
        self.brain_warm = False
        self.thinking = False
        self.reply_gen = 0

        self.ears = Ears(on_command=self._voice_command, on_partial=self._partial,
                         on_state=self._ears_state, is_speaking=lambda: self.voice.speaking)
        self.ears_state = {"label": "checking…", "level": "muted", "ready": False, "listening": False}

        self.inventory = Inventory(os.path.join(self.output_dir, "devices.json"))
        self.guardian = Guardian(self.inventory, on_alert=self._live_alert, log=self.log,
                                 on_network=self._entered_network)
        self.network: Optional[Dict] = None
        self.alerts: deque = deque(maxlen=200)        # live + capture alerts, newest first
        self.last_result: Optional[Dict] = None
        self.busy = {"scanning": False, "analyzing": False, "guardian_starting": False}
        self._last_alert_spoken = 0.0
        self.siem = SplunkHEC(self.output_dir, log=self.log, heartbeat=self._heartbeat)

    # ================================================================== startup / shutdown

    def start(self):
        hour = datetime.datetime.now().hour
        part = "morning" if hour < 12 else "afternoon" if hour < 18 else "evening"
        self.say(f"Good {part}, {self.user}. Jarvis online. All systems ready.", log=True)
        threading.Thread(target=self.check_brain, daemon=True).start()
        threading.Thread(target=self._find_network, daemon=True).start()
        threading.Thread(target=self._check_ears, daemon=True).start()
        threading.Thread(target=self._report_voice, daemon=True).start()
        self.siem.start()
        if self.siem.state == "error":
            self.log(f"SIEM: {self.siem.detail}")

    def _find_network(self):
        """Know our own IP/MAC/router from the start, so the radar can place this laptop."""
        try:
            from .netinfo import local_network
            if self.network is None:
                self.network = local_network()
                from .netinfo import wifi_ssid
                self.network["ssid"] = wifi_ssid()
                self.inventory.guess_network(self.network["ssid"], self.network.get("gateway"),
                                             self.network.get("cidr"))
        except Exception:
            pass                       # no network yet - the scan or Guardian will find it later

    def shutdown(self):
        try:
            self.guardian.stop()
        except Exception:
            pass
        try:
            self.ears.stop()
        except Exception:
            pass
        self.voice.stop()
        try:
            goodbye = self._heartbeat()
        except Exception:
            goodbye = {}
        self.siem.stop(goodbye=goodbye)

    def _heartbeat(self) -> Dict:
        """What Jarvis tells Splunk every 5 minutes: I'm alive, and this is what I'm doing."""
        g = self.guardian
        st = g.stats() if g.running else {}
        return {"status": "alive", "version": __version__, "guardian_running": g.running,
                "packets": st.get("packets", 0), "alerts_live": st.get("alerts", 0),
                "running_seconds": st.get("running_seconds", 0)}

    # ================================================================== events & state

    def _emit(self, kind: str, **data):
        with self._lock:
            self._seq += 1
            self._events.append({"seq": self._seq, "type": kind, "time": time.time(), **data})

    def log(self, text: str, who: str = "system"):
        self._emit("log", who=who, text=str(text))

    def say(self, text: str, log: bool = False):
        if log:
            self.log(text, who="jarvis")
        self.voice.say(text)

    def events_since(self, seq: int) -> List[Dict]:
        with self._lock:
            return [e for e in self._events if e["seq"] > seq]

    def snapshot(self) -> Dict:
        """Everything the screen needs, as plain JSON-ready data."""
        now = time.time()
        with self._lock:
            alerts = list(self.alerts)
            seq = self._seq
        # Threat level = what is happening on YOUR network now (live Guardian alerts only).
        # A capture file you analyze is evidence from elsewhere: it has its own verdict.
        recent = [a for a in alerts if a.get("source_file") == "live" and now - a.get("_ts", now) < THREAT_WINDOW]
        threat = min(100, sum(THREAT_POINTS.get(a["severity"], 0) for a in recent))
        level = "red" if threat >= 45 else "amber" if threat >= 8 else "green"
        counts = {d["id"]: 0 for d in DETECTIONS}
        for a in alerts:
            tech = a.get("mitre_technique", "")
            base = "T1110" if tech.startswith("T1110") else tech
            if base in counts:
                counts[base] += 1
        g = self.guardian
        st = g.stats() if g.running else {"packets": 0, "alerts": 0, "running_seconds": 0}
        return {
            "seq": seq,
            "version": __version__,
            "user": self.user,
            "time": now,
            "threat": {"score": threat, "level": level, "recent": len(recent)},
            "brain": {**self.brain_state, "model": self.brain.model, "cloud": is_cloud(self.brain.model),
                      "models": [{"id": m, "label": d} for m, d in ALL_MODELS.items()]},
            "ears": dict(self.ears_state, wake=bool(self.settings.get("wake_word"))),
            "voice": {"enabled": self.voice.enabled, "name": self.voice.voice_name,
                      "engine": self.voice.engine_name, "speaking": self.voice.speaking},
            "guardian": {"running": g.running, "starting": self.busy["guardian_starting"], **st},
            "busy": dict(self.busy, thinking=self.thinking),
            "network": self._network_view(alerts, now),
            "alerts": [self._public_alert(a) for a in alerts[:60]],
            "mitre": [dict(d, count=counts[d["id"]]) for d in DETECTIONS],
            "analysis": self._analysis_view(),
            "captures": self._captures(),
            "siem": self.siem.status(),
        }

    @staticmethod
    def _public_alert(a: Dict) -> Dict:
        return {k: v for k, v in a.items() if not k.startswith("_")}

    def _network_view(self, alerts: List[Dict], now: float) -> Dict:
        me = self.network or self.guardian.net or {}
        alerts = [a for a in alerts if a.get("source_file") == "live"]      # the radar is the live network
        attackers = {a["src_ip"] for a in alerts if now - a.get("_ts", 0) < THREAT_WINDOW
                     and a.get("severity") in ("medium", "high")}
        suspects = {a["src_ip"] for a in alerts if now - a.get("_ts", 0) < THREAT_WINDOW}
        devices = []
        online_macs = {d["mac"] for d in self.inventory.online()}
        for dev in sorted(self.inventory.devices.values(), key=lambda d: _ip_key(d.get("ip"))):
            ip = dev.get("ip")
            role = ("me" if me.get("mac") and dev.get("mac") == me.get("mac") else
                    "router" if ip and ip == me.get("gateway") else "device")
            devices.append({"ip": ip, "mac": dev.get("mac"), "name": describe_device(dev, me),
                            "vendor": dev.get("vendor"), "private_mac": dev.get("random_mac"),
                            "online": dev.get("mac") in online_macs, "role": role,
                            "threat": "attacker" if ip in attackers else "suspect" if ip in suspects else None,
                            "first_seen": dev.get("first_seen"), "last_seen": dev.get("last_seen")})
        known_ips = {d["ip"] for d in devices}
        for ip in sorted(suspects - known_ips, key=_ip_key):      # attackers we never inventoried
            devices.append({"ip": ip, "mac": None, "name": "unknown source", "vendor": None, "private_mac": False,
                            "online": True, "role": "external" if not ip.startswith(("192.168.", "10.", "172."))
                            else "device", "threat": "attacker" if ip in attackers else "suspect"})
        return {"me": {k: me.get(k) for k in ("ip", "mac", "gateway", "cidr", "iface_name")},
                "devices": devices, "online": len(online_macs), "known": len(self.inventory.devices),
                "profile": self.inventory.public_profile(now)}

    def _analysis_view(self) -> Optional[Dict]:
        r = self.last_result
        if not r:
            return None
        s = r["summary"]
        return {"file": os.path.basename(r["source_file"]), "status": r["status"], "packets": s["packets"],
                "at": r.get("_at", 0),
                "duration": s["duration_seconds"], "external_ips": s["external_ips"],
                "services": s["services"][:6], "sites": (s["https_sites"] or s["dns_domains"])[:6],
                "observations": [{"level": n["level"], "title": n["title"], "detail": n["detail"]}
                                 for n in r["observations"][:6]],
                "alerts": len(r["alerts"]), "report": bool(r.get("report_file"))}

    def _captures(self) -> List[Dict]:
        try:
            names = [n for n in os.listdir(self.captures_dir) if n.lower().endswith(CAPTURE_EXT)]
        except OSError:
            return []
        out = []
        for n in names:
            p = os.path.join(self.captures_dir, n)
            try:
                out.append({"name": n, "size": os.path.getsize(p), "modified": os.path.getmtime(p)})
            except OSError:
                pass
        return sorted(out, key=lambda c: -c["modified"])[:30]

    # ================================================================== actions (from the screen)

    def action(self, name: str, args: Dict) -> Dict:
        handlers = {
            "send": lambda: self.send(str(args.get("text", ""))[:500]),
            "talk": self.push_to_talk,
            "stop": self.stop_speaking,
            "wake": lambda: self.set_wake(bool(args.get("on"))),
            "voice": lambda: self.set_voice(bool(args.get("on"))),
            "guardian": lambda: self.set_guardian(bool(args.get("on"))),
            "scan": self.scan,
            "analyze": lambda: self.analyze(str(args.get("name", ""))),
            "demo": self.create_demos,
            "report": self.open_report,
            "model": lambda: self.choose_model(str(args.get("model", ""))),
            "check_brain": lambda: threading.Thread(target=self.check_brain, daemon=True).start(),
            "folder": lambda: _open_path(self.output_dir),
            "siem_test": self.siem.test,
            "trust_network": lambda: self.trust_network(str(args.get("name", ""))[:40]),
        }
        handler = handlers.get(name)
        if handler is None:
            return {"ok": False, "error": "unknown action"}
        handler()
        return {"ok": True}

    # ---------------------------------------------------------------- conversation

    def send(self, message: str):
        message = message.strip()
        if not message:
            return
        if self.thinking:
            self.say("One moment, I'm still thinking.")
            return
        self.log(message, who="you")
        intent = match_intent(message)
        if self.brain_state["ready"] and intent not in RULE_INTENTS:
            self._ask_brain(message)
        else:
            self._rule_reply(message)

    def _rule_reply(self, message: str):
        reply = respond(message, self.last_result)
        if reply.action == "stop":
            self.stop_speaking()
            return
        self.say(reply.text, log=True)
        actions = {"demo": self.create_demos, "open_report": self.open_report,
                   "voice_on": lambda: self.set_voice(True), "voice_off": lambda: self.set_voice(False),
                   "scan_network": self.scan, "guardian_on": lambda: self.set_guardian(True),
                   "guardian_off": lambda: self.set_guardian(False),
                   "analyze": lambda: self.log("Pick a capture in the capture library and press Analyze.")}
        if reply.action in actions:
            actions[reply.action]()

    def _ask_brain(self, message: str):
        self.thinking = True
        self.reply_gen += 1
        gen = self.reply_gen
        slow = not self.brain_warm and not is_cloud(self.brain.model)
        self.log("Thinking…" + (" (first answer loads the model, ~30 s)" if slow else ""))
        domains = sorted(set(DOMAIN_RE.findall(message.lower())))
        notes = "\n".join(describe(d) for d in domains[:5])
        net = self._network_notes()
        if net:
            notes = (notes + "\n\n" if notes else "") + net

        def speak(sentence):
            if gen == self.reply_gen:
                self.voice.say(sentence)

        def work():
            try:
                reply = self.brain.ask_stream(message, self.last_result, speak, extra_notes=notes)
                self.log(reply, who="jarvis")
            except BrainError as exc:
                self.log(f"Brain error: {exc}. Answering in keyword mode.")
                self._rule_reply(message)
                threading.Thread(target=self.check_brain, daemon=True).start()
            finally:
                self.thinking = False

        threading.Thread(target=work, daemon=True).start()

    def _network_notes(self) -> str:
        online = self.inventory.online() if self.inventory.devices else []
        live = [a for a in list(self.alerts)[:8] if a.get("source_file") == "live"]
        if not online and not live:
            return ""
        me = self.network or self.guardian.net or {}
        rows = [{"ip": d.get("ip"), "name": describe_device(d, me), "vendor": d.get("vendor"),
                 "private_mac": d.get("random_mac")} for d in online[:40]]
        alerts = [{k: a.get(k) for k in ("time", "severity", "rule", "src_ip", "description")} for a in live]
        data = {"guardian_running": self.guardian.running, "devices_online": rows, "live_alerts": alerts}
        return ("Live network state from Jarvis's device scan and Guardian sensor:\n<<<UNTRUSTED_CAPTURE_DATA>>>\n"
                + json.dumps(data, indent=1, default=str) + "\n<<<END_UNTRUSTED_CAPTURE_DATA>>>")

    def stop_speaking(self):
        self.reply_gen += 1
        self.voice.stop()
        self.log("(stopped)")

    def set_voice(self, on: bool):
        self.voice.enabled = on
        self.log("Voice " + ("on" if on else "off"))

    # ---------------------------------------------------------------- brain

    def check_brain(self):
        self.brain_state = {"label": "checking…", "level": "muted", "ready": False}
        try:
            st = self.brain.status()
        except Exception as exc:
            st = {"ready": False, "running": False, "cloud": is_cloud(self.brain.model), "message": str(exc)}
        if st.get("cloud") and not st["ready"]:
            self.brain_state = {"label": "Claude not connected", "level": "amber", "ready": False}
            self.log(st["message"])
            if "environment variable" in st["message"]:
                self.log(f"To connect Claude: set the {KEY_NAME} environment variable (Windows: 'Edit environment "
                         "variables for your account'), then press Check brain. Never paste the key into chat or code.")
            return
        if not st["ready"]:
            self.brain_state = {"label": "Ollama offline" if not st["running"] else "model not downloaded",
                                "level": "amber", "ready": False}
            self.log(st["message"] + " Until then I answer in keyword mode.")
            return
        self.brain_state = {"label": "warming up…", "level": "accent", "ready": True}
        try:
            self.brain.warm_up()
            self.brain_warm = True
            where = "cloud" if is_cloud(self.brain.model) else "local"
            self.brain_state = {"label": f"{self.brain.model} ({where})", "level": "green", "ready": True}
        except BrainError as exc:
            self.brain_state = {"label": "error - keyword mode", "level": "amber", "ready": False}
            self.log(f"Brain warm-up failed: {exc}")

    def choose_model(self, model: str):
        if model not in ALL_MODELS or model == self.brain.model:
            return
        self.brain.model = model
        self.brain.reset()
        self.brain_warm = False
        self.settings["brain_model"] = model
        self._save_settings()
        if is_cloud(model):
            self.log(f"Brain switched to {model} (cloud). Privacy: while a Claude model is selected, your questions "
                     "and the capture/network summary are sent to Anthropic. Pick a qwen model to stay offline.")
        else:
            self.log(f"Brain switched to {model} (local).")
        threading.Thread(target=self.check_brain, daemon=True).start()

    # ---------------------------------------------------------------- voice & ears

    def _report_voice(self):
        self.voice.ready.wait(15)
        self.log(f"Voice: {self.voice.voice_name or 'unavailable'} ({self.voice.engine_name or self.voice.last_error})")

    def _check_ears(self):
        st = ears_status()
        ready = bool(st["installed"] and st["model"])
        if ready:
            self.ears_state = {"label": f"ready ({st['label']})", "level": "green", "ready": True, "listening": False}
            if self.settings.get("wake_word"):
                self.ears.start("wake")
        else:
            self.ears_state = {"label": "not installed - use Jarvis Classic to download", "level": "amber",
                               "ready": False, "listening": False}
            self.log(st["message"] if not st["installed"] else
                     "Speech model missing: open Jarvis Classic once and click 'Download ears'.")

    def push_to_talk(self):
        if self.voice.speaking:
            self.stop_speaking()
        if not self.ears_state["ready"]:
            self.log("My ears aren't ready yet.")
            return
        if self.ears.mode == "push":
            self.ears.stop()
            self._restart_wake()
            return
        self.ears.start("push")

    def set_wake(self, on: bool):
        self.settings["wake_word"] = on
        self._save_settings()
        if on and self.ears_state["ready"]:
            self.ears.start("wake")
            self.say("Wake word on. Say Jarvis, then your question.")
        elif not on:
            self.ears.stop()
            self._ears_state("idle")

    def _restart_wake(self):
        if self.settings.get("wake_word") and self.ears_state["ready"] and not self.ears.active:
            self.ears.start("wake")

    def _ears_state(self, state: str):
        ready = self.ears_state.get("ready", False)
        labels = {"listening": ("listening…", "red", True), "wake": ('waiting for "Jarvis"', "accent", False),
                  "awake": ("yes? I'm listening", "red", True)}
        if state in labels:
            label, level, listening = labels[state]
            self.ears_state = {"label": label, "level": level, "ready": ready, "listening": listening}
            if state == "awake":
                self.voice.say("Yes?")
            return
        if state == "timeout":
            self.log("I didn't hear anything. Press Talk and speak right after.")
        elif state.startswith("error"):
            self.log(f"Microphone problem: {state[7:]}. Check Windows Settings > Privacy & security > Microphone.")
        self.ears_state = {"label": "ready", "level": "green", "ready": ready, "listening": False}
        if state != "idle" or self.ears.mode is None:
            threading.Timer(0.3, self._restart_wake).start()

    def _partial(self, text: str):
        self._emit("partial", text=text)

    def _voice_command(self, text: str):
        self._emit("partial", text="")
        self.send(text)
        threading.Timer(0.3, self._restart_wake).start()

    # ---------------------------------------------------------------- network defence

    def scan(self):
        if self.busy["scanning"]:
            return
        self.busy["scanning"] = True
        self.log("Scanning your network for devices (ARP, own private network only)…")

        def work():
            try:
                result = scan_network(self.inventory, log=self.log)
                self.network = result["network"]
                if result.get("entered", {}).get("status") == "known":
                    self._entered_network(result["entered"])
                self.say(summarize_scan(result), log=True)
            except Exception as exc:
                self.log(f"Network scan failed: {exc}")
                self.say("I couldn't scan the network. The details are in the log.")
            finally:
                self.busy["scanning"] = False

        threading.Thread(target=work, daemon=True).start()

    def set_guardian(self, on: bool):
        if on and not self.guardian.running and not self.busy["guardian_starting"]:
            self.busy["guardian_starting"] = True
            self.log("Guardian starting: checking devices, then watching live traffic…")

            def work():
                try:
                    net = self.guardian.start()
                    self.network = net
                    online = len(self.inventory.online())
                    self.log(f"Guardian active on {net['iface_name']} - {net['ip']} in {net['cidr']}, router "
                             f"{net['gateway']}. {online} devices online. Watching for port scans, network sweeps, "
                             "brute force, ARP spoofing and new devices.")
                    self.say(f"Guardian mode active. {online} devices online. I'm watching your network, sir.")
                except Exception as exc:
                    self.log(f"Guardian could not start: {exc}")
                    self.say("I couldn't start Guardian mode. The reason is in the log.")
                finally:
                    self.busy["guardian_starting"] = False

            threading.Thread(target=work, daemon=True).start()
        elif not on and self.guardian.running:
            threading.Thread(target=self.guardian.stop, daemon=True).start()
            self.log("Guardian stopped.")
            self.say("Guardian mode off.")

    def _live_alert(self, alert: Dict):
        """Called by Guardian's capture thread for every new live alert."""
        alert = dict(alert, _ts=time.time(), network=self.inventory.public_profile()["name"])
        with self._lock:
            self.alerts.appendleft(alert)
        try:
            save_alerts([self._public_alert(alert)], self.output_dir)
        except OSError:
            pass
        self._emit("alert", alert=self._public_alert(alert))
        self.siem.send_alert(alert, source="jarvis:guardian")
        self.log(f"ALERT [{alert['severity'].upper()}] {alert['rule']}: {alert['description']}", who="alert")
        now = time.time()
        if now - self._last_alert_spoken > 15 or alert["severity"] == "high":
            self._last_alert_spoken = now
            service = alert.get("service", "a login service")
            spoken = {
                "Port scan": (f"The port scan from {alert['src_ip']} is growing. Now {alert['severity']} severity."
                              if alert.get("escalated") else f"Alert, sir. Port scan detected from {alert['src_ip']}."),
                "ARP spoofing": "Warning, sir. Someone is impersonating your router. Possible man in the middle attack.",
                "New device on the network": "A new device just joined your network.",
                "Known Wi-Fi name, unknown router": "Warning, sir. This Wi-Fi has your trusted network's name, "
                                                     "but the router is not the one I know. It could be an evil twin.",
                "Network sweep (host discovery)": f"Heads up, sir. {alert['src_ip']} is sweeping the network.",
                "Password guessing": f"Sir, someone at {alert['src_ip']} keeps trying to log in to {service}.",
                "Brute force": f"Warning, sir. Brute force attack on {service} from {alert['src_ip']}.",
            }
            self.voice.say(spoken.get(alert["rule"], f"Alert: {alert['rule']}."))

    def _entered_network(self, result: Dict):
        """Guardian or a scan worked out which network we're on."""
        p = result["profile"]
        if result["status"] == "new" and not p["trusted"]:
            self.log(f"New network: {p['name']}. Learning its devices for {p['learning_seconds'] // 60} minutes - "
                     "no new-device alerts meanwhile. Attack detection stays fully on.")
            self.say("I don't know this network yet. I'll learn its devices for the next ten minutes. "
                     "Attack detection stays on.")
        elif result["status"] == "known":
            self.log(f"Network: {p['name']}" + (" (trusted)." if p["trusted"] else " (not trusted)."))

    def trust_network(self, name: str = ""):
        p = self.inventory.trust(name.strip() or None)
        self.inventory.save()
        self.log(f"Network marked as trusted: {p['name']}. Its current devices are now your known devices.")

    # ---------------------------------------------------------------- captures

    def analyze(self, name: str):
        if self.busy["analyzing"]:
            return
        path = self._capture_path(name)
        if path is None:
            self.log("That capture isn't in the capture library.")
            return
        self.busy["analyzing"] = True
        self.say("Analyzing capture.")
        self.log(f"Analyzing {name}…")

        def work():
            try:
                result = analyze_capture(path, output_dir=self.output_dir, log=self.log)
                result["_at"] = time.time()
                self.last_result = result
                now = time.time()
                with self._lock:
                    for a in reversed(result["alerts"]):
                        self.alerts.appendleft(dict(a, _ts=now))
                for a in result["alerts"]:
                    self._emit("alert", alert=a)
                    self.siem.send_alert(a, source=f"jarvis:capture:{name}")
                self.log(result["narration"])
                self.say(result["briefing"], log=False)
            except Exception as exc:
                self.log(f"Analysis failed: {exc}")
                self.say("Sorry, I couldn't analyze that capture.")
            finally:
                self.busy["analyzing"] = False

        threading.Thread(target=work, daemon=True).start()

    def _capture_path(self, name: str) -> Optional[str]:
        """Only files that are really in the captures folder - no '..' tricks."""
        if not name or os.path.basename(name) != name or not name.lower().endswith(CAPTURE_EXT):
            return None
        path = os.path.join(self.captures_dir, name)
        return path if os.path.isfile(path) else None

    def create_demos(self):
        try:
            from .demo import make_demo_captures
            paths = make_demo_captures(self.captures_dir)
        except Exception as exc:
            self.log(f"Could not create demo captures: {exc}")
            return
        self.log("Demo captures ready: " + ", ".join(os.path.basename(p) for p in paths))
        self.say("Demo captures are ready in the capture library.")

    def open_report(self):
        if self.last_result and self.last_result.get("report_file"):
            _open_path(self.last_result["report_file"])
        else:
            self.log("No report yet - analyze a capture first.")

    # ================================================================== settings

    def _load_settings(self) -> Dict:
        try:
            with open(self.settings_file, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_settings(self):
        os.makedirs(self.output_dir, exist_ok=True)
        with open(self.settings_file, "w", encoding="utf-8") as f:
            json.dump(self.settings, f, indent=1)


def _ip_key(ip):
    try:
        return tuple(int(p) for p in (ip or "999.999.999.999").split("."))
    except ValueError:
        return (999,)


def _open_path(path: str):
    if hasattr(os, "startfile"):
        os.startfile(path)        # Windows: opens with the default program
