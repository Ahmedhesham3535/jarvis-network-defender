"""Jarvis's ears - offline speech recognition with Vosk.

Privacy by design:
  - Recognition runs 100% on this laptop (Vosk). Audio never leaves the machine.
  - Audio is processed in memory and thrown away; nothing is recorded to disk.
  - Two modes: push-to-talk (listens once when you click), or wake word
    (listens locally all the time, but only acts on sentences that start with "Jarvis").
  - While Jarvis is speaking, the ears ignore the microphone, so Jarvis never
    answers its own voice.
"""

import json
import os
import queue
import threading
import time
import urllib.request
import zipfile
from typing import Callable, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE_DIR, "models")
# Speech models, best first. "lgraph" is much more accurate; "small" is the light fallback.
MODELS = [
    {"name": "vosk-model-en-us-0.22-lgraph", "label": "accurate", "size": "128 MB"},
    {"name": "vosk-model-small-en-us-0.15", "label": "small", "size": "40 MB"},
]
BEST_MODEL = MODELS[0]["name"]
SAMPLE_RATE = 16000


def model_url(name: str) -> str:
    return f"https://alphacephei.com/vosk/models/{name}.zip"


def installed_model():
    """The best speech model that is downloaded, or None."""
    for m in MODELS:
        if os.path.isdir(os.path.join(MODELS_DIR, m["name"])):
            return m
    return None

# Speech recognisers often hear "Jarvis" as similar words.
WAKE_WORDS = ("jarvis", "jervis", "jarvas", "travis", "javis", "jarvish")


def extract_command(text: str):
    """For wake-word mode: return (woke, command) from a recognised sentence.

    "jarvis what websites did i visit" -> (True, "what websites did i visit")
    "jarvis"                           -> (True, "")      (Jarvis says "Yes?" and waits)
    "nice weather today"               -> (False, "")
    """
    words = text.lower().split()
    for i, word in enumerate(words[:4]):       # the wake word should be near the start
        if word in WAKE_WORDS:
            return True, " ".join(words[i + 1:])
    return False, ""


# Vosk often turns background noise (fan, keyboard, music) into one short filler word.
NOISE_WORDS = {"the", "a", "an", "uh", "um", "huh", "hmm", "mm", "oh", "ah", "and", "but", "i", "it"}


def is_noise(text: str) -> bool:
    words = text.lower().split()
    return not words or (len(words) <= 2 and all(w in NOISE_WORDS for w in words))


def is_stop_phrase(text: str) -> bool:
    """While Jarvis is talking, only "stop" / "Jarvis, stop" interrupts it."""
    words = text.lower().split()
    if words in (["stop"], ["quiet"], ["enough"]):
        return True
    return len(words) <= 4 and any(w in WAKE_WORDS for w in words) and \
        any(w in ("stop", "quiet", "enough") for w in words)


def safe_extract(zip_path: str, target_dir: str) -> None:
    """Unzip, refusing any entry that would land outside target_dir ("zip slip" attack)."""
    target = os.path.realpath(target_dir)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            dest = os.path.realpath(os.path.join(target, member))
            if not (dest == target or dest.startswith(target + os.sep)):
                raise ValueError(f"Unsafe path in zip file: {member}")
        zf.extractall(target)


def ears_status() -> dict:
    try:
        import vosk  # noqa: F401
        import sounddevice  # noqa: F401
    except Exception as exc:
        return {"installed": False, "model": False,
                "message": f"Speech packages missing ({exc}). Run setup.bat again."}
    model = installed_model()
    if model is None:
        return {"installed": True, "model": False, "best": False, "message": "Speech model not downloaded yet."}
    return {"installed": True, "model": True, "best": model["name"] == BEST_MODEL,
            "label": model["label"], "message": f"Ears ready ({model['label']} speech model)."}


def download_model(progress: Callable[[float], None], name: str = BEST_MODEL) -> None:
    """Download and unpack a Vosk speech model into models/."""
    os.makedirs(MODELS_DIR, exist_ok=True)
    zip_path = os.path.join(MODELS_DIR, name + ".zip")
    with urllib.request.urlopen(model_url(name), timeout=60) as resp, open(zip_path, "wb") as f:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if total:
                progress(done / total)
    safe_extract(zip_path, MODELS_DIR)
    os.remove(zip_path)
    if not os.path.isdir(os.path.join(MODELS_DIR, name)):
        raise RuntimeError("Speech model archive did not contain the expected folder.")


class Ears:
    """Listens on the default microphone and calls back with recognised text."""

    def __init__(self, on_command: Callable[[str], None], on_partial: Callable[[str], None],
                 on_state: Callable[[str], None], is_speaking: Callable[[], bool]):
        self.on_command = on_command      # final command text -> Jarvis
        self.on_partial = on_partial      # live transcript for the interface
        self.on_state = on_state          # "listening" / "awake" / "idle" / "error: ..."
        self.is_speaking = is_speaking
        self.mode: Optional[str] = None   # None, "push" or "wake"
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._model = None
        self._model_name = None

    @property
    def active(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, mode: str) -> None:
        """mode = "push" (one sentence, then stop) or "wake" (keep listening for 'Jarvis')."""
        if self.active:
            self.stop()
        self.mode = mode
        self._stop.clear()
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self._thread = None
        self.mode = None

    # ------------------------------------------------------------------ internals

    def _listen(self) -> None:
        try:
            import sounddevice as sd
            from vosk import KaldiRecognizer, Model, SetLogLevel
            SetLogLevel(-1)
            model = installed_model()
            if model is None:
                raise RuntimeError("no speech model downloaded")
            if self._model is None or self._model_name != model["name"]:
                self._model = Model(os.path.join(MODELS_DIR, model["name"]))
                self._model_name = model["name"]
            rec = KaldiRecognizer(self._model, SAMPLE_RATE)
        except Exception as exc:
            self.on_state(f"error: {exc}")
            return

        audio: "queue.Queue" = queue.Queue()

        def callback(indata, frames, time_info, status):
            # Tag each chunk with "was Jarvis talking WHEN this was recorded?". If recognition runs a
            # little behind, chunks are processed late - the tag stops Jarvis's own voice being
            # mistaken for yours.
            audio.put((bytes(indata), self.is_speaking()))

        awake_until = 0.0                      # wake mode: after "Jarvis" alone, wait for the command
        started = time.time()
        heard_anything = False
        was_speaking = False
        self.on_state("listening" if self.mode == "push" else "wake")
        try:
            with sd.RawInputStream(samplerate=SAMPLE_RATE, blocksize=4000, dtype="int16",
                                   channels=1, callback=callback):
                while not self._stop.is_set():
                    try:
                        data, recorded_while_speaking = audio.get(timeout=0.5)
                    except queue.Empty:
                        continue
                    if recorded_while_speaking:
                        # While Jarvis talks, its own voice reaches the mic. Only react to a
                        # clear "stop" / "Jarvis, stop" (barge-in); ignore everything else.
                        was_speaking = True
                        if rec.AcceptWaveform(data):
                            heard = json.loads(rec.Result()).get("text", "")
                            if is_stop_phrase(heard):
                                self.on_command("stop")
                        continue
                    if was_speaking:
                        # Jarvis just finished talking: throw away the half-heard echo of its own
                        # voice, otherwise it would be finished and treated as YOUR words
                        # (e.g. "Jarvis online" waking the wake word).
                        was_speaking = False
                        rec.Reset()
                        self.on_partial("")
                        continue
                    if awake_until and time.time() > awake_until:
                        awake_until = 0.0              # "Yes?" timed out - back to waiting for "Jarvis"
                        self.on_state("wake")
                    if rec.AcceptWaveform(data):
                        text = json.loads(rec.Result()).get("text", "").strip()
                        if is_noise(text):
                            continue           # background noise heard as "the" - ignore
                        if self.mode == "push":
                            self.on_command(text)
                            break
                        woke, command = extract_command(text)
                        if woke and command:
                            self.on_command(command)
                        elif woke:
                            awake_until = time.time() + 8
                            self.on_state("awake")
                        elif time.time() < awake_until:
                            awake_until = 0.0
                            self.on_command(text)
                            self.on_state("wake")
                    else:
                        partial = json.loads(rec.PartialResult()).get("partial", "")
                        if partial and not is_noise(partial):
                            heard_anything = True
                            self.on_partial(partial)
                    if self.mode == "push" and not heard_anything and time.time() - started > 8:
                        self.on_state("timeout")
                        break
        except Exception as exc:
            self.on_state(f"error: {exc}")
            return
        finally:
            if self.mode == "push":
                self.mode = None
        self.on_state("idle")
