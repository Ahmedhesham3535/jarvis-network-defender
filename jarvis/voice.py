"""Jarvis's voice - offline text-to-speech.

Engines, best first (all run 100% on this laptop, no API keys):
  1. Piper  - neural voice, British male "Alan" (downloaded once by Jarvis, ~63 MB)
  2. SAPI   - the built-in Windows voices, through COM
  3. pyttsx3 - last-resort fallback

Text is split into sentences and queued one by one. That gives two things:
  - streaming: Jarvis can start speaking the first sentence while the AI is still
    writing the rest of the answer;
  - interruption: stop() empties the queue and cuts the current sentence short.

Security detail: SAPI can interpret text as XML markup (to change voice, volume...).
Jarvis always speaks with the "plain text, not XML" flag, so text that came from
captured traffic (domain names, HTTP paths) can never inject speech commands.
"""

import os
import queue
import re
import threading
import time
import urllib.request
from typing import Callable, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIPER_DIR = os.path.join(BASE_DIR, "models", "piper")
PIPER_VOICE = "en_GB-alan-medium"            # calm British male voice
PIPER_URL = ("https://huggingface.co/rhasspy/piper-voices/resolve/main/"
             "en/en_GB/alan/medium/en_GB-alan-medium")

PREFERRED_SAPI_VOICES = ["george", "ryan", "david"]
SVSF_ASYNC = 1
SVSF_PURGE = 2
SVSF_IS_NOT_XML = 16

_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def split_sentences(text: str):
    return [s.strip() for s in _SENTENCE_END.split(text.strip()) if s.strip()]


def piper_model_path() -> Optional[str]:
    path = os.path.join(PIPER_DIR, PIPER_VOICE + ".onnx")
    return path if os.path.exists(path) and os.path.exists(path + ".json") else None


def piper_installed() -> bool:
    try:
        import piper  # noqa: F401
        return True
    except Exception:
        return False


def download_piper_voice(progress: Callable[[float], None]) -> None:
    """Download the neural voice (model + config) from the official Piper voices repository."""
    os.makedirs(PIPER_DIR, exist_ok=True)
    for suffix in (".onnx.json", ".onnx"):
        target = os.path.join(PIPER_DIR, PIPER_VOICE + suffix)
        tmp = target + ".part"
        with urllib.request.urlopen(PIPER_URL + suffix, timeout=60) as resp, open(tmp, "wb") as f:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = resp.read(1 << 16)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                if total and suffix == ".onnx":
                    progress(done / total)
        os.replace(tmp, target)


class Voice:
    def __init__(self, enabled: bool = True, prefer_piper: bool = True):
        self.enabled = enabled
        self.available = True
        self.voice_name = None
        self.engine_name = None
        self.last_error = None
        self._prefer_piper = prefer_piper
        self._queue: "queue.Queue[str]" = queue.Queue()
        self._interrupt = threading.Event()
        self._last_spoken = 0.0
        self.ready = threading.Event()
        threading.Thread(target=self._worker, daemon=True).start()

    # ------------------------------------------------------------------ public

    def say(self, text: str) -> None:
        """Queue text to be spoken, sentence by sentence."""
        if self.enabled and text:
            self._interrupt.clear()
            for sentence in split_sentences(text):
                self._queue.put(sentence)

    def stop(self) -> None:
        """Stop talking now: drop queued sentences and cut the current one short."""
        self._interrupt.set()
        while True:
            try:
                self._queue.get_nowait()
                self._queue.task_done()
            except queue.Empty:
                break

    @property
    def speaking(self) -> bool:
        """True while Jarvis is talking (and a moment after), so the ears can ignore it."""
        return self._queue.unfinished_tasks > 0 or time.time() - self._last_spoken < 0.7

    def wait(self) -> None:
        self._queue.join()

    # ------------------------------------------------------------------ worker

    def _worker(self) -> None:
        speak = None
        if self._prefer_piper:
            speak = self._init_piper()
        speak = speak or self._init_sapi() or self._init_pyttsx3()
        if speak is None:
            self.available = False
            print(f"[Jarvis] Voice unavailable ({self.last_error}). Continuing silently.")
        self.ready.set()

        while True:
            text = self._queue.get()
            try:
                if speak is not None and not self._interrupt.is_set():
                    speak(text)
            except Exception as exc:
                self.last_error = str(exc)
                print(f"[Jarvis] Could not speak: {exc}")
            finally:
                self._last_spoken = time.time()
                self._queue.task_done()

    def _init_piper(self):
        path = piper_model_path()
        if path is None:
            return None
        try:
            import sounddevice as sd
            from piper import PiperVoice
            try:
                from piper import SynthesisConfig
                config = SynthesisConfig(length_scale=0.95)   # a touch brisker than default
            except Exception:
                config = None
            voice = PiperVoice.load(path)
            rate = voice.config.sample_rate
            stream = sd.RawOutputStream(samplerate=rate, channels=1, dtype="int16")
            stream.start()
            piece = rate // 5 * 2            # 0.2 s of 16-bit audio per write -> quick interrupts

            def speak(text):
                chunks = voice.synthesize(text, syn_config=config) if config else voice.synthesize(text)
                for chunk in chunks:
                    data = chunk.audio_int16_bytes
                    for i in range(0, len(data), piece):
                        if self._interrupt.is_set():
                            return
                        stream.write(data[i:i + piece])

            self.engine_name = "Piper (neural)"
            self.voice_name = "Alan - British English (neural)"
            return speak
        except Exception as exc:
            self.last_error = f"Piper: {exc}"
            return None

    def _init_sapi(self):
        """Windows SAPI through COM."""
        try:
            import comtypes
            import comtypes.client
            comtypes.CoInitialize()            # COM must be initialized in this thread
            speaker = comtypes.client.CreateObject("SAPI.SpVoice")
            voices = speaker.GetVoices()
            chosen = None
            for wanted in PREFERRED_SAPI_VOICES:
                for i in range(voices.Count):
                    token = voices.Item(i)
                    if wanted in token.GetDescription().lower():
                        chosen = token
                        break
                if chosen is not None:
                    break
            if chosen is not None:
                speaker.Voice = chosen
            self.voice_name = speaker.Voice.GetDescription()
            speaker.Rate = 1
            self.engine_name = "Windows SAPI"

            def speak(text):
                speaker.Speak(text, SVSF_ASYNC | SVSF_IS_NOT_XML)
                while not speaker.WaitUntilDone(100):     # poll so we can be interrupted
                    if self._interrupt.is_set():
                        speaker.Speak("", SVSF_ASYNC | SVSF_PURGE)
                        return
            return speak
        except Exception as exc:
            self.last_error = f"{self.last_error}; SAPI: {exc}" if self.last_error else f"SAPI: {exc}"
            return None

    def _init_pyttsx3(self):
        try:
            import pyttsx3
            engine = pyttsx3.init()
            engine.setProperty("rate", 175)
            self.engine_name = "pyttsx3"

            def speak(text):
                engine.say(text)
                engine.runAndWait()
            return speak
        except Exception as exc:
            self.last_error = f"{self.last_error}; pyttsx3: {exc}"
            return None
