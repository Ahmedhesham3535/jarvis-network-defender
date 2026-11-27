"""Jarvis doctor - checks every part of Jarvis and writes the results to output/doctor.log.

Run it by double-clicking doctor.bat in the Jarvis folder.
"""

import os
import platform
import sys
import time
import traceback

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
LOG = os.path.join(BASE_DIR, "output", "doctor.log")
lines = []


def out(msg=""):
    print(msg, flush=True)
    lines.append(msg)


def check(name, fn):
    start = time.time()
    try:
        detail = fn()
        out(f"[ OK ] {name} ({time.time() - start:.1f}s) {detail or ''}")
        return True
    except Exception as exc:
        out(f"[FAIL] {name} ({time.time() - start:.1f}s): {type(exc).__name__}: {exc}")
        lines.append(traceback.format_exc())
        return False


def main():
    out(f"=== Jarvis doctor {time.strftime('%Y-%m-%d %H:%M:%S')} ===")
    out(f"Python {sys.version.split()[0]} at {sys.executable} on {platform.platform()}")

    check("scapy installed", lambda: __import__("scapy").__version__)
    check("customtkinter installed", lambda: __import__("customtkinter").__version__)
    check("pyttsx3 installed", lambda: __import__("pyttsx3") and "")

    check("vosk installed (speech recognition)", lambda: __import__("vosk") and "")

    def microphone():
        import sounddevice as sd
        return f"default input: {sd.query_devices(kind='input')['name']}"

    check("Microphone found", microphone)

    def ears_model():
        from jarvis.ears import ears_status
        st = ears_status()
        if not st["model"]:
            raise RuntimeError(st["message"] + " Click 'Download ears' in Jarvis.")
        return st["message"]

    check("Speech model", ears_model)

    from jarvis.brain import KEY_NAME, Brain, api_key
    brain = Brain()
    out(f"Brain model: {brain.model}   Ollama URL: {brain.url}")
    # Only report WHETHER the key exists - never print it.
    out(f"Claude cloud brain: {KEY_NAME} is {'set' if api_key() else 'not set'} (optional)")

    def claude_check():
        if not api_key():
            return "skipped - no key set (optional, only needed for the Claude models)"
        cloud = Brain(model="claude-haiku-5-5")
        st = cloud.status()
        if not st["ready"]:
            raise RuntimeError(st["message"])
        return "-> " + repr(cloud.ask("Reply with one short sentence: are you online?", None))

    check("Claude cloud brain (optional)", claude_check)

    status = {}

    def ollama_status():
        status.update(brain.status())
        if not status["running"]:
            raise RuntimeError(status["message"])
        return f"models installed: {status['models']}"

    if not check("Ollama running", ollama_status):
        out("\nFIX: open Ollama from the Start menu (llama icon in the tray), then run doctor.bat again.")
        return
    if not status["ready"]:
        out(f"\n[FAIL] Model {brain.model} not found in Ollama. FIX: click 'Download brain' in Jarvis.")
        return

    reply = {}

    def ask():
        reply["text"] = brain.ask("Reply with one short sentence: are you online?", None)
        return f"-> {reply['text']!r}"

    out("Asking the brain a test question (the first answer can take a while: the model loads into memory)...")
    if check("Brain answers", ask):
        check("Brain answers again (model already loaded)",
              lambda: f"-> {brain.ask('In one sentence, what is a port scan?', None)!r}")

    def voice():
        from jarvis.voice import Voice
        v = Voice()
        v.say("Jarvis diagnostics complete.")
        v.wait()
        if not v.available:
            raise RuntimeError("speech engine unavailable")
        return f"voice: {v.voice_name}"

    check("Voice", voice)

    # --- Network defence (v0.6) ---
    net = {}

    def network():
        from jarvis.netinfo import local_network
        net.update(local_network())
        return f"{net['ip']} on {net['cidr']}, router {net['gateway']}, adapter {net['iface_name']}"

    def live_capture():
        from scapy.all import sniff
        pkts = sniff(iface=net["iface"], timeout=4, store=True)
        return f"captured {len(pkts)} packets in 4 s (Npcap works)"

    if check("Network", network):
        if not check("Live capture (Guardian)", live_capture):
            out("FIX: install Npcap from npcap.com (Wireshark normally includes it).")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        out("Doctor crashed:\n" + traceback.format_exc())
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    out(f"\nResults saved to {LOG}")
