"""Jarvis - graphical interface.

Start it with Jarvis.bat (double-click), or:  python app.py

Everything runs locally: no web server, no open ports, nothing leaves the laptop.
"""

import datetime
import json
import os
import queue
import sys
import threading
import traceback
from tkinter import filedialog, messagebox

import customtkinter as ctk

from jarvis import __version__
from jarvis.analyzer import analyze_capture
from jarvis.assistant import match_intent, respond
from jarvis.brain import ALL_MODELS, KEY_NAME, Brain, BrainError, is_cloud
from jarvis.domains import describe
from jarvis.ears import BEST_MODEL, MODELS, Ears, download_model, ears_status
from jarvis.alerts import save_alerts
from jarvis.guardian import Guardian
from jarvis.inventory import Inventory, describe_device, scan_network, summarize_scan
from jarvis.voice import Voice, download_piper_voice, piper_installed, piper_model_path

USER_NAME = os.environ.get("JARVIS_USER", "Ahmed")   # set JARVIS_USER to your own name

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
SETTINGS_FILE = os.path.join(BASE_DIR, "output", "settings.json")


def load_settings():
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_settings(settings):
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=1)

# --- Theme: dark, cyan accent -------------------------------------------------
BG = "#070B10"
PANEL = "#0E151E"
PANEL_2 = "#131D29"
ACCENT = "#00D1FF"
ACCENT_DARK = "#0090B3"
TEXT = "#D6E4F0"
MUTED = "#6B7C8F"
GREEN = "#3DDC84"
AMBER = "#FFA940"
RED = "#FF4D4F"
SEVERITY_COLORS = {"high": RED, "medium": AMBER, "low": "#FADB14"}
STATUS_COLORS = {"GREEN": GREEN, "AMBER": AMBER, "RED": RED}
NOTE_COLORS = {"warning": AMBER, "info": ACCENT}

# Messages that trigger an action (or need exact numbers) are handled by fixed rules,
# never by the AI model. Everything else is a conversation with the brain.
RULE_INTENTS = {"help", "analyze", "demo", "open_report", "voice_on", "voice_off", "briefing", "stop",
                "scan_network", "guardian_on", "guardian_off"}
DOMAIN_RE = __import__("re").compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


class JarvisApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        # Background threads (brain, ears, Guardian, scans) never touch the screen directly:
        # they queue work here, and the main thread runs it every 50 ms. Calling Tk from
        # other threads is unreliable - it once left "BRAIN: checking..." stuck forever.
        self._ui_queue = queue.Queue()
        self.after(50, self._drain_ui)
        ctk.set_appearance_mode("dark")
        self.title(f"JARVIS - Network Defense Assistant  v{__version__}")
        self.geometry("1240x820")
        self.minsize(1040, 680)
        self.configure(fg_color=BG)

        self.settings = load_settings()
        self.voice = Voice()
        model = self.settings.get("brain_model")
        self.brain = Brain(user=USER_NAME, **({"model": model} if model in ALL_MODELS else {}))
        self.brain_ready = False
        self.brain_warm = False
        self.brain_poll_pending = False
        self.thinking = False
        self.reply_gen = 0          # bumps when you interrupt, so old answers stop speaking
        self.ears = Ears(on_command=lambda t: self._ui(self._voice_command, t),
                         on_partial=lambda p: self._ui(self._show_partial, p),
                         on_state=lambda st: self._ui(self._ears_state, st),
                         is_speaking=lambda: self.voice.speaking)
        self.ears_ready = False
        self.busy = False
        self.last_result = None
        # Network defence (v0.6): device inventory + live Guardian sensor
        self.inventory = Inventory(os.path.join(OUTPUT_DIR, "devices.json"))
        self.guardian = Guardian(self.inventory, on_alert=lambda a: self._ui(self._live_alert, a),
                                 log=self._log_from_thread)
        self.live_alerts = []
        self.last_scan = None
        self.scanning = False
        self._last_alert_spoken = 0.0
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self.after(700, self._greet)
        self.after(300, self.check_brain)
        self.after(500, self.check_ears)
        self.after(900, self.check_voice)

    # ------------------------------------------------------------------ layout

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Header: name + status light
        header = ctk.CTkFrame(self, fg_color=BG)
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(18, 6))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(header, text="J A R V I S", text_color=ACCENT,
                     font=ctk.CTkFont("Segoe UI", 34, "bold")).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(header, text="   Network Defense Assistant", text_color=MUTED,
                     font=ctk.CTkFont("Segoe UI", 15)).grid(row=0, column=1, sticky="w", pady=(10, 0))
        self.status = ctk.CTkLabel(header, text="●  ONLINE", text_color=GREEN,
                                   font=ctk.CTkFont("Consolas", 15, "bold"))
        self.status.grid(row=0, column=2, sticky="e")
        self.brain_label = ctk.CTkLabel(header, text="BRAIN: checking…", text_color=MUTED,
                                        font=ctk.CTkFont("Consolas", 12, "bold"))
        self.brain_label.grid(row=1, column=2, sticky="e")
        self.ears_label = ctk.CTkLabel(header, text="EARS: checking…", text_color=MUTED,
                                       font=ctk.CTkFont("Consolas", 12, "bold"))
        self.ears_label.grid(row=2, column=2, sticky="e")

        # Controls
        controls = ctk.CTkFrame(self, fg_color=BG)
        controls.grid(row=1, column=0, sticky="ew", padx=24, pady=6)
        style = dict(height=40, corner_radius=8, font=ctk.CTkFont("Segoe UI", 14, "bold"))
        secondary = dict(fg_color=PANEL_2, hover_color="#1C2A3A", text_color=TEXT, **style)
        self.analyze_btn = ctk.CTkButton(controls, text="⟐  Analyze capture", command=self.choose_capture,
                                         fg_color=ACCENT_DARK, hover_color=ACCENT, text_color="#00131A", **style)
        self.analyze_btn.pack(side="left", padx=(0, 10))
        self.report_btn = ctk.CTkButton(controls, text="Open report", command=self.open_report,
                                        state="disabled", **secondary)
        self.report_btn.pack(side="left", padx=(0, 10))
        ctk.CTkButton(controls, text="Create demo captures", command=self.create_demos,
                      **secondary).pack(side="left", padx=(0, 10))
        ctk.CTkButton(controls, text="Output folder", command=self.open_output_folder,
                      **secondary).pack(side="left", padx=(0, 10))
        self.brain_btn = ctk.CTkButton(controls, text="Check brain", command=self.check_brain,
                                       fg_color="#3A2A55", hover_color="#53407A", text_color=TEXT, **style)
        self.brain_btn.pack(side="left", padx=(0, 10))
        self.ears_btn = ctk.CTkButton(controls, text="Download ears", command=self.download_ears,
                                      fg_color="#3A2A55", hover_color="#53407A", text_color=TEXT, **style)
        self.voice_btn = ctk.CTkButton(controls, text="Download Jarvis voice", command=self.download_voice,
                                       fg_color="#3A2A55", hover_color="#53407A", text_color=TEXT, **style)
        self.wake_switch = ctk.CTkSwitch(controls, text="Wake word \"Jarvis\"", command=self._toggle_wake,
                                         progress_color=ACCENT, text_color=TEXT, font=ctk.CTkFont("Segoe UI", 14))
        self.wake_switch.pack(side="right", padx=(0, 20))
        self.model_menu = ctk.CTkOptionMenu(
            controls, values=[f"{m} - {d}" for m, d in ALL_MODELS.items()], command=self._choose_model,
            fg_color=PANEL_2, button_color="#3A2A55", button_hover_color="#53407A", text_color=TEXT,
            font=ctk.CTkFont("Segoe UI", 13), dropdown_font=ctk.CTkFont("Segoe UI", 13), width=230)
        self.model_menu.set(f"{self.brain.model} - {ALL_MODELS.get(self.brain.model, 'custom')}")
        self.model_menu.pack(side="right", padx=(0, 20))
        self.voice_switch = ctk.CTkSwitch(controls, text="Voice", command=self._toggle_voice,
                                          progress_color=ACCENT, text_color=TEXT,
                                          font=ctk.CTkFont("Segoe UI", 14))
        self.voice_switch.select()
        self.voice_switch.pack(side="right")

        # Body: summary (left) + alerts/observations (right)
        body = ctk.CTkFrame(self, fg_color=BG)
        body.grid(row=2, column=0, sticky="nsew", padx=24, pady=6)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color=PANEL, corner_radius=12, width=400)
        left.grid(row=0, column=0, sticky="nsw", padx=(0, 12))
        left.grid_propagate(False)
        left.grid_columnconfigure((0, 1, 2), weight=1)
        left.grid_rowconfigure(3, weight=1)
        ctk.CTkLabel(left, text="CAPTURE SUMMARY", text_color=MUTED,
                     font=ctk.CTkFont("Consolas", 13, "bold")).grid(row=0, column=0, columnspan=3,
                                                                    sticky="w", padx=16, pady=(14, 6))
        self.stat_packets = self._stat_tile(left, "PACKETS", 0)
        self.stat_ips = self._stat_tile(left, "INTERNET IPs", 1)
        self.stat_alerts = self._stat_tile(left, "ALERTS", 2)
        self.file_label = ctk.CTkLabel(left, text="No capture loaded", text_color=MUTED, anchor="w",
                                       font=ctk.CTkFont("Segoe UI", 12), wraplength=360, justify="left")
        self.file_label.grid(row=2, column=0, columnspan=3, sticky="ew", padx=16, pady=(4, 6))
        self.details = ctk.CTkTextbox(left, fg_color=PANEL_2, text_color=TEXT, corner_radius=8,
                                      font=ctk.CTkFont("Consolas", 12), wrap="none")
        self.details.grid(row=3, column=0, columnspan=3, sticky="nsew", padx=16, pady=(0, 16))
        self._set_details("Load a capture to see top talkers,\nwebsites, services and protocols.")

        right = ctk.CTkFrame(body, fg_color=PANEL, corner_radius=12)
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        self.panel_title = ctk.CTkLabel(right, text="THREAT ALERTS & OBSERVATIONS", text_color=MUTED,
                                        font=ctk.CTkFont("Consolas", 13, "bold"))
        self.panel_title.grid(row=0, column=0, sticky="w", padx=16, pady=(14, 6))
        net_bar = ctk.CTkFrame(right, fg_color=PANEL)
        net_bar.grid(row=0, column=0, sticky="e", padx=12, pady=(10, 2))
        small = dict(height=32, corner_radius=8, font=ctk.CTkFont("Segoe UI", 13, "bold"))
        self.scan_btn = ctk.CTkButton(net_bar, text="📡  Scan my network", command=self.scan_network,
                                      fg_color=PANEL_2, hover_color="#1C2A3A", text_color=TEXT, width=170, **small)
        self.scan_btn.pack(side="left", padx=(0, 10))
        self.guardian_switch = ctk.CTkSwitch(net_bar, text="🛡  Guardian", command=self._toggle_guardian,
                                             progress_color=GREEN, text_color=TEXT,
                                             font=ctk.CTkFont("Segoe UI", 13, "bold"))
        self.guardian_switch.pack(side="left")
        self.alerts_frame = ctk.CTkScrollableFrame(right, fg_color=PANEL)
        self.alerts_frame.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 12))
        self.alerts_frame.grid_columnconfigure(0, weight=1)
        self._show_placeholder("Waiting for a capture to analyze.")

        # Conversation with Jarvis + activity log
        self.log_box = ctk.CTkTextbox(self, height=150, fg_color=PANEL, text_color=ACCENT,
                                      corner_radius=12, font=ctk.CTkFont("Consolas", 12), wrap="word")
        self.log_box.grid(row=3, column=0, sticky="ew", padx=24, pady=(6, 4))
        self.log_box.configure(state="disabled")

        ask = ctk.CTkFrame(self, fg_color=BG)
        ask.grid(row=4, column=0, sticky="ew", padx=24, pady=(4, 18))
        ask.grid_columnconfigure(0, weight=1)
        self.entry = ctk.CTkEntry(ask, height=40, corner_radius=8, fg_color=PANEL_2, border_color=ACCENT_DARK,
                                  text_color=TEXT, placeholder_text="Talk to Jarvis…  (try: is anything weird on my network? · "
                                                                     "what is ocsp.globalsign.com · brief me)",
                                  font=ctk.CTkFont("Segoe UI", 14))
        self.entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.entry.bind("<Return>", lambda _event: self.send_message())
        self.mic_btn = ctk.CTkButton(ask, text="🎙  Talk", width=120, command=self.push_to_talk,
                                     fg_color="#3A2A55", hover_color="#53407A", text_color=TEXT, **style)
        self.mic_btn.grid(row=0, column=1, padx=(0, 10))
        ctk.CTkButton(ask, text="Send", width=90, command=self.send_message, fg_color=ACCENT_DARK,
                      hover_color=ACCENT, text_color="#00131A", **style).grid(row=0, column=2)

    def _stat_tile(self, parent, title, column):
        tile = ctk.CTkFrame(parent, fg_color=PANEL_2, corner_radius=8)
        tile.grid(row=1, column=column, sticky="ew", padx=(16 if column == 0 else 4, 16 if column == 2 else 4),
                  pady=4)
        value = ctk.CTkLabel(tile, text="-", text_color=TEXT, font=ctk.CTkFont("Segoe UI", 22, "bold"))
        value.pack(pady=(8, 0))
        value.title_label = ctk.CTkLabel(tile, text=title, text_color=MUTED, font=ctk.CTkFont("Consolas", 10))
        value.title_label.pack(pady=(0, 8))
        return value

    # ------------------------------------------------------------------ talking to Jarvis

    def send_message(self, message=None):
        message = (message if message is not None else self.entry.get()).strip()
        if not message:
            return
        if self.thinking:
            self.voice.say("One moment, I'm still thinking.")
            return
        self.entry.delete(0, "end")
        self.log(f"You: {message}", prefix=False)
        intent = match_intent(message)
        if self.brain_ready and intent not in RULE_INTENTS:
            self._ask_brain(message)
            return
        self._rule_reply(message)

    def _stop_speaking(self):
        self.reply_gen += 1
        self.voice.stop()
        self.log("(stopped)")

    def _ask_brain(self, message):
        self.thinking = True
        self.reply_gen += 1
        gen = self.reply_gen
        self.entry.configure(state="disabled")
        slow = not self.brain_warm and not is_cloud(self.brain.model)
        self.log("Jarvis is thinking…" + (" (first answer loads the model, ~30 s)" if slow else ""))
        domains = sorted(set(DOMAIN_RE.findall(message.lower())))
        notes = "\n".join(describe(d) for d in domains[:5])
        net_notes = self._network_notes()
        if net_notes:
            notes = (notes + "\n\n" if notes else "") + net_notes

        def speak_sentence(sentence):
            # Speak each sentence as soon as the brain finishes it - unless you interrupted.
            if gen == self.reply_gen:
                self.voice.say(sentence)

        def work():
            try:
                reply = self.brain.ask_stream(message, self.last_result, speak_sentence, extra_notes=notes)
                self._ui(self._brain_reply, reply, None, message)
            except BrainError as exc:
                self._ui(self._brain_reply, None, exc, message)

        threading.Thread(target=work, daemon=True).start()

    def _brain_reply(self, reply, error, message):
        self.thinking = False
        self.entry.configure(state="normal")
        self.entry.focus_set()
        if error is not None:
            self.log(f"Brain error: {error}. Answering in keyword mode.")
            self.check_brain()
            self._rule_reply(message)
            return
        self.log(f"Jarvis: {reply}", prefix=False)   # already spoken sentence by sentence

    def _rule_reply(self, message):
        reply = respond(message, self.last_result)
        if reply.action == "stop":
            self._stop_speaking()
            return
        self.log(f"Jarvis: {reply.text}", prefix=False)
        self.voice.say(reply.text)
        actions = {
            "analyze": self.choose_capture,
            "demo": self.create_demos,
            "open_report": self.open_report,
            "voice_on": lambda: self._set_voice(True),
            "voice_off": lambda: self._set_voice(False),
            "scan_network": self.scan_network,
            "guardian_on": lambda: self._set_guardian(True),
            "guardian_off": lambda: self._set_guardian(False),
        }
        if reply.action in actions:
            actions[reply.action]()

    # ------------------------------------------------------------------ actions

    def choose_capture(self):
        if self.busy:
            return
        os.makedirs(CAPTURES_DIR, exist_ok=True)
        path = filedialog.askopenfilename(
            title="Choose a capture for Jarvis",
            initialdir=CAPTURES_DIR,
            filetypes=[("Capture files", "*.pcap *.pcapng *.cap"), ("All files", "*.*")],
        )
        if path:
            self.run_analysis(path)

    def run_analysis(self, path):
        self.busy = True
        self.analyze_btn.configure(state="disabled")
        self._set_status("●  ANALYZING", ACCENT)
        self.file_label.configure(text=os.path.basename(path))
        self.voice.say("Analyzing capture.")
        threading.Thread(target=self._analysis_worker, args=(path,), daemon=True).start()

    def _analysis_worker(self, path):
        # Runs in the background so the window stays responsive.
        try:
            result = analyze_capture(path, output_dir=OUTPUT_DIR, log=self._log_from_thread)
            self._ui(self._show_result, result)
        except Exception as exc:
            self._ui(self._show_error, exc)

    def create_demos(self):
        try:
            from jarvis.demo import make_demo_captures
            paths = make_demo_captures(CAPTURES_DIR)
        except Exception as exc:
            self._show_error(exc)
            return
        for p in paths:
            self.log(f"Demo capture created: {p}")
        self.voice.say("Demo captures are ready. Try the port scan one.")

    def open_report(self):
        if self.last_result and self.last_result.get("report_file"):
            os.startfile(self.last_result["report_file"])  # opens in your default browser

    def open_output_folder(self):
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        os.startfile(OUTPUT_DIR)

    def _toggle_voice(self):
        self.voice.enabled = bool(self.voice_switch.get())
        self.log("Voice " + ("on" if self.voice.enabled else "off"))

    def _set_voice(self, on):
        self.voice.enabled = on
        (self.voice_switch.select if on else self.voice_switch.deselect)()

    # ------------------------------------------------------------------ voice (neural)

    def check_voice(self):
        def report():
            self.voice.ready.wait(15)
            self._ui(self._voice_status)
        threading.Thread(target=report, daemon=True).start()

    def _voice_status(self):
        self.log(f"Voice: {self.voice.voice_name or 'unavailable'} ({self.voice.engine_name or self.voice.last_error})")
        if piper_installed() and piper_model_path() is None:
            self.voice_btn.configure(text="Download Jarvis voice (63 MB)", state="normal")
            self.voice_btn.pack(side="left", before=self.brain_btn, padx=(0, 10))
            self.log("A British neural voice is available. Click 'Download Jarvis voice'.")
        else:
            self.voice_btn.pack_forget()

    def download_voice(self):
        self.voice_btn.configure(text="Downloading…", state="disabled")
        self.log("Downloading the British neural voice (Alan, about 63 MB)…")
        last = {"step": -1}

        def progress(fraction):
            step = int(fraction * 4)
            if step != last["step"]:
                last["step"] = step
                self._ui(self.log, f"Voice download: {fraction * 100:.0f}%")

        def work():
            try:
                download_piper_voice(progress)
                self._ui(self._voice_downloaded, None)
            except Exception as exc:
                self._ui(self._voice_downloaded, exc)

        threading.Thread(target=work, daemon=True).start()

    def _voice_downloaded(self, error):
        if error:
            self.log(f"Voice download failed: {error}")
            self.voice_btn.configure(text="Retry voice download", state="normal")
            return
        enabled = self.voice.enabled
        self.voice.stop()
        self.voice = Voice(enabled=enabled)       # switch to the new neural voice
        self.voice.say("Voice upgrade complete. Is this better, sir?")
        self.check_voice()

    # ------------------------------------------------------------------ ears (voice commands)

    def check_ears(self):
        st = ears_status()
        self.ears_ready = st["installed"] and st["model"]
        if self.ears_ready:
            self.ears_label.configure(text=f"EARS: ready ({st['label']})  ●", text_color=GREEN)
            if st["best"]:
                self.ears_btn.pack_forget()
            else:
                self.ears_btn.configure(text=f"Upgrade ears ({MODELS[0]['size']})", state="normal")
                self.ears_btn.pack(side="left", before=self.brain_btn, padx=(0, 10))
            if self.settings.get("wake_word") and not self.wake_switch.get():
                self.wake_switch.select()
                self.ears.start("wake")
        elif st["installed"]:
            self.ears_label.configure(text="EARS: model missing", text_color=AMBER)
            self.ears_btn.configure(text=f"Download ears ({MODELS[0]['size']})", state="normal")
            self.ears_btn.pack(side="left", before=self.brain_btn, padx=(0, 10))
            self.log(f"To talk to me by voice, click 'Download ears' ({MODELS[0]['size']}, one time).")
        else:
            self.ears_label.configure(text="EARS: run setup.bat", text_color=AMBER)
            self.log(st["message"])

    def download_ears(self):
        self.ears_btn.configure(text="Downloading…", state="disabled")
        self.log(f"Downloading the accurate offline speech model ({MODELS[0]['size']})…")
        last = {"step": -1}

        def progress(fraction):
            step = int(fraction * 4)
            if step != last["step"]:
                last["step"] = step
                self._ui(self.log, f"Ears download: {fraction * 100:.0f}%")

        def work():
            try:
                download_model(progress, BEST_MODEL)
                self._ui(self._ears_downloaded, None)
            except Exception as exc:
                self._ui(self._ears_downloaded, exc)

        threading.Thread(target=work, daemon=True).start()

    def _ears_downloaded(self, error):
        if error:
            self.log(f"Ears download failed: {error}")
            self.ears_btn.configure(text="Retry ears download", state="normal")
            return
        self.voice.say("I can hear you now. Click Talk, or switch on the wake word and say Jarvis.")
        self.check_ears()

    def push_to_talk(self):
        if self.voice.speaking:
            self._stop_speaking()      # clicking Talk while Jarvis talks = interrupt and listen
        if not self.ears_ready:
            self.log("My ears aren't ready yet - see the EARS status at the top right.")
            return
        if self.ears.mode == "push":
            self.ears.stop()
            self._restart_wake()
            return
        self.ears.start("push")

    def _toggle_wake(self):
        self.settings["wake_word"] = bool(self.wake_switch.get())
        save_settings(self.settings)
        if self.wake_switch.get():
            if not self.ears_ready:
                self.wake_switch.deselect()
                self.log("My ears aren't ready yet - see the EARS status at the top right.")
                return
            self.ears.start("wake")
            self.voice.say("Wake word on. Say Jarvis, then your question.")
        else:
            self.ears.stop()
            self._ears_state("idle")

    def _restart_wake(self):
        if self.wake_switch.get() and self.ears_ready and not self.ears.active:
            self.ears.start("wake")

    def _ears_state(self, state):
        if state == "listening":
            self.mic_btn.configure(text="●  Listening…", fg_color=RED)
            self.ears_label.configure(text="EARS: listening…", text_color=RED)
        elif state == "wake":
            self.mic_btn.configure(text="🎙  Talk", fg_color="#3A2A55")
            self.ears_label.configure(text="EARS: waiting for \"Jarvis\"", text_color=ACCENT)
        elif state == "awake":
            self.ears_label.configure(text="EARS: yes? I'm listening", text_color=RED)
            self.voice.say("Yes?")
        elif state == "timeout":
            self.log("I didn't hear anything. Click Talk and speak right after.")
        elif state.startswith("error"):
            self.log(f"Microphone problem: {state[7:]}. Check Windows Settings > Privacy & security > "
                     "Microphone > 'Let desktop apps access your microphone'.")
            self.wake_switch.deselect()
        if state in ("idle", "timeout") or state.startswith("error"):
            self.mic_btn.configure(text="🎙  Talk", fg_color="#3A2A55")
            if self.ears_ready:
                self.ears_label.configure(text="EARS: ready  ●", text_color=GREEN)
            if state != "idle" or self.ears.mode is None:
                self.after(300, self._restart_wake)

    def _show_partial(self, text):
        if not text and self.entry.get() != getattr(self, "_last_partial", ""):
            return                      # don't wipe something you typed yourself
        self._last_partial = text
        self.entry.delete(0, "end")
        self.entry.insert(0, text)

    def _voice_command(self, text):
        self.log(f"(heard) {text}")
        self.send_message(text)
        self.after(300, self._restart_wake)

    # ------------------------------------------------------------------ brain

    def check_brain(self):
        self.brain_label.configure(text="BRAIN: checking…", text_color=MUTED)
        def work():
            try:
                st = self.brain.status()
            except Exception as exc:   # never leave the label stuck on "checking..."
                st = {"ready": False, "running": False, "cloud": is_cloud(self.brain.model),
                      "message": f"Brain check failed: {exc}"}
            self._ui(self._apply_brain_status, st)

        threading.Thread(target=work, daemon=True).start()

    def _apply_brain_status(self, st):
        self.brain_ready = st["ready"]
        if st.get("cloud") and not st["ready"]:
            self.brain_label.configure(text="BRAIN: Claude - not connected (keyword mode)", text_color=AMBER)
            self.brain_btn.configure(text="Check brain", state="normal", command=self.check_brain)
            self.log(st["message"])
            if "environment variable" in st["message"]:
                self.log(f"To connect Claude: create an API key at platform.claude.com, then in Windows search "
                         f"'Edit environment variables for your account' > New > name {KEY_NAME}, value = your key. "
                         f"Then click 'Check brain'. Never paste the key into chat or code.")
            return
        if not st["ready"] and not self.brain_poll_pending and self.brain_btn.cget("text") != "Downloading…":
            # Keep checking in the background, so Jarvis switches to AI mode by itself
            # as soon as Ollama is started.
            self.brain_poll_pending = True
            self.after(20000, self._poll_brain)
        if st["ready"] and not self.brain_warm:
            self.brain_label.configure(text="BRAIN: warming up…", text_color=ACCENT)
            self.brain_btn.configure(text="Brain online", state="disabled")
            threading.Thread(target=self._warm_brain, daemon=True).start()
        elif st["ready"]:
            self.brain_label.configure(text=f"BRAIN: {self.brain.model}  ●", text_color=GREEN)
            self.brain_btn.configure(text="Brain online", state="disabled")
        elif st["running"]:
            self.brain_label.configure(text="BRAIN: not downloaded", text_color=AMBER)
            self.brain_btn.configure(text="Download brain", state="normal", command=self.download_brain)
            self.log(f"{st['message']} Click 'Download brain' to give me my AI brain (a few GB, one time).")
        else:
            self.brain_label.configure(text="BRAIN: Ollama offline (keyword mode)", text_color=MUTED)
            self.brain_btn.configure(text="Check brain", state="normal", command=self.check_brain)
            self.log(st["message"] + " Then click 'Check brain'. Until then I answer in keyword mode.")

    def _poll_brain(self):
        self.brain_poll_pending = False
        if not self.brain_ready:
            self.check_brain()

    def _warm_brain(self):
        try:
            self.brain.warm_up()
            self.brain_warm = True
            where = "cloud" if is_cloud(self.brain.model) else "local"
            self._ui(lambda: self.brain_label.configure(text=f"BRAIN: {self.brain.model} ({where})  ●",
                                                             text_color=GREEN))
            self._ui(self.log, "Brain online and loaded. Talk to me in the box below.")
        except BrainError as exc:
            self._ui(self.log, f"Brain warm-up failed: {exc}")
            self._ui(lambda: self.brain_label.configure(text="BRAIN: error (keyword mode)", text_color=AMBER))
            self.brain_ready = False

    def _choose_model(self, choice):
        model = choice.split(" - ")[0]
        if model == self.brain.model:
            return
        self.brain.model = model
        self.brain.reset()
        self.brain_warm = False
        self.brain_ready = False
        self.settings["brain_model"] = model
        save_settings(self.settings)
        if is_cloud(model):
            self.log(f"Brain switched to {model} (cloud). Privacy note: while a Claude model is selected, your "
                     "questions and the capture summary (IPs, domains, alerts) are sent to Anthropic. "
                     "Pick a qwen model to stay 100% offline.")
        else:
            self.log(f"Brain switched to {model}. Checking if it's downloaded…")
        self.check_brain()

    def download_brain(self):
        self.brain_btn.configure(text="Downloading…", state="disabled")
        self.brain_label.configure(text="BRAIN: downloading…", text_color=ACCENT)
        self.log(f"Downloading {self.brain.model} through Ollama. This can take a while.")
        self.voice.say("Downloading my brain. This may take a few minutes.")
        last = {"key": None}

        def progress(part, fraction):
            key = (part, int(fraction * 10) if fraction is not None else None)
            if key == last["key"]:
                return
            last["key"] = key
            text = f"Brain download ({part}): {fraction * 100:.0f}%" if fraction is not None else \
                f"Brain download: {part}…"
            self._ui(self.log, text)

        def work():
            try:
                self.brain.pull(progress)
                self._ui(self._brain_downloaded, None)
            except BrainError as exc:
                self._ui(self._brain_downloaded, exc)

        threading.Thread(target=work, daemon=True).start()

    def _brain_downloaded(self, error):
        if error:
            self.log(f"Brain download failed: {error}")
            self.voice.say("The download failed. Check that Ollama is running and you are online.")
        else:
            self.log("Brain downloaded.")
            self.voice.say("My brain is online. Ask me anything about your network.")
        self.check_brain()

    # ------------------------------------------------------------------ results

    def _show_result(self, result):
        self.last_result = result
        self.brain.reset()  # new capture = new conversation context
        s, alerts, notes = result["summary"], result["alerts"], result["observations"]
        self.stat_packets.configure(text=f"{s['packets']:,}")
        self.stat_ips.configure(text=str(s["external_ips"]))
        self.stat_ips.title_label.configure(text="INTERNET IPs")
        self.stat_alerts.configure(text=str(len(alerts)), text_color=RED if alerts else GREEN)

        lines = [f"Duration    {s['duration_seconds']} s",
                 f"Bytes       {s['bytes']:,}",
                 f"IPs         {s['unique_ips']} ({s['local_ips']} local, {s['external_ips']} internet)"]
        if s["likely_this_device"]:
            lines.append(f"This device {s['likely_this_device']} (likely)")
        lines += ["", "TOP TALKERS"] + [f"  {ip:<28} {c:>6,}" for ip, c in s["top_talkers"]]
        lines += ["", "SERVICES"] + [f"  {name[:28]:<28} {c:>6,}" for name, c in s["services"]]
        if s["https_sites"]:
            lines += ["", "WEBSITES (HTTPS)"] + [f"  {d[:34]}" for d, _ in s["https_sites"][:10]]
        if s["dns_domains"]:
            lines += ["", "DNS LOOKUPS"] + [f"  {d[:34]}" for d, _ in s["dns_domains"][:10]]
        lines += ["", "PROTOCOLS"] + [f"  {p:<10} {c:>8,}" for p, c in s["protocols"].items()]
        self._set_details("\n".join(lines))

        for widget in self.alerts_frame.winfo_children():
            widget.destroy()
        self.panel_title.configure(text="THREAT ALERTS & OBSERVATIONS")
        row = 0
        for alert in alerts:
            self._alert_card(alert, row)
            row += 1
        for note in notes:
            self._note_card(note, row)
            row += 1
        if not alerts and not notes:
            self._show_placeholder("✓  No threats detected. The network looks clean.", GREEN)
        elif not alerts:
            ctk.CTkLabel(self.alerts_frame, text="✓  No attacks detected", text_color=GREEN, anchor="w",
                         font=ctk.CTkFont("Segoe UI", 15, "bold")).grid(row=row, column=0, sticky="w", padx=10,
                                                                         pady=10)

        status = result["status"]
        self._set_status(f"●  STATUS {status}", STATUS_COLORS[status])
        self.report_btn.configure(state="normal")
        self.log(result["narration"])
        self.log(f"Jarvis: {result['briefing']}", prefix=False)
        self.voice.say(result["briefing"])
        self.open_report()
        self._finish()

    def _alert_card(self, alert, row):
        color = SEVERITY_COLORS.get(alert["severity"], ACCENT)
        card = self._card(row, color)
        title = f"[{alert['severity'].upper()}]  {alert['rule']}   ·   {alert['mitre_technique']} {alert['mitre_name']}"
        self._card_text(card, title, color, 15, True, 0)
        route = alert["src_ip"] if alert.get("dest_ip") in (None, "-") else f"{alert['src_ip']}  →  {alert['dest_ip']}"
        self._card_text(card, f"{route}     {_fmt_time(alert['time'])}", TEXT, 13, False, 1, mono=True)
        self._card_text(card, alert["description"], TEXT, 13, False, 2)
        self._card_text(card, "Next step: " + alert["recommendation"], MUTED, 12, False, 3)

    def _note_card(self, note, row):
        color = NOTE_COLORS.get(note["level"], ACCENT)
        card = self._card(row, color)
        self._card_text(card, ("⚠  " if note["level"] == "warning" else "ℹ  ") + note["title"], color, 14, True, 0)
        self._card_text(card, note["detail"], TEXT, 13, False, 1)
        self._card_text(card, "Advice: " + note["advice"], MUTED, 12, False, 2)

    def _card(self, row, color):
        card = ctk.CTkFrame(self.alerts_frame, fg_color=PANEL_2, corner_radius=10, border_width=2,
                            border_color=color)
        card.grid(row=row, column=0, sticky="ew", padx=6, pady=6)
        card.grid_columnconfigure(0, weight=1)
        return card

    def _card_text(self, card, text, color, size, bold, row, mono=False):
        font = ctk.CTkFont("Consolas" if mono else "Segoe UI", size, "bold" if bold else "normal")
        ctk.CTkLabel(card, text=text, text_color=color, anchor="w", justify="left", wraplength=680,
                     font=font).grid(row=row, column=0, sticky="ew", padx=14,
                                     pady=(10 if row == 0 else 2, 2))

    def _show_error(self, exc):
        self.log(f"ERROR: {exc}")
        self.voice.say("I could not analyze that file.")
        self._set_status("●  ERROR", RED)
        messagebox.showerror("Jarvis", f"Something went wrong:\n\n{exc}")
        self._finish()

    def _finish(self):
        self.busy = False
        self.analyze_btn.configure(state="normal")

    # ------------------------------------------------------------------ network: devices + Guardian

    def scan_network(self):
        if self.scanning:
            return
        self.scanning = True
        self.scan_btn.configure(text="Scanning…", state="disabled")
        self.log("Scanning your network for devices (ARP, your own private network only)…")

        def work():
            try:
                result = scan_network(self.inventory, log=self._log_from_thread)
                self._ui(self._scan_done, result, None)
            except Exception as exc:   # noqa: BLE001 - shown to the user
                self._ui(self._scan_done, None, exc)

        threading.Thread(target=work, daemon=True).start()

    def _scan_done(self, result, error):
        self.scanning = False
        self.scan_btn.configure(text="📡  Scan my network", state="normal")
        if error:
            self.log(f"Network scan failed: {error}")
            self.voice.say("I couldn't scan the network. The details are in the log.")
            return
        self.last_scan = result
        text = summarize_scan(result)
        self.log(f"Jarvis: {text}", prefix=False)
        self.voice.say(text)
        self._render_network_panel()
        self._show_network_details()

    def _set_guardian(self, on):
        if on != self.guardian_switch.get():
            self.guardian_switch.toggle()       # runs _toggle_guardian
        elif on and not self.guardian.running:
            self._toggle_guardian()

    def _toggle_guardian(self):
        if self.guardian_switch.get():
            if self.guardian.running:
                return
            self.guardian_switch.configure(state="disabled", text="🛡  Starting…")
            self.log("Guardian starting: checking devices, then watching live traffic…")

            def work():
                try:
                    net = self.guardian.start()
                    self._ui(self._guardian_started, net, None)
                except Exception as exc:   # noqa: BLE001
                    self._ui(self._guardian_started, None, exc)

            threading.Thread(target=work, daemon=True).start()
        else:
            threading.Thread(target=self.guardian.stop, daemon=True).start()
            self.guardian_switch.configure(text="🛡  Guardian")
            self._set_status("●  ONLINE", GREEN)
            self.log("Guardian stopped.")
            self.voice.say("Guardian mode off.")

    def _guardian_started(self, net, error):
        self.guardian_switch.configure(state="normal", text="🛡  Guardian")
        if error:
            self.guardian_switch.deselect()
            self.log(f"Guardian could not start: {error}")
            self.voice.say("I couldn't start Guardian mode. The reason is in the log.")
            return
        self._set_status("●  GUARDIAN ACTIVE", GREEN)
        online = len(self.inventory.online())
        self.log(f"Guardian active on {net['iface_name']} - {net['ip']} in {net['cidr']}, router {net['gateway']}. "
                 f"{online} devices online. Watching for port scans, ARP spoofing and new devices.")
        self.voice.say(f"Guardian mode active. {online} devices online. I'm watching your network, sir.")
        self.last_scan = self.last_scan or {"network": net, "devices": self.inventory.online(), "new": [],
                                            "range": net["cidr"], "first_scan": False}
        self._render_network_panel()
        self._guardian_tick()

    def _guardian_tick(self):
        if not self.guardian.running:
            return
        self._show_network_details()
        self.after(3000, self._guardian_tick)

    def _live_alert(self, alert):
        self.live_alerts.insert(0, alert)
        del self.live_alerts[30:]
        save_alerts([alert], OUTPUT_DIR)
        self.log(f"ALERT [{alert['severity'].upper()}] {alert['rule']}: {alert['description']}")
        color = {"high": RED, "medium": AMBER}.get(alert["severity"])
        if color:
            self._set_status("●  GUARDIAN: THREAT", color)
        now = datetime.datetime.now().timestamp()
        if now - self._last_alert_spoken > 15 or alert["severity"] == "high":   # don't talk over yourself
            self._last_alert_spoken = now
            scan_text = (f"The port scan from {alert['src_ip']} is growing. Now {alert['severity']} severity."
                         if alert.get("escalated") else f"Alert, sir. Port scan detected from {alert['src_ip']}.")
            spoken = {"Port scan": scan_text,
                      "ARP spoofing": "Warning, sir. Someone is impersonating your router. "
                                      "Possible man in the middle attack.",
                      "New device on the network": "A new device just joined your network.",
                      "Network sweep (host discovery)": f"Heads up, sir. {alert['src_ip']} is sweeping "
                                                        "the network, looking for devices.",
                      "Password guessing": f"Sir, someone at {alert['src_ip']} keeps trying to log in "
                                           f"to {alert.get('service', 'a login service')}. Possible password guessing.",
                      "Brute force": f"Warning, sir. Brute force attack on {alert.get('service', 'a login service')} "
                                     f"from {alert['src_ip']}."}
            self.voice.say(spoken.get(alert["rule"], f"Alert: {alert['rule']}."))
        if self.last_scan is not None:
            self.last_scan["devices"] = self.inventory.online()
        self._render_network_panel()

    def _render_network_panel(self):
        for widget in self.alerts_frame.winfo_children():
            widget.destroy()
        self.panel_title.configure(text="NETWORK DEFENCE")
        row = 0
        for alert in self.live_alerts[:10]:
            self._alert_card(alert, row)
            row += 1
        scan = self.last_scan
        if scan:
            me = scan["network"]
            devices = scan["devices"]
            new_macs = {d["mac"] for d in scan.get("new", [])}
            ctk.CTkLabel(self.alerts_frame, text=f"DEVICES ON {scan['range']}  ({len(devices)})", text_color=MUTED,
                         anchor="w", font=ctk.CTkFont("Consolas", 13, "bold")).grid(row=row, column=0, sticky="w",
                                                                                    padx=10, pady=(12, 4))
            row += 1
            for dev in devices:
                self._device_row(dev, me, dev["mac"] in new_macs, row)
                row += 1
        elif not self.live_alerts:
            self._show_placeholder("Guardian is watching. No threats so far.", GREEN)

    def _device_row(self, dev, me, is_new, row):
        is_me = dev.get("mac") == me.get("mac")
        is_router = dev.get("ip") == me.get("gateway")
        color = AMBER if is_new else ACCENT if (is_me or is_router) else TEXT
        card = ctk.CTkFrame(self.alerts_frame, fg_color=PANEL_2, corner_radius=8,
                            border_width=2 if is_new else 0, border_color=AMBER)
        card.grid(row=row, column=0, sticky="ew", padx=6, pady=3)
        card.grid_columnconfigure(1, weight=1)
        tags = []
        if is_me:
            tags.append("THIS LAPTOP")
        if is_router:
            tags.append("ROUTER")
        if is_new:
            tags.append("NEW")
        if dev.get("random_mac"):
            tags.append("private MAC")
        name = describe_device(dev, me)
        ctk.CTkLabel(card, text=f"{dev.get('ip') or '-':<16}", text_color=color, anchor="w",
                     font=ctk.CTkFont("Consolas", 13, "bold")).grid(row=0, column=0, sticky="w", padx=(12, 6), pady=6)
        ctk.CTkLabel(card, text=name[:48], text_color=color, anchor="w",
                     font=ctk.CTkFont("Segoe UI", 13)).grid(row=0, column=1, sticky="w", pady=6)
        ctk.CTkLabel(card, text=f"{dev.get('mac')}   {'  ·  '.join(tags)}", text_color=MUTED, anchor="e",
                     font=ctk.CTkFont("Consolas", 11)).grid(row=0, column=2, sticky="e", padx=12, pady=6)

    def _show_network_details(self):
        scan = self.last_scan
        net = scan["network"] if scan else self.guardian.net
        if not net:
            return
        lines = ["THIS LAPTOP",
                 f"  IP        {net['ip']}",
                 f"  MAC       {net.get('mac') or '-'}",
                 f"  Network   {net['cidr']}",
                 f"  Router    {net.get('gateway') or '-'}",
                 f"  Adapter   {(net.get('iface_name') or '-')[:30]}"]
        online = self.inventory.online()
        vendors = {}
        for d in online:
            key = "private MAC (phones)" if d.get("random_mac") else (d.get("vendor") or "unknown")
            vendors[key] = vendors.get(key, 0) + 1
        lines += ["", f"DEVICES ONLINE  {len(online)}   (known in total: {len(self.inventory.devices)})"]
        lines += [f"  {v[:28]:<28} {c:>3}" for v, c in sorted(vendors.items(), key=lambda x: -x[1])]
        if self.guardian.running:
            st = self.guardian.stats()
            mins, secs = divmod(st["running_seconds"], 60)
            lines += ["", "GUARDIAN  ● ACTIVE",
                      f"  Running   {mins} min {secs:02d} s",
                      f"  Packets   {st['packets']:,} inspected",
                      f"  Alerts    {st['alerts']}",
                      "  Rules     port scan (T1046)",
                      "            network sweep (T1018)",
                      "            brute force (T1110)",
                      "            ARP spoofing (T1557.002)",
                      "            new device (T1200)"]
            self.stat_packets.configure(text=f"{st['packets']:,}")
            self.stat_alerts.configure(text=str(st["alerts"]), text_color=RED if st["alerts"] else GREEN)
        self.stat_ips.configure(text=str(len(online)))
        self.stat_ips.title_label.configure(text="DEVICES ONLINE")
        self.file_label.configure(text="Live network" + (" - Guardian active" if self.guardian.running else ""))
        self._set_details("\n".join(lines))

    def _network_notes(self):
        """Device list + live alerts for the AI brain. Hostnames come from the network, so they are
        marked as untrusted data like everything else captured."""
        online = self.inventory.online() if self.inventory.devices else []
        if not online and not self.live_alerts:
            return ""
        me = (self.last_scan or {}).get("network") or self.guardian.net or {}
        rows = [{"ip": d.get("ip"), "name": describe_device(d, me), "vendor": d.get("vendor"),
                 "private_mac": d.get("random_mac")} for d in online[:40]]
        alerts = [{k: a.get(k) for k in ("time", "severity", "rule", "src_ip", "description")}
                  for a in self.live_alerts[:8]]
        data = {"guardian_running": self.guardian.running, "devices_online": rows, "live_alerts": alerts}
        return ("Live network state from Jarvis's device scan and Guardian sensor:\n<<<UNTRUSTED_CAPTURE_DATA>>>\n"
                + json.dumps(data, indent=1, default=str) + "\n<<<END_UNTRUSTED_CAPTURE_DATA>>>")

    def _on_close(self):
        try:
            self.guardian.stop()
        except Exception:
            pass
        self.destroy()

    # ------------------------------------------------------------------ helpers

    def _greet(self):
        hour = datetime.datetime.now().hour
        part = "morning" if hour < 12 else "afternoon" if hour < 18 else "evening"
        text = (f"Good {part}, {USER_NAME}. Jarvis online. Load a capture and I will analyze it, "
                "scan your network, or turn on Guardian mode.")
        self.log(f"Jarvis: {text}", prefix=False)
        self.voice.say(text)
        self.entry.focus_set()

    def _show_placeholder(self, text, color=MUTED):
        ctk.CTkLabel(self.alerts_frame, text=text, text_color=color,
                     font=ctk.CTkFont("Segoe UI", 15)).grid(row=0, column=0, pady=40)

    def _set_status(self, text, color):
        self.status.configure(text=text, text_color=color)

    def _set_details(self, text):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("end", text)
        self.details.configure(state="disabled")

    def _ui(self, fn, *args):
        """Thread-safe: run fn(*args) on the main (screen) thread."""
        self._ui_queue.put((fn, args))

    def _drain_ui(self):
        try:
            while True:
                fn, args = self._ui_queue.get_nowait()
                try:
                    fn(*args)
                except Exception:
                    self.report_callback_exception(*sys.exc_info())
        except queue.Empty:
            pass
        self.after(50, self._drain_ui)

    def _log_from_thread(self, message):
        self._ui(self.log, message)

    def log(self, message, prefix=True):
        stamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", (f"[{stamp}] " if prefix else "") + f"{message}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def report_callback_exception(self, exc_type, exc, tb):
        # Errors inside button handlers end up here instead of vanishing silently.
        _write_error_log("".join(traceback.format_exception(exc_type, exc, tb)))
        self._show_error(exc)


def _fmt_time(iso):
    """'2026-11-27T14:21:11.33+00:00' -> '16:21:11' (local time; date added if not today)."""
    try:
        t = datetime.datetime.fromisoformat(iso).astimezone()
    except (TypeError, ValueError):
        return str(iso)
    return t.strftime("%H:%M:%S" if t.date() == datetime.date.today() else "%Y-%m-%d %H:%M:%S")


def _write_error_log(text):
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(os.path.join(OUTPUT_DIR, "error.log"), "a", encoding="utf-8") as f:
        f.write(f"--- {datetime.datetime.now().isoformat()} ---\n{text}\n")


if __name__ == "__main__":
    try:
        JarvisApp().mainloop()
    except Exception:
        # Jarvis.bat starts the app without a console window, so crashes are
        # written to output/error.log and shown in a message box.
        _write_error_log(traceback.format_exc())
        try:
            messagebox.showerror("Jarvis", "Jarvis crashed. Details saved to output/error.log")
        except Exception:
            pass
