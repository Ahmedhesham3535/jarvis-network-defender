"""Jarvis HUD - the SOC command-center interface.

Starts the Jarvis engine and a private local web server, then opens the interface in a
Microsoft Edge "app window" (no tabs, no address bar). Closing the window stops Jarvis.

    python hud.py            (or double-click Jarvis.bat)
    python hud.py --browser  (open in your normal browser instead)

The old interface is still available as app.py / "Jarvis Classic.bat".
"""

import os
import subprocess
import sys
import time
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from jarvis.core import JarvisCore          # noqa: E402
from jarvis.hud_server import HudServer     # noqa: E402

USER_NAME = os.environ.get("JARVIS_USER", "Ahmed")
EDGE_PATHS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
HEARTBEAT_TIMEOUT = 25          # seconds without the page polling = window was closed


def open_window(url: str):
    """Edge in app mode with its own profile, so it is a separate window and process."""
    if "--browser" not in sys.argv:
        for edge in EDGE_PATHS:
            if os.path.exists(edge):
                profile = os.path.join(BASE_DIR, "output", "hud-profile")
                # A private, isolated profile: no sign-in, no sync, nothing leaves the laptop.
                return subprocess.Popen([edge, f"--app={url}", f"--user-data-dir={profile}",
                                         "--window-size=1600,940", "--no-first-run", "--no-default-browser-check",
                                         "--disable-sync", "--inprivate",
                                         "--disable-features=Translate,msImplicitSignin,msEdgeSidebarV2"])
    webbrowser.open(url)
    return None


def main():
    core = JarvisCore(BASE_DIR, user=USER_NAME)
    server = HudServer(core, os.path.join(BASE_DIR, "ui"))
    server.start()
    core.start()
    window = open_window(server.url)

    started = time.time()
    try:
        while True:
            time.sleep(1)
            seen = server.last_seen
            if seen and time.time() - seen > HEARTBEAT_TIMEOUT:
                break                                   # window closed
            if not seen and time.time() - started > 90:
                break                                   # the page never opened
    except KeyboardInterrupt:
        pass
    finally:
        core.shutdown()
        server.stop()
        if window is not None and window.poll() is None:
            window.terminate()


if __name__ == "__main__":
    main()
