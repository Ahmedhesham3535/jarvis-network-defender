"""Connect Jarvis to your local Splunk in one step.

You type your Splunk username and password; this script asks Splunk's own API (on this
machine) for the 'jarvis' HEC token and saves it as the JARVIS_HEC_TOKEN user environment
variable. The token is never printed, copied to the clipboard or written to any file.

Security choices:
  - Talks only to 127.0.0.1 (Splunk's management port 8089). Nothing leaves the laptop.
  - Your password is read with getpass (not echoed), used once, and never stored.
  - The token goes straight into the Windows per-user environment (registry HKCU\\Environment),
    which is where Jarvis reads it from.
"""

import base64
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

MGMT = "https://127.0.0.1:8089"
TOKEN_NAME = "JARVIS_HEC_TOKEN"
HEC_INPUT = "jarvis"


def _ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE           # loopback only; Splunk's cert is self-signed
    return ctx


def _get(path: str, auth: str):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=_ctx()))
    req = urllib.request.Request(MGMT + path, headers={"Authorization": "Basic " + auth})
    with opener.open(req, timeout=10) as resp:
        return json.loads(resp.read())


def _save(value: str):
    import ctypes
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, TOKEN_NAME, 0, winreg.REG_SZ, value)
    # Tell Windows the environment changed, so newly started programs see it.
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 3000, None)


def main() -> int:
    if os.name != "nt":
        print("This helper is for Windows.")
        return 1
    print("Connect Jarvis to Splunk\n")
    user = input("Splunk username [admin]: ").strip() or "admin"
    password = getpass.getpass("Splunk password (not shown): ")
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    password = None
    try:
        data = _get(f"/servicesNS/nobody/-/data/inputs/http/{HEC_INPUT}?output_mode=json", auth)
        content = data["entry"][0]["content"]
        token = content.get("token", "")
    except urllib.error.HTTPError as exc:
        print({401: "Wrong username or password.",
               404: "Splunk has no 'jarvis' HEC token. Create it first (docs/SPLUNK.md)."}
              .get(exc.code, f"Splunk answered HTTP {exc.code}."))
        return 1
    except (urllib.error.URLError, OSError):
        print("Can't reach Splunk on this machine (port 8089). Is Splunk running?")
        return 1
    if not token:
        print("Splunk didn't return a token value.")
        return 1
    if str(content.get("disabled")).lower() in ("1", "true"):
        print("Note: the 'jarvis' token is disabled in Splunk - enable it there.")
    _save(token)
    token = None
    print(f"\nDone. {TOKEN_NAME} is saved for your Windows account (value not shown).")
    print("In Jarvis, press Test next to SIEM - the chip should turn green.")
    return 0


if __name__ == "__main__":
    code = main()
    input("\nPress Enter to close.")
    sys.exit(code)
