"""Create the demo capture files in captures/.

Usage (from the project folder):
    python tools\\make_test_pcap.py
"""

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from jarvis.demo import make_demo_captures  # noqa: E402

if __name__ == "__main__":
    for path in make_demo_captures(os.path.join(BASE_DIR, "captures")):
        print(f"[Jarvis] Created {path}")
