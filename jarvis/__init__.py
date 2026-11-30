"""Jarvis - a voice-driven network defense assistant for a home security lab.

Package layout (one job per file):
    models.py      -> the simple data shape every packet is turned into
    reader.py      -> reads .pcap/.pcapng files (the only file that uses scapy)
    detections.py  -> detection rules (pure Python, easy to test)
    alerts.py      -> builds and saves alerts in a Splunk-friendly format
    analyzer.py    -> runs the whole pipeline: read -> summarize -> detect -> save
    voice.py       -> offline text-to-speech so Jarvis can talk
"""

__version__ = "0.10.0"
