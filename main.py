"""Jarvis command-line mode.

Usage:
    python main.py captures\\demo_port_scan.pcap
    python main.py captures\\my_capture.pcapng --speak

For the graphical interface, run app.py (or double-click Jarvis.bat).
"""

import argparse

from jarvis.analyzer import analyze_capture


def main():
    parser = argparse.ArgumentParser(description="Jarvis - network detection assistant")
    parser.add_argument("pcap", help="path to a .pcap or .pcapng file")
    parser.add_argument("--speak", action="store_true", help="let Jarvis read the result out loud")
    args = parser.parse_args()

    result = analyze_capture(args.pcap, log=lambda msg: print(f"[Jarvis] {msg}"))
    summary = result["summary"]

    print("\n=== Summary ===")
    print(f"Packets:     {summary['packets']:,}")
    print(f"Duration:    {summary['duration_seconds']} s")
    print(f"Unique IPs:  {summary['unique_ips']}")
    print("Top talkers:")
    for ip, count in summary["top_talkers"]:
        print(f"  {ip:<40} {count:,} packets")
    print("Protocols:")
    for proto, count in summary["protocols"].items():
        print(f"  {proto:<10} {count:,}")

    print("\n=== Alerts ===")
    if not result["alerts"]:
        print("No threats detected.")
    for alert in result["alerts"]:
        print(f"[{alert['severity'].upper()}] {alert['rule']} ({alert['mitre_technique']})")
        print(f"  {alert['description']}")
        print(f"  Next step: {alert['recommendation']}\n")

    if result["observations"]:
        print("=== Observations ===")
        for note in result["observations"]:
            print(f"[{note['level'].upper()}] {note['title']}: {note['detail']}")
        print()

    print(f"Status: {result['status']}")
    print(result["briefing"])
    if result["report_file"]:
        print(f"\nFull report: {result['report_file']}")
    if args.speak:
        from jarvis.voice import Voice
        voice = Voice()
        voice.say(result["briefing"])
        voice.wait()


if __name__ == "__main__":
    main()
