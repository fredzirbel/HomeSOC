"""Send the made-up logs of a practice case to your own Logstash."""
import argparse
import socket
import sys
import time
from datetime import UTC, datetime

from apps.practice.cases import CASES, FIREWALL, Line


def syslog(line: Line, now: datetime) -> str:
    """The line as rsyslog and OPNsense send it: <38>Dec 31 23:59:59 host program[1]: text"""
    priority = 134 if line.host == FIREWALL else 38
    return f"<{priority}>{now:%b} {now.day:2} {now:%H:%M:%S} {line.host} {line.program}: {line.text}\n"


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m apps.practice", description=__doc__)
    parser.add_argument("case", nargs="?", choices=CASES, help="without a number: list the cases")
    parser.add_argument("--host", default="logstash", help="where Logstash runs (default: %(default)s)")
    parser.add_argument("--port", type=int, default=5140, help="default: %(default)s")
    options = parser.parse_args()
    if not options.case:
        for number, (title, _) in CASES.items():
            print(f"{number}  {title}")
        return

    lines = CASES[options.case][1]()
    start = datetime.now(UTC)
    try:
        with socket.create_connection((options.host, options.port), timeout=10) as connection:
            print(f"Sending {len(lines)} log lines, about {sum(line.wait for line in lines):.0f} seconds.", flush=True)
            for line in lines:
                time.sleep(line.wait)
                connection.sendall(syslog(line, datetime.now(UTC)).encode())
    except OSError as error:
        sys.exit(f"Can't reach Logstash on {options.host}:{options.port} ({error}).\n"
                 "Check that it runs: docker compose ps logstash")
    print(f"Done. The logs are from {start:%H:%M:%S} to {datetime.now(UTC):%H:%M:%S} UTC.\n"
          "HomeSOC checks every 30 seconds, so wait a minute before you look for alerts.")


if __name__ == "__main__":
    main()
