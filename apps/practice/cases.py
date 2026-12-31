"""The made-up logs of each practice case. No line in here attacks anything, it is only text.

Every machine is called practice-..., and every address comes from the ranges that RFC 5737
reserves for examples. The text follows the real programs on Debian 13 and OPNsense.
"""
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import NamedTuple

SERVER = "practice-server"
FIREWALL = "practice-firewall"
SERVER_IP = "192.0.2.20"
OUTSIDE_IP = "198.51.100.7"  # the firewall's address on the internet
LAPTOP = "192.0.2.15"
NAS = "192.0.2.30"


class Line(NamedTuple):
    host: str
    program: str
    text: str
    wait: float = 0.1  # seconds to wait before this line


def on_server(program: str, *texts: str, wait: float = 0.1) -> list[Line]:
    """Several lines from one program. The wait comes before the first line."""
    return [Line(SERVER, program, text, 0.1 if i else wait) for i, text in enumerate(texts)]


def failed(user: str, ip: str, port: int, pid: int, known: bool = True, wait: float = 0.1) -> list[Line]:
    """One SSH connection with one wrong password."""
    who = user if known else f"invalid user {user}"
    pam = f"logname= uid=0 euid=0 tty=ssh ruser= rhost={ip} "
    return on_server(
        f"sshd-session[{pid}]",
        *([] if known else [f"Invalid user {user} from {ip} port {port}",
                            "pam_unix(sshd:auth): check pass; user unknown"]),
        f"pam_unix(sshd:auth): authentication failure; {pam}" + (f" user={user}" if known else ""),
        f"Failed password for {who} from {ip} port {port} ssh2",
        f"Connection closed by {'authenticating ' if known else 'invalid '}user {user} {ip} port {port} [preauth]",
        wait=wait)


def login(user: str, uid: int, ip: str, port: int, pid: int, session: int,
          method: str = "password", key: str = "", wait: float = 0.1) -> list[Line]:
    return [
        *on_server(f"sshd-session[{pid}]",
                   f"Accepted {method} for {user} from {ip} port {port} ssh2{key}",
                   f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by {user}(uid=0)",
                   wait=wait),
        *on_server("systemd-logind[612]", f"New session {session} of user {user}."),
    ]


def logout(user: str, ip: str, port: int, pid: int, session: int, wait: float = 0.1) -> list[Line]:
    return [
        *on_server(f"sshd-session[{pid}]",
                   f"Received disconnect from {ip} port {port}:11: disconnected by user",
                   f"Disconnected from user {user} {ip} port {port}",
                   f"pam_unix(sshd:session): session closed for user {user}", wait=wait),
        *on_server("systemd-logind[612]",
                   f"Session {session} logged out. Waiting for processes to exit.",
                   f"Removed session {session}."),
    ]


def sudo(user: str, uid: int, pid: int, command: str, *inside: Line, wait: float = 0.1) -> list[Line]:
    return [
        *on_server(f"sudo[{pid}]",
                   f"{user:>8} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={command}",
                   f"pam_unix(sudo:session): session opened for user root(uid=0) by {user}(uid={uid})",
                   wait=wait),
        *inside,
        *on_server(f"sudo[{pid}]", "pam_unix(sudo:session): session closed for user root", wait=0.5),
    ]


def cron(pid: int) -> list[Line]:
    return on_server(f"CRON[{pid}]",
                     "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)",
                     "pam_unix(cron:session): session closed for user root")


def timer(name: str, title: str) -> list[Line]:
    """A normal job that systemd starts on a schedule."""
    return on_server("systemd[1]", f"Starting {name} - {title}...",
                     f"{name}: Deactivated successfully.", f"Finished {name} - {title}.")


def packet(ip: str, port: int, source_port: int, action: str = "block", target: str = OUTSIDE_IP) -> Line:
    """One connection attempt that the firewall logged."""
    return Line(FIREWALL, "filterlog[71234]",
                f"69,,,02f4bab031b57d1e30553ce08e0ec131,igc0,match,{action},in,4,0x0,,52,"
                f"{(port * 7919 + source_port) % 65000 + 1},0,DF,6,tcp,60,{ip},{target},"
                f"{source_port},{port},0,S,{port * 65537 + source_port},,64240,,mss")


def scan(ip: str, source_port: int) -> list[Line]:
    ports = (21, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 5900, 8006, 8080, 8443)
    return [packet(ip, port, source_port + i) for i, port in enumerate(ports)]


def web(text: str) -> Line:
    """The log of the firewall's own web page."""
    return Line(FIREWALL, "audit[48211]", f"/index.php: {text}")


def suricata(ip: str, signature: str, number: int) -> Line:
    return Line(FIREWALL, "suricata[911]", json.dumps({
        "timestamp": f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%S.%f}+0000", "event_type": "alert",
        "in_iface": "igc0", "src_ip": ip, "src_port": 40123, "dest_ip": OUTSIDE_IP, "dest_port": 22,
        "proto": "TCP", "alert": {"action": "allowed", "gid": 1, "signature_id": number, "rev": 20,
                                  "signature": signature, "category": "Attempted Information Leak",
                                  "severity": 2}}))


def case_1() -> list[Line]:
    guesser, second = "203.0.113.50", "198.51.100.23"
    names = [("root", True), ("admin", False), ("test", False), ("anna", True), ("ubuntu", False)]
    lines = [*timer("apt-daily.service", "Daily apt download activities"),
             packet("198.51.100.140", 23, 51112), *cron(2011),
             *scan(guesser, 40110),
             packet(guesser, 22, 40130, "pass", SERVER_IP),
             packet("198.51.100.61", 5060, 5071)]
    for i in range(15):
        user, known = names[i % 5]
        lines += failed(user, guesser, 41002 + 2 * i, 2101 + 3 * i, known, wait=0.4)
        if i == 4:
            lines += failed("anna", LAPTOP, 52344, 2115)
            lines += login("anna", 1000, LAPTOP, 52346, 2118, 40, wait=1)
        if i == 9:
            lines += [*cron(2132), packet("203.0.113.199", 8080, 60123)]
    return [
        *lines,
        *login("root", 0, guesser, 41040, 2150, 41, wait=1),
        *logout("anna", LAPTOP, 52346, 2118, 40),
        *on_server("useradd[2171]",
                   "new group: name=svc-sync, GID=1003",
                   "new user: name=svc-sync, UID=1003, GID=1003, home=/home/svc-sync, "
                   "shell=/bin/bash, from=/dev/pts/1",
                   "add 'svc-sync' to group 'sudo'", "add 'svc-sync' to shadow group 'sudo'", wait=2),
        *on_server("chpasswd[2178]",
                   "pam_unix(chpasswd:chauthtok): password changed for svc-sync", wait=0.5),
        *timer("logrotate.service", "Rotate log files"),
        *on_server("systemd[1]", "Reload requested from client PID 2190 ('systemctl') (unit session-41.scope)...",
                   "Reloading...", "Reloading finished in 212 ms.",
                   "Started cache-sync.service - Cache Sync Service.", wait=1),
        *logout("root", guesser, 41040, 2150, 41, wait=1),
        packet("198.51.100.140", 2323, 51190), *cron(2204),
        *login("svc-sync", 1003, second, 50822, 2210, 42, "publickey",
               ": ED25519 SHA256:q3Vb0pWk7Yt2mXcR9sLh5NfJd8eGuTa1ZoKiB4yMwEQ", wait=2),
        *sudo("svc-sync", 1003, 2231, "/usr/bin/cat /etc/shadow", wait=1),
        *logout("svc-sync", second, 50822, 2210, 42, wait=1),
        *timer("man-db.service", "Daily man-db regeneration"), *cron(2251),
    ]


def case_2() -> list[Line]:
    user, every = "nas-backup", 2.5
    lines = [*timer("logrotate.service", "Rotate log files"),
             packet("203.0.113.199", 8080, 60155),
             *login("anna", 1000, LAPTOP, 53010, 3010, 60),
             *sudo("anna", 1000, 3031, f"/usr/bin/passwd {user}",
                   *on_server("passwd[3033]",
                              f"pam_unix(passwd:chauthtok): password changed for {user}", wait=1)),
             *logout("anna", LAPTOP, 53010, 3010, 60), *cron(3040)]
    between = {2: [packet("198.51.100.61", 5060, 5090)], 4: cron(3066),
               6: [packet("198.51.100.140", 23, 51240)],
               9: login("anna", 1000, LAPTOP, 53022, 3084, 61),
               10: sudo("anna", 1000, 3095, "/usr/bin/journalctl -u ssh.service")}
    for i in range(12):
        # The job starts at a fixed beat, so the lines in between shorten the next wait
        extra = between.get(i - 1, [])
        lines += [*extra, *failed(user, NAS, 46210 + 2 * i, 3050 + 4 * i,
                                  wait=every - 0.2 - sum(line.wait for line in extra))]
    for i in range(2):
        port, pid = 46234 + 2 * i, 3110 + 9 * i
        lines += [*login(user, 1001, NAS, port, pid, 62 + i, wait=every - (0.7 if i else 0.2)),
                  *logout(user, NAS, port, pid, 62 + i)]
    return [*lines, *logout("anna", LAPTOP, 53022, 3084, 61, wait=1),
            packet("198.51.100.140", 2323, 51266), *cron(3140),
            *timer("man-db.service", "Daily man-db regeneration")]


def exercises() -> list[Line]:
    wrong = "Web GUI authentication error for 'root' from "
    right = "Successful login for user 'root' from: "
    return [
        web(right + LAPTOP),
        *[web(wrong + ip) for ip in ["203.0.113.90"] * 6 + ["198.51.100.90"] * 6],
        web(right + "203.0.113.90"),
        *[line for i in range(12)
          for line in failed("anna", f"203.0.113.{101 + i}", 42000 + i, 4001 + i)],
        *[line for i in range(4) for line in failed("root", "198.51.100.91", 43000 + i, 4101 + i)],
        *scan("203.0.113.120", 44000), *scan("198.51.100.121", 45000),
        suricata("203.0.113.120", "ET SCAN Potential SSH Scan", 2001219),
        suricata("198.51.100.120", "ET SCAN Potential SSH Scan", 2001219),
    ]


# The descriptions stay neutral on purpose. The student has to find out what happened.
CASES: dict[str, tuple[str, Callable[[], list[Line]]]] = {
    "1": ("One hour of a server and a firewall, squeezed into a minute, see docs/practice/case-1.md", case_1),
    "2": ("Another hour on the same machines, see docs/practice/case-2.md", case_2),
    "3": ("Test logs for the exercises in docs/practice/write-a-rule.md", exercises),
}
