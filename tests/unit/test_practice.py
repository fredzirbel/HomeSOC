"""The practice logs must fit the pipeline and the rules, and must never look like a real machine."""
import re
from collections import defaultdict
from datetime import datetime
from ipaddress import ip_address, ip_network

import pytest

from apps.practice.__main__ import syslog
from apps.practice.cases import CASES, Line

# The same shape as the grok pattern in logstash/pipeline/homesoc.conf
SHAPE = re.compile(r"<\d+>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ([\w.-]+) [^ :\[]+(\[[1-9]\d*\])?: .+\n")
EXAMPLES = [ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SSH = re.compile(r"(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+) port \d+ ssh2")


@pytest.mark.parametrize("case", CASES)
def test_lines_fit_the_pipeline_and_use_only_example_names(case: str) -> None:
    lines = CASES[case][1]()
    assert sum(line.wait for line in lines) < 60
    for line in lines:
        shape = SHAPE.fullmatch(syslog(line, datetime(2026, 1, 2, 3, 4, 5)))
        assert shape and shape[1] in ("practice-server", "practice-firewall"), line
        for address in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", line.text):
            assert any(ip_address(address) in net for net in EXAMPLES), line


def logins_after_failures(lines: list[Line]) -> dict[tuple[str, str], int]:
    """HS-007 by hand: (address, account) -> wrong passwords before the login."""
    failures: dict[str, int] = defaultdict(int)
    found = {}
    for line in lines:
        if match := SSH.match(line.text):
            outcome, account, address = match.groups()
            if outcome == "Failed":
                failures[address] += 1
            elif failures[address] >= 5:
                found[address, account] = failures[address]
    return found


def test_case_1_meets_the_rules() -> None:
    lines = CASES["1"][1]()
    assert logins_after_failures(lines) == {("203.0.113.50", "root"): 15}
    ports = {line.text.split(",")[21] for line in lines
             if ",block,in," in line.text and ",203.0.113.50," in line.text}
    assert len(ports) >= 10


def test_case_2_meets_the_rules() -> None:
    assert logins_after_failures(CASES["2"][1]()) == {("192.0.2.30", "nas-backup"): 12}
