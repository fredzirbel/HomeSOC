from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

import httpx
import pytest

from apps.worker.main import Worker, build_alert
from libs.config import Settings
from libs.rules import duration, load_rules

RULES = {rule.id: rule for rule in load_rules()}
ROW = {"source_ip": "203.0.113.50", "host": "pve", "account": "root", "failures": 6, "accounts": 1,
       "first_seen": "2026-01-02T11:00:00.000Z", "last_seen": "2026-01-02T11:05:00.000Z"}
ALERT = build_alert(RULES["HS-007"], ROW, datetime(2026, 1, 2, tzinfo=UTC))


def test_alert_says_who_and_from_where() -> None:
    assert ALERT["evidence"] == "203.0.113.50 signed in as root on pve after 6 failures on 1 account"
    assert (ALERT["severity"], ALERT["account"], ALERT["source_ip"]) == ("high", "root", "203.0.113.50")


def test_durations() -> None:
    assert [duration(m) for m in (1, 59, 90, 10080)] == ["1 minute", "59 minutes", "1 hour", "7 days"]


def test_a_mistake_in_a_rule_file_names_the_file(tmp_path: Path) -> None:
    (tmp_path / "HS-101-mine.toml").write_text('id = "HS-101"')
    with pytest.raises(ValueError, match="HS-101-mine.toml"):
        load_rules(tmp_path)


def test_phone_gets_high_alerts_without_details() -> None:
    worker = Worker(Settings(ntfy_url="https://ntfy.invalid/topic", ntfy_token="t"))
    with patch("apps.worker.main.httpx.post") as post:
        worker.notify(dict(ALERT, severity="medium"))
        worker.notify(dict(ALERT, host_name="practice-server"))
        post.assert_not_called()
        worker.notify(ALERT)
        assert post.call_args.kwargs["content"] == "Login after many wrong passwords (pve)"
        post.side_effect = httpx.ConnectError("down")
        worker.notify(ALERT)
    assert worker.health()["notify_error"] == "ConnectError"


def test_health_before_the_first_log_and_after_an_error() -> None:
    worker = Worker(Settings())
    client = Mock()
    client.indices.exists.return_value = False
    worker.poll(client, datetime.now(UTC))
    assert worker.health()["worker"] == "waiting for the first log"
    stop = Mock()
    stop.is_set.side_effect = [False, False, True]
    with patch("apps.worker.main.connect", side_effect=OSError):
        worker.run(stop)
    assert [call.args[0] for call in stop.wait.call_args_list] == [2, 4]
    assert worker.health()["worker"] == "OSError" and not worker.health()["ok"]
