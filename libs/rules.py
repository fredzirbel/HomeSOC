"""Read the rule files in the rules folder. One file is one rule."""
import string
import tomllib
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

FOLDER = Path(__file__).parent.parent / "rules"
SEVERITIES = ("low", "medium", "high")
Row = dict[str, Any]


def duration(minutes: int) -> str:
    """90 -> 1 hour"""
    for size, unit in ((1440, "day"), (60, "hour")):
        if minutes >= size:
            return count(minutes // size, unit)
    return count(minutes, "minute")


def count(number: int, word: str) -> str:
    """2, account -> 2 accounts"""
    return f"{number:,} {word}" + ("" if number == 1 else "s")


class Sentence(string.Formatter):
    """{accounts:account} becomes "1 account" or "7 accounts"."""

    def format_field(self, value: Any, format_spec: str) -> str:
        if format_spec == "duration":
            return duration(value)
        return count(value, format_spec) if format_spec else str(value)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    technique: list[str]
    window_minutes: int  # how far each check looks back
    quiet_minutes: int  # how long the same key stays quiet after an alert
    key: list[str]  # the columns that make two results "the same"
    sentence: str
    why: str
    next_steps: list[str]
    query: str
    severity: str = ""  # empty when the query returns it

    def __post_init__(self) -> None:
        if self.severity not in ("", *SEVERITIES):
            raise ValueError(f"{self.id}: severity must be one of {', '.join(SEVERITIES)}")
        if self.window_minutes < 10:  # after a pause, the worker catches up in steps of 5 minutes
            raise ValueError(f"{self.id}: window_minutes must be 10 or more")

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)

    @property
    def quiet(self) -> timedelta:
        return timedelta(minutes=self.quiet_minutes)

    def describe(self, row: Row) -> str:
        return Sentence().vformat(self.sentence, (), row)


def load_rules(folder: Path = FOLDER) -> list[Rule]:
    rules = []
    for path in sorted(folder.glob("*.toml")):
        try:
            rules.append(Rule(**tomllib.loads(path.read_text("utf-8"))))
        except (TypeError, ValueError) as error:
            raise ValueError(f"{path.name}: {error}") from error
    ids = [rule.id for rule in rules]
    if not ids or len(ids) != len(set(ids)):
        raise ValueError("The rules folder is empty or two rules share an id")
    return rules
