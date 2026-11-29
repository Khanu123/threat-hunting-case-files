"""Load OTRF Security-Datasets recordings (one JSON event per line, inside a zip)."""

from __future__ import annotations

import json
import zipfile
from collections.abc import Iterable
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

CASE_FILES = {
    "case01": "case01_lsass_comsvcs.zip",
    "case02": "case02_runkey_empire.zip",
    "case03": "case03_remote_schtask.zip",
    "case04": "case04_eventlog_disabled.zip",
}

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"


def load_zip(path: Path) -> list[dict]:
    """Return every event in the zip. Skips macOS metadata files and blank lines."""
    events: list[dict] = []
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json") or "__MACOSX" in name:
                continue
            with zf.open(name) as fh:
                for raw in fh:
                    line = raw.strip()
                    if line:
                        events.append(json.loads(line))
    return events


def load_case(case_id: str) -> list[dict]:
    if case_id not in CASE_FILES:
        raise KeyError(f"Unknown case {case_id!r}. Choose from: {', '.join(CASE_FILES)}")
    return load_zip(DATA_DIR / CASE_FILES[case_id])


def event_id(event: dict) -> int:
    return int(event.get("EventID", -1))


def is_sysmon(event: dict, *ids: int) -> bool:
    return event.get("Channel") == SYSMON and (not ids or event_id(event) in ids)


def is_security(event: dict, *ids: int) -> bool:
    return event.get("Channel") == SECURITY and (not ids or event_id(event) in ids)


def sysmon_time(event: dict) -> str:
    """Sysmon's own UtcTime is the most reliable clock in these recordings.

    The collector's TimeCreated/@timestamp fields are offset from UtcTime by a
    fixed amount in several datasets, so timelines in this repo use UtcTime for
    Sysmon events and only correlate other channels by process ID / logon ID.
    """
    return str(event.get("UtcTime") or event.get("@timestamp") or event.get("TimeCreated") or "")


def lower(value: object) -> str:
    return str(value or "").lower()


def where(events: Iterable[dict], predicate) -> list[dict]:
    return [e for e in events if predicate(e)]
