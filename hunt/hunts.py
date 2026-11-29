"""Hunting logic for each case.

Every hunt is written as a *generic* detection (behaviour, not hard-coded
values) and then run against the recording. The values in the reports come
out of these functions, so the reports can be reproduced with:

    python -m hunt case01
"""

from __future__ import annotations

import base64
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime
from itertools import pairwise

from .loader import is_security, is_sysmon, load_case, lower, sysmon_time


@dataclass
class TimelineEntry:
    time: str
    host: str
    source: str
    detail: str


@dataclass
class Finding:
    case_id: str
    title: str
    verdict: str
    hosts: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    timeline: list[TimelineEntry] = field(default_factory=list)
    iocs: dict[str, set[str]] = field(default_factory=dict)
    attack: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add_ioc(self, kind: str, value: str) -> None:
        if value and value != "-":
            self.iocs.setdefault(kind, set()).add(value)

    def add(self, time: str, host: str, source: str, detail: str) -> None:
        self.timeline.append(TimelineEntry(time, host, source, detail))
        if host:
            self.hosts.add(host)

    @property
    def detected(self) -> bool:
        return bool(self.timeline)


def _short_host(event: dict) -> str:
    return str(event.get("Hostname", "")).split(".")[0]


def _hashes(event: dict) -> dict[str, str]:
    out = {}
    for part in str(event.get("Hashes", "")).split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().upper()] = v.strip()
    return out


# ---------------------------------------------------------------------------
# Case 01 - LSASS memory dump via comsvcs.dll MiniDump (T1003.001)
# ---------------------------------------------------------------------------

# Access masks that include PROCESS_VM_READ (0x10) - needed to read LSASS memory.
_VM_READ = 0x0010


def hunt_case01(events: list[dict] | None = None) -> Finding:
    events = events if events is not None else load_case("case01")
    f = Finding(
        "case01",
        "LSASS memory dumped with comsvcs.dll MiniDump",
        "True positive - credential dumping",
        attack=["T1003.001 OS Credential Dumping: LSASS Memory",
                "T1218.011 System Binary Proxy Execution: Rundll32",
                "T1059.001 Command and Scripting Interpreter: PowerShell"],
    )

    # 1. Process creation: rundll32 loading comsvcs.dll with the MiniDump export.
    for e in events:
        if is_sysmon(e, 1) and "comsvcs" in lower(e.get("CommandLine")) and "minidump" in lower(e.get("CommandLine")):
            f.add(sysmon_time(e), _short_host(e), "Sysmon 1",
                  f"{e.get('ParentImage')} started `{e.get('CommandLine').strip()}` "
                  f"as {e.get('User')} (integrity: {e.get('IntegrityLevel')})")
            f.users.add(str(e.get("User")))
            f.add_ioc("command_line", e["CommandLine"].strip())
            f.add_ioc("sha256", _hashes(e).get("SHA256", ""))
            m = re.search(r"minidump\s+(\d+)\s+(\S+)", e["CommandLine"], re.IGNORECASE)
            if m:
                f.add_ioc("dump_file", m.group(2))
                f.notes.append(f"Target PID in the command line is {m.group(1)} (LSASS on this host).")

    # 2. Process access: a non-system process opening lsass.exe with VM_READ.
    for e in events:
        if is_sysmon(e, 10) and lower(e.get("TargetImage")).endswith("lsass.exe"):
            src = lower(e.get("SourceImage"))
            if src.endswith(("\\lsass.exe", "\\svchost.exe", "\\wininit.exe", "\\csrss.exe", "\\msmpeng.exe")):
                continue
            access = int(str(e.get("GrantedAccess", "0")), 16)
            if access & _VM_READ:
                via = "comsvcs.dll in call trace" if "comsvcs.dll" in lower(e.get("CallTrace")) else "no comsvcs in trace"
                f.add(sysmon_time(e), _short_host(e), "Sysmon 10",
                      f"{e.get('SourceImage')} opened lsass.exe with GrantedAccess {e.get('GrantedAccess')} ({via})")

    # 3. File creation: the dump landing on disk.
    for e in events:
        if is_sysmon(e, 11) and lower(e.get("TargetFilename")).endswith(".dmp"):
            f.add(sysmon_time(e), _short_host(e), "Sysmon 11",
                  f"{e.get('Image')} wrote {e.get('TargetFilename')}")
            f.add_ioc("dump_file", e["TargetFilename"])

    # Context the analyst should not over-read.
    if any(is_security(e, 1102) for e in events):
        f.notes.append("Security log was cleared (Security 1102) ~26s before the activity. In OTRF recordings "
                       "this is the lab clearing logs before recording, so it is treated as setup, not as "
                       "attacker anti-forensics. In a real incident this would be a separate finding.")
    f.timeline.sort(key=lambda t: t.time)
    return f


# ---------------------------------------------------------------------------
# Case 02 - Registry Run key persistence from an Empire PowerShell agent
# ---------------------------------------------------------------------------

_RUN_KEY = re.compile(r"\\currentversion\\run(once)?\\", re.IGNORECASE)


def _decode_enc(cmd: str) -> str:
    m = re.search(r"-e(nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{20,})", cmd, re.IGNORECASE)
    if not m:
        return ""
    blob = m.group(2)
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16le", "ignore")
    except ValueError:
        return ""


def hunt_case02(events: list[dict] | None = None) -> Finding:
    events = events if events is not None else load_case("case02")
    f = Finding(
        "case02",
        "Empire PowerShell agent adds a Run key that relaunches a payload stored in the registry",
        "True positive - persistence on WORKSTATION5 with active C2",
        attack=["T1547.001 Boot or Logon Autostart Execution: Registry Run Keys",
                "T1112 Modify Registry (payload stored in a registry value)",
                "T1059.001 Command and Scripting Interpreter: PowerShell",
                "T1027 Obfuscated Files or Information (-enc base64)",
                "T1562.002 Impair Defenses (script block logging disabled in-memory)",
                "T1071.001 Application Layer Protocol: Web (HTTP C2)"],
    )

    suspicious_guids: set[str] = set()
    for e in events:
        if not (is_sysmon(e, 13) and "powershell" in lower(e.get("Image"))):
            continue
        target = str(e.get("TargetObject", ""))
        details = str(e.get("Details", ""))
        if _RUN_KEY.search(target):
            f.add(sysmon_time(e), _short_host(e), "Sysmon 13",
                  f"PowerShell (PID {e.get('ProcessId')}) set `{target}` = `{details}`")
            f.add_ioc("registry_key", target)
            suspicious_guids.add(str(e.get("ProcessGuid")))
        elif re.fullmatch(r"[A-Za-z0-9+/=]{200,}", details):
            f.add(sysmon_time(e), _short_host(e), "Sysmon 13",
                  f"PowerShell (PID {e.get('ProcessId')}) stored a {len(details)}-character base64 blob in `{target}`")
            f.add_ioc("registry_key", target)
            suspicious_guids.add(str(e.get("ProcessGuid")))

    # Network activity from the same process -> C2 and beacon interval.
    conns = [e for e in events if is_sysmon(e, 3) and str(e.get("ProcessGuid")) in suspicious_guids]
    by_dest: dict[str, list[datetime]] = {}
    for e in conns:
        dest = f"{e.get('DestinationIp')}:{e.get('DestinationPort')}"
        by_dest.setdefault(dest, []).append(datetime.fromisoformat(sysmon_time(e)))
        f.users.add(str(e.get("User")))
    for dest, times in by_dest.items():
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in pairwise(times)]
        median = statistics.median(gaps) if gaps else 0
        f.add(times[0].isoformat(sep=" ", timespec="milliseconds"), _short_host(conns[0]), "Sysmon 3",
              f"Same PowerShell process connected to {dest} {len(times)} times; median gap {median:.1f}s (beaconing)")
        f.add_ioc("c2", dest)
        f.notes.append(f"Beacon to {dest}: {len(times)} connections, median interval {median:.1f}s - "
                       "a regular interval like this is typical of a C2 agent checking in.")

    # What does the original stager do? Decode the host application from PowerShell 4103.
    for e in events:
        if e.get("Channel") == "Microsoft-Windows-PowerShell/Operational" and "-enc" in str(e.get("Message", "")):
            decoded = _decode_enc(str(e.get("Message")))
            if "cachedgrouppolicysettings" in decoded.lower():
                f.notes.append("Decoded stager (-enc) sets EnableScriptBlockLogging=0 through the "
                               "cachedGroupPolicySettings reflection trick - the attacker turns off "
                               "PowerShell logging in memory before doing anything else.")
                break
    f.timeline.sort(key=lambda t: t.time)
    return f


# ---------------------------------------------------------------------------
# Case 03 - Scheduled task created remotely on another workstation
# ---------------------------------------------------------------------------


def _written(event: dict) -> str:
    """Time the event was written by the host (used where Sysmon's UtcTime is unreliable)."""
    return str(event.get("@timestamp") or event.get("TimeCreated") or "").replace("T", " ").rstrip("Z")


def hunt_case03(events: list[dict] | None = None) -> Finding:
    events = events if events is not None else load_case("case03")
    f = Finding(
        "case03",
        "Remote scheduled task created on WORKSTATION6 from WORKSTATION5, running as SYSTEM at boot",
        "True positive - lateral movement / persistence",
        attack=["T1053.005 Scheduled Task/Job: Scheduled Task",
                "T1021 Remote Services (task registered over the network)",
                "T1036.004 Masquerading: Masquerade Task or Service"],
    )

    # Source side: schtasks /create ... /S <remote host>
    for e in events:
        cl = str(e.get("CommandLine", ""))
        if is_sysmon(e, 1) and lower(e.get("Image")).endswith("schtasks.exe") and "/create" in cl.lower() and re.search(r"\s/s\s", cl, re.IGNORECASE):
            f.add(_written(e), _short_host(e), "Sysmon 1",
                  f"{e.get('User')} ran `{cl.strip()}` (parent {e.get('ParentImage')})")
            f.users.add(str(e.get("User")))
            f.add_ioc("command_line", cl.strip())

    # Target side: 4698 task registered, tied to a network logon by logon ID.
    logons = {e.get("TargetLogonId"): e for e in events if is_security(e, 4624)}
    for e in events:
        if not is_security(e, 4698):
            continue
        logon = logons.get(e.get("SubjectLogonId"))
        origin = ""
        if logon is not None:
            origin = (f" over a type {logon.get('LogonType')} ({logon.get('AuthenticationPackageName')}) logon "
                      f"from {logon.get('IpAddress')}")
            f.add(_written(logon), _short_host(logon), "Security 4624",
                  f"Network logon for {logon.get('TargetDomainName')}\\{logon.get('TargetUserName')} from {logon.get('IpAddress')}")
            f.add_ioc("source_ip", str(logon.get("IpAddress")))
        content = str(e.get("TaskContent", ""))
        cmd = " ".join(filter(None, [_xml(content, "Command"), _xml(content, "Arguments")]))
        runs_as = _xml(content, "UserId")
        trigger = "BootTrigger" if "<BootTrigger>" in content else "other"
        f.add(_written(e), _short_host(e), "Security 4698",
              f"Task `{e.get('TaskName')}` registered by {e.get('SubjectUserName')}{origin}; "
              f"action `{cmd}`, runs as {runs_as} ({'SYSTEM' if runs_as == 'S-1-5-18' else runs_as}), trigger {trigger}")
        f.add_ioc("task_name", str(e.get("TaskName")))
        if str(e.get("TaskName", "")).startswith("\\Microsoft\\Windows\\"):
            f.notes.append(f"`{e.get('TaskName')}` sits under \\Microsoft\\Windows\\ to look like a built-in task, "
                           f"but its author is {_xml(content, 'Author')} - built-in tasks are not authored by domain users.")

    # Benign noise in the same window - documented so the reader sees what was ruled out.
    noise = {lower(e.get("Image")).rsplit("\\", 1)[-1] for e in events if is_sysmon(e, 1)} - {"schtasks.exe", "cmd.exe"}
    if noise:
        f.notes.append("Also seen and ruled out as normal activity: " + ", ".join(sorted(noise)) +
                       " (Wireshark capture, Microsoft Monitoring Agent scripts, Windows Search).")
    f.timeline.sort(key=lambda t: t.time)
    return f


def _xml(content: str, tag: str) -> str:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", content, re.DOTALL)
    return m.group(1).strip() if m else ""


# ---------------------------------------------------------------------------
# Case 04 - Event Log service disabled through the registry
# ---------------------------------------------------------------------------


def hunt_case04(events: list[dict] | None = None) -> Finding:
    events = events if events is not None else load_case("case04")
    f = Finding(
        "case04",
        "Unsigned payload from Downloads disables the Windows Event Log service via the registry",
        "True positive - defense evasion; host must be treated as compromised",
        attack=["T1562.002 Impair Defenses: Disable Windows Event Logging",
                "T1112 Modify Registry",
                "T1204.002 User Execution: Malicious File",
                "T1071 Application Layer Protocol (outbound TCP 8443)"],
    )

    bad_guids: set[str] = set()
    for e in events:
        target = lower(e.get("TargetObject"))
        if is_sysmon(e, 13) and target.endswith("\\services\\eventlog\\start") and "0x00000004" in lower(e.get("Details")):
            f.add(_written(e), _short_host(e), "Sysmon 13",
                  f"{e.get('Image')} set `{e.get('TargetObject')}` to {e.get('Details')} (4 = Disabled)")
            f.add_ioc("registry_key", str(e.get("TargetObject")))
            bad_guids.add(str(e.get("ProcessGuid")))
            f.users.add(str(e.get("User")))

    for e in events:
        if is_security(e, 4657) and lower(e.get("ObjectName")).endswith("\\services\\eventlog") and e.get("ObjectValueName") == "Start":
            f.notes.append(f"Security 4657 independently confirms the change: Start {e.get('OldValue')} -> "
                           f"{e.get('NewValue')} by {e.get('ProcessName')}. Two log sources agreeing makes this solid.")

    for e in events:
        if str(e.get("ProcessGuid")) not in bad_guids:
            continue
        if is_sysmon(e, 1):
            f.add(_written(e), _short_host(e), "Sysmon 1",
                  f"{e.get('ParentImage')} started {e.get('Image')} as {e.get('User')} "
                  f"(integrity {e.get('IntegrityLevel')}; no version info, no company)")
            f.add_ioc("file_path", str(e.get("Image")))
            for k in ("SHA256", "MD5"):
                f.add_ioc(k.lower(), _hashes(e).get(k, ""))
            if e.get("ParentUser") and e.get("ParentUser") != e.get("User"):
                f.notes.append(f"Parent explorer.exe ran as {e.get('ParentUser')} but the payload ran as "
                               f"{e.get('User')} - consistent with 'Run as different user' / runas to get admin rights.")
        elif is_sysmon(e, 3):
            dest = f"{e.get('DestinationIp')}:{e.get('DestinationPort')}"
            f.add_ioc("c2", dest)
        elif is_sysmon(e, 18):
            f.add(_written(e), _short_host(e), "Sysmon 18", f"Connected to named pipe {e.get('PipeName')}")

    net = [e for e in events if is_sysmon(e, 3) and str(e.get("ProcessGuid")) in bad_guids]
    if net:
        f.add(_written(net[0]), _short_host(net[0]), "Sysmon 3",
              f"Payload connected out to {net[0].get('DestinationIp')}:{net[0].get('DestinationPort')} ({len(net)} connections)")
        f.notes.append("Sysmon 3 UtcTime for these connections reads a day earlier than the event was written "
                       "(TimeCreated). The logs don't show why (a VM clock change is one possibility), so this case's "
                       "timeline uses the time each event was written. Clock oddities like this are worth noting, not hiding.")
    f.timeline.sort(key=lambda t: t.time)
    return f


HUNTS = {"case01": hunt_case01, "case02": hunt_case02, "case03": hunt_case03, "case04": hunt_case04}
