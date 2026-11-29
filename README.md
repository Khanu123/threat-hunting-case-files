# Threat-Hunting Case Files

Four SOC-style investigations of **real recorded attack telemetry**: Windows Security, Sysmon and PowerShell logs captured while attacks ran in a lab domain. Each case goes from the first suspicious event to a written incident report, with the hunting logic as tested Python so every finding can be reproduced from the raw logs.

[![ci](https://github.com/Khanu123/threat-hunting-case-files/actions/workflows/ci.yml/badge.svg)](https://github.com/Khanu123/threat-hunting-case-files/actions/workflows/ci.yml)

| # | Case | Technique | Severity | Report |
|---|---|---|---|---|
| 01 | LSASS memory dumped with `comsvcs.dll MiniDump` | T1003.001 | High | [report](cases/01-lsass-dump-comsvcs/report.md) |
| 02 | Empire agent adds a Run key that launches a payload hidden in the registry | T1547.001, T1562.002 | High | [report](cases/02-runkey-persistence-empire/report.md) |
| 03 | Scheduled task created remotely on another workstation, masquerading as a Windows task | T1053.005, T1036.004 | High | [report](cases/03-remote-scheduled-task/report.md) |
| 04 | Downloaded payload disables the Windows Event Log service | T1562.002 | Critical | [report](cases/04-eventlog-service-disabled/report.md) |

## What each case contains

- **Summary** in plain English: what happened and why it matters.
- **How I found it**: the pivots, in order, from first signal to conclusion.
- **Timeline**, **indicators** and **MITRE ATT&CK** mapping.
- **Hunting queries** in Splunk SPL and KQL (Defender / Sentinel).
- **Detection** linked to a tested Sigma rule in [sigma-detection-pipeline](https://github.com/Khanu123/sigma-detection-pipeline), with expected false positives.
- **Response steps** and **notes and limits**: what the data can't show, and clock problems I found and how I handled them.
- **`evidence.md`**, generated from the logs by the hunt code. CI fails if it drifts from the data.

## Run it

```bash
pip install -e ".[dev]"
python -m hunt case01        # print one case's evidence
python -m hunt all
pytest -v                    # 16 tests
```

## Things worth looking at

- **Hunts are behavioural, not hard-coded.** For example, case 01 looks for any non-system process opening `lsass.exe` with `PROCESS_VM_READ`, then checks the call trace, rather than searching for the string `lsass-comsvcs.dmp`.
- **Cross-case false-positive testing.** Every hunt also runs against the other three recordings, which are full of normal Windows noise, and must find nothing ([`tests/test_hunts.py`](tests/test_hunts.py)).
- **Case 02** decodes the attacker's `-enc` stager and shows it disabling PowerShell script-block logging in memory. That explains why there are zero 4104 events.
- **Case 03** links the source and target hosts by logon ID and IP: `schtasks /S` on one host → 4624 type 3 → 4698 on the other.
- **Clock problems are documented, not hidden.** Two recordings have timestamps that disagree between channels; the reports say how each was handled.

## Honest scope

- The logs are real Windows telemetry from attack simulations in a lab domain, not a production network, so each recording covers one technique rather than a full intrusion.
- The SPL and KQL queries are written for standard Sysmon/Splunk and Defender/Sentinel schemas. The **logic** is validated by the Python hunts against these recordings; the queries themselves have not been run in a live Splunk or Sentinel tenant.

## Data and credit

Recordings are from **[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)** by the Open Threat Research Forge (Roberto and Jose Rodriguez), MIT licence ([`data/OTRF-LICENSE`](data/OTRF-LICENSE)). The original files are included unchanged in `data/`:

| File | Original dataset |
|---|---|
| `case01_lsass_comsvcs.zip` | `atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs` |
| `case02_runkey_empire.zip` | `atomic/windows/persistence/host/empire_persistence_registry_modification_run_keys_elevated_user` |
| `case03_remote_schtask.zip` | `atomic/windows/lateral_movement/host/schtask_create` |
| `case04_eventlog_disabled.zip` | `atomic/windows/defense_evasion/host/reg_disable_eventlog_service_startuptype_modification_via_registry` |

Investigations, code and reports © Umar Khan, MIT licence.
