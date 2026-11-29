# Case 01 — LSASS memory dumped with comsvcs.dll

| | |
|---|---|
| **Verdict** | True positive — credential dumping |
| **Severity** | High |
| **Host** | WORKSTATION5 |
| **Account** | WORKSTATION5\wardog (local admin, high integrity) |
| **Dataset** | OTRF `psh_lsass_memory_dump_comsvcs` (recorded 2020-10-18) |
| **Evidence** | [`evidence.md`](evidence.md) — generated from the logs by `python -m hunt case01` |

## Summary

A PowerShell session running as `wardog` started `rundll32.exe` and called the `MiniDump` export of the built-in `comsvcs.dll` against PID 756, which is `lsass.exe`. The process opened LSASS with memory-read rights and wrote a full memory dump to `C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp`.

An LSASS dump can contain password hashes, Kerberos tickets and sometimes clear-text credentials for every account that has logged on to the host. Anyone holding this file can try to reuse those credentials elsewhere on the network.

## How I found it

1. **Started from the strongest signal.** Any non-system process opening `lsass.exe` with `PROCESS_VM_READ` (0x10) is worth checking. Sysmon event 10 showed `rundll32.exe` doing this twice, with access masks `0x1410` and `0x1fffff` (full access).
2. **Checked the call trace.** The Sysmon 10 `CallTrace` runs through `comsvcs.dll`. That tells me the access came from the DLL's dump function, not from rundll32 itself.
3. **Pivoted to process creation.** Sysmon 1 for the same process gave the full command line: `comsvcs.dll MiniDump 756 ...lsass-comsvcs.dmp full`, with `powershell.exe` as the parent.
4. **Confirmed the outcome.** Sysmon 11 shows the `.dmp` file being written 53 ms after the process started. Security 4688 and 4656/4663 (object access on `lsass.exe`) agree with Sysmon.

## Timeline (UTC, from Sysmon)

| Time | Event |
|---|---|
| 23:50:05.910 | `powershell.exe` → `rundll32.exe comsvcs.dll MiniDump 756 ...\lsass-comsvcs.dmp full` |
| 23:50:05.963 | `rundll32.exe` opens `lsass.exe` (0x1410); dump file created |
| 23:50:05.994 | `rundll32.exe` opens `lsass.exe` again (0x1fffff) |

## Indicators

- Command line: `rundll32.exe C:\windows\System32\comsvcs.dll MiniDump 756 C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp full`
- File: `C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp`
- rundll32.exe SHA256 `11064E9E...8628ACD0` is the **legitimate Windows binary**. Blocking it by hash would break Windows, so the behaviour is the indicator here, not the hash.

## MITRE ATT&CK

- **T1003.001** OS Credential Dumping: LSASS Memory
- **T1218.011** System Binary Proxy Execution: Rundll32
- **T1059.001** PowerShell

## Hunting queries

**Splunk (Sysmon):**
```spl
index=sysmon EventCode=1 Image="*\\rundll32.exe" CommandLine="*comsvcs*" CommandLine="*minidump*"
| table _time host User ParentImage CommandLine
```
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" CallTrace="*comsvcs.dll*"
| stats count values(GrantedAccess) by host SourceImage
```

**Microsoft Defender / Sentinel (KQL):**
```kql
DeviceProcessEvents
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has "comsvcs" and ProcessCommandLine has "minidump"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

## Detection

The Sigma rule `proc_creation_win_rundll32_comsvcs_minidump.yml` in [sigma-detection-pipeline](https://github.com/Khanu123/sigma-detection-pipeline) is tested against this recording.

**False positives:** very rare. `comsvcs.dll MiniDump` has no normal admin use. Legitimate LSASS dumps for troubleshooting are usually taken with `procdump` or Task Manager by a named engineer during a change window, and those should be checked against the change ticket.

## Response (if this were real)

1. Isolate WORKSTATION5 from the network.
2. Treat every account that has logged on to WORKSTATION5 since its last reboot as compromised. Reset passwords, starting with privileged accounts, and reset the local admin password (LAPS).
3. Find out how `wardog` reached an elevated PowerShell prompt and what launched it.
4. Search the estate for the same command line and for any `.dmp` files written by `rundll32.exe`.
5. Look for the dump being moved off the host (SMB copies, uploads, archives) in the minutes afterwards.

## Notes and limits

- The Security log was cleared (event 1102) 26 seconds before the activity. OTRF clears logs before each recording, so I treat this as lab setup. In a real environment a log clear right before credential dumping would be a high-severity finding on its own.
- Security `TimeCreated` and Sysmon `UtcTime` disagree by a fixed offset in this recording. I correlated by process ID and logon ID (`0xc61d9`) rather than by clock.
- This is a single-host lab recording, so there is no earlier activity showing how the attacker got in.
