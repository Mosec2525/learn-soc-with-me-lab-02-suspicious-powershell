# Case 002 - Suspicious PowerShell Investigation

## Case Summary

An endpoint alert fired after `EXCEL.EXE` launched hidden encoded PowerShell on `WS-FIN-014`. PowerShell reached out to an external host, created a script file in the user's temp directory, and triggered an EDR alert.

## Learning Objectives

- Read endpoint process creation logs
- Understand parent and child process relationships
- Identify suspicious PowerShell command-line flags
- Correlate script block, network, file, and EDR telemetry
- Map endpoint behavior to MITRE ATT&CK
- Recommend practical containment actions

## Case Facts

| Field | Value |
|---|---|
| Alert ID | NSF-SOC-2026-002 |
| Affected Host | WS-FIN-014 |
| Affected User | noor.khaled |
| Parent Process | EXCEL.EXE |
| Child Process | powershell.exe |
| External Host | example-update.test |
| External IP | 203.0.113.88 |
| Expected Verdict | Confirmed Incident |
| Expected Severity | High |

## Investigation Path

1. Review the EDR alert.
2. Confirm the parent process and child process.
3. Review the PowerShell command-line flags.
4. Inspect script block logging evidence.
5. Pivot to network and file creation logs.
6. Decide whether the activity is benign, suspicious, or confirmed malicious.
7. Document MITRE mapping and containment steps.

## Expected Analyst Conclusion

This case should be treated as a confirmed incident. Office spawning hidden encoded PowerShell with external download behavior and temp file creation is high-confidence malicious behavior in this lab.

## Expected Containment

- Isolate `WS-FIN-014`
- Terminate suspicious PowerShell if still running
- Quarantine `Invoice_May2026.xlsm` and `nsf_update.ps1`
- Hunt for the same URL, IP, command line, and file hash
- Escalate to incident response
