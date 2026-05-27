# Completed Sample Report - Suspicious PowerShell Investigation

## Alert Details

- Alert ID: NSF-SOC-2026-002
- Alert Title: Office spawned hidden encoded PowerShell with download behavior
- Analyst: Training Analyst
- Date: 2026-05-19
- Initial Severity: High
- Final Severity: High
- Verdict: Confirmed Incident

## Executive Summary

The alert represents likely malicious execution on workstation `WS-FIN-014`. `EXCEL.EXE` opened a macro-enabled invoice workbook and spawned `powershell.exe` with hidden encoded command options. PowerShell then contacted an external host, wrote a script to the user's temp directory, and triggered a high severity EDR alert.

## Scope

- Affected Host: WS-FIN-014
- Affected User: noor.khaled
- Parent Process: EXCEL.EXE
- Child Process: powershell.exe
- External Destination: example-update.test / 203.0.113.88
- File Created: C:\Users\noor.khaled\AppData\Local\Temp\nsf_update.ps1

## Evidence

| Time UTC | Evidence | Source |
|---|---|---|
| 09:14:22 | User opened Invoice_May2026.xlsm with EXCEL.EXE | Sysmon |
| 09:14:29 | EXCEL.EXE spawned powershell.exe | Sysmon |
| 09:14:29 | PowerShell used hidden, encoded, and execution policy bypass flags | Sysmon |
| 09:14:30 | Script block shows IEX and DownloadString to external URL | PowerShell Operational |
| 09:14:31 | PowerShell connected to example-update.test / 203.0.113.88 | Sysmon |
| 09:14:33 | PowerShell created nsf_update.ps1 in user temp path | Sysmon |
| 09:14:36 | EDR generated high severity suspicious PowerShell alert | EDR |

## Process Chain

```text
explorer.exe
  -> EXCEL.EXE Invoice_May2026.xlsm
      -> powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand ...
```

## MITRE ATT&CK Mapping

| Technique ID | Technique | Why It Applies |
|---|---|---|
| T1059.001 | PowerShell | PowerShell executed hidden encoded commands |
| T1105 | Ingress Tool Transfer | PowerShell downloaded script content from an external host |
| T1204.002 | Malicious File | The chain began after opening a macro-enabled workbook |

## Severity Rationale

High severity is appropriate because there is strong malicious execution evidence on a corporate endpoint. The case does not show confirmed data theft, ransomware, privileged account abuse, or lateral movement, so Critical is not assigned.

## Recommended Actions

- Isolate `WS-FIN-014` from the network.
- Terminate suspicious PowerShell if still running.
- Quarantine `Invoice_May2026.xlsm` and `nsf_update.ps1`.
- Preserve EDR, process, PowerShell, network, and file telemetry.
- Hunt for the same URL, IP, command line, hash, and filename.
- Reset credentials for `noor.khaled` if credential exposure is suspected.
- Escalate to incident response for endpoint containment and malware analysis.

## Remaining Questions

- Did the downloaded script execute successfully?
- Did the endpoint contact any other destinations after the alert?
- Was the invoice delivered by email or downloaded from the web?
- Did other users open the same workbook?

## Final Disposition

Escalate to incident response for endpoint containment and malware analysis.
