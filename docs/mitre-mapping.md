# MITRE ATT&CK Mapping

This lab maps to MITRE ATT&CK Enterprise techniques.

## T1059.001 - PowerShell

PowerShell is used to execute suspicious commands.

Lab evidence:

- `powershell.exe` launched from `EXCEL.EXE`
- Command line includes `-EncodedCommand`
- Script block evidence shows `IEX` and `DownloadString`

## T1105 - Ingress Tool Transfer

Ingress Tool Transfer applies when tools, scripts, or payloads are transferred into the environment.

Lab evidence:

- PowerShell connects to `example-update.test`
- Script block evidence downloads `stage.ps1`
- A script file is written to the temp directory

## T1204.002 - Malicious File

User Execution: Malicious File applies because the suspicious chain starts after the user opens a macro-enabled invoice workbook.

Lab evidence:

- `EXCEL.EXE` opens `Invoice_May2026.xlsm`
- Excel launches PowerShell shortly after

## Analyst Note

Map techniques after evidence supports the behavior. Do not map every possible related technique just because a tool appears.
