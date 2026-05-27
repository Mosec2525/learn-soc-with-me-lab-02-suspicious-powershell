# Report Writing Guide

A SOC report should be clear, short, and evidence-based.

## Good Report Structure

1. Summary
2. Scope
3. Timeline
4. Evidence
5. MITRE mapping
6. Severity rationale
7. Recommended actions
8. Remaining questions

## Bad Report Pattern

```text
PowerShell is bad. User is infected.
```

This is weak because it does not explain evidence.

## Strong Report Pattern

```text
EXCEL.EXE opened a macro-enabled invoice workbook and spawned powershell.exe with hidden encoded command options. PowerShell script block evidence shows DownloadString against an external URL, followed by a network connection and temp script creation. EDR flagged the chain as suspicious. This supports a confirmed incident with high severity.
```

This is stronger because it explains the chain.
