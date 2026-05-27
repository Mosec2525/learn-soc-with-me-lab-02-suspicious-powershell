# Severity Guide

Use this model for the Learn SOC With Me series.

## Severity Levels

| Severity | Use When |
|---|---|
| Informational | Activity is noteworthy but not suspicious by itself |
| Low | Suspicious activity with limited scope and no clear impact |
| Medium | Confirmed suspicious behavior, no execution chain or impact confirmed |
| High | Strong malicious execution evidence, affected endpoint, or meaningful business risk |
| Critical | Active compromise with privileged access, broad spread, destructive activity, or confirmed data theft |

## Lab 02 Severity

Expected severity: `High`

Reason:

- Office spawned PowerShell
- PowerShell used hidden and encoded execution flags
- Script block text shows external download behavior
- PowerShell connected to an external host
- A script file was written to the user's temp directory
- EDR generated a high severity behavioral alert

This is not `Critical` in the lab because there is no confirmed lateral movement, domain admin compromise, ransomware, or data exfiltration.
