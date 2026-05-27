# SOC Triage Guide

This guide gives learners a repeatable workflow for Lab 02.

## 1. Start With The Alert

Capture:

- Alert ID
- Affected host
- Affected user
- Parent process
- Child process
- Command line
- Initial severity
- Detection source

## 2. Validate The Process Chain

For endpoint alerts, parent/child process relationships matter.

Suspicious chain in this lab:

```text
explorer.exe
  -> EXCEL.EXE
      -> powershell.exe
```

Office launching PowerShell is not automatically malicious, but it is suspicious when paired with hidden windows, encoded commands, network downloads, and temp file execution.

## 3. Inspect PowerShell Behavior

Suspicious flags:

- `-NoProfile`
- `-ExecutionPolicy Bypass`
- `-WindowStyle Hidden`
- `-EncodedCommand`

Suspicious script content:

- `IEX`
- `DownloadString`
- External URL
- Writing a script to `%TEMP%`

## 4. Pivot To Related Logs

Check:

- Process creation
- PowerShell script block evidence
- Network connection
- File creation
- EDR detection

The strongest cases use multiple evidence sources, not one log line.

## 5. Decide Verdict

Use these verdicts:

| Verdict | Meaning |
|---|---|
| False Positive | No meaningful suspicious activity after review |
| Benign True Positive | Rule fired correctly, but activity is expected or authorized |
| Suspicious Activity | Suspicious evidence exists, but compromise is not confirmed |
| Confirmed Incident | Unauthorized or strongly malicious execution occurred |

For this lab, the expected verdict is `Confirmed Incident`.

## 6. Recommend Actions

Recommended first actions:

- Isolate the affected endpoint
- Stop suspicious processes if still active
- Preserve logs and EDR telemetry
- Quarantine the document and temp script
- Hunt for the same indicators across the environment
- Escalate to incident response
