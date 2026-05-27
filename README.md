# Learn SOC With Me - Lab 02: Suspicious PowerShell Investigation

Beginner-friendly endpoint SOC lab built as a realistic, safe, static web exercise.

This lab teaches how a SOC analyst investigates suspicious PowerShell execution from Microsoft Office using synthetic process, PowerShell, network, file, and EDR logs.

Live lab target:

```text
Open index.html locally or publish this repo with GitHub Pages.
```

## What You Will Practice

- Reading an endpoint alert
- Understanding parent and child process relationships
- Identifying suspicious PowerShell flags
- Reviewing PowerShell script block style evidence
- Correlating process, network, file, and EDR events
- Mapping activity to MITRE ATT&CK
- Assigning severity using evidence
- Writing a short SOC triage report
- Recommending containment and follow-up actions

## Scenario

Northstar Financial, a fictional company, receives an EDR alert after `EXCEL.EXE` launches hidden PowerShell on a finance workstation.

The command uses encoded content, reaches out to an external host, writes a file into the user's temp directory, and attempts to execute it.

Your job:

```text
Was this normal admin activity or malicious execution?
Which user and host are affected?
What process chain proves the behavior?
Which MITRE techniques apply?
What should the SOC do next?
```

## Lab Contents

```text
.
|-- index.html
|-- style.css
|-- app.js
|-- cases/
|   `-- case-002-suspicious-powershell/
|-- data/
|   |-- alerts/
|   |-- answers/
|   |-- entities/
|   `-- logs/
|-- detections/
|   |-- elastic-kql/
|   |-- sigma/
|   `-- splunk/
|-- docs/
|-- reports/
|-- resources/
`-- schemas/
```

## How To Run

Recommended local server:

```bash
python -m http.server 8000
```

Then open:

```text
http://localhost:8000
```

You can also open `index.html` directly, but a local server gives the most reliable browser behavior for loading JSON data.

## Investigation Workflow

Use this sequence:

```text
1. Read the EDR alert.
2. Review the process tree.
3. Inspect the PowerShell command line and script block text.
4. Pivot to network and file events.
5. Decide whether the chain is benign or malicious.
6. Map the behavior to MITRE ATT&CK.
7. Choose severity and containment actions.
8. Compare your answer with the expected findings.
```

## Expected MITRE ATT&CK Mapping

- `T1059.001` - Command and Scripting Interpreter: PowerShell
- `T1105` - Ingress Tool Transfer
- `T1204.002` - User Execution: Malicious File

## Safety

All commands, domains, IP addresses, hashes, and logs in this repository are synthetic and created for training. No real malware is included.

Use this lab only for defensive learning, portfolio development, and SOC practice.

## Series

This repo is Lab 02 in the Learn SOC With Me series.

Previous lab:

- Lab 01 - Password Spray Investigation

Planned follow-up labs:

- Lab 03 - Phishing Login Investigation
- Lab 04 - New Local Admin User
- Lab 05 - Possible Data Exfiltration
- Lab 06 - Cloud IAM Anomaly

## References

See [resources/references.md](resources/references.md).
