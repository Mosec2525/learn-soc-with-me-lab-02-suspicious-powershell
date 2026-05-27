# Process Tree Guide

Process trees help analysts understand execution flow.

## Why Parent Process Matters

A process can be suspicious because of who launched it.

Examples:

| Parent | Child | Why It Matters |
|---|---|---|
| `explorer.exe` | `EXCEL.EXE` | User opened a spreadsheet |
| `EXCEL.EXE` | `powershell.exe` | Office launched a scripting interpreter |
| `powershell.exe` | external network connection | Script may be downloading payloads or commands |

## Lab 02 Process Chain

```text
explorer.exe
  -> EXCEL.EXE Invoice_May2026.xlsm
      -> powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand ...
```

## Analyst Questions

- Is the parent process expected?
- Is the child process expected?
- Is the command line normal for the user or host?
- Is there external network activity?
- Was a file created or executed after the script ran?
