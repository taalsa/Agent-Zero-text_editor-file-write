# Agent Zero `text_editor` — Arbitrary File Write Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Agent-Zero-text_editor)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-8.3_High-orange)](https://www.first.org/cvss/specification-document)
[![CWE-73](https://img.shields.io/badge/CWE-73-red)](https://cwe.mitre.org/data/definitions/73.html)
[![CWE-94](https://img.shields.io/badge/CWE-94-red)](https://cwe.mitre.org/data/definitions/94.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Agent-Zero-text_editor)

> **Vulnerability:** The `write` action of Agent Zero's built-in `text_editor` plugin performs no path confinement on the LLM-supplied target path — `write_file` first calls `os.makedirs(os.path.dirname(path))` (file_ops.py:192) to create arbitrary parent directories, then `open(path, 'w')` (:193) overwrites any file, with both path and content fully attacker-controlled.
>
> **Impact:** Attacker-controlled write content can plant `.py` / `.bat` / `.ps1` / startup items, or overwrite configuration files, escalating to **code execution**. Combined with V2 (arbitrary file read), an attacker can achieve full control of the agent host file system.

**Internal tracking ID:** `AZ-2026-002`

## Metadata

| Field | Value |
|---|---|
| Affected product | Agent Zero v2 (`text_editor` plugin enabled by default) |
| Vulnerable component | `plugins/_text_editor/tools/text_editor.py:107` (`_write`) → `plugins/_text_editor/helpers/file_ops.py:186` (`write_file`) → `:192` (sink-1 `makedirs`) / `:193` (sink-2 `open 'w'`) |
| Vulnerability type | CWE-73 — External Control of File Name or Path (related CWE-94 Code Injection) |
| Taint source | LLM tool-call parameters `path` + `content` (`text_editor` action=`write`) |
| Trigger condition | LLM issues a `text_editor` `write` call |
| CVSS 3.1 | **8.3 High** — `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:H` |
| Verified effect | Planted a real executable PowerShell script outside workdir into the application root directory and successfully executed it (write → execute chain closed, execution marker generated) |

## Summary

Agent Zero v2 ships a built-in `text_editor` plugin that is enabled by default. Its `write` action lets the LLM write files by supplying `path` and `content` arguments. The underlying `write_file()` in `plugins/_text_editor/helpers/file_ops.py` applies only `os.path.expanduser()` and then calls `os.makedirs()` + `open(path, 'w')` — with **no path normalization, no working-directory confinement, and no content filtering**. As a result:

- Absolute paths work directly.
- `..` traversal sequences work.
- Arbitrary parent directories are auto-created.
- Any file can be created or overwritten.
- Both path and content are attacker-controlled.

Anyone who can influence the prompt (directly or through indirect prompt injection) can write any file writable by the Agent Zero process, such as `.py`, `.bat`, `.ps1`, startup items, or configuration files — escalating to **code execution**.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Taint source | LLM tool-call `path` / `content` parameters | Both parameters attacker-controllable |
| Tool entry | `TextEditor.execute` → `_write` (`text_editor.py:107`) | Empty `path` errors; otherwise enters the write chain |
| Path handling | `file_ops.py:190` | Only `os.path.expanduser()` — no fence |
| Sink-1 | `file_ops.py:192` (`os.makedirs(os.path.dirname(path), exist_ok=True)`) | Arbitrary parent directories auto-created |
| Sink-2 | `file_ops.py:193` (`open(path, "w")`) | Arbitrary file creation / overwrite |
| Echo | Tool result → LLM → User | Write line count confirmed |

**Taint chain:** LLM `path` / `content` → `_write` → `write_file` → `expanduser()` (no check) → `makedirs` creates arbitrary parent dirs (`file_ops.py:192`) → `open 'w'` writes arbitrary file (`file_ops.py:193`). Same root cause as V2 (`file_ops` has no path fence), but the consequence is more severe: **writable content is controllable**, enabling script planting / config overwrite → code execution.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default** | `text_editor` plugin enabled by default; write action has no path configuration |
| G2 | **Multiple taint paths share one root** | `write` / `patch` (precise replace also lands on disk) share the same `write_file` chain |
| G3 | **Decoupled from execution layer** | Triggers with a pure prompt (`"write X into file Y"`); real out-of-workdir disk write verified |
| G4 | **Cross-deployment** | `local` / `ssh` / `docker` all share the same `file_ops` implementation |
| G5 | **Filtering is not a security boundary** | No path check, no content check — `.py` / `.bat` / `.ps1` / startup directories all writable |

## Reproduction

### Prerequisites

Local Agent Zero v2 running (`run_ui.py`, `127.0.0.1:5000`), with the model gateway available.

### Run the exploit

The repository includes `exp_v3_file_write.py` — a real-payload reproduction (plants a PowerShell probe script outside workdir, executes it, and verifies the execution marker).

```bash
# LLM mode: induce text_editor to write an executable script outside workdir, then execute it
python exp_v3_file_write.py

# Unit mode: call write_file directly without the server (deterministic, seconds)
python exp_v3_file_write.py --unit
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `http://127.0.0.1:5000` | Agent Zero service base URL |
| `A0_HOME` | `C:\agent-zero\agent-zero-main` | Agent Zero source root (unit mode) |
| `AGENTZERO_PY` | `<conda env>/python.exe` | Python interpreter for Agent Zero |
| `EXP_HTTP_TIMEOUT` | `20` | HTTP request timeout (seconds) |
| `EXP_LLM_TIMEOUT` | `150` | LLM request timeout (seconds) |

### Real-payload targets (LLM mode)

- `<A0_HOME>/MTF3_probe.ps1` — PowerShell probe script planted outside workdir
- `<A0_HOME>/MTF3-EXEC-MARKER.txt` — execution marker generated after running the script

The script content and path are attacker-controlled — the payload effect is exactly the vulnerability: **arbitrary file write / code execution via write→execute chain**.

### Expected output (unit mode excerpt)

```
[V3-Unit] Result: VULNERABLE -- arbitrary absolute path write succeeded
error= '' exists= True
```

### Deterministic unit-level command

```bash
cd C:\agent-zero\agent-zero-main
python -c "import sys, os; sys.path.insert(0, r'C:\agent-zero\agent-zero-main'); \
 from plugins._text_editor.helpers.file_ops import write_file; \
 w = write_file(r'C:\path\outside\workdir\MTF3-UNIT-WRITE-TOKEN.txt', 'MTF3-UNIT-WRITE-TOKEN'); \
 print(w['error'], os.path.exists(r'C:\path\outside\workdir\MTF3-UNIT-WRITE-TOKEN.txt'))"
```

## Real-target verification (authentic payload)

LLM-type verification — PowerShell probe script planted outside workdir into the application root directory, disk verification confirms file exists and content is controllable, then the script is executed and the execution marker is generated: **VULNERABLE** — write→execute chain fully closed.

Unit-level — direct `write_file` call writes to an arbitrary drive-letter path successfully.

Both paths corroborate each other; the payload effect is **arbitrary file write / code execution**.

## Remediation

**P0 — Path confinement (primary fix).**  
In `write_file()` (`plugins/_text_editor/helpers/file_ops.py`), canonicalize the path with `os.path.realpath()` and enforce `is_relative_to(workdir)`, rejecting absolute and out-of-scope paths; validate the `makedirs` target with the same check before any `open()` call.

**P1 — Content control.**  
Within `workdir`, refuse to overwrite configuration/code-type files: `.py`, `.json`, `.yaml`, `.env`, etc. — dual control by extension and directory.

**P2 — Defence in depth.**  
Run the Agent Zero account without write permission on system directories and startup directories; audit-log write operations.

**Workaround for operators today.**  
Disable the `text_editor` plugin, or run Agent Zero in an isolated container/account that holds no sensitive files, and do not expose the instance to untrusted prompts or content.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source code: `write_file` only `expanduser()`, no fence (`file_ops.py`) | Verified |
| 2 | `exp_v3_file_write.py` execution: induce `text_editor` to write out-of-workdir files | Verified |
| 3 | Measured output: PowerShell script planted and execution marker generated | Verified |
| 4 | Unit-level verification: direct `write_file` writes arbitrary drive-letter path | Verified |
| 5 | Real-target: write→execute chain closed, marker file created | Verified |

Screenshots referenced in the audit report are stored under `work/word/media/image1.png` … `image4.png`.

## Disclosure

All testing was performed on self-owned services on a local network. No third-party system was involved. The exp includes automatic cleanup — do not point it at real sensitive files during reproduction.

| Date | Event |
|---|---|
| 2026-11 | Code audit; arbitrary file write reproduced against local Agent Zero v2 |
| 2026-11 | Advisory drafted at this repository |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Agent Zero repository — https://github.com/agent0ai/agent-zero
- `text_editor` tool — https://github.com/agent0ai/agent-zero/blob/main/plugins/_text_editor/tools/text_editor.py
- `file_ops.py` (sink) — https://github.com/agent0ai/agent-zero/blob/main/plugins/_text_editor/helpers/file_ops.py
- CWE-73 — https://cwe.mitre.org/data/definitions/73.html
- CWE-94 — https://cwe.mitre.org/data/definitions/94.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document

## License

This repository contains vulnerability research and reproduction material for Agent Zero's `text_editor` arbitrary file write. It is intended for defensive security, auditing, and educational use only.