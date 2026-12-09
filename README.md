<div align="center">

# 🕵️ Dayı Stego Solver

### Automated steganography and file-forensics triage for CTFs

**Give Dayı a suspicious file. It identifies the format, routes it through a bounded 22-plugin pipeline, extracts artifacts, looks for flags, and writes a report.**

[![Python 3.10–3.13](https://img.shields.io/badge/Python-3.10%E2%80%933.13-3776AB?logo=python&logoColor=white)](https://python.org)
[![CI](https://github.com/MacallanTheRoot/DayiStegoSolver/actions/workflows/ci.yml/badge.svg)](https://github.com/MacallanTheRoot/DayiStegoSolver/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MacallanTheRoot/DayiStegoSolver)](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Core Dependencies](https://img.shields.io/badge/Core%20Dependencies-stdlib-brightgreen)](pyproject.toml)

**English** · [Türkçe](#-türkçe-dokümantasyon)

[Latest release](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest) ·
[Installation](#installation) ·
[Quick start](#quick-start) ·
[Supported analysis](#what-it-analyzes) ·
[Security model](#security-model)

*"Hallederiz yeğenim."*

</div>

---

## English Documentation

## Why Dayı?

Steganography challenges often require manually trying several unrelated tools:

```text
file → exiftool → strings → binwalk → zsteg → steghide → stegseek → OCR → custom scripts
```

Dayı coordinates that workflow from one CLI while keeping analysis local, bounded, and deterministic.

```bash
dayi scan challenge.png
```

It can:

- detect the real file type from content instead of trusting the extension;
- run only relevant tools and built-in analyzers;
- inspect image, text, archive, document, PDF, OLE/macro, QR, and PCAP evidence;
- decode nested text and collect contextual password candidates;
- attribute discovered flags to the plugin that found them;
- write a Markdown report;
- optionally notify CTFd or Discord.

> Dayı is a triage and automation tool, not a guarantee that every challenge will be solved automatically.

---

## Installation

### Core installation

```bash
git clone https://github.com/MacallanTheRoot/DayiStegoSolver.git
cd DayiStegoSolver

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e .

dayi --version
dayi doctor
```

The core package uses the Python standard library and remains usable when optional tools are missing.

### Recommended optional Python features

```bash
python -m pip install -e ".[ui,ocr,qr,pdf,ole,pcap,integration]"
```

### Recommended system tools on Kali, Debian, or Ubuntu

```bash
sudo apt update
sudo apt install -y \
  libimage-exiftool-perl \
  exiv2 \
  binutils \
  binwalk \
  steghide \
  outguess \
  tesseract-ocr

sudo gem install zsteg
```

Install StegSeek from its official releases:

```bash
wget https://github.com/RickdeJager/stegseek/releases/latest/download/stegseek_linux.deb
sudo dpkg -i stegseek_linux.deb
```

Check the environment:

```bash
dayi doctor
dayi plugins list
```

---

## Quick start

```bash
# Built-in common flag patterns
dayi scan challenge.png

# Challenge-specific flag expression
dayi scan challenge.jpg --flag 'CTF\{.*?\}'

# Extensionless or misleading file
dayi scan hidden.data --flag 'SiberVatan\{.*?\}' -v

# Keep scanning after the first flag (unreleased, see "Early stop and full scan")
dayi scan challenge.png --full-scan

# Health and plugin diagnostics
dayi doctor
dayi plugins list
```

### Docker

Build the image locally and run the installed CLI as a non-root user. Mount
the input directory read-only. The writable `/tmp` mount is used for scan
workspaces. Network access is disabled in these examples.

```bash
docker build -t dayi-local .
docker run --rm --network none --read-only --tmpfs /tmp dayi-local doctor --json
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$PWD:/data:ro" dayi-local scan /data/challenge.png \
  --format json --output - > report.json
```

The container user needs read access to the input. The image includes the
core Python package and Debian-packaged analysis tools. Use the local Python
installation instructions for additional Python extras. The shell writes
`report.json` on the host.

---

### Terminal language

```bash
dayi scan challenge.png                 # Turkish, with the Dayı persona
dayi scan challenge.png --neutral       # Neutral Turkish
dayi scan challenge.png --lang en       # Neutral English
DAYI_LANG=en dayi scan challenge.png    # English via the environment
```

Without a language setting, terminal messages and help keep their Turkish
default. The display options also work with `doctor`, `plugins list`, and
`--help`. Explicit options take precedence over `DAYI_LANG`.
`--lang tr` selects the Turkish persona unless combined with `--neutral`.
With both `--lang en` and `--neutral`, output is English. `--neutral` on its own
selects neutral Turkish even when `DAYI_LANG=en`.

`DAYI_LANG` accepts `tr` and `en` without regard to surrounding whitespace or
case. Empty and unsupported environment values fall back to the Turkish
default. Unsupported explicit `--lang` values are command-line errors (exit 2).
Language settings apply to terminal presentation. Report contents, confidence
values, exit codes, raw diagnostic details, and developer debug messages keep
their existing contracts.

Use `--quiet` to print only the reported flags to stdout while the report is
still written to its file. Warnings and errors go to stderr. To stream one
JSON report and keep scan messages on stderr, use:

```bash
dayi scan challenge.png --format json --output - > report.json
```

With `--quiet` and JSON stdout together, stdout carries the JSON report and
stderr carries warnings and errors. Both stream modes write UTF-8. Only the
literal `-` selects JSON stdout. A path such as `./-` still writes a file.
With `--writeup`, both stream modes use the built-in Markdown renderer so
optional exporters cannot mix their messages with the results. For the
optional ctfshitcli exporter, use a named report without `--quiet`.
When redirecting stdout to a file, use a separate file for each Dayi-managed
report, log or writeup. Dayi rejects a managed destination that already
references the redirected stdout file.

Use `--flag-exit-code` to distinguish a successful scan that found a flag
(exit 0) from a successful scan that found none (exit 2). Scan or output
failures still exit 1 and cancellation exits 130. Without this option, either
successful scan exits 0. This also works with quiet mode and JSON stdout.

## What it analyzes

| Area | Coverage |
|---|---|
| **Images** | JPEG, PNG, BMP, GIF, TIFF, WebP, PNM; metadata, strings, embedded files, LSB-oriented analysis, OCR, and QR |
| **Text steganography** | Bacon, whitespace, zero-width Unicode, homoglyphs, acrostic and structural channels, ghost text, Hex/Base64 nesting |
| **Documents** | DOCX/DOCM, XLSX/XLSM, PPTX/PPTM, ODT/ODS/ODP, and RTF concealment, metadata, comments, relationships, media, and embedded objects |
| **Archives** | ZIP discovery, bounded extraction, extensionless ZIP carving, contextual password attempts, streamed wordlists |
| **PDF** | Metadata, bounded page text, empty-password encrypted documents, flags, and passive artifacts |
| **OLE and macros** | Bounded VBA source extraction from supported OLE and OpenXML containers |
| **PCAP/PCAPNG** | Streamed Raw, ICMP, DNS, HTTP, flags, passive artifacts, and bounded carving of recognized payloads |
| **Passive artifacts** | URLs, IP addresses, conservative domains, credential hints, coordinates, and printable encoded hints |

### Registered pipeline

Dayı 4.5.2 ships with:

- **22 registered plugins**
- **12 concurrent-phase operations**
- dynamic plugin discovery and validation
- clean degradation when optional runtimes are unavailable

Common integrations:

```text
exiftool · exiv2 · strings · binwalk · zsteg · steghide
stegseek · outguess · Tesseract · OpenCV/pyzbar/zbarimg
pypdf · oletools · Scapy
```

### Advanced local analysis

The core `text_stego_scanner` works from detected text rather than filename
extensions. It scores zero-width Unicode, letter-case binary ASCII,
whitespace/SNOW, Bacon-style, homoglyph, acrostic/structural, ghost-text, and
nested Hex/Base64 candidates. Findings keep their plugin and decoder-chain
attribution. Analysis runs without network access; decoded content is data and
is never executed. ANSI/bidi/control characters are escaped before display.

Text analysis accepts at most **8 MiB** of source data, examines at most **4
million** decoded characters, retains at most **512 candidates**, limits each
candidate output to **64 KiB**, follows nested decoding to **depth 3**, and caps
aggregate decoded data at **16 MiB**.

Document analysis covers PDF, OpenXML/Office packages (DOCX/DOCM, XLSX/XLSM,
PPTX/PPTM), OLE/legacy documents when the optional parser supports them,
OpenDocument (ODT/ODS/ODP), RTF, and plain text routed to the appropriate local
analyzer. The `document_stego_scanner` inspects hidden styles, comments,
revisions, headers/footers, alt text, metadata, relationships, media, and
embedded objects. External relationships are reported only; macros, formulas,
fields, scripts, and embedded executables are never run or fetched.

OpenXML processing caps packages at **128 MiB**, members at **5,000**, each
member at **32 MiB**, aggregate uncompressed data at **256 MiB**, and each XML
member at **16 MiB**. Extraction caps media at **100**, embedded objects at
**50**, and recursive document traversal at **depth 3**. Results retain package
member and mechanism attribution. These analyzers are heuristic and
format/corpus dependent; they do not claim complete rendering or legacy-format
compatibility.

### OCR and QR controls

Use `--ocr-lang` to select installed Tesseract languages and
`--ocr-exhaustive` for the slower bounded preprocessing schedule. OCR remains
heuristic: stylized, damaged, or low-contrast text may not decode. The schedule
accepts at most 20 source images, 20 variants and 30 invocations per image, and
**200 OCR invocations** overall. Each invocation is limited to **15 seconds**
and 1 MiB of text; aggregate OCR text is capped at 8 MiB. A source image is
limited to 64 MiB and 50 million decoded pixels. Large exhaustive inputs may
need a plugin timeout of 60 seconds or more, for example `--timeout 60`.

The passive `qr_scanner` uses OpenCV, pyzbar, and zbarimg backends when
available. Decoded QR URLs, commands, archives, and embedded data are reported
or analyzed within existing limits but are never opened, fetched, or executed.
The registered pipeline remains **22 registered plugins**, including **12
concurrent plugins**.

---

## Example workflow

```text
[+] Target type: PNG
[+] Running relevant metadata, archive, LSB, QR, and OCR analysis
[+] Extracted printable Base64 candidate
[+] Decoded nested text
[FLAG] CTF{example_flag}
[+] Found by: strings, text_stego_scanner
[+] Markdown report written
```

Actual output depends on installed optional tools and the analyzed challenge.

---

## Design principles

- **Content-based routing:** file signatures are preferred over filename extensions.
- **Bounded execution:** parsers, archives, OCR, documents, packets, recursion, and subprocesses have explicit limits.
- **Passive by default:** discovered URLs and commands are reported, not opened or executed.
- **No active document content:** macros, formulas, fields, embedded executables, and external relationships are never executed or fetched.
- **Deterministic reporting:** plugin order, attribution, and JSON-capable diagnostics support repeatable runs.
- **Graceful degradation:** missing optional tools reduce coverage without breaking the core CLI.

---

## Security model

Dayı processes untrusted CTF files, so analysis is deliberately constrained. It rejects or limits path traversal, symlink escapes, decompression bombs, oversized archive members, excessive image dimensions, oversized OCR/PDF/Office/RTF/PCAP inputs, recursive decoding, unsafe terminal control data, and lingering subprocesses after timeouts.

No local forensic tool can provide a complete sandbox guarantee. Use a disposable VM or container for unknown files and keep third-party tools updated.

External tools start with resource limits that the programs they start inherit:
4 GiB of address space per process, 3,600 seconds of CPU time per process and
512 MiB per written file. If they cannot be applied, the tool is not started.
They bound the memory and CPU time of each tool process that misbehaves on a
crafted file and the size of each file it writes. They are not a sandbox, and they do not limit how
much binwalk extracts in total while it runs, how many processes a tool starts,
or what it can read. Dayı applies them with util-linux `prlimit`
(`/usr/bin/prlimit` or `/bin/prlimit`) and otherwise through a short-lived
Python process, which adds about 10 ms to each tool start. Lower limits that
already apply to Dayı are kept. `dayi doctor` version checks run without these
limits.

External tools and the programs they start do not receive `DAYI_CTFD_TOKEN`
or `DAYI_DISCORD_WEBHOOK_URL`. On POSIX systems (verified on Linux) Dayı's
isolated workers and the programs they start do not receive them either; a
short start-up step that replaces itself with the worker briefly holds them.
On Windows, workers still start with both variables. Every other environment
variable is passed on unchanged, so other secrets in your environment still
reach tools and workers; do not run Dayı with credentials you do not want a
compromised tool to read.

Run Dayı through the installed `dayi` command. `python -m dayi` normally puts
the current directory first on Python's import path; Dayı removes that entry
before it imports optional modules such as Pillow or OpenCV, unless the `dayi`
package itself was loaded from the current directory (a source checkout).
Python imports the `dayi` package and its own start-up modules before any Dayı
code runs, so a `dayi/` directory or start-up module planted in the current
directory is outside this protection; `python -P -m dayi` (Python 3.11+)
avoids it. Isolated worker processes start a new interpreter in the current
directory. On Python 3.11 and newer they start with `PYTHONSAFEPATH=1` and do
not search the current directory. The setting is in Dayı's environment only
while a worker starts, so another program Dayı launches at that moment can
inherit it too, and each worker passes it on to the programs it starts. Python
3.10 has no such setting, and `python -E` ignores it; in those cases the
worker's start-up program removes the current-directory entry before it imports
`multiprocessing`. Plugins are loaded only from the installed `dayi.tools`
package. Installed Python packages and the optional writeup exporter run as
trusted code; Dayı does not sandbox them.

### Custom flag patterns (`--flag`)

*Unreleased: not part of the published v4.5.2 package.*

A custom pattern is a Python `re` regular expression. Python cannot interrupt
a running match, and a pattern that looks harmless, such as `F.*L.*A.*G.*\}`,
can run for minutes or longer on long, almost-matching text. Custom patterns
are therefore limited in two ways:

- **Validation** (unchanged from 4.5.2): patterns longer than 512 characters,
  back-references, lookaround and nested ambiguous repeats such as `(a+)+` are
  rejected before the scan starts (exit code 1). This check is a heuristic;
  passing it does not mean a pattern is fast.
- **Bounded execution**: every match of a custom pattern in Dayı's main
  process runs in a separate worker process, one per scan. A match gets at
  most 5 seconds, or less when the scan budget is almost used up; then the
  worker is killed and the next input gets a fresh one. All custom-pattern
  work in a scan (worker start-up, matching, communication and stopping a
  worker) shares a time budget of `--timeout` seconds; when it is used up, the
  remaining inputs are not searched with the pattern. The budget is capped at
  one hour: a larger or non-finite `--timeout` (`inf`, `nan`) gives
  custom-pattern matching a one-hour budget, while the tools keep their usual
  `--timeout`. Every wait for the worker during a match, including sending it
  an input and reading its results, ends at the per-match limit, and waiting
  for a worker to start ends after 30 seconds; a worker that stops responding
  is killed. A single input longer than 16 Mi characters is not
  searched (no current input source produces one).

Matching behaviour is unchanged: the same pattern and flags, the full matched
text, unique values in first-occurrence order, at most 1,024 per input. Flags
found before a match was stopped are kept, and early stop and `--full-scan`
work as before. The built-in pattern used without `--flag` is not affected.

A stopped or skipped match is not a "no flag" result. It is listed under
`analysis_limits` (see [Analysis limits](#analysis-limits)); the scan still
ends as `completed` or `early_stopped`, and the tool result is not marked as
timed out.

Limitations:

- The worker adds a short start-up per scan and some inter-process overhead
  to every match of a custom pattern. The start-up counts against the budget,
  so a `--timeout` shorter than the worker start-up (a fraction of a second,
  longer on a loaded machine) leaves no time for custom-pattern matching in the
  main process; the skipped inputs are reported as
  `flag_regex_budget_exhausted`.
- A match made from the asyncio event loop blocks the loop until it ends. It
  can also first wait for another match in progress or for a worker start, so
  the wait is bounded by the time left in the scan budget rather than by the
  5-second per-match limit, and Ctrl+C can take that long to act. The scan
  budget itself can be exceeded once, by at most one worker start-up (up to
  30 seconds) plus stopping a worker (about one second). Starting the worker
  process and waiting for a killed worker to exit are bounded by the operating
  system rather than by these deadlines.
- If the Dayı process itself is killed (for example with SIGKILL) during a
  match, Dayı cannot stop the worker; its CPU-time limit (the budget plus
  7 seconds, at most about one hour) ends it.
- Programs that use `build_flag_pattern_config(...).compiled` outside
  `DayiRunner` get a 60-second budget for that object until they call
  `start_scan()`; `close()` stops the worker. The object provides only
  `pattern`, `flags` and `finditer` (full-match `group(0)`), not `search`,
  `match`, `findall` or `sub`. The worker is started with `spawn`, which
  imports the program's main module again, so a script must keep its scan
  call and other side effects under `if __name__ == "__main__":`. A
  `DayiRunner` plugin view kept after its scan ended is refused (reported as
  `flag_regex_worker_failure`) and cannot use the next scan's budget.
- OutGuess brute force accepts a candidate output only with strong evidence
  (the flag, a known file signature or readable text). If no candidate was
  accepted, at least one output was rejected and custom-pattern matching in
  that plugin was reduced, the result says `Bulunan şifre: Belirsiz` instead
  of `Yok`: a rejected output may have contained the flag. The candidate is
  still not accepted; the reduction is listed in `analysis_limits`. Steghide
  brute force does not depend on the pattern to accept a password.
- Text-steganography, document and pytesseract OCR analysis already run in
  isolated child processes. There the pattern is matched inside that child and
  is bounded only by that plugin's own timeout, not by the regex budget.
- Programs that pass their own `re.Pattern` to `DayiRunner`, or use
  `compile_pattern` directly, are not bounded; use
  `build_flag_pattern_config`.
- Bounded execution needs POSIX `poll()` (Linux is the supported platform).
  Without it, custom-pattern matching in the main process is turned off and
  reported as `flag_regex_worker_failure`.
- This bounds the time spent on custom-pattern matching. It is not a deadline
  for the whole scan (each tool keeps its own `--timeout`) and not a complete
  protection against denial of service.

---

## Reports and integrations

Dayı writes a built-in Markdown report. It can optionally:

- use a validated `csl-ctfshitcli` installation for richer writeups;
- submit discovered flags to a configured CTFd instance;
- send independent Discord notifications.

JSON and TXT scan reports include the target's pre-scan SHA-256 and byte size.
A stable result means identity, size and modification metadata agreed at the
checkpoints. Plugins open the target path independently, so this observation
cannot certify the exact bytes consumed by every plugin. If the target
changes, becomes unavailable, or hashing is interrupted, the report gives
the integrity status and omits the digest value. JSON stores this under
`meta.target_integrity`.

Optional `meta.tool_versions` entries describe local installation observations
for recognized tools in the scan results. These entries carry an explicit
status and a null version when unavailable. Executable probes use only
allowlisted version commands and system tool locations, with a bounded time
and output budget. TXT reports show the same observations in the header.

Report, writeup and `--log-file` outputs never follow symbolic links. Dayı
refuses an output path when the file, or any directory written in the path, is
a symbolic link (dangling links included), and refuses directories, FIFOs,
sockets and devices. Relative paths are checked from the current directory and
absolute paths from `/`; if your output directory is reached through a symbolic
link, give its real path or run Dayı from inside it. An existing regular report
or writeup file is replaced atomically and keeps its permission bits; other
hard links to it keep their old content. Replacing needs write permission on
the directory, and a read-only report is still refused. The new file belongs to
the current user; the old file's owner, group, ACLs and extended attributes are
not kept. The directory's group and ACL rules can change who can read the
replacement. A log file is appended to only when it is a regular file with no
other hard links. A refused or failed report or writeup is logged as an error
and Dayı exits with code 1 (an interrupted scan keeps exit code 130); a refused
log file stops Dayı with exit code 1 before the scan starts. On a platform
without no-follow, directory-relative file operations Dayı refuses to write
these files instead of falling back to an unsafe write; this behaviour has been
tested on Linux only. These rules cover report, writeup and log files only:
files extracted into the scan workspace and the `--workspace-dir` location are
not changed by them. This protects against links planted in a challenge
directory. It is not a sandbox against another process of the same user
changing that directory at the same moment.

Configuration is selected independently for each field: an explicit CLI value
wins over a nonblank environment value, followed by the default or disabled
state.

| Purpose | CLI option | Environment variable |
|---|---|---|
| CTFd base URL | `--ctfd-url` | `DAYI_CTFD_URL` |
| CTFd API token | `--ctfd-token` | `DAYI_CTFD_TOKEN` |
| CTFd challenge ID | `--challenge-id` | `DAYI_CTFD_CHALLENGE_ID` |
| Discord webhook | `--webhook` | `DAYI_DISCORD_WEBHOOK_URL` |
| Notification challenge name | `--challenge-name` | `DAYI_CHALLENGE_NAME` |
| Optional writeup checkout | `--ctfshit-path` | `DAYI_CTFSHIT_PATH` |

Prefer environment variables for secrets. Real tokens and webhook URLs must not
be placed in process listings, shell history, terminal logs, screenshots, or
committed files. The following values are deliberately non-secret placeholders:

```bash
export DAYI_CTFD_URL=https://ctfd.example
export DAYI_CTFD_TOKEN=TOKEN_REDACTED
export DAYI_CTFD_CHALLENGE_ID=42
export DAYI_DISCORD_WEBHOOK_URL=https://discord.example/webhook
export DAYI_CHALLENGE_NAME="Example challenge"
dayi scan challenge.jpg

# A CLI value overrides only its corresponding environment field.
dayi scan challenge.jpg --challenge-id 43

# Optional rich writeup checkout; built-in Markdown remains the fallback.
export DAYI_CTFSHIT_PATH=/path/to/local/ctfshitcli
dayi scan challenge.jpg --writeup writeup.md

# Network-free diagnostics
dayi doctor
dayi doctor --json
```

At manager creation Dayı selects usable aiohttp, otherwise stdlib urllib; that
transport selection is fixed for the scan. CTFd and Discord are dispatched
independently, and an integration failure never invalidates a completed scan.
`csl-ctfshitcli` is used only for rich Markdown writeups; Discord and CTFd do
not depend on it, and built-in Markdown is the writeup fallback.

The rich writeup exporter is third-party Python code and runs with your
permissions. Dayı loads it only from the checkout given by `--ctfshit-path` or
`DAYI_CTFSHIT_PATH`, or from an installed `csl-ctfshitcli` distribution whose
`src` package and `src/writeup_exporter.py` are located in that distribution
before any of its code runs. A `ctfshitcli` or `ctfshit` checkout next to or
inside a Dayı source checkout is not used automatically; pass its path if you
trust it. Give an absolute path: a relative one is resolved from the current
directory each time Dayı runs. `dayi doctor` checks the configured checkout or
the installed distribution from its files and metadata only and never imports
the exporter, so an exporter that fails while importing still shows as
available there; the writeup then falls back to built-in Markdown.

Discord webhook URLs require HTTPS. CTFd URLs require HTTPS too, with one
exception: a CTFd running on the same machine (`localhost`, `127.0.0.0/8` or
`::1`, written literally) may use plain HTTP, and Dayı connects to it directly,
never through a proxy. The name `localhost` is resolved by the system (normally
`/etc/hosts`), so it is only as trustworthy as that local configuration.

This is a breaking change: a plain-HTTP URL for any other host is rejected
unless you pass `--ctfd-allow-http`. A rejected URL only disables CTFd
submission, with a warning; the scan itself still runs and every flag is still
reported locally. The option has no environment-variable form. Over plain HTTP
the CTFd token and every submitted flag cross the network unencrypted, where
anyone on the path can read or change them, so the option provides no
confidentiality; use it only on a network you trust. With the urllib transport,
a proxy configured in the environment (`HTTP_PROXY`) also receives such a
request, token included. The option does not turn off certificate verification
for HTTPS URLs. HTTPS only protects the connection: it does not make the server
or what it accepts trustworthy, and it does not hide a token passed with
`--ctfd-token` from other local users who can list processes, so prefer
`DAYI_CTFD_TOKEN`.

CTFd host names must be ASCII (use the punycode form). When Dayı is used as a
library, `IntegrationManager` and `build_integration` take `ctfd_allow_http`
(default `False`), and the validated `ctfd_url` is read-only. `dayi doctor`
reports a remote plain-HTTP CTFd URL as invalid because the opt-in applies only
to scans. URL userinfo, query strings, and fragments are rejected, redirects are
blocked, requests use bounded timeouts, and CTFd response reads are bounded.
`dayi doctor` validates local configuration only; it does not test endpoints,
credentials, or reachability. Notification secrets are not added to TXT, JSON,
or Markdown reports.

Each scan makes at most 5 CTFd submission attempts and at most 10 Discord
delivery attempts, with at most 2 requests in flight per service. Failed
deliveries are not retried, and every attempt counts against the limit. Flags
beyond the limits are not sent, but they still appear in the terminal output
and in every report, and the log states how many were held back. After Ctrl+C,
queued notifications are dropped; requests already in flight may finish. At
the end of a scan Dayı waits up to 15 seconds for notifications; anything
still queued or in flight after that is dropped, and the log says how many.

### Early stop and full scan

By default the scan stops after a plugin reports the first flag. Still-running
concurrent plugins are cancelled and later archive, mini-wordlist and
main-wordlist phases are not started. This keeps the common single-flag case
fast.

`--full-scan` turns off only that flag-triggered stop. It is useful when a
challenge hides several flags, when the first hit may be a decoy, or when you
want every eligible plugin's output for deeper analysis. It was added after
the v4.5.2 release and is not available in published v4.5.2 packages.

```bash
dayi scan challenge.png --full-scan
```

Everything else stays in force: plugins still skip when they need a missing
`--wordlist` or an empty mini-wordlist, declared skip-after-success rules still
apply, unsupported formats and missing optional dependencies still produce
skipped results, and per-plugin timeouts, extraction limits and output limits
are unchanged. A full scan can take considerably longer because later phases,
including wordlist brute force, also run. Flags are still de-duplicated and
attributed to every tool that found them. With CTFd or Discord configured,
each distinct flag is dispatched at most once, within the per-scan limits
above, so a full scan can submit more than one flag (including decoys) where
the default scan would have stopped.
Automatic CTFd submission continues after CTFd accepts a flag as correct, and
each rejected decoy is a wrong submission that, depending on the CTF's rules,
can use up a limited number of attempts or incur penalties. Do not combine
`--full-scan` with automatic CTFd submission (`--ctfd-url` or `DAYI_CTFD_URL`)
on challenges with limited attempts.

A full scan that reaches the end of the pipeline reports
`scan_status: completed` and never lists `*_early_stop` reasons. `completed`
means every eligible plugin was evaluated under the existing limits; it does
not guarantee that every hidden flag was found. Ctrl+C and fatal errors are
still reported as `cancelled` and `failed`.

### Scan status

Finding a flag and finishing the analysis are reported separately. JSON
reports carry two additional top-level fields; TXT and Markdown reports show
the same information as a `Tarama Durumu` line and a list of plugins that did
not run.

`scan_status`:

| Value | Meaning |
|---|---|
| `completed` | The pipeline reached its normal end. It does not mean every tool succeeded; a flag may or may not have been found. |
| `early_stopped` | A reported flag stopped the scan and at least one plugin that would otherwise have been evaluated did not run or had its result discarded. |
| `cancelled` | The scan task was cancelled, normally by the user pressing Ctrl+C. Results may be partial; `plugins_not_run` shows what did not run. |
| `failed` | The runner stopped on a fatal error. Results may be partial. |

If several apply, `cancelled` wins over `failed`, and both win over
`early_stopped`. As before, the `dayi` CLI writes no report file when the
runner re-raises anything other than task cancellation, so `failed`, and
`cancelled` caused by a `KeyboardInterrupt` inside the pipeline, are currently
visible only to programmatic callers of the runner.

`plugins_not_run` lists, in registry order, every registered plugin without an
entry in `tool_results`, as `{"plugin_id": ..., "reason": ...}`. Plugins that
returned a skipped, timed-out or error result stay in `tool_results`. Entries
use registry plugin IDs as shown by `dayi plugins list`, which can differ from
the tool name in `tool_results`. Reasons:

| Reason | Meaning |
|---|---|
| `wordlist_missing` | The plugin requires `--wordlist` and none was given. |
| `mini_wordlist_missing` | The metadata-derived mini-wordlist was empty. |
| `redundant_after_success` | A declared prerequisite phase or plugin already succeeded. |
| `not_started_early_stop` / `cancelled_early_stop` | Not started, or started and cancelled, after a flag was reported. |
| `not_started_user_cancel` / `cancelled_user_cancel` | Not started, or started and cancelled, because the user cancelled the scan. |
| `not_started_runner_failure` / `interrupted_runner_failure` | Not started, or started and not finished, because of a fatal runner error. |
| `result_discarded` | The plugin finished, but the scan was already stopping and its result was not recorded. |

A plugin that was never reached is reported with a skip reason only when that
rule would certainly have applied; otherwise it carries the `not_started_*`
reason. Both fields are `null` for reports that were not produced by a scan.

### Redacted reports (`--redact`)

```bash
dayi scan challenge.png --redact --output report.txt
dayi scan challenge.png --redact --format json --output - > report.json
```

By default, reports contain what the scanned data and the tools produced,
including passwords, tokens and URLs. `--redact` masks credential values, URL
user info, query values and fragments, and the configured CTFd token and
Discord webhook URL as `[REDACTED]` in TXT and JSON reports, including JSON
written to stdout. Flags in flag fields are never masked, and the JSON schema
stays at version 3. `--redact` cannot be combined with `--format html` or
`--writeup`. Terminal output, stderr and `--log-file` are not redacted and can
contain sensitive data. Masking is pattern-based; see
[docs/REPORTING.md](docs/REPORTING.md) for what is covered, examples of
over-masking and formats that are not recognised.

### Offline HTML reports

```bash
dayi scan challenge.png --format html --output report.html
xdg-open report.html
```

The HTML report is a single file that opens in a browser without JavaScript or
network resources. It uses the same report data as JSON and shows direct flag
matches, OCR-repaired candidates, passive hints, and recorded artifact
provenance. A flag can display several observations with different confidence
levels. The report preserves partial scan status and displays extracted text,
filenames, and tool output as text. Use a trusted output path as you would for
TXT and JSON. If the HTML output path points to the scan input, Dayı asks for
a different output path.

### Versioned JSON reports

JSON reports from a scan emit top-level `schema_version: 3` and `full_scan`. The
mode is a snapshot from scan start. It is `true` for full scan, `false` for
default early-stop mode, and `null` when the mode was not recorded. Existing
JSON fields keep their meanings. Older reports without `schema_version` are
unversioned. Consumers can select a parser by version and report unsupported
versions explicitly. V1 and v2 keep their original contracts. Reports
constructed without confidence observations still serialize as v1 or v2,
depending on whether they carry artifact provenance.

All three Draft 2020-12 schemas ship in the wheel and source distribution. Access
them with `importlib.resources.files("dayi").joinpath("schemas", filename)`.
See [report v1](dayi/schemas/report-v1.json), [report v2](dayi/schemas/report-v2.json)
and [report v3](dayi/schemas/report-v3.json).
Schema validation is a development and consumer operation.
JSON serialization finishes before atomic publication starts. A serialization
error leaves any existing report in place.

- `all_flags_found` and `flag_attribution` record flags and ordered source
  labels. An independent expected answer is needed to determine whether a
  challenge was solved.
- `scan_status` describes pipeline termination. `completed` means the
  pipeline reached its normal end and may include skips, errors or timeouts.
  `early_stopped`, `cancelled` and `failed` can carry partial results.
  `scan_status` and `plugins_not_run` are `null` when lifecycle tracking
  is unavailable.
- `plugins_not_run` lists plugin IDs and coded reasons for entries without a
  recorded result. It includes started plugins whose results were cancelled,
  interrupted or discarded. `tool_results` retains tool names, independent
  `skipped`, `error` and `timed_out` indicators, a nullable return code
  and a free-text skip reason.
- `analysis_limits` records observed reductions in analysis coverage. An
  empty list means no limit event was recorded. Target integrity and local
  version information remain optional observations under `meta`.
- Nonfinite OCR confidence and QR geometry use their existing unavailable
  representations (`null` and `[]`, respectively). Required numeric fields
  such as tool elapsed time must be finite for JSON serialization.

#### Evidence confidence

The scan summary uses three reporting classes. `confirmed` means a plugin
reported a pattern match or a finding at that evidence level. It does not
verify a challenge answer. `likely` indicates supporting evidence or an
OCR-repaired match. `possible` marks weak evidence or a passive artifact hint.

| Source | Raw value or observation | Normalized class |
|---|---|---|
| Direct tool pattern match | No producer score | `confirmed` |
| Document, OCR and QR findings | `confirmed`, `high` / `medium`, `low` | `confirmed`, `likely`, `possible`, respectively |
| OCR repair | Per-flag chain includes `ocr-repair` | At most `likely`, even if the raw value is `confirmed` |
| OutGuess extraction evidence | `high` / `medium`, `low` / `none` | `likely`, `possible`, respectively |
| Passive artifact preview | No producer score | `possible` |

V3 adds `flag_confidence` with each flag's strongest class and distinct
evidence records. The records retain the tool, source, raw confidence
(null when unscored), and OCR decoder chain when recorded. A verbatim match
can coexist with a repaired observation for the same flag. Finding entries
keep their original `confidence` alongside `normalized_confidence`. OCR
findings can include `variant_flag_decoder_chains` to explain the displayed
variant's class when combined OCR text also has other evidence. The
word-confidence mean remains a separate engine measurement. The optional
`extraction_confidence` contains the OutGuess validation score when recorded
for the empty-passphrase attempt or the selected brute-force result.

For example, a verbatim `FLAG{direct}` from strings is `confirmed`,
`FLAG{repaired}` from OCR text `FLAG[repaired]` is `likely`, and a
base64 preview awaiting inspection is `possible`. These classes do not change
which flags are recorded, which ones trigger default early stop or which are
sent to configured integrations. A repaired OCR match can still be queued for
CTFd submission under the current policy. Artifact previews remain passive.

#### Extracted artifact provenance

V2 adds `artifact_provenance.artifacts` and `artifact_provenance.incomplete_plugins`.
Each record gives a workspace-relative POSIX `path`, the producing registry
`plugin_id`, its `method`, the observation `status`, `size_bytes` and `sha256`.
`observed` means the full file was read and its identity checks agreed.
Unavailable, unsafe, changed, budget-exhausted and cancelled observations
carry null size and digest. Entries are sorted by path, producer and method,
with remaining fields breaking ties. Distinct materializations are retained
even when their bytes match. Extraction stages may already reuse identical
outputs. Temporary payload names can differ between scans.

For a nested example, binwalk can materialize `binwalk/_sample.extracted/carved.zip`.
The recursive native operation documents its producing plugin and method, with
`parent: null` when the immediate source is unknown. A subsequent ZIP-member
record points to that archive using `parent.kind: "artifact"`, the archive's
workspace-relative path and its independently observed digest. A direct
derivation uses `parent.kind: "input"`, a null parent path and the available
pre-scan input digest. A known source with an unavailable digest has a null
`parent.sha256`.

The observation reads only declared outputs relative to the private workspace,
rejects links and special files, and checks workspace membership and file
identity before and after streaming from a pinned descriptor. The existing
4,096-file and 128 MiB scan budgets bound provenance
separately, with up to one growth-detection byte per file. Budget events in
`analysis_limits` use `source: "artifact_provenance"`. An incomplete list of
observations can still describe files that were measured before cleanup.
ZIP, document and QR artifacts are hashed after their analyzers finish,
including binwalk outputs produced during embedded document analysis. Cancellation
before those observations leaves the producer's provenance incomplete. A
further interrupt during concurrent plugin cleanup or a blocking filesystem
call can also leave the scan's provenance incomplete. Artifact hashes describe
observed bytes, and parent links describe observed derivations. This evidence
cannot establish immutable custody. Text previews, decoded text and final flags
retain their existing reporting semantics.

### Large extracted files

Files extracted by binwalk, zip_cracker, the steghide empty-passphrase
extraction and stegseek are read whole up to 8 MiB, as before. A larger
extracted file is streamed instead of skipped when the scan uses the
**built-in flag pattern** (no `--flag`):

- It is read in 1 MiB chunks, up to **128 MiB per file**; memory use does not
  grow with the file size (the first 8 MiB, read as before, and one chunk at
  a time). Inside an extraction
  directory the existing 128 MiB / 4,096-file budgets still apply and still
  count each file's full size; streaming a file stops at what is left of the
  directory budget, measured on the opened file.
- Results are the same as scanning the whole decoded file: UTF-8 split across
  chunks is decoded as one text, flags crossing chunk boundaries are found,
  each distinct flag is reported once in first-occurrence order (at most
  1,024). This holds because every built-in match is at most 265 characters
  long and needs only one character of context before it.
- A file that could not be scanned completely is reported in
  `analysis_limits`: `stream_file_byte_limit` (bytes after the first 128 MiB
  were not scanned), `stream_match_limit` (a further distinct flag existed),
  `stream_read_error` (reading failed part-way) or `stream_file_changed` (the
  file changed while it was read). Flags found before the stop are kept. A
  completely streamed file adds no entry.

Limitations:

- **Custom `--flag` patterns are not streamed.** An arbitrary regular
  expression cannot be matched chunk by chunk with the same results as on the
  whole file (unbounded repeats, anchors, word boundaries, matches longer than
  any overlap), and the bounded custom-pattern worker does not report match
  positions. With a custom pattern, extracted files above 8 MiB are skipped as
  before and reported as `extracted_file_size_limit`.
- Steghide brute-force attempts keep the 8 MiB limit, so a brute force cannot
  multiply large reads.
- Streaming runs in a worker thread that cannot be interrupted: after
  cancellation or early stop it still reads that file to its end or to the
  128 MiB cap.
- Streaming 128 MiB costs CPU time; this is bounded per file and, inside a
  directory, by the directory budget.

### Analysis limits

*Unreleased: not part of the published v4.5.2 package.*

Every parser and extractor works within fixed size, count and time budgets so
that a hostile or huge file cannot exhaust memory, CPU or disk. When one of
the recorded budgets listed below changes what was analysed, the report says
so; not every budget is recorded yet. A pipeline that
`completed` can still have incomplete coverage: `scan_status` describes how the
scan ended, analysis limits describe what each tool could not fully examine.

JSON reports gain a top-level `analysis_limits` list (empty when no recorded
limit was reached). TXT reports, the built-in Markdown writeup and the notes
passed to the optional writeup exporter show the same entries under
`KAYNAK SINIRLARI`. Each entry is:

```json
{"tool": "binwalk", "source": "scan_file", "reason": "extracted_file_size_limit",
 "action": "skipped", "limit": 8388608, "unit": "bytes", "observed": 20971520, "count": 1}
```

`tool` is the `tool_results[].tool` name of the result that hit the limit;
`source` is the component that made the decision. `action` is `skipped` (input
not analysed), `partial` (only a prefix was analysed) or `stopped` (a
cumulative budget ended processing). `limit` and `observed` use `unit`;
`observed` is `null` when the exact quantity is not known without extra reads.
Repeated identical events are merged and counted in `count`; at most 32
distinct entries are kept per tool result. Entries follow `tool_results`
order and are sorted within each tool.

| Reason | Source | Action | Meaning |
|---|---|---|---|
| `extracted_file_size_limit` | `scan_file` | skipped | An extracted file (steghide, stegseek, binwalk, zip_cracker) is larger than 8 MiB and was not scanned for flags. With the built-in pattern such files are streamed instead (see [Large extracted files](#large-extracted-files)); this entry then means a custom `--flag` pattern or a steghide brute-force attempt. |
| `directory_file_limit` | `scan_directory` | stopped | Flag scanning of an extraction directory stopped after 4,096 files; the number of remaining files is not counted. |
| `directory_byte_budget` | `scan_directory` | stopped | Flag scanning of an extraction directory stopped at the 128 MiB aggregate budget. |
| `stream_file_byte_limit` | `scan_file` | partial | A streamed extracted file is larger than 128 MiB; only the first 128 MiB were scanned (`observed` is the file size). Only the steghide and stegseek extractions can report it: in an extraction directory such a file stops the walk at the 128 MiB directory budget first. |
| `stream_match_limit` | `scan_file` | partial | A streamed file contained more than 1,024 distinct flags; the first 1,024 are kept. |
| `stream_read_error` | `scan_file` | partial | Reading a streamed file failed part-way; flags found before are kept (`limit` 0, unit `none`). |
| `stream_file_changed` | `scan_file` | partial | A streamed file changed size or modification time while it was read, or the bytes read differ from its size when it was opened; results may not match any single version of it (`limit` 0, unit `none`). |
| `artifact_input_limit` | `artifact_scan/stdout`, `artifact_scan/stderr` | partial | Only the first 4 Mi characters of tool output were searched for next-stage artifacts. |
| `artifact_finding_limit` | `artifact_scan`, `artifact_scan/<stream>` | stopped | A new artifact was dropped because the 512-artifact budget of one tool result was used up; artifacts repeated in tool output also count against that budget. Without a stream, `artifact_scan` means the plugin itself returned more than 512 artifacts and the rest were dropped; those may include repeats. |
| `subprocess_output_limit` | `subprocess_stdout`, `subprocess_stderr` | partial | The tool printed more than 10 MiB. Flags are still searched in the complete stream (within the streaming flag-match caps); artifacts, the mini-wordlist and the report use the retained prefix. |
| `text_source_byte_limit` | `text_stego` | partial | Only the first 8 MiB of a text input were read. |
| `text_decoded_char_limit` | `text_stego` | partial | Only the first 4,000,000 decoded characters were kept. |
| `text_analysis_char_limit` | `text_stego` | partial | Text-steganography methods examined the first 1 Mi characters; the direct flag search covered all decoded text. |
| `flag_regex_timeout` | `flag_regex` | partial | A custom `--flag` match was stopped at the 5-second per-match limit (`limit`, in milliseconds); flags found in that input before the stop are kept. |
| `flag_regex_budget_exhausted` | `flag_regex` | skipped, partial | The scan's custom-pattern time budget (`--timeout`, shown in milliseconds) was used up: `skipped` means the input was not searched with the pattern, `partial` means a match was stopped because the budget ran out (flags found before the stop are kept). |
| `flag_regex_input_limit` | `flag_regex` | skipped | An input longer than 16 Mi characters was not searched with the custom pattern. |
| `flag_match_limit` | `flag_regex` | partial | A custom pattern found more than 1,024 distinct matches in one input; only the first 1,024 were kept. |
| `flag_regex_worker_failure` | `flag_regex` | skipped, partial | The custom-pattern worker could not start, stopped unexpectedly or broke the reply protocol, or a plugin view from an earlier scan was used; custom-pattern matching stays off for the rest of the scan (`limit` 0, unit `none`). `partial` means the worker stopped after returning some matches for that input (they are kept); `skipped` means the input was not searched. |

The `flag_regex` entries are explained in [Custom flag patterns](#custom-flag-patterns---flag).

Report display shortening is separate and is never listed as an analysis
limit: JSON and TXT shorten stored stdout/stderr with an inline
`[TRUNCATED — N chars omitted]` marker, and TXT/Markdown views that show only
the first findings or lines add a `(+N … yalnızca bu rapor görünümünde
gösterilmedi)` line. JSON keeps the full finding lists.

`--full-scan` does not lift any limit. Not every limit is recorded yet: limits
that were already visible as text (for example PDF page, PCAP packet, OLE
macro and document parser limits, and oversized-input skip reasons) keep their
existing `skip_reason`/stderr/stdout wording, and some budgets, such as the
1,024-match cap of the built-in flag pattern, the streaming flag-match caps, the artifact budgets of
plugin-internal artifact scans (PDF, OLE, document, QR, OCR, text-stego),
workspace discovery caps of the text-stego, OCR and QR plugins and the 1 MiB
extracted-payload check of outguess, are not reported. Text-stego truncation
is also not reported for an input that was then skipped as non-text. An empty
`analysis_limits` list therefore does not prove complete coverage.

---

## Release status

**Latest published release: [GitHub Releases](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)**

Run `dayi --version` to see the installed version. The [changelog](CHANGELOG.md)
records release history.

- Python: 3.10–3.13
- CI: passing across all supported Python versions
- Distribution: verified wheel and source archive
- License: MIT

Release checksums are included with the GitHub Release assets.

---

## Roadmap

- public CTF challenge benchmark;
- reproducible demonstration corpus;
- installation and Docker experience;
- shorter visual documentation;
- community feedback and external contributions.

---

## Contributing

Issues and focused pull requests are welcome. Useful contributions include reproducible public challenge samples, false-positive or missed-detection reports, new bounded analyzers, portability fixes, installation documentation, and benchmark results.

Do not submit private challenge data, credentials, or copyrighted corpora without redistribution permission.

### Local private regression

Private corpora, manifests, and reports must stay outside this repository.
Never commit challenge samples or exact flags, and redact filenames, paths,
payloads, and flag values from public reports. Real private regressions remain
read-only and local; deterministic synthetic fixtures are required for code
changes committed to the repository.

The local harness is explicitly bounded, uses no network access, and keeps
networking configuration disabled:

```bash
export DAYI_PRIVATE_CORPUS=/path/outside/repository/corpus
python scripts/run_private_regression.py \
  --input "$DAYI_PRIVATE_CORPUS" \
  --output /tmp/dayi-private-regression \
  --manifest /path/outside/repository/expectations.json \
  --timeout 180 --max-files 500 --anonymize --redact-flags
```

Use `--show-flags` only for an explicitly local report. The harness classifies
timeouts, parser failures, unsupported inputs, and missing tools separately;
its exit status reports harness/configuration failure rather than how many
challenges were solved. It does not execute decoded payloads. Synthetic tests
are required for fixes; private challenge data must never become a fixture.

---

## License

Released under the [MIT License](LICENSE).

---

## Türkçe Dokümantasyon

## Dayı nedir?

Steganografi challenge'larında çoğu zaman birbirinden bağımsız birçok aracı elle denemek gerekir:

```text
dosya → exiftool → strings → binwalk → zsteg → steghide → stegseek → OCR → özel scriptler
```

Dayı bu akışı tek bir CLI altında koordine eder. Analizi yerel, sınırlı ve deterministik tutar.

```bash
dayi scan challenge.png
```

Dayı şunları yapabilir:

- dosya uzantısına güvenmek yerine gerçek dosya türünü içerikten algılar;
- yalnız ilgili araçları ve dahili analiz modüllerini çalıştırır;
- görsel, metin, arşiv, doküman, PDF, OLE/makro, QR ve PCAP kanıtlarını inceler;
- iç içe kodlanmış metinleri çözer ve bağlamsal parola adayları toplar;
- bulunan flag'i hangi pluginin bulduğunu raporlar;
- Markdown raporu oluşturur;
- isteğe bağlı olarak CTFd veya Discord bildirimi gönderir.

> Dayı bir triage ve otomasyon aracıdır; her challenge'ı otomatik çözeceği garanti edilmez.

---

## Kurulum

### Core kurulum

```bash
git clone https://github.com/MacallanTheRoot/DayiStegoSolver.git
cd DayiStegoSolver

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e .

dayi --version
dayi doctor
```

Core paket Python standart kütüphanesiyle çalışır. Optional araçlar eksik olsa bile temel CLI kullanılabilir.

### Önerilen optional Python özellikleri

```bash
python -m pip install -e ".[ui,ocr,qr,pdf,ole,pcap,integration]"
```

### Kali, Debian veya Ubuntu için önerilen sistem araçları

```bash
sudo apt update
sudo apt install -y \
  libimage-exiftool-perl \
  exiv2 \
  binutils \
  binwalk \
  steghide \
  outguess \
  tesseract-ocr

sudo gem install zsteg
```

StegSeek'i resmi release üzerinden kur:

```bash
wget https://github.com/RickdeJager/stegseek/releases/latest/download/stegseek_linux.deb
sudo dpkg -i stegseek_linux.deb
```

Ortamı kontrol et:

```bash
dayi doctor
dayi plugins list
```

---

## Hızlı başlangıç

```bash
# Dahili genel flag patternleri
dayi scan challenge.png

# Challenge'a özel flag ifadesi
dayi scan challenge.jpg --flag 'CTF\{.*?\}'

# Uzantısız veya yanıltıcı uzantılı dosya
dayi scan hidden.data --flag 'SiberVatan\{.*?\}' -v

# İlk flag'den sonra taramaya devam et (yayımlanmadı, bkz. "Erken durma ve tam tarama")
dayi scan challenge.png --full-scan

# Sağlık ve plugin kontrolleri
dayi doctor
dayi plugins list
```

### Docker

İmajı yerelde derleyip CLI'yi root yetkisi olmayan kullanıcıyla çalıştırın.
Girdi dizinini salt okunur bağlayın. Yazılabilir `/tmp` bağlantısı tarama
çalışma alanları için kullanılır. Bu örneklerde ağ erişimi kapalıdır.

```bash
docker build -t dayi-local .
docker run --rm --network none --read-only --tmpfs /tmp dayi-local doctor --json
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$PWD:/data:ro" dayi-local scan /data/challenge.png \
  --format json --output - > rapor.json
```

Konteyner kullanıcısının girdiyi okuyabilmesi gerekir. İmaj temel Python
paketini ve Debian analiz araçlarını içerir. Ek Python özellikleri için yerel
Python kurulum adımlarını kullanın. Kabuk `rapor.json` dosyasını ana makineye yazar.

---

### Terminal dili

```bash
dayi scan challenge.png                 # Dayı üslubuyla Türkçe
dayi scan challenge.png --neutral       # Sade Türkçe
dayi scan challenge.png --lang en       # Sade İngilizce
DAYI_LANG=en dayi scan challenge.png    # Ortam değişkeniyle İngilizce
```

Dil ayarı verilmediğinde terminal mesajları ve yardım metni Türkçe kalır.
Bu seçenekler `doctor`, `plugins list` ve `--help` ile de kullanılabilir.
Komut satırı seçenekleri `DAYI_LANG` değerinden önceliklidir. `--lang tr`,
`--neutral` ile birlikte verilirse sade Türkçe, tek başına verilirse Dayı
üslubuyla Türkçe çıktı üretir. `--lang en --neutral` İngilizce çıktı üretir.
Tek başına `--neutral`, `DAYI_LANG=en` olsa da sade Türkçe seçer.

`DAYI_LANG`, `tr` ve `en` değerlerinde büyük/küçük harfi ve baştaki ya da
sondaki boşlukları dikkate almaz. Boş veya desteklenmeyen değerlerde
varsayılan Türkçe kullanılır. `--lang` için desteklenmeyen bir değer verilirse
komut 2 koduyla çıkar. Dil ayarı terminal sunumunu etkiler. Rapor içerikleri,
güven değerleri, çıkış kodları, ham tanı ayrıntıları ve hata ayıklama
mesajları mevcut sözleşmelerini korur.

`--quiet`, raporu dosyaya yazarken standart çıktıya yalnız bulunan flag'leri
yazar. Uyarılar ve hatalar stderr'e gider. JSON raporunu standart çıktıya,
tarama mesajlarını stderr'e yazmak için:

```bash
dayi scan challenge.png --format json --output - > rapor.json
```

`--quiet` ve JSON standart çıktısı birlikte kullanılırsa standart çıktıda
JSON raporu, stderr'de uyarılar ve hatalar yer alır. Her iki mod da standart
çıktıyı UTF-8 olarak yazar. JSON standart çıktısını yalnızca tam olarak `-`
değeri seçer. `./-` gibi bir yol dosyaya yazılır.
`--writeup` her iki modda da yerleşik Markdown yazıcısını kullanır. Böylece
isteğe bağlı dışa aktarıcıların mesajları sonuçlara karışmaz. İsteğe bağlı
ctfshitcli dışa aktarıcısını kullanmak için raporu adlandırın ve `--quiet`
seçeneğini kullanmayın.
Standart çıktıyı bir dosyaya yönlendirirken Dayi'nin raporu, günlüğü ve
yazımı için ayrı dosyalar kullanın. Dayi, standart çıktının yönlendirildiği
dosyayı gösteren çıktı yollarını reddeder.

`--flag-exit-code` ile başarılı tarama flag bulunduğunda 0, bulunmadığında 2
koduyla çıkar. Tarama veya çıktı hatasında çıkış kodu 1, iptalde 130'dur.
Seçenek verilmediğinde başarılı taramalar 0 koduyla çıkar. Bu seçenek sade
çıktı ve JSON standart çıktısıyla birlikte kullanılabilir.

## Neleri analiz eder?

| Alan | Kapsam |
|---|---|
| **Görseller** | JPEG, PNG, BMP, GIF, TIFF, WebP, PNM; metadata, strings, embedded dosyalar, LSB odaklı analiz, OCR ve QR |
| **Metin steganografisi** | Bacon, whitespace, zero-width Unicode, homoglyph, acrostic ve yapısal kanallar, ghost text, iç içe Hex/Base64 |
| **Dokümanlar** | DOCX/DOCM, XLSX/XLSM, PPTX/PPTM, ODT/ODS/ODP ve RTF gizleme yöntemleri, metadata, yorumlar, ilişkiler, medya ve embedded objeler |
| **Arşivler** | ZIP keşfi, sınırlı extraction, uzantısız ZIP carving, bağlamsal parola denemeleri, streamed wordlist |
| **PDF** | Metadata, sınırlı sayfa metni, boş parolalı şifreli belgeler, flag ve pasif artifact taraması |
| **OLE ve makrolar** | Desteklenen OLE ve OpenXML container'lardan sınırlı VBA source extraction |
| **PCAP/PCAPNG** | Streamed Raw, ICMP, DNS, HTTP, flag, pasif artifact ve tanınan payload carving |
| **Pasif artifact'ler** | URL, IP, kontrollü domain, credential hint, koordinat ve yazdırılabilir encoded hint |

### Kayıtlı pipeline

Dayı 4.5.2:

- **22 kayıtlı plugin**
- **12 CONCURRENT aşama işlemi**
- dinamik plugin keşfi ve doğrulama
- optional runtime eksik olduğunda temiz degradation

Yaygın entegrasyonlar:

```text
exiftool · exiv2 · strings · binwalk · zsteg · steghide
stegseek · outguess · Tesseract · OpenCV/pyzbar/zbarimg
pypdf · oletools · Scapy
```

### Gelişmiş yerel analiz

Çekirdek `text_stego_scanner`, dosya uzantısı yerine algılanan metin üzerinde
çalışır. Zero-width Unicode, harf büyüklüğüne dayalı binary ASCII,
whitespace/SNOW, Bacon-style, homoglyph, akrostiş/yapısal, ghost-text ve iç içe
Hex/Base64 adaylarını puanlar. Bulgular plugin ve decoder-chain attribution
bilgisini korur. Analiz ağ erişimi olmadan çalışır; çözülen içerik veri olarak
kalır ve çalıştırılmaz. ANSI/bidi/control karakterleri gösterimden önce escape
edilir.

Metin analizi en fazla **8 MiB** kaynak, **4 milyon** decoded karakter ve **512
aday** işler; aday çıktısını **64 KiB**, iç içe çözmeyi **depth 3** ve toplam
decoded veriyi **16 MiB** ile sınırlar.

Belge analizi PDF, OpenXML/Office paketleri (DOCX/DOCM, XLSX/XLSM, PPTX/PPTM),
optional parser desteklediğinde OLE/eski belgeler, OpenDocument (ODT/ODS/ODP),
RTF ve uygun yerel analizöre yönlendirilen düz metni kapsar.
`document_stego_scanner`; gizli stiller, yorumlar, revizyonlar, header/footer,
alt text, metadata, ilişkiler, medya ve gömülü nesneleri inceler. Harici
ilişkiler yalnızca raporlanır; makrolar, formüller, field'lar, scriptler ve
gömülü executable'lar çalıştırılmaz veya fetch edilmez.

OpenXML işlemleri paketleri **128 MiB**, üyeleri **5.000**, her üyeyi **32 MiB**,
toplam açılmış veriyi **256 MiB** ve her XML üyesini **16 MiB** ile sınırlar.
Extraction sırasında medya sayısı **100**, gömülü nesne sayısı **50** ve recursive
belge geçişi **depth 3** ile sınırlıdır. Bulgular paket üyesi ve mekanizma
attribution bilgisini korur. Bu analizler heuristic ve format/corpus bağımlıdır;
eksiksiz render veya eski-format uyumluluğu iddia etmez.

### OCR ve QR kontrolleri

Kurulu Tesseract dillerini `--ocr-lang` ile seçin; daha yavaş fakat sınırlı
preprocessing planını `--ocr-exhaustive` ile açın. OCR heuristic bir analizdir;
stilize, hasarlı veya düşük kontrastlı metin çözülemeyebilir. Plan en fazla 20
kaynak görsel, görsel başına 20 variant ve 30 invocation, toplamda **200 OCR
invocation** çalıştırır. Her invocation **15 saniye** ve 1 MiB metinle, toplam
OCR metni 8 MiB ile sınırlıdır. Kaynak görsel sınırı 64 MiB ve 50 milyon decoded
pikseldir. Büyük exhaustive girdiler için `--timeout 60` gibi 60 saniye veya
daha uzun plugin timeout gerekebilir.

Pasif `qr_scanner`, hazır olduğunda OpenCV, pyzbar ve zbarimg backend'lerini
kullanır. QR'dan çözülen URL, komut, arşiv ve gömülü veriler mevcut sınırlar
içinde raporlanır veya incelenir; asla açılmaz, fetch edilmez veya çalıştırılmaz.
Kayıtlı pipeline **22 kayıtlı plugin** ve bunların **12 concurrent plugin**
işlemini korur.

---

## Örnek çalışma akışı

```text
[+] Hedef türü: PNG
[+] İlgili metadata, arşiv, LSB, QR ve OCR analizleri başlatıldı
[+] Yazdırılabilir Base64 adayı çıkarıldı
[+] İç içe metin çözüldü
[FLAG] CTF{example_flag}
[+] Bulan pluginler: strings, text_stego_scanner
[+] Markdown raporu yazıldı
```

Gerçek çıktı, kurulu optional araçlara ve analiz edilen challenge'a göre değişir.

---

## Tasarım ilkeleri

- **İçerik tabanlı yönlendirme:** dosya imzaları, dosya uzantısından önce gelir.
- **Sınırlı çalışma:** parser, arşiv, OCR, doküman, paket, recursion ve subprocess işlemleri açık limitlere sahiptir.
- **Varsayılan olarak pasif:** bulunan URL ve komutlar raporlanır; açılmaz veya çalıştırılmaz.
- **Aktif doküman içeriği yok:** makro, formül, field, embedded executable ve external relationship çalıştırılmaz veya fetch edilmez.
- **Deterministik raporlama:** plugin sırası, attribution ve JSON diagnostic çıktıları tekrarlanabilir çalışmayı destekler.
- **Temiz degradation:** optional araçların eksikliği core CLI'yi bozmaz.

---

## Güvenlik modeli

Dayı güvenilmeyen CTF dosyalarını işler. Bu nedenle path traversal, symlink escape, decompression bomb, büyük arşiv üyeleri, aşırı görsel boyutları, büyük OCR/PDF/Office/RTF/PCAP girdileri, kontrolsüz recursive decoding, terminal control karakterleri ve timeout sonrası kalan subprocess'ler sınırlandırılır veya reddedilir.

Hiçbir yerel forensics aracı tam sandbox garantisi vermez. Bilinmeyen dosyaları disposable VM veya container içinde analiz et ve üçüncü taraf araçları güncel tut.

Harici araçlar, kendi başlattıkları programlara da geçen kaynak sınırlarıyla
başlar: süreç başına 4 GiB adres alanı, süreç başına 3.600 saniye CPU süresi ve
yazılan dosya başına 512 MiB. Sınırlar uygulanamazsa araç başlatılmaz.
Bu sınırlar, hazırlanmış bir dosyada hatalı davranan her araç sürecinin bellek
ve CPU süresini ve yazdığı her dosyanın boyutunu sınırlar. Bir sandbox
değildir; binwalk'un çalışırken toplamda ne kadar çıkardığını, bir aracın kaç
süreç başlattığını veya neyi okuyabildiğini sınırlamaz. Dayı bu sınırları
util-linux `prlimit` (`/usr/bin/prlimit` veya `/bin/prlimit`) ile, o yoksa kısa
ömürlü bir Python süreciyle uygular; bu her araç başlangıcına yaklaşık 10 ms
ekler. Dayı için zaten geçerli olan daha düşük sınırlar korunur. `dayi doctor`
sürüm kontrolleri bu sınırlar olmadan çalışır.

Harici araçlar ve onların başlattığı programlar `DAYI_CTFD_TOKEN` ve
`DAYI_DISCORD_WEBHOOK_URL` değişkenlerini almaz. POSIX sistemlerde (Linux'ta
doğrulandı) Dayı'nın izole worker'ları ve onların başlattığı programlar da bu
değişkenleri almaz; kendini worker ile değiştiren kısa bir başlangıç adımı
bunları kısa süreliğine tutar. Windows'ta worker'lar bu iki değişkenle
başlamaya devam eder.
Diğer tüm ortam değişkenleri olduğu gibi aktarılır; bu yüzden ortamındaki diğer
gizli bilgiler araçlara ve worker'lara ulaşmaya devam eder. Ele geçirilmiş bir
aracın okumasını istemediğin kimlik bilgileriyle Dayı'yı çalıştırma.

Dayı'yı kurulu `dayi` komutuyla çalıştır. `python -m dayi` normalde bulunduğun
klasörü Python'un import yolunun başına koyar; Dayı, Pillow veya OpenCV gibi
isteğe bağlı modülleri içe aktarmadan önce bu girdiyi kaldırır. `dayi` paketinin
kendisi bulunduğun klasörden yüklendiyse (kaynak checkout) girdi kalır. Python,
Dayı kodu çalışmadan önce `dayi` paketini ve kendi başlangıç modüllerini içe
aktarır; bu yüzden bulunduğun klasöre bırakılmış bir `dayi/` klasörü veya
başlangıç modülü bu korumanın dışındadır. `python -P -m dayi` (Python 3.11+)
bunu önler. İzole worker süreçleri bulunduğun klasörde yeni bir yorumlayıcı
başlatır. Python 3.11 ve sonrasında bu süreçler `PYTHONSAFEPATH=1` ile başlar ve
bulunduğun klasörde modül aramaz. Bu ayar Dayı'nın ortamında yalnızca worker
başlarken bulunur; Dayı'nın o anda başlattığı başka bir program da onu
devralabilir ve her worker onu kendi başlattığı programlara aktarır. Python
3.10'da böyle bir ayar yoktur, `python -E` ise onu yok sayar; bu durumlarda
worker'ın başlangıç programı `multiprocessing`'i içe aktarmadan önce bulunduğun
klasör girdisini kaldırır. Eklentiler yalnızca kurulu `dayi.tools` paketinden
yüklenir. Kurulu Python paketleri ve isteğe bağlı writeup exporter'ı güvenilen
kod olarak çalışır; Dayı onları sandbox içinde çalıştırmaz.

### Özel flag desenleri (`--flag`)

*Yayımlanmadı: yayımlanmış v4.5.2 paketinin parçası değildir.*

Özel desen bir Python `re` düzenli ifadesidir. Python çalışmakta olan bir
eşleştirmeyi kesemez; `F.*L.*A.*G.*\}` gibi zararsız görünen bir desen, uzun ve
neredeyse eşleşen bir metinde dakikalarca veya daha uzun sürebilir. Bu yüzden
özel desenler iki şekilde sınırlandırılır:

- **Doğrulama** (4.5.2 ile aynı): 512 karakterden uzun desenler, geri
  referanslar, lookaround ve `(a+)+` gibi iç içe belirsiz tekrarlar tarama
  başlamadan reddedilir (çıkış kodu 1). Bu kontrol sezgiseldir; kontrolden
  geçmek desenin hızlı olduğu anlamına gelmez.
- **Sınırlı çalıştırma**: özel desenin Dayı ana sürecindeki her eşleştirmesi,
  tarama başına bir tane olan ayrı bir işçi süreçte çalışır. Bir eşleştirmeye
  en fazla 5 saniye, tarama bütçesi bitmek üzereyse daha az süre verilir;
  ardından işçi öldürülür ve sonraki girdi için yeni bir işçi başlatılır. Bir
  taramadaki tüm özel desen işleri (işçi başlatma, eşleştirme, süreçler arası
  iletişim ve işçiyi durdurma) `--timeout` saniyelik ortak bir süre bütçesini
  paylaşır; bütçe bitince kalan girdiler bu desenle aranmaz. Bütçe en fazla
  bir saattir: daha büyük veya sonlu olmayan bir `--timeout` (`inf`, `nan`)
  özel desen eşleştirmesine bir saatlik bütçe verir; araçlar `--timeout`
  değerini her zamanki gibi kullanır. Bir eşleştirme sırasında işçiye girdi
  gönderme ve sonuçlarını okuma dahil işçiyi her bekleyiş eşleştirme başına
  sınırda, bir işçinin başlamasını bekleme 30 saniyede biter; yanıt vermeyen
  bir işçi öldürülür. 16 Mi karakterden uzun tek bir girdi aranmaz
  (mevcut girdi kaynaklarının hiçbiri böyle bir girdi üretmez).

Eşleştirme davranışı değişmedi: aynı desen ve bayraklar, eşleşen metnin
tamamı, ilk görülme sırasına göre tekil değerler, girdi başına en fazla 1.024.
Bir eşleştirme durdurulmadan önce bulunan flag'ler korunur; erken durma ve
`--full-scan` eskisi gibi çalışır. `--flag` verilmeden kullanılan yerleşik
desen bundan etkilenmez.

Durdurulan veya atlanan bir eşleştirme "flag yok" sonucu değildir.
`analysis_limits` altında listelenir (bkz. [Analiz sınırları](#analiz-sınırları));
tarama yine `completed` veya `early_stopped` olarak biter ve araç sonucu
zaman aşımına uğramış olarak işaretlenmez.

Sınırlamalar:

- İşçi, tarama başına kısa bir başlatma süresi ve özel desenin her
  eşleştirmesine bir miktar süreçler arası iletişim maliyeti ekler. Başlatma
  süresi bütçeden düşer; bu yüzden işçinin başlama süresinden (saniyenin bir
  kısmı, yüklü bir makinede daha uzun) kısa bir `--timeout`, ana süreçte özel
  desen eşleştirmesine süre bırakmaz; atlanan girdiler
  `flag_regex_budget_exhausted` olarak raporlanır.
- asyncio olay döngüsünden yapılan bir eşleştirme bitene kadar döngüyü
  bekletir. Önce sürmekte olan başka bir eşleştirmeyi veya bir işçinin
  başlamasını da bekleyebileceği için bu bekleme 5 saniyelik eşleştirme
  sınırıyla değil, tarama bütçesinde kalan süreyle sınırlıdır; Ctrl+C'nin
  etkisi bu kadar gecikebilir. Tarama bütçesi bir kez, en fazla bir işçi
  başlatması (en fazla 30 saniye) ile bir işçiyi durdurma (yaklaşık bir
  saniye) kadar aşılabilir. İşçi sürecinin başlatılması ve öldürülen bir
  işçinin çıkışının beklenmesi bu sürelerle değil, işletim sistemiyle
  sınırlıdır.
- Bir eşleştirme sırasında Dayı sürecinin kendisi öldürülürse (örneğin
  SIGKILL ile) işçiyi Dayı durduramaz; işçiyi CPU süresi sınırı (bütçe artı
  7 saniye, en fazla yaklaşık bir saat) sonlandırır.
- `build_flag_pattern_config(...).compiled` nesnesini `DayiRunner` dışında
  kullanan programlar, `start_scan()` çağırana kadar o nesne için 60 saniyelik
  bir bütçe alır; `close()` işçiyi durdurur. Nesne yalnız `pattern`, `flags` ve
  `finditer` (tam eşleşme, `group(0)`) sağlar; `search`, `match`, `findall`
  veya `sub` sağlamaz. İşçi `spawn` ile başlatılır ve bu, programın ana
  modülünü yeniden içe aktarır; bu yüzden bir betik tarama çağrısını ve diğer
  yan etkili kodunu `if __name__ == "__main__":` altında tutmalıdır. Taraması
  bitmiş bir `DayiRunner` eklenti görünümü sonradan kullanılırsa reddedilir
  (`flag_regex_worker_failure` olarak raporlanır) ve sonraki taramanın
  bütçesini kullanamaz.
- OutGuess kaba kuvvet denemesi bir aday çıktıyı yalnız güçlü kanıtla (flag,
  bilinen bir dosya imzası veya okunabilir metin) kabul eder. Hiçbir aday
  kabul edilmediyse, en az bir çıktı reddedildiyse ve o eklentide özel desen
  eşleştirmesi azaldıysa sonuç `Yok` yerine `Bulunan şifre: Belirsiz` der:
  reddedilen bir çıktıda flag olabilir. Aday yine kabul edilmez; azalma
  `analysis_limits` altında listelenir. Steghide kaba kuvvet denemesi bir
  parolayı kabul etmek için desene bağlı değildir.
- Metin steganografisi, belge ve pytesseract OCR analizi zaten yalıtılmış
  alt süreçlerde çalışır. Orada desen o alt süreçte eşleştirilir ve yalnız o
  eklentinin kendi zaman aşımıyla sınırlanır, regex bütçesiyle değil.
- `DayiRunner`'a kendi `re.Pattern` nesnesini veren veya `compile_pattern`'ı
  doğrudan kullanan programlar sınırlanmaz; `build_flag_pattern_config`
  kullanılmalıdır.
- Sınırlı çalıştırma POSIX `poll()` gerektirir (desteklenen platform
  Linux'tur). Bu olmadan ana süreçte özel desen eşleştirmesi kapatılır ve
  `flag_regex_worker_failure` olarak raporlanır.
- Bu, özel desen eşleştirmesine harcanan süreyi sınırlar. Taramanın tamamı
  için bir süre sınırı değildir (her araç kendi `--timeout` değerini kullanır)
  ve hizmet engellemeye karşı tam bir koruma değildir.

---

## Raporlar ve entegrasyonlar

Dayı yerleşik Markdown raporu üretir. İsteğe bağlı olarak:

- daha zengin writeup için doğrulanmış `csl-ctfshitcli` kurulumu kullanabilir;
- bulunan flag'leri yapılandırılmış CTFd sunucusuna gönderebilir;
- bağımsız Discord bildirimi gönderebilir.

TXT ve JSON raporları, taramadan önce hedef yolundan okunan verinin SHA-256
özetini ve boyutunu kaydedebilir. `meta.target_integrity`, bu gözlemi ve
`pre_scan_path_observation` kapsamını belirtir. Gözlem her eklentinin okuduğu
baytları doğrulamaz. Hedef değişirse, okunamazsa veya okuma kesilirse özet ve
boyut boş kalır. `meta.tool_versions`, izin verilen yerel araçların zaman ve
çıktı sınırları içinde gözlemlenen sürümlerini ve gözlem durumlarını bildirir.
Sürüm belirlenemediğinde değeri `null` olur.

Rapor, writeup ve `--log-file` çıktıları sembolik bağlantıları asla takip
etmez. Dosyanın kendisi ya da yolda yazılı herhangi bir klasör sembolik
bağlantıysa (kırık bağlantılar dahil) Dayı o yola yazmaz; klasör, FIFO, soket
ve aygıt hedeflerini de reddeder. Göreli yollar bulunduğun klasörden, mutlak
yollar `/` dizininden itibaren denetlenir; çıktı klasörüne sembolik bağlantı
üzerinden ulaşıyorsan gerçek yolunu ver ya da Dayı'yı o klasörün içinden
çalıştır. Var olan normal rapor veya writeup dosyası atomik olarak değiştirilir
ve izin bitleri korunur; ona giden diğer sabit bağlantılar eski içeriği tutar.
Değiştirmek için klasöre yazma izni gerekir; salt okunur bir rapor yine
reddedilir. Yeni dosya mevcut kullanıcıya aittir; eski dosyanın sahibi, grubu,
ACL'leri ve genişletilmiş öznitelikleri korunmaz. Klasörün grup ve ACL kuralları
yeni dosyayı kimlerin okuyabileceğini değiştirebilir. Log dosyasına yalnızca başka
sabit bağlantısı olmayan normal bir dosyaysa eklenir. Reddedilen veya
yazılamayan rapor ya da writeup hata olarak loglanır ve Dayı 1 çıkış koduyla
biter (kesilen tarama 130 çıkış kodunu korur); reddedilen log dosyası Dayı'yı
tarama başlamadan 1 çıkış koduyla durdurur. Bağlantıyı takip etmeyen, klasöre
göreli dosya işlemleri olmayan bir platformda Dayı güvensiz yazmaya geri dönmek
yerine bu dosyaları yazmayı reddeder; bu davranış yalnızca Linux'ta test
edildi. Bu kurallar yalnızca rapor, writeup ve log dosyalarını kapsar: tarama
çalışma alanına çıkarılan dosyalar ve `--workspace-dir` konumu bu kurallarla
değişmez. Bu koruma challenge klasörüne yerleştirilmiş bağlantılara karşıdır;
aynı anda o klasörü değiştiren aynı kullanıcıya ait başka bir sürece karşı bir
sandbox değildir.

Yapılandırma her alan için ayrı seçilir: açık CLI değeri boş olmayan ortam
değişkeninden, ortam değeri de varsayılan veya devre dışı durumdan önceliklidir.

| Amaç | CLI seçeneği | Ortam değişkeni |
|---|---|---|
| CTFd temel URL | `--ctfd-url` | `DAYI_CTFD_URL` |
| CTFd API token | `--ctfd-token` | `DAYI_CTFD_TOKEN` |
| CTFd challenge ID | `--challenge-id` | `DAYI_CTFD_CHALLENGE_ID` |
| Discord webhook | `--webhook` | `DAYI_DISCORD_WEBHOOK_URL` |
| Bildirim challenge adı | `--challenge-name` | `DAYI_CHALLENGE_NAME` |
| Optional writeup checkout | `--ctfshit-path` | `DAYI_CTFSHIT_PATH` |

Secret değerler için ortam değişkenlerini tercih edin. Gerçek token ve webhook
URL'lerini process listesi, shell history, terminal logu, ekran görüntüsü veya
commit edilmiş dosyalara koymayın. Yukarıdaki İngilizce örneklerdeki
`https://ctfd.example`, `https://discord.example/webhook` ve `TOKEN_REDACTED`
değerleri yalnızca güvenli placeholder'dır.

Manager oluşturulurken kullanılabilir aiohttp seçilir, yoksa stdlib urllib
kullanılır; transport seçimi tarama boyunca sabittir. CTFd ve Discord bağımsız
gönderilir ve entegrasyon hatası tamamlanmış taramayı geçersiz kılmaz.
`csl-ctfshitcli` yalnız zengin Markdown writeup için kullanılır; Discord ve CTFd
ona bağlı değildir ve yerleşik Markdown fallback olarak kalır.

Zengin writeup exporter'ı üçüncü taraf Python kodudur ve senin izinlerinle
çalışır. Dayı onu yalnızca `--ctfshit-path` veya `DAYI_CTFSHIT_PATH` ile verilen
checkout'tan ya da `src` paketi ve `src/writeup_exporter.py` dosyası, kodu
çalışmadan önce o dağıtımın içinde bulunan kurulu bir `csl-ctfshitcli`
dağıtımından yükler. Dayı kaynak checkout'unun yanındaki veya içindeki
`ctfshitcli` ya da `ctfshit` checkout'u otomatik kullanılmaz; ona güveniyorsan
yolunu açıkça ver. Mutlak yol kullan: göreli bir yol, Dayı her çalıştığında
bulunduğun klasöre göre çözülür. `dayi doctor`, yapılandırılmış checkout'u veya kurulu
dağıtımı yalnızca dosyaları ve metadata'sı üzerinden denetler ve exporter'ı
asla içe aktarmaz; bu yüzden içe aktarılırken hata veren bir exporter orada
kullanılabilir görünür, writeup ise yerleşik Markdown'a döner.

Discord webhook URL'leri HTTPS gerektirir. CTFd URL'leri de HTTPS gerektirir;
tek istisna aynı makinede çalışan bir CTFd'dir (`localhost`, `127.0.0.0/8` veya
`::1`, adres olarak yazılmış): bu durumda şifresiz HTTP kullanılabilir ve Dayı
proxy kullanmadan doğrudan bağlanır. `localhost` adını sistem çözer (genelde
`/etc/hosts`); dolayısıyla bu yerel yapılandırma kadar güvenilirdir.

Bu uyumluluğu bozan bir değişikliktir: başka bir sunucu için şifresiz HTTP
adresi, `--ctfd-allow-http` verilmedikçe reddedilir. Reddedilen adres yalnız
CTFd gönderimini bir uyarıyla kapatır; tarama yine çalışır ve her flag yerelde
raporlanır. Bu seçeneğin ortam değişkeni karşılığı yoktur. Şifresiz HTTP'de CTFd
token'ı ve gönderilen her flag ağda açık metin gider; yoldaki herkes okuyabilir
veya değiştirebilir, yani seçenek gizlilik sağlamaz. Bu seçeneği yalnız
güvendiğin bir ağda kullan. urllib transport'u kullanılırken ortamda tanımlı bir
proxy (`HTTP_PROXY`) de bu isteği token'la birlikte alır. Seçenek HTTPS
adreslerinde sertifika doğrulamasını kapatmaz. HTTPS yalnız bağlantıyı korur:
sunucuyu veya kabul ettiklerini güvenilir yapmaz ve `--ctfd-token` ile verilen
token'ı süreç listesini görebilen yerel kullanıcılardan gizlemez; bu yüzden
`DAYI_CTFD_TOKEN` tercih edilmelidir.

CTFd sunucu adları ASCII olmalıdır (punycode biçimini kullan). Dayı kütüphane
olarak kullanıldığında `IntegrationManager` ve `build_integration`
`ctfd_allow_http` parametresini alır (varsayılan `False`) ve doğrulanmış
`ctfd_url` salt okunurdur. `dayi doctor`, uzak bir şifresiz HTTP CTFd adresini
geçersiz gösterir; çünkü bu izin yalnız taramalar için geçerlidir. URL userinfo,
query string ve fragment alanları reddedilir; redirect engellenir, istek
timeout'ları ve CTFd cevap okumaları sınırlıdır. `dayi doctor` yalnızca yerel
yapılandırmayı doğrular; endpoint, credential veya erişilebilirlik testi yapmaz.
Bildirim secret'ları TXT, JSON veya Markdown raporlarına eklenmez.

Her tarama en fazla 5 CTFd gönderim denemesi ve en fazla 10 Discord bildirim
denemesi yapar; servis başına aynı anda en fazla 2 istek açıktır. Başarısız
gönderimler tekrar denenmez ve her deneme sınırdan düşer. Sınırı aşan flag'ler
gönderilmez, ama terminal çıktısında ve tüm raporlarda yer almaya devam eder;
log kaç flag'in gönderilmediğini söyler. Ctrl+C sonrasında kuyruktaki
bildirimler gönderilmez; o anda sürmekte olan istekler tamamlanabilir. Tarama
sonunda Dayı bildirimler için en fazla 15 saniye bekler; bundan sonra hâlâ
sırada veya yolda olanlar bırakılır ve log kaç tane olduğunu söyler.

### Erken durma ve tam tarama

Varsayılan olarak tarama ilk flag bildirildikten sonra durur. Hâlâ çalışan
concurrent eklentiler iptal edilir; sonraki arşiv, mini-wordlist ve ana
wordlist fazları başlatılmaz. Böylece tek flag'li yaygın durum hızlı kalır.

`--full-scan` yalnızca flag kaynaklı bu durmayı kapatır. Challenge birden fazla
flag sakladığında, ilk eşleşme bir yem olabileceğinde veya daha derin analiz
için uygun her eklentinin çıktısını görmek istediğinizde işe yarar. Bu seçenek
v4.5.2 sürümünden sonra eklendi ve yayımlanmış v4.5.2 paketlerinde bulunmaz.

```bash
dayi scan challenge.png --full-scan
```

Diğer her şey geçerli kalır: eksik `--wordlist` veya boş mini-wordlist isteyen
eklentiler yine atlanır, tanımlı başarı sonrası atlama kuralları uygulanır,
desteklenmeyen formatlar ve eksik optional bağımlılıklar yine atlandı sonucu
üretir; eklenti başına timeout, çıkarma ve çıktı sınırları değişmez. Sonraki
fazlar, wordlist brute force dahil, de çalıştığı için tam tarama belirgin
biçimde uzun sürebilir. Flag'ler yine tekilleştirilir ve onları bulan her araca
atfedilir. CTFd veya Discord yapılandırılmışsa bulunan her farklı flag,
yukarıdaki tarama başına sınırlar içinde, en fazla bir kez gönderilir; bu yüzden tam tarama, varsayılan taramanın duracağı
yerde birden fazla flag (yemler dahil) gönderebilir. Otomatik CTFd gönderimi,
CTFd bir flag'i doğru kabul ettikten sonra da sürer; reddedilen her yem flag
yanlış bir gönderimdir ve CTF kurallarına göre sınırlı deneme hakkını
tüketebilir veya ceza getirebilir. Deneme hakkı sınırlı challenge'larda
`--full-scan` seçeneğini otomatik CTFd gönderimiyle (`--ctfd-url` veya
`DAYI_CTFD_URL`) birlikte kullanmayın.

Analiz hattının sonuna ulaşan tam tarama `scan_status: completed` raporlar ve
hiçbir zaman `*_early_stop` nedeni listelemez. `completed`, uygun her eklentinin
mevcut sınırlar içinde değerlendirildiği anlamına gelir; saklı her flag'in
bulunduğunu garanti etmez. Ctrl+C ve ölümcül hatalar yine `cancelled` ve
`failed` olarak raporlanır.

### Tarama durumu

Flag bulunması ile analizin tamamlanması ayrı raporlanır. JSON raporlarında iki
yeni üst seviye alan bulunur; TXT ve Markdown raporları aynı bilgiyi
`Tarama Durumu` satırı ve çalıştırılmayan eklenti listesiyle gösterir.

`scan_status`:

| Değer | Anlamı |
|---|---|
| `completed` | Analiz hattı normal sonuna ulaştı. Her aracın başarılı olduğu anlamına gelmez; flag bulunmuş da olabilir, bulunmamış da. |
| `early_stopped` | Bildirilen bir flag taramayı durdurdu ve aksi halde değerlendirilecek en az bir eklenti çalışmadı ya da sonucu kaydedilmedi. |
| `cancelled` | Tarama görevi iptal edildi; genellikle kullanıcı Ctrl+C'ye basmıştır. Sonuçlar kısmi olabilir; `plugins_not_run` neyin çalışmadığını gösterir. |
| `failed` | Çalıştırıcı ölümcül bir hatayla durdu. Sonuçlar kısmi olabilir. |

Birden fazlası geçerliyse `cancelled`, `failed`'dan; ikisi de `early_stopped`'dan
önceliklidir. `dayi` CLI, çalıştırıcı görev iptali dışında bir hatayı yeniden
yükselttiğinde eskisi gibi rapor dosyası yazmaz; bu yüzden `failed` ve analiz
hattı içindeki `KeyboardInterrupt` kaynaklı `cancelled` şu an yalnız
çalıştırıcıyı programatik olarak kullananlara görünür.

`plugins_not_run`, `tool_results` içinde kaydı olmayan her kayıtlı eklentiyi
registry sırasıyla `{"plugin_id": ..., "reason": ...}` olarak listeler. Atlandı,
timeout veya hata sonucu döndüren eklentiler `tool_results` içinde kalır.
Kayıtlar `dayi plugins list` çıktısındaki registry eklenti kimliklerini
kullanır; bunlar `tool_results` içindeki araç adından farklı olabilir.
Nedenler:

| Neden | Anlamı |
|---|---|
| `wordlist_missing` | Eklenti `--wordlist` ister ve verilmedi. |
| `mini_wordlist_missing` | Metadata'dan türetilen mini-wordlist boş kaldı. |
| `redundant_after_success` | Tanımlı ön koşul faz veya eklenti zaten başarılı oldu. |
| `not_started_early_stop` / `cancelled_early_stop` | Flag bildirildikten sonra başlatılmadı ya da başladı ve iptal edildi. |
| `not_started_user_cancel` / `cancelled_user_cancel` | Kullanıcı taramayı durdurduğu için başlatılmadı ya da başladı ve iptal edildi. |
| `not_started_runner_failure` / `interrupted_runner_failure` | Ölümcül çalıştırıcı hatası yüzünden başlatılmadı ya da başladı ve bitmedi. |
| `result_discarded` | Eklenti bitti, fakat tarama zaten duruyordu ve sonucu kaydedilmedi. |

Hiç ulaşılmayan bir eklenti, yalnızca ilgili atlama kuralı kesin olarak
geçerliyse atlama nedeniyle raporlanır; aksi halde `not_started_*` nedenini
taşır. Tarama tarafından üretilmeyen raporlarda iki alan da `null` olur.

### Maskelenmiş raporlar (`--redact`)

```bash
dayi scan challenge.png --redact --output rapor.txt
dayi scan challenge.png --redact --format json --output - > rapor.json
```

Raporlar varsayılan olarak taranan verinin ve araçların ürettiği parola, token
ve URL'leri içerir. `--redact`, TXT ve JSON raporlarında (stdout'a yazılan JSON
dahil) kimlik bilgisi değerlerini, URL kullanıcı bilgisi, sorgu değerleri ve
parça kısmını ve yapılandırılmış CTFd token'ı ile Discord webhook URL'sini
`[REDACTED]` ile maskeler. Flag alanlarındaki flag'ler maskelenmez ve JSON
şeması sürüm 3'te kalır. `--redact`, `--format html` veya `--writeup` ile
birlikte kullanılamaz. Terminal çıktısı, stderr ve `--log-file` maskelenmez ve
hassas veri içerebilir. Maskeleme desen tabanlıdır; kapsam, fazla maskeleme
örnekleri ve tanınmayan biçimler için
[docs/REPORTING.md](docs/REPORTING.md) belgesine bak.

### Çevrimdışı HTML raporları

```bash
dayi scan challenge.png --format html --output rapor.html
xdg-open rapor.html
```

HTML raporu, JavaScript veya ağ kaynağı gerektirmeden tarayıcıda açılan tek bir
dosyadır. JSON ile aynı rapor verisini kullanır. Doğrudan flag eşleşmelerini,
OCR ile düzeltilmiş adayları, pasif ipuçlarını ve kaydedilmiş çıkarım kökenini
gösterir. Bir flag için farklı güven düzeylerine sahip birden fazla gözlem
gösterilebilir. Rapor, kısmi tarama durumunu korur ve çıkarılan metni, dosya
adlarını ve araç çıktılarını düz metin olarak gösterir. TXT ve JSON raporlarında
olduğu gibi güvenilir bir çıktı yolu kullanın. HTML çıktı yolu tarama girdisini
gösteriyorsa Dayı farklı bir çıktı yolu ister.

### Sürümlü JSON raporları

Tarama sonucu oluşturulan JSON raporları üst seviyede `schema_version: 3` ve `full_scan` alanlarını
içerir. `full_scan`, tarama başındaki modu kaydeder. Tam taramada `true`,
varsayılan erken durdurma modunda `false`, mod kaydedilmemişse `null` olur.
Mevcut alanların anlamı korunur. `schema_version` alanı olmayan eski raporlar
sürümsüzdür. V1 ve v2 sözleşmeleri korunur. Güven gözlemi olmadan elle
oluşturulan raporlar çıkarım kaydının varlığına göre v1 veya v2 olarak yazılır.

Draft 2020-12 [v1](dayi/schemas/report-v1.json), [v2](dayi/schemas/report-v2.json)
ve [v3](dayi/schemas/report-v3.json)
şemaları wheel ve kaynak dağıtımlarına dahildir. Kurulu pakette
`importlib.resources.files("dayi").joinpath("schemas", dosya_adı)`
ile erişilebilir. Şema doğrulaması geliştirme ve raporu okuma aşamalarında
yapılır. JSON serileştirme atomik dosya değişiminden önce tamamlanır.
Serileştirme hatasında varsa önceki rapor yerinde kalır. Sonlu olmayan OCR
güveni `null`, QR geometrisi ise `[]` olarak kaydedilir. Diğer zorunlu sayısal
alanlar sonlu olmalıdır.

#### Kanıtın güven düzeyi

Tarama özeti `confirmed`, `likely` ve `possible` sınıflarını kullanır.
`confirmed`, aracın desen eşleşmesi veya bu düzeyde bir bulgu bildirdiğini
belirtir. Yarışma yanıtının doğrulanması ayrı bir adımdır. Belge, OCR ve QR
bulgularındaki ham `confirmed` değeri aynı kalır, `high` ve `medium`
`likely`, `low` ise `possible` olur. OCR zincirinde `ocr-repair` varsa
eşleşme en fazla `likely` olur. OutGuess çıkarma kanıtındaki `high` ve
`medium` değerleri `likely`, `low` ve `none` değerleri `possible` olur.
Pasif önizlemeler ham puan olmadan `possible` olarak gösterilir.

`flag_confidence` her eşleşme için en güçlü sınıfı, ayrı kanıtların kaynağını,
ham güvenini ve mevcut OCR zincirini saklar. Aynı flag için doğrudan eşleşme
ile OCR düzeltmesi bir arada kalabilir. Bulgu kayıtlarında ham `confidence`
ve `normalized_confidence` birlikte bulunur. OCR kelime güveni ayrı bir
ölçümdür. Birleştirilen OCR bulgularında `variant_flag_decoder_chains`
gösterilen varyantın güven düzeyini açıklar. Bu sınıflar flag listesini,
erken durdurmayı veya bildirim
politikasını değiştirmez. Mevcut politikada düzeltilmiş OCR eşleşmesi de
yapılandırılan CTFd kuyruğuna girebilir. Önizlemeler pasif kalır.

#### Çıkarılan dosyaların kaynak zinciri

V2, `artifact_provenance.artifacts` ile `artifact_provenance.incomplete_plugins`
alanlarını ekler. Her kayıt çalışma alanına göre POSIX `path` değerini, kaydı
üreten eklentinin `plugin_id` değerini, işlemin `method` ve `status` değerlerini,
`size_bytes` ve `sha256` değerlerini içerir. `observed`, dosyanın tamamının
okunduğunu ve kimlik denetimlerinin tutarlı kaldığını belirtir. Dosya
okunamamışsa, güvenli bulunmamışsa, değişmişse, bütçe aşılmışsa veya okuma
iptal edilmişse özet ve boyut `null` olur. Kayıtlar yol, eklenti ve yöntem
önceliğiyle sıralanır. Ayrı çıkarımların baytları aynı olsa bile ayrı kayıt
tutulur. Bir analiz adımı aynı çıktıyı yeniden kullanabilir ve geçici dosya
adları taramalar arasında değişebilir.

Örneğin binwalk, `binwalk/_sample.extracted/carved.zip` dosyasını çıkarabilir.
Özyinelemeli yerel işlemde her dosyanın doğrudan kaynağı bilinmediğinde
`parent: null` olur. Ardından çıkarılan ZIP üyesinin `parent.kind` değeri
`"artifact"` olur ve kayıt ZIP dosyasının göreli yolu ile gözlenen SHA-256
özetini içerir. Doğrudan girdi için `parent.kind: "input"`, ebeveyn yolu
`null` ve tarama öncesi gözlenen girdi özeti kullanılır. Doğrudan kaynak
biliniyor fakat özeti doğrulanamıyorsa `parent.sha256` değeri `null` olur.

Kayıt, bildirilen çıktıları özel çalışma alanına göre açar, sembolik bağları,
çok bağlantılı dosyaları ve özel dosyaları reddeder. Açık dosya tanıtıcısından
okumadan önce ve sonra çalışma alanındaki yeri ve dosya kimliği denetlenir.
Kaynak zinciri gözlemleri 4.096 dosya ve 128 MiB tarama
sınırlarını ayrı bir bütçe olarak kullanır. Her okumada büyümeyi saptamak
için dosya başına bir ek bayt okunabilir. Bu olaylar `analysis_limits` içinde
`source: "artifact_provenance"` değerini taşır. Temizlikten önce ölçülen
dosyaların kayıtları saklanır. ZIP, belge ve QR çıktılarının özetleri analizleri
tamamlandıktan sonra hesaplanır. Belge içi analizde binwalk tarafından üretilen
çıktılar da bu kapsamdadır. Bu gözlemlerden önce iptal gelirse eklentinin
kaynak zinciri eksik kalır. Eşzamanlı eklentiler temizlenirken bir kez daha
kesme gelirse veya dosya sistemi çağrısı engellenirse kaynak zinciri de eksik
kalabilir. Dosya özeti gözlenen baytları, ebeveyn ilişkisi ise gözlenen
çıkarma işlemini gösterir. Bu kayıt değişmez bir delil zinciri kanıtı
oluşturmaz. Metin önizlemeleri, çözülen metin ve bulunan flag'ler mevcut
raporlama anlamlarını korur.

### Büyük çıkarılmış dosyalar

binwalk, zip_cracker, steghide'ın boş parolayla çıkarımı ve stegseek'in
çıkardığı dosyalar eskisi gibi 8 MiB'a kadar bütün olarak okunur. Tarama
**yerleşik flag desenini** kullanıyorsa (`--flag` yoksa), daha büyük bir
çıkarılmış dosya atlanmak yerine parça parça taranır:

- Dosya 1 MiB'lık parçalarla, **dosya başına en fazla 128 MiB** okunur; bellek
  kullanımı dosya boyutuyla artmaz (eskisi gibi okunan ilk 8 MiB ve her seferde
  bir parça). Bir
  çıkarım klasöründe mevcut 128 MiB / 4.096 dosya bütçeleri aynen geçerlidir ve
  her dosyanın tam boyutunu saymaya devam eder; bir dosyanın parça parça
  taranması, açılan dosya üzerinden ölçülen kalan klasör bütçesinde durur.
- Sonuçlar, çözülmüş dosyanın tamamını taramakla aynıdır: parçalara bölünen
  UTF-8 tek bir metin olarak çözülür, parça sınırlarını aşan flag'ler bulunur,
  her farklı flag ilk görüldüğü sırayla bir kez raporlanır (en fazla 1.024).
  Bunun nedeni, yerleşik desenin her eşleşmesinin en fazla 265 karakter
  olması ve önünde yalnız bir karakterlik bağlam gerektirmesidir.
- Tamamen taranamayan bir dosya `analysis_limits` altında raporlanır:
  `stream_file_byte_limit` (ilk 128 MiB'tan sonraki baytlar taranmadı),
  `stream_match_limit` (başka bir farklı flag vardı), `stream_read_error`
  (okuma yarıda başarısız oldu) veya `stream_file_changed` (dosya okunurken
  değişti). Durmadan önce bulunan flag'ler korunur. Tamamen taranan bir dosya
  kayıt eklemez.

Sınırlamalar:

- **Özel `--flag` desenleri parça parça taranmaz.** Rastgele bir düzenli ifade,
  parça parça eşleştirildiğinde dosyanın tamamındakiyle aynı sonucu
  vermeyebilir (sınırsız tekrarlar, çapalar, kelime sınırları, örtüşme
  payından uzun eşleşmeler) ve sınırlı özel desen işçisi eşleşme konumlarını
  bildirmez. Özel bir desenle 8 MiB'tan büyük çıkarılmış dosyalar eskisi gibi
  atlanır ve `extracted_file_size_limit` olarak raporlanır.
- Steghide kaba kuvvet denemeleri 8 MiB sınırını korur; böylece kaba kuvvet
  büyük okumaları çoğaltamaz.
- Parça parça tarama kesilemeyen bir iş parçacığında çalışır: iptal veya
  erken durmadan sonra da o dosyayı sonuna ya da 128 MiB sınırına kadar
  okur.
- 128 MiB taramak CPU süresi harcar; bu dosya başına ve bir klasörde klasör
  bütçesiyle sınırlıdır.

### Analiz sınırları

*Yayımlanmadı: yayımlanan v4.5.2 paketinin parçası değildir.*

Her ayrıştırıcı ve çıkarıcı sabit boyut, sayı ve süre bütçeleriyle çalışır;
böylece kötü niyetli veya çok büyük bir dosya belleği, işlemciyi ya da diski
tüketemez. Aşağıda listelenen kayıtlı bütçelerden biri analiz edilen kapsamı
değiştirdiğinde rapor bunu belirtir; henüz her bütçe kaydedilmiyor.
`completed` olarak biten bir analiz hattının kapsamı yine eksik olabilir:
`scan_status` taramanın nasıl bittiğini, analiz sınırları ise her aracın
neyi tam inceleyemediğini anlatır.

JSON raporlarına üst seviye `analysis_limits` listesi eklenir (kayıtlı bir
sınıra ulaşılmadıysa boştur). TXT raporları, yerleşik Markdown writeup ve
opsiyonel writeup exporter'a verilen notlar aynı kayıtları `KAYNAK SINIRLARI`
başlığı altında gösterir. Her kayıt şöyledir:

```json
{"tool": "binwalk", "source": "scan_file", "reason": "extracted_file_size_limit",
 "action": "skipped", "limit": 8388608, "unit": "bytes", "observed": 20971520, "count": 1}
```

`tool`, sınıra takılan sonucun `tool_results[].tool` adıdır; `source` kararı
veren bileşendir. `action` değeri `skipped` (girdi analiz edilmedi), `partial`
(yalnız baştaki kısım analiz edildi) veya `stopped` (toplam bütçe işlemi
durdurdu) olur. `limit` ve `observed` `unit` birimindedir; kesin miktar ek okuma
yapmadan bilinmiyorsa `observed` `null` olur. Aynı olaylar birleştirilir ve
`count` ile sayılır; her araç sonucu için en fazla 32 farklı kayıt tutulur.
Kayıtlar `tool_results` sırasını izler ve her araç içinde sıralanır.

| Neden | Kaynak | Eylem | Anlamı |
|---|---|---|---|
| `extracted_file_size_limit` | `scan_file` | skipped | Çıkarılan bir dosya (steghide, stegseek, binwalk, zip_cracker) 8 MiB'tan büyük ve flag için taranmadı. Yerleşik desenle bu dosyalar parça parça taranır (bkz. [Büyük çıkarılmış dosyalar](#büyük-çıkarılmış-dosyalar)); bu kayıt o durumda özel bir `--flag` desenini veya bir steghide kaba kuvvet denemesini gösterir. |
| `directory_file_limit` | `scan_directory` | stopped | Çıkarım klasörünün flag taraması 4.096 dosyadan sonra durdu; kalan dosya sayısı sayılmaz. |
| `directory_byte_budget` | `scan_directory` | stopped | Çıkarım klasörünün flag taraması 128 MiB toplam bütçede durdu. |
| `stream_file_byte_limit` | `scan_file` | partial | Parça parça taranan bir çıkarılmış dosya 128 MiB'tan büyük; yalnız ilk 128 MiB tarandı (`observed` dosya boyutudur). Bunu yalnız steghide ve stegseek çıkarımları raporlayabilir: bir çıkarım klasöründe böyle bir dosya önce 128 MiB klasör bütçesinde taramayı durdurur. |
| `stream_match_limit` | `scan_file` | partial | Parça parça taranan bir dosyada 1.024'ten fazla farklı flag vardı; ilk 1.024'ü korunur. |
| `stream_read_error` | `scan_file` | partial | Parça parça taranan bir dosyanın okunması yarıda başarısız oldu; önce bulunan flag'ler korunur (`limit` 0, birim `none`). |
| `stream_file_changed` | `scan_file` | partial | Parça parça taranan bir dosyanın boyutu veya değiştirilme zamanı okunurken değişti ya da okunan bayt sayısı açılıştaki boyutundan farklı; sonuçlar dosyanın tek bir sürümüne karşılık gelmeyebilir (`limit` 0, birim `none`). |
| `artifact_input_limit` | `artifact_scan/stdout`, `artifact_scan/stderr` | partial | Araç çıktısının yalnız ilk 4 Mi karakterinde sonraki aşama artifact'ı arandı. |
| `artifact_finding_limit` | `artifact_scan`, `artifact_scan/<akış>` | stopped | Bir araç sonucunun 512 artifact bütçesi dolduğu için yeni bir artifact bırakıldı; araç çıktısında tekrar eden artifact'lar da bu bütçeden düşer. Akış belirtilmeyen `artifact_scan`, eklentinin kendisinin 512'den fazla artifact döndürdüğü ve fazlasının bırakıldığı anlamına gelir; bırakılanlar tekrar içerebilir. |
| `subprocess_output_limit` | `subprocess_stdout`, `subprocess_stderr` | partial | Araç 10 MiB'tan fazla çıktı verdi. Flag araması akışın tamamında yapılır (akış flag eşleşme sınırları içinde); artifact, mini-wordlist ve rapor saklanan baş kısmı kullanır. |
| `text_source_byte_limit` | `text_stego` | partial | Metin girdisinin yalnız ilk 8 MiB'ı okundu. |
| `text_decoded_char_limit` | `text_stego` | partial | Çözülen metnin yalnız ilk 4.000.000 karakteri tutuldu. |
| `text_analysis_char_limit` | `text_stego` | partial | Metin steganografi yöntemleri ilk 1 Mi karakteri inceledi; doğrudan flag araması çözülen metnin tamamını kapsadı. |
| `flag_regex_timeout` | `flag_regex` | partial | Özel `--flag` eşleştirmesi 5 saniyelik eşleştirme başına sınırda (`limit`, milisaniye) durduruldu; durmadan önce o girdide bulunan flag'ler korunur. |
| `flag_regex_budget_exhausted` | `flag_regex` | skipped, partial | Taramanın özel desen süre bütçesi (`--timeout`, milisaniye olarak gösterilir) bitti: `skipped` girdinin desenle aranmadığı, `partial` bir eşleştirmenin bütçe bittiği için durdurulduğu anlamına gelir (durmadan önce bulunan flag'ler korunur). |
| `flag_regex_input_limit` | `flag_regex` | skipped | 16 Mi karakterden uzun bir girdi özel desenle aranmadı. |
| `flag_match_limit` | `flag_regex` | partial | Özel desen tek bir girdide 1.024'ten fazla farklı eşleşme buldu; yalnız ilk 1.024'ü tutuldu. |
| `flag_regex_worker_failure` | `flag_regex` | skipped, partial | Özel desen işçisi başlatılamadı, beklenmedik şekilde durdu veya yanıt protokolüne uymadı ya da önceki bir taramanın eklenti görünümü kullanıldı; taramanın geri kalanında özel desen eşleştirmesi kapalı kalır (`limit` 0, birim `none`). `partial` işçinin o girdi için bazı eşleşmeleri döndürdükten sonra durduğu (bunlar korunur), `skipped` girdinin aranmadığı anlamına gelir. |

`flag_regex` kayıtları [Özel flag desenleri](#özel-flag-desenleri---flag) bölümünde açıklanır.

Rapor görünümünün kısaltılması ayrıdır ve hiçbir zaman analiz sınırı olarak
listelenmez: JSON ve TXT, saklanan stdout/stderr'i satır içi
`[TRUNCATED — N chars omitted]` işaretiyle kısaltır; yalnız ilk bulguları veya
satırları gösteren TXT/Markdown görünümleri `(+N … yalnızca bu rapor
görünümünde gösterilmedi)` satırı ekler. JSON bulgu listelerinin tamamını
tutar.

`--full-scan` hiçbir sınırı kaldırmaz. Henüz her sınır kaydedilmiyor: zaten
metin olarak görünen sınırlar (örneğin PDF sayfa, PCAP paket, OLE makro ve
belge ayrıştırıcı sınırları ile büyük girdi atlama nedenleri) mevcut
`skip_reason`/stderr/stdout ifadelerini korur; yerleşik flag deseninin 1.024 eşleşmelik sınırı,
akış flag eşleşme sınırları, eklenti içi artifact taramalarının (PDF, OLE,
belge, QR, OCR, text-stego) artifact bütçeleri, text-stego, OCR ve QR
eklentilerinin çalışma alanı keşif sınırları ve outguess'in 1 MiB'lık
çıkarılan veri kontrolü gibi bazı bütçeler raporlanmaz. Metin olmadığı için
atlanan bir girdide text-stego kırpması da raporlanmaz. Bu yüzden boş bir
`analysis_limits` listesi kapsamın tam olduğunu kanıtlamaz.

---

## Sürüm durumu

**Son yayımlanan sürüm: [GitHub Releases](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)**

Kurulu sürümü görmek için `dayi --version` komutunu çalıştırın. Sürüm geçmişi
[CHANGELOG.md](CHANGELOG.md) dosyasında yer alır.

- Python: 3.10–3.13
- CI: desteklenen tüm Python sürümlerinde başarılı
- Dağıtım: doğrulanmış wheel ve source archive
- Lisans: MIT

Release checksum dosyaları GitHub Release asset'leri içinde bulunur.

---

## Yol haritası

- kamuya açık CTF challenge benchmark'ı;
- tekrar üretilebilir demo corpus'u;
- kurulum ve Docker deneyimi;
- daha kısa ve görsel dokümantasyon;
- topluluk geri bildirimi ve dış katkılar.

---

## Katkıda bulunma

Issue ve odaklı pull request'ler kabul edilir. Özellikle tekrar üretilebilir kamuya açık challenge örnekleri, false-positive veya missed-detection raporları, yeni bounded analyzer'lar, portability düzeltmeleri, kurulum dokümanı ve benchmark sonuçları değerlidir.

Dağıtım izni olmayan özel challenge verisi, credential veya copyrighted corpus eklemeyin.

### Yerel özel regresyon

Özel corpus, manifest ve raporlar bu repository'nin dışında kalmalıdır.
Challenge örneklerini veya tam flag değerlerini commit etmeyin; public
raporlarda dosya adı, yol, payload ve flag değerlerini redact edin. Gerçek özel
regresyonlar read-only ve yerel kalır; repository'ye yalnız deterministik
sentetik fixture ve testler eklenir.

Yerel harness ağ erişimini kapatır ve sınırları korur. İngilizce bölümdeki
`DAYI_PRIVATE_CORPUS`, `--timeout 180 --max-files 500`, `--anonymize`,
`--redact-flags` ve yerel kullanım için `--show-flags` seçenekleri geçerlidir.
Harness timeout, parser hatası, unsupported girdi ve eksik araçları ayrı
sınıflandırır. Çıkış durumu çözülen challenge sayısını değil harness veya
yapılandırma hatasını bildirir. Decoded payload çalıştırılmaz. Düzeltmeler
sentetik testlerle doğrulanmalı; özel challenge verisi fixture olmamalıdır.

---

## Lisans

Proje [MIT License](LICENSE) altında yayımlanır.

---

<div align="center">

Developed by [MacallanTheRoot](https://github.com/MacallanTheRoot)

**Dayı finds the evidence. You solve the challenge.**

</div>
