# Contributing to Dayı Stego Solver

## Development setup

Use Python 3.10–3.13 on Linux. From a clean checkout, create a virtual
environment and install the editable package with development dependencies.

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
dayi --version
dayi doctor --json
dayi plugins list --json
```

For work that needs optional capabilities, install the corresponding extra
from `pyproject.toml`. For the full-extras suite, install
`.[dev,ui,integration,ocr,qr,pdf,ole,pcap]` and `qrcode`, plus the system tools
`tesseract-ocr` with English language data, `zbar-tools`, `steghide` and
`outguess`. Availability and package names vary by distribution.

## Tests and checks

```bash
python -m pytest -q
python -m pyflakes dayi tests scripts/validate_distribution.py
python -m compileall -q dayi tests scripts/validate_distribution.py
git diff --check
```

During development, run the tests for the code you changed. Record the Python
version, test command and relevant skips in your pull request. Optional
capability tests may skip in a core environment. Use synthetic fixtures and
local test doubles for files, flags and notification transports.

For packaging changes, build both archives in a fresh output directory and
follow the verification steps in the [release checklist](RELEASE_CHECKLIST.md).

## Tool plugins

Add built-in tool modules under `dayi/tools/`. Discovery reads a non-empty
`PLUGIN_SPECS` tuple of `ToolPlugin` declarations from each public module.
Use a unique stable `plugin_id`, select the appropriate `PluginPhase`, and
set an integer priority. Plugins in a phase are ordered by priority and ID.
Each declaration supplies an async adapter that accepts a `PluginContext`
and returns a `ToolResult`. Declare executable and optional Python-module
requirements in the plugin specification and report missing requirements as
skips. The [ExifTool adapter](dayi/tools/exiftool.py) shows this structure.

Reuse the project's subprocess, cancellation and workspace helpers. Treat
input bytes and tool output as untrusted data. Preserve evidence in the
result model so reports and terminal output can explain what happened.
Add focused tests for behavior changes and check registration with
`dayi plugins list --json`.

## Commits and pull requests

Keep changes focused and use descriptive conventional commit subjects, such
as `fix: preserve plugin skip reasons`. In the pull request, describe the
behavior, the checks you ran and any compatibility or security implications.
Keep private challenge inputs, credentials, local configuration and test
evidence with sensitive content out of tracked files.

Use the instructions in the [security policy](SECURITY.md) to report suspected
vulnerabilities privately.
