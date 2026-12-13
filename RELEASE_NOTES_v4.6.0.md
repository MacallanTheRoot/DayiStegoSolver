# Dayı Stego Solver 4.6.0

Prepared on 2026-12-13.

Dayı Stego Solver 4.6.0 is a feature and hardening release for
https://github.com/MacallanTheRoot/DayiStegoSolver. It contains the changes
merged since 4.5.2 (pull requests #6 to #39). [CHANGELOG.md](CHANGELOG.md)
describes each change in full; this page covers what to check before you
upgrade.

## Before you upgrade: breaking changes

- **CTFd URLs must use HTTPS.** A plain-HTTP CTFd URL for any host other than
  `localhost`, `127.0.0.0/8` or `::1` disables the CTFd channel with a
  warning unless you pass `--ctfd-allow-http`. Loopback requests no longer go
  through an environment proxy.
- **Output paths do not follow symbolic links.** Report (`--output`), writeup
  (`--writeup`) and `--log-file` paths that are, or pass through, a symbolic
  link are refused, as are directories, FIFOs, sockets and devices. Reports
  and writeups are replaced atomically, which needs write permission on the
  directory. A refused output exits 1 instead of printing a traceback.
- **The ctfshit exporter is no longer found next to a checkout.** Load it with
  `--ctfshit-path`, `DAYI_CTFSHIT_PATH` or an installed `csl-ctfshitcli`
  distribution. `dayi doctor` no longer imports it.
- **New scans write JSON schema version 3.** Reports gain `schema_version`,
  `full_scan`, `scan_status`, `plugins_not_run`, `analysis_limits`,
  `artifact_provenance`, `flag_confidence` and `meta.target_integrity`.
  Existing keys keep their meaning, but a consumer that expects the unversioned
  4.5.2 layout should check `schema_version`. The v1, v2 and v3 schemas ship in
  the package under `dayi/schemas/`.

## Added

- `--full-scan`: keep scanning after the first confirmed flag. All limits
  still apply. With CTFd auto-submission, decoy flags can use up attempts.
- Scan reports say how the scan ended (`scan_status`), which plugins did not
  run and why, and where a resource limit reduced coverage.
- Offline HTML reports (`--format html`) and opt-in `--redact` for TXT and
  JSON reports.
- Extracted-artifact provenance, normalized evidence confidence and target
  integrity metadata (SHA-256, size, local tool versions) in reports.
- Neutral English (`--lang en`) and neutral Turkish (`--neutral`) terminal
  output, `--quiet`, JSON on stdout with `--format json --output -`, and
  opt-in `--flag-exit-code` (2 for a successful scan without a flag).
- Extracted files from 8 MiB up to 128 MiB are scanned in bounded chunks with
  the built-in flag pattern instead of being skipped.
- `SECURITY.md`, `CONTRIBUTING.md`, bilingual guides under `docs/`, a local
  `Dockerfile` (no image is published) and `SHA256SUMS` for the wheel and
  source distribution.

## Security

- Custom `--flag` patterns run in a separate worker with a per-match and
  per-scan time limit, so a backtracking pattern no longer hangs a scan.
- External tools start with resource limits (address space, CPU time, size of
  each written file). If the limits cannot be applied, the tool is not
  started.
- External tools and, on POSIX, isolated workers no longer receive
  `DAYI_CTFD_TOKEN` or `DAYI_DISCORD_WEBHOOK_URL`.
- Isolated worker results are rebuilt from an allowlist instead of being
  loaded with unrestricted `pickle.loads`.
- On POSIX, isolated workers stop before reading input when a required
  resource limit cannot be applied.
- CTFd and Discord notifications are capped per scan (5 CTFd submissions and
  10 Discord posts, at most 2 requests in flight per service).
- `python -m dayi` and isolated workers keep the current directory out of the
  import path, with the exceptions listed in the changelog.

## Compatibility

- Python support remains CPython 3.10 through 3.13. Python 3.14 and newer are
  reported as unsupported by `dayi doctor`.
- The core still has no mandatory runtime dependencies.
- The registry remains at 22 plugins, including 12 operations in the
  `CONCURRENT` phase. Doctor and plugin-list JSON keep `schema_version` 1;
  `dayi doctor --json` gains an additive `hint` field.
- Without the new options, scans still stop after the first confirmed flag
  and exit with 0, 1 or 130 as before.
- Third-party plugin specifications work unchanged. `ToolPlugin` gains an
  optional `source_formatter`; `ToolResult` gains keyword-only fields.
  Custom flag patterns from `build_flag_pattern_config` are a
  `BoundedFlagPattern` that provides `finditer` but not `search`, `match`,
  `findall` or `sub`.

## Known limitations

- Worker resource limits and environment scrubbing have been verified on Linux
  only. On Windows, workers run without the resource limits and receive the
  integration credentials before they remove them.
- Resource limits on external tools are not a sandbox: they do not bound the
  total size of a binwalk extraction while it runs, the number of processes,
  or what a tool can read.
- Not every resource limit is reported in `analysis_limits` yet.
- Custom-pattern matching inside the text-stego, document and OCR workers is
  bounded only by those plugins' timeouts.
- `--redact` cannot be combined with `--format html` or `--writeup`, and it
  does not mask terminal output, stderr or log files.

Detection remains bounded and heuristic. This release does not claim perfect
detection, complete sandboxing, or universal CTF challenge coverage.
