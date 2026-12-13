# Changelog

All notable changes to Dayı Stego Solver are documented here.

## [Unreleased]

## [4.6.0] - 2026-12-13

### Added

- `--redact` masks secrets in TXT and JSON reports, including JSON written to
  stdout: credential values (the key name stays), URL user info, query values
  and fragments in tool output and finding text, and the configured CTFd
  token and Discord webhook URL (any nonempty length) in report data. Flags
  are never masked in flag fields. Schema version 3, its keys and structural
  values, confidence and provenance are unchanged, and reports without
  `--redact` are unchanged. `--redact` cannot be combined with `--format html`
  or `--writeup`; terminal output, stderr and log files are not redacted and
  can contain sensitive data. See `docs/REPORTING.md`.

- `SECURITY.md`: supported versions, private vulnerability reporting through
  GitHub, scope and trust assumptions. Included in the source distribution.
- Extracted files larger than 8 MiB (binwalk, zip_cracker, the steghide
  empty-passphrase extraction and stegseek) are now streamed in 1 MiB chunks,
  up to 128 MiB per file, when the scan uses the built-in flag pattern,
  instead of being skipped. Results equal a whole-file scan (flags across
  chunk boundaries and UTF-8 split across chunks included); memory stays
  bounded independently of the file size; the existing directory budgets are
  unchanged and streaming stops at the remaining directory budget. Incomplete
  streaming is reported in `analysis_limits` as `stream_file_byte_limit`,
  `stream_match_limit`, `stream_read_error` or `stream_file_changed`. Custom
  `--flag` patterns are not streamed (their matches cannot be reproduced chunk
  by chunk in general) and keep the 8 MiB skip with
  `extracted_file_size_limit`; steghide brute-force attempts keep the 8 MiB
  limit. A streamed file is read to its end or cap even after cancellation.

- Scan reports state how the scan ended. JSON reports gain `scan_status`
  (`completed`, `early_stopped`, `cancelled` or `failed`) and
  `plugins_not_run` (registered plugins without a tool result, in registry
  order, each with a machine-readable reason such as `wordlist_missing` or
  `not_started_early_stop`). TXT reports, the built-in Markdown writeup and the
  notes passed to the optional writeup exporter show the same information.
  Existing report keys, scan behaviour and exit codes are unchanged; as
  before, the CLI writes no report file when the runner fails or is
  interrupted by a `KeyboardInterrupt` inside the pipeline. Reports
  constructed without a scan carry `null` for both fields.
- Opt-in `--full-scan` scan option. A confirmed flag no longer cancels running
  concurrent plugins or prevents later archive, mini-wordlist and
  main-wordlist phases; every eligible plugin runs and additional flags and
  artifacts are collected. Wordlist and mini-wordlist requirements,
  skip-after-success rules, format checks, optional-dependency degradation,
  per-plugin timeouts and extraction limits still apply, so scans can take
  longer but are not unbounded. A full scan that reaches the end reports
  `scan_status: completed`; user cancellation and fatal errors are still
  reported as `cancelled` and `failed`. Configured CTFd/Discord integrations
  dispatch each distinct flag at most once, so a full scan may submit more
  than one flag, including after a correct one; rejected decoys can use up
  limited CTFd attempts, so avoid combining the option with automatic CTFd
  submission on such challenges. Without the option the scan still stops
  after the first confirmed flag; CLI exit codes and existing report keys are
  unchanged. `DayiRunner` gains a `full_scan=False` keyword argument; the
  value is read once at the start of each `run_all()` call.
- Reports show when a resource limit reduced analysis coverage. JSON reports
  gain a top-level `analysis_limits` list of
  `{tool, source, reason, action, limit, unit, observed, count}` entries;
  TXT reports, the built-in Markdown writeup and the writeup-exporter notes
  show them under `KAYNAK SINIRLARI`. Recorded limits: extracted files over
  the 8 MiB flag-scan cap, extraction-directory file-count and byte budgets,
  the input and finding budgets of the runner's artifact scan of tool
  stdout/stderr, subprocess output above the
  10 MiB retained-output limit, and text-stego source, decoded-text and
  analysis-window truncation. Previously most of these were logged only, or
  not at all. No limit value changed and the retained flags and artifacts
  are the same as before; to report an artifact budget exactly, the artifact
  scan of tool output may continue past the budget (still within the 4 Mi
  character input cap) without keeping more findings, including when plugin
  artifacts already filled the budget. Other artifact scans stop at the
  budget as before. `--full-scan` still
  applies every limit, and a limit does not change `scan_status`.
  Report-only shortening is labelled separately in TXT and Markdown. Limits
  that were already reported as text keep their wording, and not every limit
  is recorded yet (see README, "Analysis limits"). `ToolResult` gains an
  `analysis_limits` field; `scan_file`, `scan_directory`, `scan_artifacts`
  and `async_run_command` accept an optional keyword-only `limits` list.
- Optional offline HTML reports with `dayi scan --format html`. The
  self-contained report uses the JSON report model to show flag confidence,
  individual evidence sources, passive hints, and extracted-artifact
  provenance. Filenames, extracted text, and tool output appear as escaped
  text. The report uses the same safe output path handling as TXT and JSON.
  An HTML output path that points to the scan input is refused.

- CLI presentation options. `--lang en` selects neutral English terminal
  output and `--neutral` neutral Turkish; an explicit option takes precedence
  over `DAYI_LANG=en`. The default stays Turkish with the Dayı persona.
  `--quiet` prints only flags on stdout during a scan that writes a report
  file, and `--format json --output -` writes one JSON report to stdout with
  diagnostics on stderr. Opt-in `--flag-exit-code` makes a successful scan
  exit 2 when it reported no flag (0 when it did); errors and cancellation
  keep their codes. `dayi doctor` gives a hint for each missing external
  executable, in the chosen language, and adds a stable JSON `hint` field.
- Versioned JSON scan reports. Reports carry an integer `schema_version` and
  `full_scan` (the mode recorded at scan start, `null` if unrecorded). New
  scans emit schema version 3; the v1, v2 and v3 Draft 2020-12 schemas ship
  unchanged in the wheel and source distribution under `dayi/schemas/`.
  Consumers that read only unversioned or v1 reports need v3 support for new
  scans. JSON is encoded strictly before it is written: non-finite OCR
  confidence becomes `null`, unavailable QR geometry `[]`, and a completed
  scan whose report cannot be serialized exits 1.
- Extracted-artifact provenance in JSON reports (`artifact_provenance`):
  SHA-256, byte size, workspace-relative path, producing plugin, derivation
  method and immediate parent of each extracted file, with unknown parents and
  incomplete observations stated explicitly. Observation is bounded to 4,096
  files and 128 MiB per scan, 128 MiB per file, and uses no-follow,
  workspace-relative reads; reaching a limit records incomplete provenance.
- Reporting-only evidence confidence (`flag_confidence`): each flag's evidence
  is classed `confirmed`, `likely` or `possible`, with its source and, for
  OCR, the decoder chain. The terminal shows the strongest class. The flag
  list, early-stop policy and CTFd/Discord submission behaviour are unchanged.
- Target integrity metadata in JSON and TXT reports: a streamed SHA-256 and
  byte size of the scanned file (`meta.target_integrity`), withheld when the
  file changed between observation checkpoints, and optional versions of
  recognised local tools (`meta.tool_versions`), probed with fixed arguments
  in a clean, bounded environment. The digest describes the pre-scan
  observation, not necessarily the bytes every analyzer read.
- `ToolPlugin` gains an optional last field, `source_formatter`, so a plugin
  describes the sources of the flags it found; the runner no longer
  special-cases plugin names. Built-in attribution output is unchanged. A
  third-party plugin that reports a built-in tool name no longer receives that
  plugin's labels.
- A `Dockerfile` for a digest-pinned Python 3.13 slim image with Debian
  analysis tools and a non-root `dayi` entry point. No image is published.
- `SHA256SUMS` for the wheel and source distribution:
  `scripts/validate_distribution.py --write-checksums` and
  `--verify-checksums`, used by the CI build job and the release checklist.
- Bilingual guides under `docs/` (installation, usage, reporting, analysis,
  security model, integrations and benchmarks), shipped in the source
  distribution, and `CONTRIBUTING.md`.

### Security

- Python parser and flag-regex workers now stop before reading their input
  when a required resource limit (address space, CPU time, per-file writes,
  open descriptors) cannot be applied on POSIX, instead of continuing without
  it. Lower limits that already apply are kept. The failure reaches Dayı in
  place of a result; the regex worker records a `flag_regex_worker_failure`
  analysis limit. Windows workers still run without these limits. See
  `docs/SECURITY_MODEL.md`.

- External tools (steghide, stegseek, outguess, binwalk and the extractors
  it starts, zsteg, exiftool, exiv2, strings and zbarimg) now start with
  resource limits that the programs they start inherit: 4 GiB of address
  space per process, 3,600 seconds of CPU time per process and 512 MiB per
  written file. OCR keeps running in its isolated worker under that worker's
  limits. A tool that exceeds a limit fails like on any other error, with a
  non-zero or signal return code in its result. If the limits cannot be
  applied, the tool is not started and its result reports the failure. Lower limits already set for Dayı, for example
  with `ulimit`, are kept. The limits are applied with util-linux `prlimit`
  from `/usr/bin/prlimit` or `/bin/prlimit`; without it, a short-lived Python
  process sets them and then starts the tool, which adds about 10 ms to each
  tool start. The program is now located on `PATH` before it starts, so a
  relative `PATH` entry such as `.` is resolved against Dayı's working
  directory instead of the tool's. The limits bound memory, CPU time and the
  size of each file a misbehaving tool writes. They do not limit the total
  size of a binwalk extraction while it runs, the number of processes, or what
  a tool can read, and they are not a sandbox. `dayi doctor` version checks
  run without them.
- External tools no longer receive the integration credentials
  `DAYI_CTFD_TOKEN` and `DAYI_DISCORD_WEBHOOK_URL`. Both are removed from the
  environment of every tool Dayı starts (with either limit mechanism, and
  also with the limits disabled), of the programs those tools start, and of
  the `dayi doctor` version and Tesseract language checks. On POSIX systems,
  isolated workers (the parser workers and the `--flag` pattern worker) also
  start without them, so neither a worker nor a program it starts, such as
  Tesseract for OCR, receives them; this was verified on Linux. Each worker
  start goes through a short isolated Python step (`-I -S`) that itself
  starts with both variables, removes them and replaces itself with the
  worker before any worker code runs; this adds about 10 ms per worker start.
  On Windows, workers still start with both variables and only remove them
  before parsing. All other variables,
  including `PATH`, `HOME`, locale, proxy settings and the other `DAYI_*`
  settings, are passed on unchanged. Dayı's own environment is not modified,
  and its CTFd and Discord clients still read both variables.
- Results from isolated parser workers are no longer loaded with an
  unrestricted `pickle.loads`. Dayı rebuilds only its own result types,
  paths and plain values; a response containing any other object is rejected
  with an error before anything in it is constructed or called, and a
  response cannot change one of the allowed classes. Exceptions are
  sent as data (class names, plain arguments and message) instead of pickled
  objects, and Dayı raises only an explicit list of built-in, Dayı and
  `urllib` exception classes. Any other exception, for example from a
  third-party parser, is raised as the nearest listed base class with the
  original class name before its message, so a pypdf skip reason reads
  `Exception: PdfReadError: ...` instead of `PdfReadError: ...`. CTFd and
  Discord delivery errors keep their timeout and network categories. Only
  `KeyboardInterrupt` and `SystemExit` from a worker still end a scan; other
  errors outside `Exception` become worker errors. Malformed, truncated or
  missing responses are reported as worker errors. A compromised worker can
  still return Dayı result types with unexpected field values or end a scan
  with one of those two interrupts; neither runs code in Dayı.
- **Breaking:** the optional ctfshit writeup exporter is no longer found
  automatically next to a Dayı source checkout. Previously a `ctfshitcli` or
  `ctfshit` directory beside or inside the checkout, for example one extracted
  from an archive, was imported, and `dayi doctor` ran its top-level code while
  checking availability. The exporter is now loaded only from
  `--ctfshit-path`, `DAYI_CTFSHIT_PATH` or an installed `csl-ctfshitcli`
  distribution, and the installed package and module files must be located
  inside that distribution before any of its code runs. `dayi doctor` checks
  files and metadata only and never imports the exporter, so an exporter that
  fails while importing is reported only when a writeup is generated (which
  then uses the built-in Markdown); doctor no longer reports `sibling` or
  `child` sources. `python -m dayi` removes the current directory from the
  import path before optional modules such as Pillow or OpenCV are imported,
  unless Dayı itself was loaded from that directory. On Python 3.11 and newer,
  isolated worker processes start with `PYTHONSAFEPATH=1`; on Python 3.10, and
  under `python -E`, which ignores that setting, the worker's start-up program
  removes the current-directory entry before it imports `multiprocessing`.
  Modules that Python imports before Dayı code runs under `python -m dayi`,
  including the `dayi` package itself, are not covered; use the installed
  `dayi` command or, on Python 3.11 and newer, `python -P -m dayi`. Installed
  packages and the exporter run as trusted code and are not sandboxed.
- **Breaking:** report (`--output`, default `dayi_rapor`), writeup
  (`--writeup`) and `--log-file` outputs no longer follow symbolic links.
  Previously a link planted in the working directory, for example by an
  extracted challenge archive, made Dayı overwrite or create the file it
  pointed to, and a FIFO at the report path blocked the CLI. Dayı now refuses
  an output path whose file or any directory written in it is a symbolic link
  (dangling links included), and refuses directories, FIFOs, sockets and
  devices; relative paths are checked from the current directory, absolute
  paths from `/`. Reports and writeups are written to a new temporary file in
  the same directory and renamed into place, so an existing file is replaced
  atomically (its permission bits are kept; other hard links keep the old
  content). Because the file is replaced rather than rewritten, writing now
  needs write permission on the directory, a read-only existing report is
  still refused, and the new file is owned by the current user (its group
  follows the usual rules for new files); the old file's owner, group,
  extended attributes and ACLs are not copied. Log files are appended to only
  when they are regular files without other hard links. The optional ctfshit
  exporter now writes into a private temporary directory and its result is
  published with the same rules. A refused or failed report or writeup is
  logged as an error and the CLI exits with code 1 (an interrupted scan keeps
  130) instead of a traceback; a refused log file stops the CLI before the
  scan. Platforms without no-follow, descriptor-relative file operations
  refuse to write these outputs. This behaviour has been tested on Linux only.
  Files extracted into the scan workspace and the `--workspace-dir` location
  are not affected by these rules. This is not a sandbox against a concurrent
  process of the same user.
- **Breaking:** CTFd URLs must use HTTPS. Plain HTTP is still accepted for a
  CTFd on the same machine (`localhost`, `127.0.0.0/8` or `::1`, written
  literally); such requests now always go directly to the local server and
  never through a proxy from the environment (previously, with the urllib
  transport, `HTTP_PROXY` could route a loopback request, token included, to
  the proxy). A plain-HTTP URL
  for any other host disables the CTFd channel with a warning (the scan still
  runs and reports flags locally) unless the new `--ctfd-allow-http` option is
  given; with it, every scan warns that the token and flags travel
  unencrypted, and an environment `HTTP_PROXY` used by the urllib transport
  also receives them. The option has no environment-variable form. The option does not affect certificate
  verification of HTTPS URLs. CTFd host names must be ASCII (punycode).
  `IntegrationManager` and `build_integration` gain a `ctfd_allow_http`
  argument (default `False`), the validated `ctfd_url` is read-only, and
  `dayi doctor` reports a remote plain-HTTP CTFd URL as invalid. `localhost`
  is trusted as resolved by the system. Discord URL rules are unchanged; like
  CTFd, a Discord webhook on a loopback address is now contacted directly by
  the urllib transport instead of through an environment proxy.
- CTFd and Discord notifications are bounded per scan: at most 5 CTFd
  submission attempts and 10 Discord delivery attempts, with at most 2
  requests in flight per service. Previously a file with many distinct
  flag-like strings caused one submission and one post per string, all at
  once, in default and `--full-scan` mode alike. Failed deliveries are not
  retried; every attempt counts against the limit. Flags beyond the limits
  are not sent but are still reported locally, and the log states how many
  were held back per service. A cancelled scan sends no queued notification;
  requests already in flight may finish. Because at most 2 requests per
  service run at once, the existing 15-second wait for notifications at the
  end of a scan can now drop queued deliveries to a slow service; the log
  states how many. Report formats and CLI options are unchanged.

- Custom `--flag` patterns are now matched in a separate worker process with a
  time limit, so a pattern with catastrophic backtracking (for example
  `\d+\d+\d+\d+x` or `F.*L.*A.*G.*\}`, both accepted by the existing
  validation) can no longer hang a scan on hostile input. A match is stopped
  by killing the worker after at most 5 seconds (less when the scan budget is
  almost used up), and all custom-pattern work in one scan (worker start-up,
  matching, communication, stopping the worker) shares a budget of `--timeout`
  seconds, which can be exceeded once by at most one worker start-up (up to 30
  seconds) plus one worker stop. The budget is capped at one hour, so a larger
  or non-finite `--timeout` (`inf`, `nan`) does not remove it; the tools keep
  their usual `--timeout`. Sending an input to the worker and reading its
  results end at the same per-match deadline, so a worker that stops
  responding is killed instead of blocking the scan. Without POSIX `poll()`
  (Linux is the supported platform) custom-pattern matching in the main
  process is turned off and reported. Stopped, budget-limited, oversized (over
  16 Mi characters) or worker-failed matches and more than 1,024 distinct
  matches in one input are reported in `analysis_limits` with source
  `flag_regex`; flags found before a stop are kept. While the budget is not
  used up, matching results are unchanged; validation, early stop,
  `--full-scan`, exit codes and report keys are unchanged, and the built-in
  pattern still runs in process. Custom patterns pay a worker start-up per
  scan and inter-process overhead per match; because the start-up is charged
  to the budget, a `--timeout` shorter than the worker start-up leaves no time
  for custom-pattern matching in the main process (reported, not silent).
  Matching inside the existing isolated text-stego, document and pytesseract
  OCR workers is still bounded only by those plugins' timeouts. A match made
  from the event loop blocks it, and can delay cancellation, for up to the
  time left in the budget. When no OutGuess brute-force candidate was
  accepted, an output was rejected and custom-pattern matching in that plugin
  was reduced, the result reports the password as `Belirsiz` (inconclusive)
  instead of `Yok`; candidates are still accepted only with strong evidence.
  If Dayı itself is killed during a match, the worker is ended by its CPU-time
  limit (the budget plus 7 seconds). This is not a deadline for the whole scan
  and not a complete denial-of-service guarantee. `build_flag_pattern_config`
  returns a `BoundedFlagPattern` for custom patterns: it provides `pattern`,
  `flags` and `finditer` (full match only) but not `search`, `match`,
  `findall` or `sub`, and outside `DayiRunner` it has a 60-second budget until
  `start_scan()` is called. `DayiRunner` accepts it as `pattern`.
  `compile_pattern` and `compile_user_pattern` still return a plain
  `re.Pattern`.

### Changed

- File-type detection uses one bounded signature table (`dayi/filetype.py`)
  instead of eight private tables. Each caller keeps its accepted formats,
  labels and precedence; the OLE, PDF and PCAP input checks now read 16 bytes
  instead of 8, 5 and 4.
- Cancelling a scan (early stop, timeout or Ctrl+C) now stops binwalk
  discovery, directory flag scans, image discovery, QR dimension checks and
  in-thread OCR at checkpoints, and the workspace is removed only after those
  threads have returned. Previously the threads kept running after the plugin
  was cancelled.
- Default Turkish terminal text comes from one message catalog. Wording, ANSI
  and Rich output are unchanged.

### Development

- CI runs a full-extras job on Python 3.13 with the native tools installed
  and fails on any unexpected skip, measures statement and branch coverage in
  every job (no threshold), and runs bounded Hypothesis properties and a
  bounded parser fuzz smoke test. The fuzz harness is not packaged.
- A reproducible synthetic benchmark corpus (`benchmarks/`) of eleven
  techniques, each with a positive fixture and a clean control, and a runner
  that scans it with the CLI and validates every report against its archived
  schema. See `docs/BENCHMARKS.md`; no detection-rate claim is made from it.
- The bilingual project site under `site/` and a manually triggered GitHub
  Pages workflow. The site is not part of the Python distributions.

## [4.5.2] - 2026-11-26

Stability patch release prepared on 2026-11-26.

### Changed

- The scan now stops after the first confirmed flag. Once any plugin reports a
  flag (directly or in extracted files), still-running `CONCURRENT` plugins are
  cancelled and cleaned up, and later archive, mini-wordlist and main-wordlist
  phases are not started. Reports, integrations and retained workspace
  artifacts are still produced. There is no option to disable this in 4.5.2.

### Fixed

- External-tool output (strings, exiftool, exiv2, binwalk, steghide, stegseek,
  zsteg, OutGuess) is now scanned for flags incrementally while it is drained,
  so flags beyond the retained 10 MiB output prefix are found, and flags
  printed before a tool timeout are no longer discarded. Per-stream sources
  are recorded in a new `stream_flags` field (TXT and JSON reports).
- A plugin that raises a timeout error is reported as timed out instead of as
  an unexpected plugin error.
- QR scanning checks for supported images before selecting a backend, and
  OpenCV thread and OpenCL settings are applied in one place for QR and OCR
  workers.
- OCR adds a bounded, budget-reserved 10x lower-centre band variant for large
  images, word ordering by position for that variant, whitespace-compact
  candidates, a small `!`→`i` and punctuation→`_` repair set, and flag prefix
  repair derived from the parsed `--flag` regex. Overlong candidate text is
  skipped.
- Text steganography adds case-as-bit binary ASCII, SNOW-style trailing
  whitespace (uncompressed and a printable subset of the fixed Huffman table),
  and 7/8-bit, bit-order, inverted-mapping and offset variants of whitespace
  binary, with a strict printable filter and at most 32 candidates per stream.
- File-type detection reads a 4 KiB prefix (was 16 bytes) and classifies
  strongly printable UTF-8 as text; exiv2 skips text files. Image-only tools
  check the file format before checking whether their binary is installed.
- `dayi doctor` now reports Python 3.14 and newer as unsupported, matching the
  declared `>=3.10,<3.14` range, and the text output adds a
  `Maximum Python: 3.13` line. Previously only the lower bound was checked.

### Security

- User `--flag` patterns are additionally checked on the parsed regex tree.
  A variable-count repeat (`+`, `*`, `?`, `{m,}`, `{m,n}`) or an alternation
  nested inside a variable-count repeat is rejected, and so is a fixed-count
  repeat whose nested bounded choices multiply past 256. This closes bypasses
  of the earlier text-based check such as `(a{1,})+b`,
  `(?:a{1,40}){1,40}b`, `((a+))+b` and `(?:a?){30}b`, which showed
  exponential matching time. Patterns such as `(?:\d{1,3}\.){3}\d{1,3}` and
  `(?:[0-9a-f]{2}){16}` are still accepted.
- A `--flag` pattern with an oversized repeat count (for example
  `a{99999999999}`) is now reported with the invalid-pattern error instead of
  an unhandled `OverflowError` traceback.

### Compatibility

- Fewer plugin results can appear in a report once a flag is found; plugins
  cancelled or never started by the early stop are absent from the report.
  Multi-flag or multi-stage challenges may need a re-run with a narrower
  target or a different `--flag`.
- Some previously accepted `--flag` patterns are now rejected with the
  existing invalid-pattern error (exit code 1).
- On Python 3.14+ (only reachable from a source checkout, since installation
  is blocked by `requires-python`), `dayi doctor` now exits 1 instead of 0.
  The doctor JSON schema (`schema_version` 1) is unchanged.
- The JSON report gains an additive per-tool `stream_flags` object.
- Python support remains CPython 3.10 through 3.13. The core still has no
  mandatory runtime dependencies. The registry remains at 22 plugins, including
  12 operations in the `CONCURRENT` phase.

### Known limitations

- The regex check is syntactic. It rejects the common exponential shapes but
  cannot rule out every super-linear pattern (for example several adjacent
  unbounded repeats). Matching still runs in-process and cannot be interrupted
  by `--timeout`.
- Background thread work (binwalk post-processing, QR and OCR decoding) is not
  interruptible, so early stop and Ctrl+C may wait for it to finish.

## [4.5.1] - 2026-07-20

Patch release candidate prepared on 2026-07-20. Tagging and publication remain
separate release steps.

### Fixed

- Fixed Python 3.10 and 3.11 test-suite parsing compatibility by moving an
  escaped XML literal out of an f-string expression. This changes no
  steganography detection or runtime scanning behavior.

### Compatibility

- Preserved the deterministic registry of 22 plugins, including 12 operations
  in the `CONCURRENT` phase.
- Supersedes 4.5.0 for source and CI validation while retaining the complete
  4.5.0 release history.

## [4.5.0] - 2026-07-20

Release candidate prepared on 2026-07-20. Tagging and publication remain
separate release steps.

### Added

- Added bounded extraction-evidence validation for OutGuess output, including a
  single known-invalid baseline per target.
- Added controlled `rockyou.txt` resolution, streamed `.gz` wordlists, and the
  optional `--require-wordlist` strict mode.
- Added confidence-aware domain classification with verbose-only possible
  findings and deterministic synthetic regressions.
- Added the core-only `text_stego_scanner` plugin with byte-based UTF/ASCII
  detection, immutable confidence-scored candidates, and decoder-chain flag
  attribution.
- Added bounded Bacon, whitespace, zero-width/invisible Unicode, homoglyph,
  acrostic/structural, ghost-text, and common nested text decoders.
- Added the core-only `document_stego_scanner` for content-detected DOCX and
  DOCM packages, with bounded OpenXML text, hidden-style, revision, comment,
  note, header/footer, metadata, alt-text, field, and relationship analysis.
- Added bounded local extraction and recursive inspection for Word media and
  embedded objects, including handoff to compatible metadata, strings, image,
  OCR, artifact, and text-steganography scanners.
- Extended the same core document plugin to content-detected XLSX/XLSM,
  PPTX/PPTM, ODT/ODS/ODP, and bounded RTF, including hidden sheets/slides,
  comments, notes, annotations, metadata, style channels, media, and objects.
- Added passive spreadsheet formula/name, presentation drawing/alt-text,
  OpenDocument concealment, and RTF group/control-word analysis.
- Added bounded multi-pass OCR with deterministic preprocessing, structured
  confidence data, variant consensus, nested text decoding, `--ocr-lang`, and
  the optional bounded `--ocr-exhaustive` mode.
- Added the passive `qr_scanner` with OpenCV, pyzbar, and zbarimg backend
  priority, payload classification, nested decoding, and bounded image
  recursion for target, carved, and document-extracted media.
- Added a local-only private regression harness with external-path validation,
  optional manifests, deterministic anonymization, default flag redaction,
  bounded child-process scans, and JSON/Markdown aggregate summaries.

### Changed

- Mini brute-force success now requires verified extracted content instead of a
  tool return code or output-file existence alone.
- Wordlist lookup is limited to the requested path, the current directory, and
  the standard Kali `rockyou.txt`/`rockyou.txt.gz` locations.
- Default artifact output now includes confirmed and probable domain findings;
  possible findings require verbose mode and noise remains suppressed.
- Registered text steganography as the twentieth deterministic plugin and as a
  network-free core capability in `dayi doctor`.
- Registered Word/OpenXML document steganography as the twenty-first
  deterministic plugin and a separate network-free core doctor capability.
- Kept the plugin count at 21 by extending `document_stego_scanner` through the
  shared bounded package and recursive-artifact pipeline.
- Expanded content-based image discovery to PNG, JPEG, BMP, GIF, TIFF, WebP,
  and PNM and registered passive QR analysis as the twenty-second plugin.
- Moved the existing text-stego adapter to archive priority 12 so target text
  and bounded text artifacts extracted by document, binwalk, and ZIP stages are
  analyzed through the same decoder without adding another plugin.

### Fixed

- Prevented OutGuess false-positive output from reporting a recovered password
  or suppressing later StegSeek, Steghide, and OutGuess fallback attempts.
- Suppressed random short JPEG/compressed-data tokens that resembled domains
  while preserving contextual domains and full HTTP/HTTPS URLs.
- Fixed carved text payloads being created after the text-stego plugin had
  already finished, and preserved plugin error/extraction state in JSON for
  deterministic regression classification.
- Rejected unsafe image dimensions before OpenCV QR decoding, enforced the
  absolute OCR deadline before every pass, and preserved raw binary zbarimg
  payload bytes without UTF-8 replacement.
- Moved document and text parsers to killable spawned workers, isolated nested
  document extraction namespaces, and resolved ODF media references before
  orphan classification.
- Accepted both headless and desktop OpenCV distribution metadata in doctor
  while still validating the `QRCodeDetector` API.
- Made QR preprocessing lazy under aggregate pixel/byte budgets and moved
  urllib notifications behind a killable total-deadline worker.
- Preserved bounded direct flags beyond text candidate previews, corrected
  Word paragraph/run style precedence, normalized root-relative spreadsheet
  and presentation relationships, and consumed complete RTF Unicode fallback
  tokens.
- Normalized RTF surrogate pairs, read hidden PowerPoint state from slide XML,
  and propagated nested RTF/document artifacts into downstream image analysis.
- Moved native OpenCV and pyzbar decoding into killable workers, made OCR
  preprocessing lazy under aggregate budgets, and bounded zbarimg by the
  remaining QR deadline.
- Required a usable known-invalid OutGuess baseline, scanned direct flags across
  the complete retained text window, and preserved per-flag OCR decoder chains.
- Excluded private expectation manifests from corpus discovery, preserved
  confirmed document flags at the finding limit, and retained exact OCR
  attribution beyond the displayed-finding cap.

### Security

- Bounded text inspection to 8 MiB, analysis to 4 million decoded characters,
  candidate outputs to 64 KiB, recursion to depth 3, and aggregate decoded data
  to 16 MiB.
- Escaped ANSI, bidi, format, carriage-return, and control characters before
  terminal or report output; text decoding remains local and network-free.
- Added traversal, symlink, collision, compression-ratio, member-count,
  expanded-size, XML node/text, media/object, recursive-byte, and recursion-depth
  limits for OpenXML analysis. External relationships and macros are inspected
  only as passive data and are never fetched or executed.
- Added bounded RTF group, control-word, decoded-text, picture, and object
  parsing. Spreadsheet formulas and Office/ODF active content remain passive;
  no relationship is resolved or fetched.
- Bounded image files, pixels, dimensions, frames, discovered images, OCR/QR
  variants, OCR invocations and timeouts, payload bytes, and recursive decoded
  images. QR URLs and command-like payloads are classified only and are never
  opened or executed; ANSI/bidi/control data is escaped before reporting.
- Parser timeouts terminate and reap their isolated child process; OpenCV image
  decode begins only after bounded metadata validation. The zbarimg fallback
  uses a one-symbol raw-byte mode because newline framing is ambiguous for
  multiple binary symbols.
- QR transformations are decoded and released one at a time under a 150-million
  generated-pixel and 256 MiB estimated-work budget. Urllib notification
  connection and response work is terminated at the total notification
  deadline rather than relying only on per-socket timeouts.
- Private regression runs reject repository-local corpora and outputs, symlinked
  roots, manifest traversal, malformed expectations, oversized reports, and
  existing summary destinations. Full flags are redacted unless explicitly
  requested and transient full reports are deleted after each local scan.

## [4.1.0] - 2026-07-19

### Added

- Added a safe optional resolver for the `csl-ctfshitcli` rich Markdown
  exporter, including `--ctfshit-path` and `DAYI_CTFSHIT_PATH` selection.
- Added native CTFd and Discord delivery with field-specific notification
  environment variables.
- Added network-free doctor diagnostics for native notification transport and
  local channel configuration.
- Added `python -m dayi` as a package entry point.
- Added deterministic resolver, notification, doctor, security,
  documentation, and distribution tests.

### Changed

- Changed StegSeek eligibility to use detected JPEG/BMP/WAV carrier content
  instead of filename extensions.
- Limited ctfshit integration to rich writeup export; notification delivery is
  now entirely native.
- Made CTFd and Discord delivery independent so one channel cannot retry or
  suppress the other.
- Applied CLI-over-environment precedence independently to each notification
  setting.
- Corrected the English and Turkish README integration documentation.
- Separated ctfshit writeup and native notification capabilities in doctor
  output.

### Security

- Blocked redirects and added bounded total, connection, and read timeouts for
  notification requests.
- Bounded CTFd response reads and rejected malformed, oversized, or structurally
  invalid responses.
- Added strict network-free URL validation for schemes, hostnames, userinfo,
  query strings, fragments, and duplicated CTFd submission paths.
- Kept credentials, endpoint details, response bodies, and delivery exceptions
  out of logs, reports, doctor output, and `DeliveryResult` values.
- Added resolver checks for checkout boundaries, distribution ownership,
  symlinks, and isolated module loading.
- Limited StegSeek's project-URL suppression to artifact-scanning copies of its
  stdout and stderr.

### Fixed

- Removed invalid legacy ctfshit notification imports.
- Prevented an HTTP 200 CTFd response with an incorrect submission status from
  being treated as success.
- Fixed the missing module entry point for `python -m dayi`.
- Prevented renamed unsupported files from invoking StegSeek.
- Contained ordinary notification failures so completed scans and their exit
  codes remain valid.

## [4.0.0] - 2026-07-18

Version 4.0.0 was released on 2026-07-18. This release follows the earlier
v3-era production history and brings the fully audited maintenance line into
the production repository.

### Added

- Added the explicit `dayi scan` command while preserving legacy flat scan
  invocation.
- Added a conservative built-in matcher for common CTF flag prefixes, with an
  optional custom `--flag` override.
- Added `dayi --version` using the package's authoritative runtime version.
- Added dependency-free `dayi doctor` diagnostics with isolated JSON output.
- Added `dayi plugins list` registry inspection with deterministic JSON output.
- Added configurable workspace parents through `--workspace-dir`.
- Added structured dynamic-plugin discovery diagnostics and static availability
  reporting.
- Added retained-workspace reporting for useful extracted artifacts.
- Added GitHub Actions CI for Python 3.10, 3.11, 3.12, and 3.13.
- Added wheel and source-distribution content validation, clean-install smoke
  tests, and installed-command JSON integrity checks.

### Changed

- Moved default per-scan workspaces from the current directory to operating
  system temporary storage.
- Corrected the distribution identity, author, repository URLs, and runtime
  version consistency while setting the production release to version 4.0.0.
- Changed the development classifier from Production/Stable to Beta.
- Modernized MIT license metadata and included the license in distributions.
- Made executable and Python-module plugin requirements declarative.
- Added flag-pattern display and source metadata to reports.
- Organized the CLI around `scan`, `doctor`, and `plugins` top-level commands.
- Kept the core and installed diagnostic commands usable with zero mandatory
  runtime dependencies.

### Fixed

- Prevented redundant main brute-force work after genuine mini-wordlist success.
- Prevented a zero tool return code alone from being treated as successful
  extraction.
- Preserved full regex matches when custom patterns contain capture groups.
- Corrected temporary-workspace cleanup and retention on completion, failure,
  and cancellation.
- Prevented outside-workspace or symlinked paths from being treated as managed
  retained output.
- Corrected package URL and version drift across metadata and runtime output.
- Kept doctor and plugin JSON output free from normal banners and log prose.
- Retained structured plugin discovery and validation issues for inspection.
- Closed distribution validation gaps involving traversal entries, duplicate or
  forbidden members, missing metadata, and stale archives.

### Security

- Bounded retained subprocess output and strengthened process-group termination
  and reaping after timeout.
- Enforced archive path validation, extraction limits, and workspace boundary
  checks without following extraction symlinks.
- Added regular-expression safety checks for user-supplied flag patterns.
- Bounded file reads and optional OCR, PDF, OLE, and PCAP parser workloads.
- Preserved partial reporting and managed-workspace cleanup during cancellation.

These measures reduce exposure to hostile CTF inputs; they are not a guarantee
that every file, parser, optional dependency, or external executable is safe.

[Unreleased]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.6.0...HEAD
[4.6.0]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.5.2...v4.6.0
[4.5.2]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.5.1...v4.5.2
[4.5.1]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.5.0...v4.5.1
[4.5.0]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.1.0...v4.5.0
[4.1.0]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.0.0...v4.1.0
[4.0.0]: https://github.com/MacallanTheRoot/DayiStegoSolver/releases/tag/v4.0.0
