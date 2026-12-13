# Reports / Raporlar

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

This guide describes v4.6.0 and the current `main` branch. See the [version comparison](../README.md#release-and-main) for what changed since v4.5.2.

Use the [synthetic file from the quick start](../README.md#quick-start). A scan
writes TXT by default. `--writeup` adds Markdown, including when the main
report is JSON or HTML.

```bash
dayi scan sample.txt --format txt --output report.txt --writeup notes.md
dayi scan sample.txt --format json --output report.json
```

### Input integrity and output paths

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

### Early stop and full scan

By default the scan stops after a plugin reports the first flag. Still-running
concurrent plugins are cancelled and later archive, mini-wordlist and
main-wordlist phases are not started. This keeps the common single-flag case
fast.

`--full-scan` turns off only that flag-triggered stop. It is useful when a
challenge hides several flags, when the first hit may be a decoy, or when you
want every eligible plugin's output for deeper analysis. It was added in
v4.6.0 and is not available in v4.5.2 packages.

```bash
dayi scan sample.txt --full-scan
```

Everything else stays in force: plugins still skip when they need a missing
`--wordlist` or an empty mini-wordlist, declared skip-after-success rules still
apply, unsupported formats and missing optional dependencies still produce
skipped results, and per-plugin timeouts, extraction limits and output limits
are unchanged. A full scan can take considerably longer because later phases,
including wordlist brute force, also run. Flags are still de-duplicated and
attributed to every tool that found them. With CTFd or Discord configured,
each distinct flag is dispatched at most once, within the per-scan limits
in the [integration guide](INTEGRATIONS.md#english), so a full scan can submit more than one flag (including decoys) where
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

#### Report outputs

| Output | How to get it | Masked by `--redact` |
| --- | --- | --- |
| TXT report | `--output report.txt` (default format) | yes |
| JSON report file | `--format json --output report.json` | yes |
| JSON on stdout | `--format json --output -` | yes |
| HTML report | `--format html` | not redacted; refused with `--redact` |
| Markdown write-up | `--writeup notes.md` | not redacted; refused with `--redact` |
| Terminal output and stderr | always | no |
| Log file | `--log-file dayi.log` | no |

Without `--redact`, reports are unchanged: they contain what the scanned data
and the tools produced, including passwords, tokens and URLs.

With `--redact`, Dayı refuses `--format html` and `--writeup` before scanning
(exit code 2, no file is written). Terminal output, stderr and the
`--log-file` log are never redacted and can contain sensitive data, such as
credential hints, URLs and tool output from the scanned file. With
`--format json --output -`, stdout holds only the JSON report, so it stays one
parseable document; messages go to stderr.

```bash
dayi scan sample.txt --redact --output report.txt
dayi scan sample.txt --redact --format json --output - > report.json
DAYI_CTFD_TOKEN=... dayi scan sample.txt --redact --format json --output report.json
```

#### What `--redact` masks

Masked text is replaced with `[REDACTED]`.

- **Credential values.** After `password`, `passwd`, `pwd`, `secret`,
  `api_key` (also `api-key`, `apikey`) or `key`, followed by `:` or `=`, the
  value is masked and the key name stays. A quoted value is masked up to its
  closing quote on the same line; a backslash-escaped quote inside it is part
  of the value. A quoted value that continues on the next line is masked only
  up to the line break, so the later lines stay visible. A credential hint
  keeps only its key name.
- **URLs.** User info, every query value and the fragment are masked. The
  scheme, host, path and query parameter names stay. If a URL has no `@`
  but the part after `://` is not a valid host and port (`alice:pw-demo`),
  or the URL was cut where a preview ends with `…` or tool output reached its
  size limit, that whole part is masked. It is also masked when such a URL
  ends the text and has a `:` part, since a shortened finding can end inside
  a password. Dayı does not try to find exactly where a URL ends: from the
  first `?` or `#` up to the next space, `<`, `>` or `"`, every value after
  `=` and the fragment are masked, and only a closing `'`, `)`, `}`, `,`, `;`
  or `.` at the end stays. The user info of a URL inside another URL is
  masked too.
- **Configured secrets.** The CTFd token and Discord webhook URL given with
  `--ctfd-token`, `--webhook`, `DAYI_CTFD_TOKEN` or
  `DAYI_DISCORD_WEBHOOK_URL`, of any nonempty length. Overlapping
  occurrences are masked as one span. Empty values are ignored.

Credential values and URLs are masked in tool output (stdout, stderr and the
command), credential and other hints, and document, OCR and QR finding text.
Configured secrets are masked there and also in file names, sources,
workspace and artifact paths, and the flag pattern. If masking makes two
stream or extracted-file names equal, the later one gets a numbered suffix
such as ` (2)`, so no flag list is lost.

What stays the same:

- **Flags in flag fields** (`all_flags_found`, `flags_found`, stream and
  extracted-file flags, attribution, confidence and decoder chains) are never
  masked, even if the same text is masked elsewhere as a credential or a
  configured secret. A flag inside tool output or finding text is masked like
  any other text there.
- **Report structure.** JSON keeps schema version 3, every key, and
  structural values such as scan status, confidence, reason codes, tool and
  plugin names, hashes, versions and times. Masking only replaces text inside
  the values listed above. The report does not otherwise state that it was
  redacted.
- **The scan itself.** Redaction works on a copy of the results. `--quiet`
  still prints the real flags.

#### Examples

All values below are synthetic. Each row shows text as it appears in the
scanned data and how it appears in a redacted report.

Masked:

<!-- redaction-examples:masked -->
| Text in the scanned data | Configured value | In the redacted report |
| --- | --- | --- |
| `password=hunter2-demo` | | `password=[REDACTED]` |
| `api_key: demo-key-123` | | `api_key: [REDACTED]` |
| `secret = "two words"` | | `secret = [REDACTED]` |
| `https://alice:pw-demo@example.test/files?id=7&sig=demo-sig#tok-demo` | | `https://[REDACTED]@example.test/files?id=[REDACTED]&sig=[REDACTED]#[REDACTED]` |
| `Authorization: Token demo-ctfd-token-42` | `demo-ctfd-token-42` | `Authorization: Token [REDACTED]` |
| `https://alice:pw-demo` | | `https://[REDACTED]` |

Possible over-masking:

<!-- redaction-examples:over-masked -->
| Text in the scanned data | Configured value | In the redacted report |
| --- | --- | --- |
| `Encryption Key : AES-128` | | `Encryption Key : [REDACTED]` |
| `FLAG{key=demo}` | | `FLAG{key=[REDACTED]` |
| `timetable` | `tab` | `time[REDACTED]le` |
| `https://example.test:admin` | | `https://[REDACTED]` |
| `'https://a.example.test/?x=1','https://b.example.test/?y=2'` | | `'https://a.example.test/?x=[REDACTED]'` |

In the second row the flag `FLAG{key=demo}` stays intact in the flag fields;
only the copy inside tool output is masked. In the third row a short
configured value also matches inside ordinary words. In the fourth row
`:admin` is not a port, so the host is masked with it. For the same reason,
a URL with a port and nothing after it at the very end of a finding, such as
the QR payload `http://localhost:8080`, appears as `http://[REDACTED]`. In
the fifth row the second URL follows the first one's query without a space,
so it is masked as part of the query value.

Not recognised (left as is):

<!-- redaction-examples:not-masked -->
| Text in the scanned data | Configured value | In the redacted report |
| --- | --- | --- |
| `Found passphrase: "demo-pass"` | | `Found passphrase: "demo-pass"` |
| `token=demo-bare-token` | | `token=demo-bare-token` |
| `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJl` | | `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJl` |
| `ftp-user:demo-pw@files.example.test` | | `ftp-user:demo-pw@files.example.test` |
| `-----BEGIN OPENSSH PRIVATE KEY-----` | | `-----BEGIN OPENSSH PRIVATE KEY-----` |

Masking is pattern-based: passphrases that tools print in their own words,
key names other than the ones listed, JWTs and other bare tokens, private
keys, and `user:password@host` without a URL scheme are not recognised.
Some finding text, such as QR payloads, document previews and OCR text, is
shortened to a fixed length without a marker. A cut after the `:` of a
URL's user info is masked as described above, but a cut inside the user name
before any `:` leaves that part of the name looking like a host, and it stays
visible. Review a redacted report before sharing it.

### Offline HTML reports

```bash
dayi scan sample.txt --format html --output report.html
```

The HTML report is a single file that opens in a browser without JavaScript or
network resources. Open `report.html` in a browser. It uses the same report
data as JSON and shows direct flag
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
depending on whether they carry artifact provenance. A reader limited to v1
or v2 needs updates to consume the v3 reports produced by the current CLI.

All three Draft 2020-12 schemas ship in the wheel and source distribution. Access
them with `importlib.resources.files("dayi").joinpath("schemas", filename)`.
See [report v1](../dayi/schemas/report-v1.json), [report v2](../dayi/schemas/report-v2.json)
and [report v3](../dayi/schemas/report-v3.json).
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

*Reporting these limits in `analysis_limits` was added in v4.6.0. v4.5.2
applied the same budgets but did not report most of them.*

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

The `flag_regex` entries are explained in [Custom flag patterns](SECURITY_MODEL.md#custom-flag-patterns---flag).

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

[Back to top](#english)

---

## Turkish

Bu kılavuz v4.6.0 sürümünü ve güncel `main` dalını anlatır. v4.5.2'den bu yana değişenler için [sürüm karşılaştırmasına](../README.md#sürüm-ve-main) bak.

[Hızlı başlangıçtaki sentetik dosyayı](../README.md#hızlı-başlangıç) kullan.
Tarama varsayılan olarak TXT yazar. `--writeup`, ana rapor JSON veya HTML
olduğunda da Markdown çıktısı ekler.

```bash
dayi scan sample.txt --format txt --output report.txt --writeup notes.md
dayi scan sample.txt --format json --output report.json
```

### Girdi bütünlüğü ve çıktı yolları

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

### Erken durma ve tam tarama

Varsayılan olarak tarama ilk flag bildirildikten sonra durur. Hâlâ çalışan
concurrent eklentiler iptal edilir; sonraki arşiv, mini-wordlist ve ana
wordlist fazları başlatılmaz. Böylece tek flag'li yaygın durum hızlı kalır.

`--full-scan` yalnızca flag kaynaklı bu durmayı kapatır. Challenge birden fazla
flag sakladığında, ilk eşleşme bir yem olabileceğinde veya daha derin analiz
için uygun her eklentinin çıktısını görmek istediğinizde işe yarar. Bu seçenek
v4.6.0 ile eklendi ve v4.5.2 paketlerinde bulunmaz.

```bash
dayi scan sample.txt --full-scan
```

Diğer her şey geçerli kalır: eksik `--wordlist` veya boş mini-wordlist isteyen
eklentiler yine atlanır, tanımlı başarı sonrası atlama kuralları uygulanır,
desteklenmeyen formatlar ve eksik optional bağımlılıklar yine atlandı sonucu
üretir; eklenti başına timeout, çıkarma ve çıktı sınırları değişmez. Sonraki
fazlar, wordlist brute force dahil, de çalıştığı için tam tarama belirgin
biçimde uzun sürebilir. Flag'ler yine tekilleştirilir ve onları bulan her araca
atfedilir. CTFd veya Discord yapılandırılmışsa bulunan her farklı flag,
[entegrasyon kılavuzundaki tarama başına sınırlar](INTEGRATIONS.md#turkish) içinde, en fazla bir kez gönderilir; bu yüzden tam tarama, varsayılan taramanın duracağı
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

#### Rapor çıktıları

| Çıktı | Nasıl alınır | `--redact` maskeler mi |
| --- | --- | --- |
| TXT rapor | `--output rapor.txt` (varsayılan biçim) | evet |
| JSON rapor dosyası | `--format json --output rapor.json` | evet |
| stdout'a JSON | `--format json --output -` | evet |
| HTML rapor | `--format html` | maskelenmez; `--redact` ile reddedilir |
| Markdown write-up | `--writeup notlar.md` | maskelenmez; `--redact` ile reddedilir |
| Terminal çıktısı ve stderr | her zaman | hayır |
| Log dosyası | `--log-file dayi.log` | hayır |

`--redact` olmadan raporlar değişmez: taranan verinin ve araçların ürettiği
parola, token ve URL'leri içerir.

`--redact` ile Dayı `--format html` ve `--writeup` seçeneklerini tarama
başlamadan reddeder (çıkış kodu 2, dosya yazılmaz). Terminal çıktısı, stderr
ve `--log-file` günlüğü hiçbir zaman maskelenmez ve taranan dosyadan gelen
credential ipuçları, URL'ler ve araç çıktısı gibi hassas veriler içerebilir.
`--format json --output -` ile stdout yalnızca JSON raporu içerir ve tek bir
ayrıştırılabilir belge olarak kalır; mesajlar stderr'e gider.

```bash
dayi scan sample.txt --redact --output report.txt
dayi scan sample.txt --redact --format json --output - > report.json
DAYI_CTFD_TOKEN=... dayi scan sample.txt --redact --format json --output report.json
```

#### `--redact` neleri maskeler

Maskelenen metin `[REDACTED]` ile değiştirilir.

- **Kimlik bilgisi değerleri.** `password`, `passwd`, `pwd`, `secret`,
  `api_key` (`api-key`, `apikey` dahil) veya `key` ve ardından `:` ya da `=`
  gelirse değer maskelenir, anahtar adı kalır. Tırnak içindeki bir değer aynı
  satırdaki kapanış tırnağına kadar maskelenir; içindeki ters eğik çizgiyle
  kaçışlanmış tırnak değere dahildir. Sonraki satıra devam eden tırnaklı bir
  değer yalnızca satır sonuna kadar maskelenir; sonraki satırlar görünür
  kalır. Credential ipucunda yalnızca anahtar adı kalır.
- **URL'ler.** Kullanıcı bilgisi, tüm sorgu değerleri ve parça kısmı
  maskelenir. Şema, host, yol ve sorgu parametre adları kalır. URL'de `@`
  yoksa ama `://` sonrasındaki kısım geçerli bir host ve port değilse
  (`alice:pw-demo`) ya da URL, `…` ile biten bir önizlemede veya boyut
  sınırına ulaşan araç çıktısında kesildiyse o kısmın tamamı maskelenir.
  Böyle bir URL metnin sonunda yer alıyor ve `:` içeriyorsa da maskelenir;
  çünkü kısaltılmış bir bulgu bir parolanın ortasında bitebilir. Dayı bir
  URL'nin tam olarak nerede bittiğini bulmaya çalışmaz: ilk `?` veya `#`
  karakterinden sonraki boşluğa, `<`, `>` veya `"` karakterine kadar `=`
  sonrasındaki her değer ve parça kısmı maskelenir; yalnızca sondaki kapanış
  `'`, `)`, `}`, `,`, `;` veya `.` karakteri kalır. Başka bir URL'nin içindeki
  URL'nin kullanıcı bilgisi de maskelenir. Bu yüzden bir sorgunun ardından
  boşluksuz gelen ikinci bir URL, sorgu değerinin parçası olarak maskelenir.
- **Yapılandırılmış gizli değerler.** `--ctfd-token`, `--webhook`,
  `DAYI_CTFD_TOKEN` veya `DAYI_DISCORD_WEBHOOK_URL` ile verilen CTFd token'ı
  ve Discord webhook URL'si, boş olmayan her uzunlukta. Çakışan geçişler tek
  parça olarak maskelenir. Boş değerler yok sayılır.

Kimlik bilgisi değerleri ve URL'ler araç çıktısında (stdout, stderr ve
komut), credential ve diğer ipuçlarında ve belge, OCR ve QR bulgu
metinlerinde maskelenir. Yapılandırılmış gizli değerler bunlara ek olarak
dosya adlarında, kaynaklarda, çalışma alanı ve artifact yollarında ve flag
deseninde de maskelenir. Maskeleme iki stream veya çıkarılan dosya adını
aynı hâle getirirse sonraki ada ` (2)` gibi bir sıra eki eklenir; böylece
hiçbir flag listesi kaybolmaz.

Değişmeyenler:

- **Flag alanlarındaki flag'ler** (`all_flags_found`, `flags_found`, stream ve
  çıkarılan dosya flag'leri, atıf, güven ve decoder zincirleri) aynı metin
  başka bir yerde credential veya yapılandırılmış gizli değer olarak
  maskelense bile maskelenmez. Araç çıktısı veya bulgu metni içindeki bir flag
  oradaki diğer metinler gibi maskelenir.
- **Rapor yapısı.** JSON şema sürümü 3'ü, tüm anahtarları ve tarama durumu,
  güven, neden kodları, araç ve eklenti adları, hash'ler, sürümler ve zamanlar
  gibi yapısal değerleri korur. Maskeleme yalnızca yukarıdaki değerlerin
  içindeki metni değiştirir. Rapor maskelendiğini başka bir yolla belirtmez.
- **Taramanın kendisi.** Maskeleme sonuçların bir kopyası üzerinde yapılır.
  `--quiet` gerçek flag'leri yazmaya devam eder.

#### Örnekler

[İngilizce bölümdeki örnek tabloları](#examples) iki dil için de geçerlidir:
maskelenen değerler, olası fazla maskeleme ve tanınmayan biçimler.
Maskeleme desen tabanlıdır: araçların kendi cümleleriyle yazdığı
passphrase'ler, listelenenler dışındaki anahtar adları, JWT ve diğer çıplak
token'lar, özel anahtarlar ve URL şeması olmadan yazılmış
`kullanıcı:parola@host` tanınmaz. QR içerikleri, belge önizlemeleri ve OCR
metni gibi bazı bulgu metinleri işaret konmadan sabit bir uzunlukta kesilir.
URL kullanıcı bilgisindeki `:` karakterinden sonraki bir kesim yukarıda
anlatıldığı gibi maskelenir; ancak kullanıcı adının içinde, `:` karakterinden
önceki bir kesimde adın kalan kısmı host gibi görünür ve görünür kalır. Aynı
nedenle bir bulgunun en sonunda yer alan, portlu ve ardında başka bir şey
olmayan bir URL (ör. QR içeriği `http://localhost:8080`) `http://[REDACTED]`
olarak görünür. Maskelenmiş bir raporu paylaşmadan önce gözden geçir.

### Çevrimdışı HTML raporları

```bash
dayi scan sample.txt --format html --output report.html
```

HTML raporu, JavaScript veya ağ kaynağı gerektirmeden tarayıcıda açılan tek bir
dosyadır. `report.html` dosyasını tarayıcıda aç. JSON ile aynı rapor verisini
kullanır. Doğrudan flag eşleşmelerini,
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
sürümsüzdür. Okuyucu sürüme göre ayrıştırıcısını seçebilir ve desteklenmeyen
sürümü açıkça bildirebilir. V1 ve v2 sözleşmeleri korunur. Güven gözlemi olmadan
elle oluşturulan raporlar çıkarım kaydının varlığına göre v1 veya v2 olarak
yazılır. Yalnız v1 veya v2 destekleyen okuyucuların güncel CLI'ın ürettiği
v3 raporları işlemek için güncellenmesi gerekir.

Draft 2020-12 [v1](../dayi/schemas/report-v1.json), [v2](../dayi/schemas/report-v2.json)
ve [v3](../dayi/schemas/report-v3.json)
şemaları wheel ve kaynak dağıtımlarına dahildir. Kurulu pakette
`importlib.resources.files("dayi").joinpath("schemas", dosya_adı)`
ile erişilebilir. Şema doğrulaması geliştirme ve raporu okuma aşamalarında
yapılır. JSON serileştirme atomik dosya değişiminden önce tamamlanır.
Serileştirme hatasında varsa önceki rapor yerinde kalır.

- `all_flags_found` ve `flag_attribution`, bulunan flag'leri ve sıralı kaynak
  etiketlerini kaydeder. Challenge'ın çözülüp çözülmediğini anlamak için
  bağımsız bir beklenen yanıt gerekir.
- `scan_status`, taramanın nasıl sona erdiğini gösterir. `completed`, tarama
  akışının olağan sonuna ulaştığını belirtir. Atlamalar, hatalar veya zaman
  aşımları yine olabilir. `early_stopped`, `cancelled` ve `failed` kısmi
  sonuçlar içerebilir. Durum izlenmiyorsa `scan_status` ve `plugins_not_run`
  alanları `null` olur.
- `plugins_not_run`, sonucu kaydedilmeyen eklentilerin kimliğini ve neden
  kodunu listeler. Başlatıldıktan sonra iptal edilen, kesilen veya sonucu
  atılan eklentiler de listelenir. `tool_results` araç adını, bağımsız
  `skipped`, `error` ve `timed_out` göstergelerini, boş olabilen dönüş kodunu
  ve serbest metin atlama nedenini içerir.
- `analysis_limits`, analiz kapsamındaki gözlemlenen azalmaları kaydeder.
  Boş liste, bir sınır olayı kaydedilmediğini söyler. Hedef bütünlüğü ve yerel
  sürüm bilgisi `meta` altında isteğe bağlı gözlemlerdir.
- Sonlu olmayan OCR güveni `null`, QR geometrisi `[]` olarak kaydedilir.
  Araç çalışma süresi gibi diğer zorunlu sayısal alanlar sonlu olmalıdır.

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

*Bu sınırların `analysis_limits` ile raporlanması v4.6.0 ile eklendi. v4.5.2
aynı bütçeleri uygular ama çoğunu raporlamazdı.*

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

`flag_regex` kayıtları [Özel flag desenleri](SECURITY_MODEL.md#özel-flag-desenleri---flag) bölümünde açıklanır.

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

[Başa dön](#turkish)
