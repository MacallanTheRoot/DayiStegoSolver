# Synthetic benchmark corpus

The corpus contains eleven positive fixtures and eleven corresponding clean controls. All carriers and payloads are original synthetic content under the repository's [MIT license](../LICENSE). The flag strings are inert markers. There are no third-party challenge files or real credentials.

## Generate and verify

From a source checkout, use Python 3.13 with the same Linux x86-64 wheel environment as the full-extras checks. The JPEG control uses Pillow 13.0.0 with libjpeg-turbo 3.2.0, and QR generation uses qrcode 8.2. The generator reports missing or incompatible dependencies and a JPEG cover hash mismatch before publishing the output. The output directory must be new and its parent must exist.

```sh
python -m pip install 'Pillow==13.0.0' 'qrcode==8.2'
root=$(mktemp -d)
python benchmarks/generate.py --output "$root/first"
python benchmarks/generate.py --output "$root/second"
diff -r "$root/first" "$root/second"
(cd "$root/first" && sha256sum -- *)
```

Both directories contain relative fixture paths and a manifest. The manifest gives each fixture its stable ID, technique, format, classification, expected flag or null, size, fingerprint, reproducibility profile, license, and provenance. The generator version applies to the entire manifest. `required_tools` lists optional tooling associated with fixture generation or independent verification. Materializing the corpus does not require Steghide, Zip, UnZip, or a QR decoder.

Use a Draft 2020-12 validator to check the manifest. For example, in an environment with `jsonschema==4.26.0` installed:

```sh
python - "$root/first/manifest.json" "$root/second/manifest.json" <<'PY'
import json
from pathlib import Path
import sys
from jsonschema import Draft202012Validator

schema = json.loads(Path("benchmarks/manifest.schema.json").read_text(encoding="utf-8"))
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
for filename in sys.argv[1:]:
    validator.validate(json.loads(Path(filename).read_text(encoding="utf-8")))
PY
```

`python -m pytest -q benchmarks/test_generate.py` verifies byte regeneration, manifest integrity, and carrier behavior. The complete corpus test needs Pillow and qrcode. The QR decoding test also needs OpenCV. The two tests are explicitly skipped in the core-only suite. For an independent QR check with zbar:

```sh
zbarimg -q --nodbus --raw "$root/first/qr-png-positive.png"
```

## Profiles and techniques

| Technique | Positive carrier | Matching control |
|---|---|---|
| PNG LSB | RGB sample bytes contain the marker, least significant bit first within each byte | Same image with the low bits clear |
| BMP LSB | Top-down BGR sample bytes contain the marker in logical pixel order, least significant bit first | Same image with the low bits clear |
| Steghide JPEG | Steghide embeds and encrypts the marker in a seeded 64×64 RGB image | Original seeded JPEG |
| Steghide WAV | Steghide embeds and encrypts the marker in a seeded 8 kHz mono PCM WAV | Original seeded WAV |
| ZIP comment | The archive comment carries the marker | Same stored member and an empty comment |
| Password-protected ZIP | A ZipCrypto-encrypted member carries the marker | Unencrypted ZIP with an ordinary note |
| OOXML | A DOCX run with `w:vanish` contains the marker | Same document structure with only its visible note |
| RTF | A scoped `\v` control word hides the escaped marker | Same document with only its visible note |
| Whitespace | Trailing spaces and tabs carry the marker, most significant bit first | Same visible text without the carrier suffix |
| Zero-width | Trailing U+200B and U+200C code points carry the marker, most significant bit first | Same visible text without the carrier suffix |
| QR in PNG | A grayscale PNG contains the marker encoded as a version 3 QR code | Same image dimensions and colors with a simple motif and no QR |

- **`deterministic-generated`** covers 19 fixtures. Python generates them from source with fixed ordering, seeds, format parameters, ZIP timestamps and permissions. ZIP payloads use stored members and PNG uses zlib level 0. The manifest records the actual output hashes.
- **`hash-pinned-native`** applies to the three encrypted positives. The generator checks the repository seed's SHA-256 and size, then copies those bytes into the output. It fails on a missing, modified, or symlinked seed. Materialization is byte-reproducible with the approved inputs. Fresh native embedding uses randomness.

Output basenames are fixed and flat. Generation prepares all files before claiming a new directory and writes the manifest last. A force-killed run can leave an incomplete directory. Treat a run as complete only after it exits successfully and its manifest validates. The limits are 64 KiB per fixture and 256 KiB for the complete output. Keep materialized corpora outside the checkout.

## Pinned native inputs

The three committed inputs under `native/` are 11,422 bytes in total. The authoring recipe in `generate.py` generates a 64×64 JPEG from random seed 4500, a 2,048-sample WAV from seed 4501, and one ASCII `marker.txt` per technique. The ZIP source file mode is 0644 and the timestamp is 2000-01-01 00:00:00 UTC. The manifest records the exact source hashes, authoring command, tool version, marker, provenance and fixture hash. The original outputs and their generated source content are covered by the same MIT license as the rest of the corpus.

| Pinned input | Bytes | SHA-256 | Marker |
|---|---:|---|---|
| `native/steghide-jpeg.jpg` | 7,108 | `29823e4ad2ad9dc5d24f2ffd7f59ee71dd24265c591f15f89c6441c815050eff` | `FLAG{benchmark_steghide_jpeg}` |
| `native/steghide-wav.wav` | 4,140 | `2398b800a00fb162d09144f3c6497e2774e18be6e69a0711442284aa9e31fa9e` | `FLAG{benchmark_steghide_wav}` |
| `native/zip-password.zip` | 174 | `09a9e982ef4a12502f6c08d895d853d1e01571ee08c8647ea5e12b445eb84c1f` | `FLAG{benchmark_zip_password}` |

The test-only passphrase is `dayi-benchmark-test-only`. The authoring tool versions were Steghide 0.6.0, Debian package `0.5.1+git20240220-2`, and Info-ZIP Zip 3.0, Debian package `3.0-16`. The pinned fixtures were produced once with these argument lists using the generated sources in isolated directories.

```sh
steghide embed -q -cf cover.jpg -ef marker.txt -sf positive.jpg -p dayi-benchmark-test-only -e rijndael-128 cbc
steghide embed -q -cf cover.wav -ef marker.txt -sf positive.wav -p dayi-benchmark-test-only -e rijndael-128 cbc
zip -q -X -0 -P dayi-benchmark-test-only positive.zip marker.txt
```

Steghide's AES-CBC IV and padding and Info-ZIP's traditional encryption header include random bytes. Fresh executions preserve that behavior. A separate opt-in check on Linux uses Steghide, Zip and UnZip from `PATH` to verify extraction from each pinned input and a fresh sample, plus the corresponding clean control.

```sh
python benchmarks/generate.py --verify-native
```

The opt-in check prints measured fresh and pinned hashes and requires exact marker recovery. Its equality check is on the extracted marker bytes. The fresh encrypted file hashes can differ. Steghide performs the JPEG and WAV extraction. UnZip and Python's `zipfile` both verify the encrypted ZIP. Native calls run without a shell in separate temporary directories with five-second timeouts and a per-file output limit. Extracted markers are read as data and removed with the temporary directory.

This corpus supports fixture verification. Dayı detection accuracy, false-positive rate and performance require a separate benchmark run.

## Measure solver behavior

Run the development-only benchmark from a Git source checkout on Linux with
Python 3.10–3.13 and the `dev` extra. Materialize the corpus with the compatible
generation environment described above. Use the interpreter whose optional
solver dependencies you want to measure. For example, using a full-extras
environment and the three-run default configuration:

```sh
python -m pip install -e '.[dev,ui,ocr,qr,pdf,ole,pcap]' 'qrcode==8.2'
root=$(mktemp -d)
python -m benchmarks.generate --output "$root/corpus"
python -m benchmarks.run --corpus "$root/corpus" --output "$root/full"
```

Keep the results private. The output name must be fresh and outside Git
checkouts and the corpus. Its existing parent must be owned by you, writable by
you, and free of symlink components and group/other write access. Ancestors must
be owned by root or the caller and protected from replacement by other users.
A root-owned sticky directory such as `/tmp` can contain a private parent.
The absolute output path must be free of flag-like text because tools can print input
directories as part of their scan output. Each run
creates a mode-0700 directory and retains the raw `report.json` and evaluated
`observation.json` for each attempt, plus `summary.txt` and versioned
`results.json`. The latter is written last and marks the end of measurement.
An interruption preserves evidence already written. Use a new directory on
retry. This protects previous runs and trusts the caller's private directory
and interpreter environment. A schema mismatch detected during setup can
leave the archived scanner in that directory before a run record is written.

The runner uses the checkout's committed `HEAD` Dayı files from a Git archive.
It selects the archived v1, v2 or v3 schema by `schema_version` and validates with
the same schema bytes used for the recorded hash. It records the commit, archive and runner hashes, package
and Python versions, manifest hash, execution configuration and local
dependency inventory. Native installations also contribute the bounded
`meta.tool_versions` observations that Dayı actually emits. Package metadata
and executable availability describe the environment. They do not prove that
an optional backend loaded or was used. Package metadata comes from the same
isolated interpreter as the scan. The evaluator's validator is recorded
separately. The corpus manifest's
`required_tools` describes generation or independent verification, not a
scanner dependency plan.

### Scan and scoring contract

- The benchmark checks the original v1 manifest, technique pairs, file sizes,
  hashes, native pins and safe flat paths before any scan. Reads are relative
  to the verified corpus directory descriptor. It stages only each
  verified carrier as `sample.<ext>` in its own directory. The manifest,
  solution files, exact flags and fixture passphrases stay with the evaluator.
- Each attempt runs the real CLI with the built-in general flag pattern,
  one brute-force thread, and the existing 1,000-guess cap. There is no supplied
  wordlist or fixture hint. Full scan is the default. Use `--mode default`
  for a separate early-stop campaign. The runner preserves emitted lifecycle
  states and acquires all flag observations from validated JSON. V2 artifact
  provenance and its resource-limit observations are retained separately
  from solver correctness and execution-health classification. The unchanged
  end-to-end process watchdog includes provenance time. Observation work can
  affect completion near the deadline. V3 confidence observations are kept
  with the report evidence. Scoring still uses the flag list and expected answers.
- The subprocess gets a fresh environment with only the fixed system
  executable path, locale/timezone and private home/config/temp paths. CTFd,
  Discord and ambient proxy or loader settings are absent. The runner never
  executes extracted artifacts. The CLI and its tools run as the calling
  user. This is intended for the public synthetic fixtures and trusted local
  tools.
- The default tool timeout is 4 s and the outer watchdog is 30 s per scan.
  Pass `--tool-timeout`, `--watchdog` and `--repetitions` to record an explicit
  alternative. The watchdog sends SIGINT for CLI cancellation and allows up
  to 5 s for tool cleanup and partial-report publication. Workers in separate
  sessions depend on the CLI for cleanup, including its 2 s native-tool
  termination grace. The watchdog kills any remaining scanner-group processes
  and allows up to 1.5 s to reap the launcher. If the CLI fails to exit
  successfully or with its cancellation status within the cooperative window,
  or the launcher cannot be reaped in time, the campaign aborts after saving
  that attempt's evidence. An unexpected signal exit also aborts. The runner
  checks for Ctrl+C at intervals of at most 0.1 s while waiting for a scan.
  It retains the attempt and reports any unconfirmed cleanup before exiting.
  Repeated Ctrl+C during launch, cleanup or evidence publication lets these
  operations finish.
  Console streams are discarded. Raw JSON is retained even when it fails
  evaluation.
- A flag is scored once per fixture attempt. TP is the count in both the
  expected and observed sets, FP is the observed minus expected count, and FN
  is the expected minus observed count. With no usable report the expected
  flags count as unrecovered and are also counted under `unobserved_expected`.
  Partial but valid reports contribute recorded flags. A positive with any
  expected flag missing is unrecovered. An unexpected flag precludes an exact
  match even if the expected flag was found.
- TN is a negative attempt with no observed flags and complete execution.
  Complete means a valid report, clean process exit before the watchdog,
  expected lifecycle termination (`completed` or a policy `early_stopped`
  in default mode) with matching unrun reasons, no recorded plugin error,
  timeout or analysis limit, and
  no known unavailable tested capability. An observed exact flag-set match is
  reported separately from a clean exact match, which also requires complete
  execution. Normal plugin skips and nonzero tool return codes alone do not
  count as errors. Recorded skip reasons and unrun registry IDs are preserved.
- Every scheduled attempt contributes to the coverage denominator. A missing
  Steghide executable or an explicit QR-backend skip is recorded as capability
  unavailable. The runner still attempts the fixture and preserves any
  observed flags. Missing, invalid or mismatched reports, process failures,
  watchdogs and plugin outcomes remain visible as separate fields.
- Precision is TP/(TP+FP), recall is TP/(TP+FN), and F1 is
  2TP/(2TP+FP+FN), micro-aggregated by distinct flag observations per attempt.
  Positive recovery uses all scheduled positive attempts; clean and
  false-positive control rates use all scheduled negative attempts. Clean
  exact-match and watchdog rates use all scheduled attempts. Plugin timeout
  frequency uses attempts with recorded tool outcomes. A zero denominator is
  JSON null. Counts are also grouped by technique, fixture and repetition.

`results.json` uses `benchmark_schema_version: 1`. It includes each attempt's
monotonic elapsed time, process outcome, report status, paths relative to the
run directory and retained telemetry. JSON is the results contract and keeps
nested telemetry and genuine nulls. `summary.txt` gives the readable totals.
For flat analysis, derive a CSV from the per-attempt or aggregate fields
without flattening the stored evidence.

The runner makes at least three measured repetitions and uses no warm-up.
It runs sequentially in manifest order. Timing includes launch through process
exit or watchdog cleanup; launch failures have no measurement. Median is the
ordinary midpoint median, and P95 is the nearest-rank element at
`ceil(0.95 × n)` in the ordered measured sample. Timeouts count as measured
times when the process launched. Per-fixture and pooled scan statistics use
individual scan measurements. Repetition wall time also includes fixture
staging, validation and per-attempt result writes. Benchmark wall time covers
all repetitions, excluding preflight and final summary publication. With three
repetitions, per-fixture P95 is the maximum and is descriptive.

Compare revisions with the same manifest hash, interpreter and dependency
profile, hardware and load, scanner mode, repetition count and budgets. Keep
the runs on separate paths and prefer sequential campaigns. Core and
full-extras results describe different configurations. Fresh native encryptions
can have different bytes even if their extraction semantics match, so compare
the same pinned fixtures.

A clean result is an observation on these synthetic controls. An empty
`analysis_limits` list means no limit event was recorded, and tool labels can
differ from registry IDs. Partial scans can still contain flags. OCR-derived
flags are scanner observations, and the target hash is a pre-scan identity
observation. The private regression harness serves different case manifests
and expectation-based regression checks. This runner compares independently
retained labels against observed final flags from fixed, general-pattern
scans. It neither imports private corpora nor adds candidate validation.
