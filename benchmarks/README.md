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
