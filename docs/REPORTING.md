# Reports and redaction / Raporlar ve maskeleme

- [English](#english)
- [Türkçe](#türkçe)

## English

### Report outputs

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
dayi scan challenge.png --redact --output report.txt
dayi scan challenge.png --redact --format json --output - > report.json
DAYI_CTFD_TOKEN=... dayi scan challenge.png --redact --format json --output report.json
```

### What `--redact` masks

Masked text is replaced with `[REDACTED]`.

- **Credential values.** After `password`, `passwd`, `pwd`, `secret`,
  `api_key` (also `api-key`, `apikey`) or `key`, followed by `:` or `=`, the
  value is masked and the key name stays. A credential hint keeps only its
  key name.
- **URLs.** User info, every query value and the fragment are masked. The
  scheme, host, path and query parameter names stay.
- **Configured secrets.** The CTFd token and Discord webhook URL given with
  `--ctfd-token`, `--webhook`, `DAYI_CTFD_TOKEN` or
  `DAYI_DISCORD_WEBHOOK_URL`, of any nonempty length. Overlapping
  occurrences are masked as one span. Empty values are ignored.

Credential values and URLs are masked in tool output (stdout, stderr and the
command), credential and other hints, and document, OCR and QR finding text.
Configured secrets are masked there and also in file names, sources,
workspace and artifact paths, and the flag pattern.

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

### Examples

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

Possible over-masking:

<!-- redaction-examples:over-masked -->
| Text in the scanned data | Configured value | In the redacted report |
| --- | --- | --- |
| `Encryption Key : AES-128` | | `Encryption Key : [REDACTED]` |
| `FLAG{key=demo}` | | `FLAG{key=[REDACTED]` |
| `timetable` | `tab` | `time[REDACTED]le` |

In the second row the flag `FLAG{key=demo}` stays intact in the flag fields;
only the copy inside tool output is masked. In the third row a short
configured value also matches inside ordinary words.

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
Review a redacted report before sharing it.

## Türkçe

### Rapor çıktıları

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
dayi scan challenge.png --redact --output rapor.txt
dayi scan challenge.png --redact --format json --output - > rapor.json
DAYI_CTFD_TOKEN=... dayi scan challenge.png --redact --format json --output rapor.json
```

### `--redact` neleri maskeler

Maskelenen metin `[REDACTED]` ile değiştirilir.

- **Kimlik bilgisi değerleri.** `password`, `passwd`, `pwd`, `secret`,
  `api_key` (`api-key`, `apikey` dahil) veya `key` ve ardından `:` ya da `=`
  gelirse değer maskelenir, anahtar adı kalır. Credential ipucunda yalnızca
  anahtar adı kalır.
- **URL'ler.** Kullanıcı bilgisi, tüm sorgu değerleri ve parça kısmı
  maskelenir. Şema, host, yol ve sorgu parametre adları kalır.
- **Yapılandırılmış gizli değerler.** `--ctfd-token`, `--webhook`,
  `DAYI_CTFD_TOKEN` veya `DAYI_DISCORD_WEBHOOK_URL` ile verilen CTFd token'ı
  ve Discord webhook URL'si, boş olmayan her uzunlukta. Çakışan geçişler tek
  parça olarak maskelenir. Boş değerler yok sayılır.

Kimlik bilgisi değerleri ve URL'ler araç çıktısında (stdout, stderr ve
komut), credential ve diğer ipuçlarında ve belge, OCR ve QR bulgu
metinlerinde maskelenir. Yapılandırılmış gizli değerler bunlara ek olarak
dosya adlarında, kaynaklarda, çalışma alanı ve artifact yollarında ve flag
deseninde de maskelenir.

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

### Örnekler

Yukarıdaki İngilizce bölümdeki örnek tabloları iki dil için de geçerlidir:
maskelenen değerler, olası fazla maskeleme ve tanınmayan biçimler.
Maskeleme desen tabanlıdır: araçların kendi cümleleriyle yazdığı
passphrase'ler, listelenenler dışındaki anahtar adları, JWT ve diğer çıplak
token'lar, özel anahtarlar ve URL şeması olmadan yazılmış
`kullanıcı:parola@host` tanınmaz. Maskelenmiş bir raporu paylaşmadan önce
gözden geçir.
