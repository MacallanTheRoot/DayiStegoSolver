# Dayı Stego Solver site content inventory

Use this inventory to write the Turkish default document and its English
alternative. The labels below are proposed site copy. The evidence links
are authoring references and need not be rendered beside every statement.
The initial site is one landing page. The bilingual repository guides cover
the longer workflows.

## Planned sections and destinations

| Section | English / Turkish label | Job of the section and evidence |
| --- | --- | --- |
| `#overview` | Dayı Stego Solver / Dayı Stego Solver | Explain local CTF file triage in one sentence. Lead with the released install and the first scan. Keep “Hallederiz yeğenim.” in Turkish copy. [README](../README.md#english) · [Türkçe](../README.md#turkish) |
| `#demo` | First scan / İlk tarama | Use the harmless README fixture as the example. Use an actual captured run for the future demo and identify which build produced it. [Quick start](../README.md#quick-start) · [Hızlı başlangıç](../README.md#hızlı-başlangıç) |
| `#pipeline` | Analysis pipeline / Analiz akışı | Present the six registry phases in CLI order. Explain why an input may skip some phases. [Registry phases](../dayi/tools/_plugin.py) · [Scan behavior](../docs/REPORTING.md#early-stop-and-full-scan) · [Tarama davranışı](../docs/REPORTING.md#erken-durma-ve-tam-tarama) |
| `#formats` | Formats and plugins / Biçimler ve eklentiler | Group supported inputs by the plugins that analyze them. Label optional tools and libraries. Keep the generated registry separate from host-specific availability. [Analysis](../docs/ANALYSIS.md#english) · [Analiz](../docs/ANALYSIS.md#turkish) · [Registry JSON](../dayi/plugin_inspector.py) |
| `#install` | Install and run / Kur ve çalıştır | In each language link to the verified GitHub wheel/sdist workflow first, followed by the main checkout and local Docker workflow. [Installation](../docs/INSTALLATION.md#english) · [Kurulum](../docs/INSTALLATION.md#turkish) |
| `#reports` | Read the evidence / Kanıtı incele | Show flag attribution and explain scope, scan status and confidence. Link to structured report reading and CLI usage. [Reports](../docs/REPORTING.md#english) · [Raporlar](../docs/REPORTING.md#turkish) · [CLI](../docs/USAGE.md#english) · [Komut satırı](../docs/USAGE.md#turkish) |
| `#security` | Security and limits / Güvenlik ve sınırlar | Describe the limits of local analysis and link to private vulnerability reporting. Surface the optional network integrations. [Security model](../docs/SECURITY_MODEL.md#english) · [Güvenlik modeli](../docs/SECURITY_MODEL.md#turkish) · [Policy](../SECURITY.md) |
| `#releases` | Releases and source / Sürümler ve kaynak kodu | Link to the published artifacts, release notes, changelog and source repository. Label capabilities added in v4.6.0 next to their examples. [GitHub Releases](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest) · [4.6.0 notes](../RELEASE_NOTES_v4.6.0.md) · [Changelog](../CHANGELOG.md) |
| `#faq` | Common questions / Sık sorulan sorular | Answer what happens when tools are missing, a scan stops early, a report contains a likely flag, or an input is untrusted. Reuse the limitations below. [CLI](../docs/USAGE.md#english) · [Komut satırı](../docs/USAGE.md#turkish) · [Reports](../docs/REPORTING.md#english) · [Raporlar](../docs/REPORTING.md#turkish) |
| Footer | Documentation and support / Belgeler ve destek | Link to the two README sections and the existing public issue tracker, private security process, contribution guidance and license. [Issues](https://github.com/MacallanTheRoot/DayiStegoSolver/issues) · [Security](../SECURITY.md) · [Contributing](../CONTRIBUTING.md) · [MIT](../LICENSE) |

## Capability claims for both builds

| English | Türkçe | Verification source |
| --- | --- | --- |
| Dayı is a local steganography and file-forensics CLI for CTFs. It runs relevant analyzers and reports matches with their sources. | Dayı, CTF'ler için yerel bir steganografi ve dosya analizi aracıdır. İlgili eklentileri çalıştırır ve eşleşmeleri kaynaklarıyla bildirir. | [README](../README.md#english), [runner](../dayi/runner.py), [published release](../RELEASE_NOTES_v4.6.0.md) |
| The `dayi` command supports CPython 3.10–3.13. Its core has no mandatory third-party runtime dependencies. Extras and native tools expand coverage. | `dayi` komutu CPython 3.10–3.13'ü destekler. Çekirdeğin zorunlu üçüncü taraf çalışma zamanı bağımlılığı yoktur. Ek paketler ve yerel araçlar kapsamı genişletir. | [Package metadata](../pyproject.toml), [release compatibility](../RELEASE_NOTES_v4.6.0.md#compatibility), [optional tools](../docs/INSTALLATION.md#add-analysis-capabilities) |
| Dayı uses file contents to help select analyzers. A missing optional tool can reduce coverage. Use `dayi doctor` and `dayi plugins list` to inspect the installation. | Dayı, analizleri seçerken dosya içeriğinden yararlanır. Eksik isteğe bağlı araçlar kapsamı daraltabilir. Kurulumu `dayi doctor` ve `dayi plugins list` ile denetle. | [Type detection](../dayi/filetype.py), [CLI](../dayi/cli.py), [Doctor](../dayi/doctor.py), [registry inspector](../dayi/plugin_inspector.py) |
| The current built-in registry has 22 entries, including 12 in the concurrent phase. Some entries share a tool across phases. Eligibility depends on the input, dependencies and scan settings. | Güncel yerleşik listede 22 eklenti kaydı vardır. Bunların 12'si eşzamanlı aşamadadır. Bazı araçlar birkaç aşamada kullanılır. Hangi eklentilerin çalışacağı girdiye, bağımlılıklara ve tarama ayarlarına bağlıdır. | `dayi plugins list --json`, [registry phases](../dayi/tools/_plugin.py), [plugin count test](../tests/test_readme_ocr_qr.py), [4.6.0 compatibility](../RELEASE_NOTES_v4.6.0.md#compatibility) |
| The default scan can stop after the first reported flag. | Varsayılan tarama ilk bildirilen flag'den sonra durabilir. | [4.5.2 behavior](../RELEASE_NOTES_v4.5.2.md#behavior-change-stop-after-the-first-confirmed-flag), [4.6.0 behavior](../docs/REPORTING.md#early-stop-and-full-scan) |
| For a first scan, create a file with `printf '%s\n' 'CTF{dayi_demo}' > sample.txt` and run `dayi scan sample.txt --output first-report.txt`. | İlk tarama için `printf '%s\n' 'CTF{dayi_demo}' > sample.txt` ile dosya oluştur ve `dayi scan sample.txt --output first-report.txt` komutunu çalıştır. | [English walkthrough](../README.md#quick-start) · [Türkçe örnek](../README.md#hızlı-başlangıç) |
| The published v4.6.0 release supplies a wheel, a source archive and `SHA256SUMS` on GitHub. Verify both archives against the manifest from that release. | Yayımlanan v4.6.0 sürümü GitHub'da wheel, kaynak arşivi ve `SHA256SUMS` sunar. İki arşivi de aynı sürümün listesinden doğrula. | [Official release assets](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/tag/v4.6.0), [verification instructions](../docs/INSTALLATION.md#verify-a-published-download) |

### Pipeline labels

Use these in the order returned by the registry. Do not give each stage a
guaranteed outcome or claim that all entries run on every scan.

| Registry phase | English | Türkçe |
| --- | --- | --- |
| `CONCURRENT` | Initial analysis | İlk analiz |
| `ARCHIVE` | Archives and follow-up analysis | Arşivler ve takip analizi |
| `MINI_BRUTE_FORCE` | Small password list | Küçük parola listesi |
| `MAIN_PRIMARY` | Main wordlist | Ana parola listesi |
| `MAIN_FALLBACK` | Wordlist fallback | Yedek parola denemesi |
| `MAIN_FINAL` | Final wordlist attempt | Son parola denemesi |

[Registry ordering and eligibility](../dayi/tools/_plugin.py) ·
[Full-scan behavior](../docs/REPORTING.md#early-stop-and-full-scan)

### Supported input groups

The names below describe routes with specific implementations. An available
backend, a compatible file and the plugin's limits all matter. Detection of
a signature by itself establishes no extraction support.

| English | Türkçe | Plugin evidence and claim boundary |
| --- | --- | --- |
| PNG and BMP bit analysis. Metadata, OCR and QR can cover other common image formats. | PNG ve BMP bit analizi. Metadata, OCR ve QR başka yaygın görsel biçimlerini de kapsayabilir. | [LSB](../dayi/tools/lsb.py) checks PNG/BMP and rejects unsupported PNG layouts. [OCR](../dayi/tools/ocr_scanner.py), [QR](../dayi/tools/qr_scanner.py) and [image detection](../dayi/image_analysis.py) govern route and backend availability. |
| Steghide supports compatible JPEG, BMP and WAV inputs. OutGuess checks JPEG. | Steghide uyumlu JPEG, BMP ve WAV girdilerini destekler. OutGuess JPEG'i denetler. | [Steghide](../dayi/tools/steghide.py) · [OutGuess](../dayi/tools/outguess.py). WAV support here refers to the Steghide carrier, with no general audio steganography claim. |
| ZIP discovery and bounded extraction, including some archives with misleading extensions. | Yanıltıcı uzantılı bazı arşivler dahil ZIP bulma ve sınırlandırılmış çıkarma. | [ZIP plugin](../dayi/tools/zip_cracker.py) · [Extraction](../dayi/extraction.py) · [Analysis guide](../docs/ANALYSIS.md#what-it-analyzes). Do not generalize ZIP handling to every archive or encryption format. |
| Text steganography patterns and nested Hex/Base64 observations. | Metin steganografisi desenleri ve iç içe Hex/Base64 gözlemleri. | [Text plugin](../dayi/tools/text_stego_scanner.py) · [bounded decoders](../dayi/text_stego.py). Analysis is heuristic. |
| OpenXML documents and spreadsheets or presentations, OpenDocument, and RTF. | OpenXML belgeleri, elektronik tablolar ve sunumlar, OpenDocument ve RTF. | [Document detection](../dayi/document/detect.py) · [Document plugin](../dayi/tools/document_stego_scanner.py) · [document mechanisms and limits](../docs/ANALYSIS.md#advanced-local-analysis). This is analysis of supported contents, with no promise of complete rendering. |
| PDF text and metadata through pypdf. OLE/VBA analysis through oletools. | pypdf ile PDF metni ve metadata analizi. oletools ile OLE/VBA analizi. | [PDF plugin](../dayi/tools/pdf_scanner.py) · [OLE plugin](../dayi/tools/ole_scanner.py) · [optional dependencies](../pyproject.toml). Macros are analyzed as data. |
| Passive PCAP and PCAPNG analysis through Scapy. | Scapy ile pasif PCAP ve PCAPNG analizi. | [PCAP plugin](../dayi/tools/pcap_scanner.py) · [optional dependencies](../pyproject.toml). Do not advertise live capture or comprehensive network-steganography detection. |

In both languages link to the [full analysis guide](../docs/ANALYSIS.md#english)
and its [Turkish section](../docs/ANALYSIS.md#turkish) for decoder types, OCR
settings, recognized document variants and limits.

## Published releases and main

Each build prints its own version: v4.6.0 prints `dayi 4.6.0` and v4.5.2
prints `dayi 4.5.2`; a build from main can print an unpublished version. Keep
the release or source revision beside each install path. v4.5.2 writes TXT and
unversioned scan JSON as files and can produce a Markdown writeup; v4.6.0 adds
JSON v3 and offline HTML. Doctor and plugin-list JSON have their own schema
version. [Release notes](../RELEASE_NOTES_v4.6.0.md#compatibility)
· [English comparison](../README.md#release-and-main) · [Türkçe karşılaştırma](../README.md#sürüm-ve-main)

| Scope | English | Türkçe | Verification source |
| --- | --- | --- | --- |
| Main | `--full-scan` continues past the first reported flag within plugin and analysis limits. | `--full-scan`, eklenti ve analiz sınırları içinde ilk bildirilen flag'den sonra taramaya devam eder. | [CLI](../dayi/cli.py) · [Full-scan tests](../tests/test_full_scan_mode.py) · [Behavior](../docs/REPORTING.md#early-stop-and-full-scan) |
| Main | Default Turkish uses the Dayı voice. `--neutral` selects neutral Turkish, `--lang en` selects English, and `DAYI_LANG` supplies a default. | Varsayılan Türkçede Dayı üslubu kullanılır. `--neutral` nötr Türkçe, `--lang en` İngilizce seçer. `DAYI_LANG` varsayılanı belirler. | [Language guide](../docs/USAGE.md#select-the-terminal-language) · [Language tests](../tests/test_cli_language.py) |
| Main | `--quiet` keeps flag output on stdout. `--format json --output -` streams a report to stdout. `--flag-exit-code` can distinguish a successful scan with no flag. | `--quiet` ile standart çıktıda yalnız flag'ler kalır. `--format json --output -` raporu standart çıktıya yazar. `--flag-exit-code`, flag bulunmayan başarılı bir taramayı ayırt edebilir. | [Stream and exit guide](../docs/USAGE.md#select-output-streams) · [CLI tests](../tests/test_cli_output.py) |
| Main | CLI scan JSON uses schema v3. Reports distinguish scan status and observed limits and can include integrity, artifact provenance and confidence. Offline HTML is available. | CLI tarama JSON'u v3 şemasını kullanır. Raporlar tarama durumunu ve kaydedilen sınırları ayırır. Bütünlük, çıkarım kaynak zinciri ve güven düzeyi de içerebilir. Çevrimdışı HTML raporu alınabilir. | [Report guide](../docs/REPORTING.md#versioned-json-reports) · [v3 schema](../dayi/schemas/report-v3.json) · [Schema tests](../tests/test_report_schema.py) · [HTML tests](../tests/test_html_report.py) |
| Main | Build a local non-root container from the repository. The documented scan disables networking and mounts the sample read-only. | Depodan kök yetkisi olmayan yerel bir konteyner imajı oluştur. Kılavuzdaki tarama ağı kapatır ve örneği salt okunur bağlar. | [Dockerfile](../Dockerfile) · [Container instructions](../docs/INSTALLATION.md#container) |
| Main | CTFd and Discord are optional. Their traffic is separate from local file analysis. Read the setup and transport limitations before enabling them. | CTFd ve Discord isteğe bağlıdır. Ağ trafiği yerel dosya analizinden ayrıdır. Etkinleştirmeden önce yapılandırma ve bağlantı sınırlarını oku. | [Integration guide](../docs/INTEGRATIONS.md#english) · [Türkçe](../docs/INTEGRATIONS.md#turkish) · [Notification limits](../tests/test_notification_limits.py) |

| Main | Optional `--redact` masks selected credentials and URL values in TXT and JSON reports, including JSON on stdout. Flag fields, terminal output and logs can still expose data. The CLI refuses combinations with HTML or Markdown writeups. Review the result before sharing. | İsteğe bağlı `--redact`, stdout'a yazılan JSON dahil TXT ve JSON raporlarında seçili kimlik bilgilerini ve URL değerlerini maskeler. Flag alanları, terminal çıktısı ve günlükler hassas veri içerebilir. HTML ve Markdown writeup ile birlikte kullanılamaz. Paylaşmadan önce raporu incele. | [Merged CLI contract](../dayi/cli.py) · [English scope and limits](../docs/REPORTING.md#redacted-reports---redact) · [Türkçe kapsam ve sınırlar](../docs/REPORTING.md#maskelenmiş-raporlar---redact) · [PR #37](https://github.com/MacallanTheRoot/DayiStegoSolver/pull/37) |

## Limitations to carry into both languages

| English | Türkçe | Evidence |
| --- | --- | --- |
| A pattern match is an observation. Review source evidence and challenge rules. OCR repairs can be candidates even when the summary contains a flag. | Desen eşleşmesi bir gözlemdir. Kaynak kanıtı ve yarışma kurallarını incele. Özette flag olsa da OCR düzeltmesi bir aday olabilir. | [Evidence confidence](../docs/REPORTING.md#evidence-confidence) · [Kanıtın güven düzeyi](../docs/REPORTING.md#kanıtın-güven-düzeyi) |
| Early stop, skipped tools, timeouts and input limits affect what was checked. “Completed” describes pipeline termination. Some limits are unrecorded. | Erken durma, atlanan araçlar, zaman aşımları ve girdi sınırları tarama kapsamını etkiler. “Completed”, tarama akışının sona erdiğini belirtir. Bazı sınırlar kayda geçmez. | [Scan status](../docs/REPORTING.md#scan-status) · [Analysis limits](../docs/REPORTING.md#analysis-limits) · [4.6.0 limitations](../RELEASE_NOTES_v4.6.0.md#known-limitations) |
| An input hash is a pre-scan path observation. Artifact relationships come from observed extraction and can be incomplete. | Girdi özeti, tarama öncesinde dosya yolundan alınan bir gözlemdir. Dosya ilişkileri gözlemlenen çıkarıma dayanır ve eksik olabilir. | [Integrity](../docs/REPORTING.md#input-integrity-and-output-paths) · [Provenance](../docs/REPORTING.md#extracted-artifact-provenance) · [Provenance tests](../tests/test_artifact_provenance.py) |
| Use a disposable VM or the documented local container for unknown inputs. Since v4.6.0, POSIX workers stop before reading input if a required resource limit fails. Worker access still depends on the user's environment and permissions. | Bilinmeyen girdiler için tek kullanımlık bir sanal makineyi veya kılavuzdaki yerel konteyneri kullan. v4.6.0'dan itibaren POSIX işçileri, gerekli bir kaynak sınırı uygulanamazsa girdiyi okumadan durur. İşçilerin erişimi kullanıcının ortamına ve izinlerine bağlıdır. | [Security model](../docs/SECURITY_MODEL.md#isolated-workers-on-linux) · [Linux'ta ayrı çalışan işçiler](../docs/SECURITY_MODEL.md#linuxta-ayrı-çalışan-işçiler) · [Policy](../SECURITY.md) |
| Synthetic fixtures let maintainers reproduce measurements. Use comparable runs before drawing conclusions about runtime or detection. | Sentetik örnekler, bakım ekibinin ölçümleri tekrarlamasına yardımcı olur. Süre veya tespit hakkında sonuç çıkarmak için karşılaştırılabilir çalıştırmalar kullan. | [Public benchmark methodology](../benchmarks/README.md) · [Benchmark guide](../docs/BENCHMARKS.md#english) |

Keep performance and coverage claims out of site copy unless the underlying
results are approved for publication and reproducible. Publish methodology
links and bounded feature descriptions. Use ordinary synthetic examples and
local assets. Keep the longer interpretation and troubleshooting material in
the bilingual guides.
