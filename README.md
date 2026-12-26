[English](#english) · [Türkçe](#turkish)

<a id="top"></a>

# Dayı Stego Solver

[![Latest GitHub release](https://img.shields.io/github/v/release/MacallanTheRoot/DayiStegoSolver)](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)
[![CI on main](https://github.com/MacallanTheRoot/DayiStegoSolver/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MacallanTheRoot/DayiStegoSolver/actions/workflows/ci.yml?query=branch%3Amain)
[![Python 3.10–3.13](https://img.shields.io/badge/Python-3.10%E2%80%933.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## English

Dayı is a local steganography and file-forensics CLI for CTFs. It identifies
files by content, runs relevant analyzers, extracts artifacts, and reports
flag matches with their sources. It covers common image, archive, text,
document, PDF, OLE, QR and PCAP formats. The core uses the Python standard
library. Optional packages and native tools extend coverage.

[![Launch video poster: Dayı at his inspection booth](media/dayi-launch.jpg)](media/dayi-launch.mp4)

[Watch the launch video](media/dayi-launch.mp4) (23 seconds, in Turkish, with
sound). It uses a synthetic sample file and selected lines from a v4.6.0 scan.

[Live site](https://macallantheroot.github.io/DayiStegoSolver/en.html) · [Install](#installation) · [First scan](#quick-start) ·
[Release versus main](#release-and-main) · [Guides](#documentation)

### Installation

Use Python **3.10–3.13**. The commands use `python3.13`. Substitute your
supported interpreter if it has a different name. From the
[latest GitHub release](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest),
download the wheel, source archive, and `SHA256SUMS` into a new, empty
directory. From that directory on Linux:

```bash
sha256sum --check --strict SHA256SUMS
```

Continue only if **both** files report `OK`. The next commands take the wheel's
name from the verified `SHA256SUMS`, so they install the file you just checked
whatever its version. `dayi --version` prints the version in that name.

```bash
wheel=$(awk '$2 ~ /\.whl$/ { print $2 }' SHA256SUMS)
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install "./$wheel"
dayi --version
dayi doctor
```

For the current development branch, the source archive, optional tools, or
Docker, see the [installation guide](docs/INSTALLATION.md#english).

### Quick start

In a scratch directory, create a small text file with an inert flag and scan
it. This works in the published release and on `main`.

```bash
printf '%s\n' 'CTF{dayi_demo}' > sample.txt
dayi scan sample.txt --output first-report.txt
```

Look for `CTF{dayi_demo}` in the terminal and in `first-report.txt`. A flag is
a reported match. Use its evidence and your challenge rules to verify the
answer. Missing optional tools can reduce coverage. Run `dayi doctor` for
local diagnostics or `dayi plugins list` for the plugin inventory.

### Release and main

Each release prints its own version: v4.6.0 prints `dayi 4.6.0`. A build
from `main` can print a version that is not published yet. Use the release tag
or the Git commit you installed to tell them apart. See the
[4.6.0 release notes](RELEASE_NOTES_v4.6.0.md) and [changelog](CHANGELOG.md).
The table lists what v4.6.0 added to v4.5.2.

| Workflow | v4.5.2 | v4.6.0 |
| --- | --- | --- |
| Analysis | Stops on the first reported flag | Same default, with opt-in `--full-scan` |
| Terminal | Default Turkish persona | Adds `--neutral`, `--lang en`, and `DAYI_LANG` |
| Output | Named TXT and unversioned JSON, optional Markdown writeup | JSON v3 with provenance and confidence, offline HTML, `--quiet`, JSON stdout, and opt-in `--redact` for TXT and JSON |
| Exit status | 0 for a successful scan, typically 1 for runtime errors, 130 for cancellation | Adds opt-in `--flag-exit-code` (2 for a successful scan with no flag) |
| Distribution | GitHub wheel, sdist, and checksums | Also builds a local container and produces checksummed CI archives |

From v4.6.0, for a flag-only terminal result or one machine-readable report:

```bash
dayi scan sample.txt --lang en --quiet --output quiet-report.txt
dayi scan sample.txt --format json --output - > report.json
python -m json.tool report.json >/dev/null
```

The first command prints flags and writes its TXT report. The second sends
the JSON report to stdout and terminal messages to stderr. The host shell
owns the redirected file.

### Documentation

| What you want to do | Guide |
| --- | --- |
| Verify a download, install from source, or run Docker | [Installation and container](docs/INSTALLATION.md#english) |
| Change language, output mode, or exit status | [CLI usage](docs/USAGE.md#english) |
| Read an HTML or JSON report, assess evidence, or interpret scan limits | [Reports](docs/REPORTING.md#english) |
| Check formats, analyzers, and optional dependencies | [Analysis capabilities](docs/ANALYSIS.md#english) |
| Understand Linux worker limits or write custom flag patterns | [Security model](docs/SECURITY_MODEL.md#english) |
| Configure CTFd, Discord, or an optional Markdown exporter | [Integrations](docs/INTEGRATIONS.md#english) |
| Generate a synthetic corpus or measure a run | [Benchmarks](docs/BENCHMARKS.md#english) |

For regular bugs and questions, use [GitHub Issues](https://github.com/MacallanTheRoot/DayiStegoSolver/issues).
Report suspected vulnerabilities through the [security policy](SECURITY.md).
See [Contributing](CONTRIBUTING.md) and the [MIT License](LICENSE).

[Back to top](#top) · [Türkçe](#turkish)

---

<a id="türkçe-dokümantasyon"></a>

## Turkish

*Hallederiz yeğenim.*

Dayı, CTF'ler için yerel bir steganografi ve dosya analizi komut satırı
aracıdır. Dosyanın türünü içeriğinden belirler, ilgili analizleri çalıştırır,
dosyaları çıkarır ve flag eşleşmelerini kaynaklarıyla raporlar. Görsel,
arşiv, metin, belge, PDF, OLE, QR ve PCAP biçimlerini kapsar. Çekirdek Python
standart kütüphanesini kullanır. İsteğe bağlı paket ve araçlar kapsamı genişletir.

[![Tanıtım videosunun kapağı: Dayı denetim kulübesinde](media/dayi-launch.jpg)](media/dayi-launch.mp4)

[Tanıtım videosunu izle](media/dayi-launch.mp4) (23 saniye, sesli). Videoda
sentetik bir örnek dosya ve v4.6.0 taramasından seçilmiş satırlar kullanılır.

[Canlı site](https://macallantheroot.github.io/DayiStegoSolver/) · [Kurulum](#kurulum) · [İlk tarama](#hızlı-başlangıç) ·
[Sürüm ve main](#sürüm-ve-main) · [Kılavuzlar](#kılavuzlar)

### Kurulum

Python **3.10–3.13** kullan. Komutlar `python3.13` kullanır. Desteklenen
yorumlayıcın farklı bir adla kuruluysa komutlarda o adı kullan.
[Son GitHub sürümünün](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)
wheel dosyasını, kaynak arşivini ve `SHA256SUMS` dosyasını yeni ve boş bir
klasöre indir. Linux'ta o klasörden çalıştır:

```bash
sha256sum --check --strict SHA256SUMS
```

Yalnızca **iki** dosya da `OK` olarak doğrulanırsa devam et. Sonraki komutlar
wheel dosyasının adını doğrulanan `SHA256SUMS` listesinden alır. Böylece sürümü
ne olursa olsun az önce doğruladığın dosya kurulur. `dayi --version` bu
dosya adındaki sürümü yazar.

```bash
wheel=$(awk '$2 ~ /\.whl$/ { print $2 }' SHA256SUMS)
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install "./$wheel"
dayi --version
dayi doctor
```

Güncel geliştirme dalı, kaynak arşivi, ek araçlar ve Docker için
[kurulum kılavuzuna](docs/INSTALLATION.md#turkish) bak.

### Hızlı başlangıç

Geçici bir klasörde örnek flag içeren küçük bir metin dosyası oluştur ve tara.
Komut hem yayımlanan sürümde hem `main` dalında çalışır.

```bash
printf '%s\n' 'CTF{dayi_demo}' > sample.txt
dayi scan sample.txt --output first-report.txt
```

Terminalde ve `first-report.txt` içinde `CTF{dayi_demo}` ifadesini ara.
Flag, raporlanan bir eşleşmedir. Yanıtı doğrulamak için kanıtı ve yarışmanın
kurallarını incele. İsteğe bağlı araçlar eksikse kapsam daralabilir.
Yerel tanı için `dayi doctor`, eklenti listesi için `dayi plugins list` çalıştır.

### Sürüm ve main

Her sürüm kendi numarasını yazar: v4.6.0 `dayi 4.6.0` yazar. `main` dalından
kurulan paket henüz yayımlanmamış bir sürüm numarası yazabilir. Ayırt etmek
için kurduğun sürüm etiketine veya Git commit kimliğine bak.
[4.6.0 sürüm notlarına](RELEASE_NOTES_v4.6.0.md) ve [değişiklik günlüğüne](CHANGELOG.md) göz at.
Tablo, v4.6.0'ın v4.5.2'ye eklediklerini gösterir.

| İş akışı | v4.5.2 | v4.6.0 |
| --- | --- | --- |
| Analiz | İlk bildirilen flag'de durur | Aynı varsayılan davranış, isteğe bağlı `--full-scan` |
| Terminal | Dayı üslubuyla Türkçe | Ek olarak `--neutral`, `--lang en` ve `DAYI_LANG` |
| Çıktı | Dosyaya TXT ve sürümsüz JSON, isteğe bağlı Markdown | Kaynak zinciri ve güven bilgisiyle JSON v3, çevrimdışı HTML, `--quiet`, standart çıktıya JSON ve TXT ile JSON için isteğe bağlı `--redact` |
| Çıkış durumu | Başarılı taramada 0, çalışma hatasında genellikle 1, iptalde 130 | Ek olarak isteğe bağlı `--flag-exit-code` (başarılı taramada flag yoksa 2) |
| Dağıtım | GitHub'da wheel, kaynak arşivi ve sağlama toplamları | Ek olarak yerel konteyner derlemesi ve CI sağlama toplamlı arşivleri |

v4.6.0 ile, terminalde yalnızca flag'leri görmek veya tek bir
makinece okunabilir rapor almak için:

```bash
dayi scan sample.txt --lang en --quiet --output quiet-report.txt
dayi scan sample.txt --format json --output - > report.json
python -m json.tool report.json >/dev/null
```

İlk komut flag'leri gösterir ve TXT raporunu yazar. İkinci komut JSON
raporunu standart çıktıya, terminal mesajlarını standart hata akışına
gönderir. Yönlendirilen dosyayı kabuk yazar.

### Kılavuzlar

| Yapmak istediğin | Kılavuz |
| --- | --- |
| İndirmeyi doğrula, kaynaktan kur veya Docker çalıştır | [Kurulum ve konteyner](docs/INSTALLATION.md#turkish) |
| Dili, çıktı modunu veya çıkış durumunu değiştir | [Komut satırı kullanımı](docs/USAGE.md#turkish) |
| HTML veya JSON raporunu oku, kanıtı ve analiz sınırlarını yorumla | [Raporlar](docs/REPORTING.md#turkish) |
| Biçimleri, analizleri ve isteğe bağlı bağımlılıkları incele | [Analiz kapsamı](docs/ANALYSIS.md#turkish) |
| Linux işçi sınırlarını ve özel flag desenlerini öğren | [Güvenlik modeli](docs/SECURITY_MODEL.md#turkish) |
| CTFd, Discord veya isteğe bağlı Markdown dışa aktarıcısını yapılandır | [Entegrasyonlar](docs/INTEGRATIONS.md#turkish) |
| Sentetik veri kümesi üret veya taramaları ölç | [Kıyaslamalar](docs/BENCHMARKS.md#turkish) |

Olağan hatalar ve sorular için [GitHub Issues](https://github.com/MacallanTheRoot/DayiStegoSolver/issues)
sayfasını kullan. Olası güvenlik açıkları için [güvenlik politikasını](SECURITY.md#güvenlik-politikası)
izle. [Katkı kılavuzuna](CONTRIBUTING.md) ve [MIT Lisansı'na](LICENSE) göz at.

[Başa dön](#top) · [English](#english)

Developed by [MacallanTheRoot](https://github.com/MacallanTheRoot).
