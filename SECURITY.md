# Security policy

[Türkçe](#güvenlik-politikası)

Dayı analyses untrusted CTF files. Reports about ways a crafted file, archive,
challenge directory or tool output can make Dayı do something it should not are
welcome.

## Supported versions

Security fixes are developed on `main` and shipped in the next release. The
latest stable release on the
[Releases page](https://github.com/MacallanTheRoot/DayiStegoSolver/releases) is
supported. There is no commitment to backport fixes to older releases.

| Version | Supported |
|---|---|
| `main` | Yes; fixes are developed here |
| Latest stable release | Yes; fixes ship in the next release |
| Older releases | No backport commitment |

Fixes on `main` that are not in a published release yet are listed under
*Unreleased* in `CHANGELOG.md`.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/MacallanTheRoot/DayiStegoSolver/security/advisories/new)
(the repository's **Security** tab; a GitHub account is required). Do not open
a public issue or pull request for a suspected vulnerability.

Please include:

- the Dayı version or commit, the Python version and the operating system;
- the command you ran;
- a minimal reproducer, preferably a small synthetic file or a script that
  generates one;
- what happened and what you expected.

Do not send private challenge files, real flags, CTFd tokens, Discord webhook
URLs or other credentials. Replace them with synthetic data.

There is no commitment to a response time or a remediation time. Fixed issues
are described in `CHANGELOG.md` and the release notes.

## Scope

In scope: Dayı's own code and its integration behaviour, for example

- bounds on file size, decompression, recursion, image size and run time;
- extraction paths, symbolic links and the per-scan workspace;
- how Dayı invokes external tools, optional Python packages and its isolated
  worker processes, and how it stops them;
- how Dayı finds and selects the writeup exporter (`--ctfshit-path`,
  `DAYI_CTFSHIT_PATH` or an installed package) and loads Python code, including
  from the current or challenge directory;
- report, writeup and log file writing, and how tool output is handled;
- handling of the CTFd token and Discord webhook URL.

Out of scope:

- defects confined to an external tool Dayı runs (such as steghide, binwalk,
  zsteg, exiftool or tesseract) or to an optional Python package; please
  report those to their maintainers;
- the trusted components listed under *Trust assumptions* behaving as their
  own code allows;
- missed flags and false positives without a security impact; report those
  as a normal [issue](https://github.com/MacallanTheRoot/DayiStegoSolver/issues).

## Trust assumptions

- Installed Python packages, and a writeup exporter that is installed or
  explicitly configured, run as trusted code. Dayı does not sandbox them.
- The user's account, environment variables and Python installation are
  trusted.
- Dayı is not a sandbox. Analyse unknown files in a disposable virtual machine
  or container.

The [security model](docs/SECURITY_MODEL.md#english) and
[analysis limits](docs/REPORTING.md#analysis-limits) guides describe what Dayı
limits and what it does not, including the remaining cases under
`python -m dayi` and the limits of custom `--flag` pattern checks.

---

# Güvenlik politikası

Dayı güvenilmeyen CTF dosyalarını analiz eder. Hazırlanmış bir dosyanın,
arşivin, challenge klasörünün veya araç çıktısının Dayı'ya yapmaması gereken
bir şey yaptırabildiği durumlarla ilgili bildirimler memnuniyetle karşılanır.

## Desteklenen sürümler

Güvenlik düzeltmeleri `main` dalında geliştirilir ve bir sonraki sürümle
yayımlanır.
[Releases sayfasındaki](https://github.com/MacallanTheRoot/DayiStegoSolver/releases)
en son kararlı sürüm desteklenir. Düzeltmelerin eski sürümlere geri taşınması
(backport) için bir taahhüt yoktur.

| Sürüm | Destek |
|---|---|
| `main` | Evet; düzeltmeler burada geliştirilir |
| En son kararlı sürüm | Evet; düzeltmeler bir sonraki sürümle yayımlanır |
| Eski sürümler | Backport taahhüdü yok |

`main` dalında olup henüz yayımlanmış bir sürümde bulunmayan düzeltmeler
`CHANGELOG.md` içinde *Unreleased* başlığı altında listelenir.

## Güvenlik açığı bildirme

Bildirimi GitHub'ın gizli güvenlik açığı bildirimi (private vulnerability
reporting) üzerinden yap:
[Report a vulnerability](https://github.com/MacallanTheRoot/DayiStegoSolver/security/advisories/new)
(deponun **Security** sekmesi; bir GitHub hesabı gerekir). Şüphelendiğin bir
güvenlik açığı için herkese açık issue veya pull request açma.

Şunları ekle:

- Dayı sürümü veya commit'i, Python sürümü ve işletim sistemi;
- çalıştırdığın komut;
- en küçük yeniden üretim örneği; tercihen küçük, sentetik bir dosya veya onu
  üreten bir betik;
- ne olduğu ve ne beklediğin.

Gizli challenge dosyaları, gerçek flag'ler, CTFd token'ları, Discord webhook
adresleri veya başka kimlik bilgileri gönderme; bunların yerine sentetik veri
kullan.

Yanıt süresi veya düzeltme süresi için bir taahhüt yoktur. Düzeltilen sorunlar
`CHANGELOG.md` ve sürüm notlarında açıklanır.

## Kapsam

Kapsamda: Dayı'nın kendi kodu ve entegrasyon davranışı, örneğin

- dosya boyutu, açma (decompression), özyineleme, görüntü boyutu ve çalışma
  süresi sınırları;
- çıkarma yolları, sembolik bağlantılar ve tarama başına çalışma alanı;
- Dayı'nın harici araçları, isteğe bağlı Python paketlerini ve izole worker
  süreçlerini nasıl çağırdığı ve nasıl durdurduğu;
- Dayı'nın writeup exporter'ını nasıl bulup seçtiği (`--ctfshit-path`,
  `DAYI_CTFSHIT_PATH` veya kurulu bir paket) ve bulunduğun klasör ya da
  challenge klasörü dahil Python kodunu nasıl yüklediği;
- rapor, writeup ve log dosyalarının yazılması ve araç çıktısının işlenmesi;
- CTFd token'ı ve Discord webhook adresinin işlenmesi.

Kapsam dışında:

- yalnızca Dayı'nın çalıştırdığı harici bir araçtaki (steghide, binwalk, zsteg,
  exiftool veya tesseract gibi) ya da isteğe bağlı bir Python paketindeki
  hatalar; bunları kendi bakımcılarına bildir;
- *Güven varsayımları* altında listelenen güvenilen bileşenlerin kendi
  kodlarının izin verdiği şekilde davranması;
- güvenlik etkisi olmayan kaçırılan flag'ler ve yanlış pozitifler; bunları
  normal bir [issue](https://github.com/MacallanTheRoot/DayiStegoSolver/issues)
  olarak bildir.

## Güven varsayımları

- Kurulu Python paketleri ve kurulu ya da açıkça yapılandırılmış bir writeup
  exporter'ı güvenilen kod olarak çalışır. Dayı onları sandbox içinde
  çalıştırmaz.
- Kullanıcının hesabı, ortam değişkenleri ve Python kurulumu güvenilir kabul
  edilir.
- Dayı bir sandbox değildir. Bilinmeyen dosyaları tek kullanımlık bir sanal
  makinede veya container'da analiz et.

[Güvenlik modeli](docs/SECURITY_MODEL.md#turkish) ve
[analiz sınırları](docs/REPORTING.md#analiz-sınırları) kılavuzları, `python -m dayi`
altında kalan durumlar ve özel `--flag` desen kontrollerinin sınırları dahil
olmak üzere Dayı'nın neyi sınırladığını ve neyi sınırlamadığını açıklar.
