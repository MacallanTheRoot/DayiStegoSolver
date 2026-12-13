# Installation and Docker / Kurulum ve Docker

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

### Verify a published download

The [GitHub release](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)
contains both Python archives and `SHA256SUMS`. Use a new directory and download all
three assets from the same release before installing. The manifest covers the
wheel and sdist, so each must be present.

```bash
sha256sum --check --strict SHA256SUMS
```

Both entries should say `OK`. Stop if a file is missing or verification fails.
This checks downloaded bytes against the release manifest. Get the manifest
from the trusted release page as well. CI archives have their own manifests,
even when they use the same filenames and version.

For the wheel, follow the [README install steps](../README.md#installation).
To use the source archive instead, activate the same virtual environment and
substitute these commands. They take the archive's name from the verified
`SHA256SUMS`. Pip builds a wheel from the source and can download its build
dependencies.

```bash
sdist=$(awk '$2 ~ /\.tar\.gz$/ { print $2 }' SHA256SUMS)
python -m pip install "./$sdist"
```

### Install current main

Use Python 3.10–3.13. The example uses `python3.13`. Substitute your
supported interpreter if it has a different name. The core has no mandatory
third-party runtime dependencies. Installation uses Python build tools.
In a new directory:

```bash
git clone --branch main https://github.com/MacallanTheRoot/DayiStegoSolver.git
cd DayiStegoSolver
git rev-parse HEAD
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install .
dayi --version
dayi doctor
```

Record the commit if you need to reproduce the installation.
The checkout gives you the updated CLI and reports described in these guides.
Editable developer setup lives in [CONTRIBUTING.md](../CONTRIBUTING.md).

### Add analysis capabilities

From a source checkout with its environment activated:

```bash
python -m pip install '.[ui,ocr,qr,pdf,ole,pcap,integration]'
dayi doctor
dayi plugins list
```

Install native tools separately with your Linux distribution's package manager.
Common package names on Debian-derived systems are `libimage-exiftool-perl`,
`exiv2`, `binutils`, `binwalk`, `steghide`, `outguess`, `tesseract-ocr`, and
`zbar-tools`. Package availability and versions vary. For StegSeek or zsteg
where they are unavailable, follow the
[StegSeek](https://github.com/RickdeJager/stegseek#wrench-installation) and
[zsteg](https://github.com/zed-0xff/zsteg#installation) installation instructions.
Use `dayi doctor` to see what Dayı found and which checks need attention.
The [analysis guide](ANALYSIS.md#english) describes what those tools enable.

### Container

From the `main` source checkout, build the image and run its installed `dayi`
entry point. These commands need a working Docker daemon. The image runs as
UID 10001 and GID 10001, so the mounted directory and input must be readable
by that user. The mount contains only the synthetic input.

```bash
docker build -t dayi-local .
docker run --rm --network none --read-only --tmpfs /tmp dayi-local doctor --json
mkdir -p dayi-sample
printf '%s\n' 'CTF{dayi_demo}' > dayi-sample/sample.txt
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$PWD/dayi-sample:/data:ro" dayi-local scan /data/sample.txt \
  --format json --output - > container-report.json
python3 -m json.tool container-report.json >/dev/null
```

The build can use the network to retrieve dependencies. The example scans
with networking disabled, a read-only root and input, and a writable `/tmp`
for workspaces. The shell writes `container-report.json` on the host. The
image includes the core and Debian-packaged native tools. A Python install
with extras can provide additional backends. See the
[security model](SECURITY_MODEL.md#english) and the
[Dockerfile](https://github.com/MacallanTheRoot/DayiStegoSolver/blob/main/Dockerfile) in the repository.

### Build and verify local archives

From a clean `main` checkout with its virtual environment active and an
absent or empty `dist` directory, build the wheel and sdist. The maintainer
command validates the archive pair and publishes a fresh `SHA256SUMS`.
Keep any previous distribution and manifest in a separate directory.

```bash
python -m pip install 'build>=1.2.1'
python -m build
python scripts/validate_distribution.py --dist-dir dist --write-checksums
python scripts/validate_distribution.py --dist-dir dist --verify-checksums
(cd dist && sha256sum --check --strict SHA256SUMS)
```

[Back to top](#english)

---

## Turkish

### Yayımlanan indirmeyi doğrula

[GitHub sürümünde](https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest)
iki Python arşivi ve `SHA256SUMS` bulunur. Yeni bir klasöre aynı sürümün üç
dosyasını da indir ve sonra kuruluma geç. Liste hem wheel hem kaynak arşivini
kapsadığı için iki arşiv de klasörde bulunmalı.

```bash
sha256sum --check --strict SHA256SUMS
```

Her iki dosya için `OK` görmelisin. Dosya eksikse veya doğrulama başarısızsa
dur. Bu işlem indirilen baytları sürümün sağlama listesiyle karşılaştırır.
Listeyi de güvendiğin sürüm sayfasından al. CI arşivleri aynı dosya adlarını
ve sürümü kullansa bile kendi sağlama listelerine sahiptir.

Wheel için [README kurulumunu](../README.md#kurulum) izle. Kaynak arşivini
tercih edersen aynı sanal ortamı etkinleştir ve kurulumda aşağıdaki
komutları kullan. Komutlar arşivin adını doğrulanan `SHA256SUMS` listesinden
alır. Pip kaynaktan wheel üretir ve derleme bağımlılıklarını indirebilir.

```bash
sdist=$(awk '$2 ~ /\.tar\.gz$/ { print $2 }' SHA256SUMS)
python -m pip install "./$sdist"
```

### Güncel main dalını kur

Python 3.10–3.13 kullan. Örnek `python3.13` kullanır. Desteklenen
yorumlayıcın farklı bir adla kuruluysa komutlarda o adı kullan. Çekirdeğin
zorunlu üçüncü taraf çalışma zamanı bağımlılığı yoktur. Kurulumda Python
derleme araçları kullanılır. Yeni bir klasörde çalıştır:

```bash
git clone --branch main https://github.com/MacallanTheRoot/DayiStegoSolver.git
cd DayiStegoSolver
git rev-parse HEAD
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install .
dayi --version
dayi doctor
```

Kurulumu tekrarlamak için commit kimliğini kaydet. Bu kaynak kurulumu,
kılavuzlardaki güncel CLI ve raporları içerir. Düzenlenebilir kurulum için
[katkı kılavuzuna](../CONTRIBUTING.md) bak.

### Analiz kapsamını genişlet

Kaynak deposunda sanal ortam etkinken çalıştır:

```bash
python -m pip install '.[ui,ocr,qr,pdf,ole,pcap,integration]'
dayi doctor
dayi plugins list
```

Yerel araçları Linux dağıtımının paket yöneticisiyle ayrıca kur.
Debian tabanlı sistemlerde yaygın adlar `libimage-exiftool-perl`, `exiv2`,
`binutils`, `binwalk`, `steghide`, `outguess`, `tesseract-ocr` ve
`zbar-tools`. Paketlerin varlığı ve sürümü dağıtıma göre değişir.
Dağıtımında yoksa [StegSeek](https://github.com/RickdeJager/stegseek#wrench-installation)
ve [zsteg](https://github.com/zed-0xff/zsteg#installation) kurulum talimatlarını izle.
Dayı'nın bulduğu araçları ve eksikleri görmek için `dayi doctor` çalıştır.
Araçların neler sağladığı [analiz kılavuzunda](ANALYSIS.md#turkish) açıklanır.

### Konteyner

`main` kaynak deposundan imajı derle ve kurulu `dayi` komutunu çalıştır.
Komutlar çalışan bir Docker servisi gerektirir. İmaj UID 10001 ve GID 10001
ile çalışır. Bağlanan klasör ve girdi bu kullanıcı tarafından okunabilmeli.
Bağlantı yalnız sentetik girdiyi içeren klasörü kapsar.

```bash
docker build -t dayi-local .
docker run --rm --network none --read-only --tmpfs /tmp dayi-local doctor --json
mkdir -p dayi-sample
printf '%s\n' 'CTF{dayi_demo}' > dayi-sample/sample.txt
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$PWD/dayi-sample:/data:ro" dayi-local scan /data/sample.txt \
  --format json --output - > container-report.json
python3 -m json.tool container-report.json >/dev/null
```

Derleme bağımlılıkları almak için ağı kullanabilir. Örnek taramada ağ
kapalıdır, kök dosya sistemi ve girdi salt okunurdur, çalışma alanları için
`/tmp` yazılabilir. `container-report.json` dosyasını ana makinenin kabuğu
yazar. İmaj, çekirdeği ve Debian ile paketlenen yerel araçları içerir.
Ek Python paketleri başka arka uçlar sunabilir.
[Güvenlik modeline](SECURITY_MODEL.md#turkish) ve depodaki
[Dockerfile'a](https://github.com/MacallanTheRoot/DayiStegoSolver/blob/main/Dockerfile) bak.

### Yerel arşivleri oluştur ve doğrula

Temiz bir `main` kaynak deposunda sanal ortam etkinken ve `dist` klasörü
yokken veya boşken wheel ve kaynak arşivini oluştur. Bakım komutu iki arşivi
doğrular ve yeni bir `SHA256SUMS` yazar. Önceki arşivleri ve sağlama
listelerini ayrı bir klasörde tut.

```bash
python -m pip install 'build>=1.2.1'
python -m build
python scripts/validate_distribution.py --dist-dir dist --write-checksums
python scripts/validate_distribution.py --dist-dir dist --verify-checksums
(cd dist && sha256sum --check --strict SHA256SUMS)
```

[Başa dön](#turkish)
