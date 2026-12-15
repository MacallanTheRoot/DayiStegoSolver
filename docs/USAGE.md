# CLI usage / Komut satırı kullanımı

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

These examples use the [synthetic text file](../README.md#quick-start) and
v4.6.0 or a build from `main`. For v4.5.2, see the
[version comparison](../README.md#release-and-main).

### Select the terminal language

```bash
dayi scan sample.txt
dayi scan sample.txt --neutral
dayi scan sample.txt --lang en
DAYI_LANG=en dayi scan sample.txt
dayi scan --lang en --help
```

The default terminal and help use the Turkish Dayı persona. `--neutral`
chooses neutral Turkish, and `--lang en` chooses English. `--lang tr`
selects the persona unless `--neutral` is present. Explicit options override
`DAYI_LANG`. If both `--lang en` and `--neutral` are given, English wins.
`DAYI_LANG` accepts `tr` or `en`, ignoring surrounding whitespace and case.
An empty or unsupported environment value falls back to the default.
An unsupported explicit `--lang` value produces a command-line error (exit 2).
These controls also work with `doctor`, `plugins list`, and their help.
Report contents, machine-readable fields, confidence values, exit codes,
raw diagnostic details, and developer debug messages keep their contracts.

### Select output streams

```bash
dayi scan sample.txt --quiet --output quiet-report.txt > flags.txt 2> quiet.log
dayi scan sample.txt --format json --output - > report.json 2> scan.log
python -m json.tool report.json >/dev/null
```

- `--quiet` writes only reported flags to stdout, one per line, and still
  writes the named report. Warnings and errors go to stderr.
- `--format json --output -` sends exactly one JSON report to stdout when a
  report can be produced. Progress and warnings go to stderr. Adding
  `--quiet` suppresses routine progress and keeps warnings and errors.
  Fatal startup or scan errors can leave stdout empty.
- Both stream modes use UTF-8. Only the literal `-` selects JSON stdout.
  `--output ./-` names a file. When you also request `--writeup`, stream
  modes use the built-in Markdown renderer. Use a named report without
  `--quiet` for the optional exporter.
- Use separate files for shell redirects and each report, writeup, or log
  option. Dayı rejects a managed output that aliases redirected stdout.
  The shell opens files used in redirects. Use Dayı's named output if you
  want its [safe file publication](REPORTING.md#input-integrity-and-output-paths).

### Redact secrets in reports

```bash
dayi scan sample.txt --redact --output redacted-report.txt 2> scan.log
dayi scan sample.txt --redact --format json --output - > redacted.json 2> scan.log
python -m json.tool redacted.json >/dev/null
```

- `--redact` masks credential values, URL user info, query values and
  fragments, and the configured CTFd token and Discord webhook URL in TXT and
  JSON reports, including JSON on stdout, which stays one JSON document. Flags
  in flag fields are not masked.
- `--redact` with `--format html` or `--writeup` exits with code 2 before
  scanning and writes no file.
- Terminal output, stderr and `--log-file` are not redacted and can contain
  sensitive data, so treat `scan.log` above like an unredacted report.
- Coverage, over-masking and unrecognised formats are listed in
  [Redacted reports](REPORTING.md#redacted-reports---redact).

### Use the flag exit code

```bash
printf '%s\n' 'An ordinary synthetic note.' > no-flag.txt
dayi scan no-flag.txt --quiet --flag-exit-code --output no-flag-report.txt
printf '%s\n' "$?"
```

The example prints `2`. With `--flag-exit-code`, a successful scan with a
flag exits 0 and a successful scan without a flag exits 2. Without it, either
successful scan exits 0. Runtime and output errors exit 1 and cancellation
exits 130. Command-line usage errors can also exit 2. Apply this option to
an already valid command and consult the report when the difference matters.
The option works with quiet mode and JSON stdout.

### Scan a file with an unusual name

```bash
cp sample.txt sample.data
dayi scan sample.data --flag 'CTF\{[^}]+\}' --full-scan
dayi doctor --lang en
dayi plugins list --json
```

Routing uses file content. Give a bounded custom pattern when the challenge
uses a different flag form. `--full-scan` keeps scanning after the first
reported flag and still observes plugin eligibility and limits. See
[report status](REPORTING.md#scan-status) and
[custom pattern limitations](SECURITY_MODEL.md#custom-flag-patterns---flag).

### Run the AI pilot and render a saved trace

Use a build that includes the AI pilot and a synthetic input. The two providers can be selected explicitly.

```bash
dayi ai sample.txt --question "Find the marker." --provider test --output trace-test.json
dayi ai sample.txt --question "Find the marker." --provider auto --output trace-auto.json
```

`test` runs offline and chooses the local tools in a fixed order. `auto` selects
OpenAI when `OPENAI_API_KEY` is set to a nonblank value and uses `test` when it
is absent or blank. The OpenAI provider requires the `integration` extra.

Each OpenAI request includes the model, decision instructions and a schema
for selecting a tool. Its `input` contains the available tool IDs and their
descriptions, the question, the optional hint, the file size in bytes, and
any prior observations. Each observation includes the tool ID, status,
result index, return code, elapsed time, and bounded stdout and stderr
previews. Previews may contain text read from the file. The key is sent in
the authorization header. The request sets `store` to `false`.

```bash
dayi ai --trace trace-test.json --writeup-dir writeups
```

This reads the saved JSON locally and writes `writeup.tr.md` and
`writeup.en.md` without a provider call. `--provider`, `--output`, and
`--timeout` apply to live analysis and are rejected with `--trace`.

[Back to top](#english)

---

## Turkish

Örneklerde [sentetik metin dosyası](../README.md#hızlı-başlangıç) ile v4.6.0
veya `main` dalından derlenmiş paket kullanılır. v4.5.2 için
[sürüm karşılaştırmasına](../README.md#sürüm-ve-main) bak.

### Terminal dilini seç

```bash
dayi scan sample.txt
dayi scan sample.txt --neutral
dayi scan sample.txt --lang en
DAYI_LANG=en dayi scan sample.txt
dayi scan --lang en --help
```

Varsayılan terminal ve yardım Dayı üslubuyla Türkçedir. `--neutral` nötr
Türkçe, `--lang en` İngilizce seçer. `--lang tr`, `--neutral` yoksa Dayı
üslubunu seçer. Açık seçenekler `DAYI_LANG` değerinden önceliklidir.
`--lang en` ile `--neutral` birlikte verilirse İngilizce kullanılır.
`DAYI_LANG`, baştaki ve sondaki boşluklarla harf büyüklüğünü yok sayarak
`tr` veya `en` kabul eder. Ortam değeri boş ya da desteklenmiyorsa
varsayılana dönülür. Açıkça verilen desteklenmeyen `--lang` değeri komut
satırı hatasıdır (çıkış 2). Bu seçenekler `doctor`, `plugins list` ve
yardım çıktılarında da çalışır. Rapor içeriği, makinece okunabilir alanlar,
güven değerleri, çıkış kodları, ham tanı ayrıntıları ve geliştirici hata
ayıklama mesajları mevcut sözleşmelerini korur.

### Çıktı akışlarını seç

```bash
dayi scan sample.txt --quiet --output quiet-report.txt > flags.txt 2> quiet.log
dayi scan sample.txt --format json --output - > report.json 2> scan.log
python -m json.tool report.json >/dev/null
```

- `--quiet` standart çıktıda her satıra bir flag yazar ve belirtilen raporu
  yine üretir. Uyarı ve hatalar standart hata akışına gider.
- `--format json --output -` rapor üretilebildiğinde standart çıktıya tek
  bir JSON raporu yazar. İlerleme ve uyarılar standart hata akışına gider.
  `--quiet` eklemek olağan ilerleme mesajlarını gizler. Uyarılar ve hatalar
  görünür kalır. Başlangıçtaki veya taramadaki ciddi hatalar standart çıktıyı
  boş bırakabilir.
- İki akış modu da UTF-8 yazar. Yalnızca tam olarak `-` değeri JSON'u
  standart çıktıya yönlendirir. `--output ./-` bir dosyaya yazar.
  `--writeup` ile akış modları yerleşik Markdown oluşturucuyu kullanır.
  İsteğe bağlı dışa aktarıcı için `--quiet` vermeden dosyaya rapor yazdır.
- Kabuk yönlendirmeleri ile rapor, writeup ve log seçeneklerinin her biri
  için ayrı dosya kullan. Dayı, yönlendirilen standart çıktıyla aynı dosyaya
  işaret eden yönetilen bir hedefi reddeder. Yönlendirme dosyalarını kabuk
  açar. [Güvenli dosya yazımı](REPORTING.md#girdi-bütünlüğü-ve-çıktı-yolları)
  için Dayı'ya çıktı dosyasının adını ver.

### Raporlarda gizli değerleri maskele

```bash
dayi scan sample.txt --redact --output redacted-report.txt 2> scan.log
dayi scan sample.txt --redact --format json --output - > redacted.json 2> scan.log
python -m json.tool redacted.json >/dev/null
```

- `--redact`, TXT ve JSON raporlarında (tek bir JSON belgesi olarak kalan
  stdout JSON'u dahil) kimlik bilgisi değerlerini, URL kullanıcı bilgisi,
  sorgu değerleri ve parça kısmını ve yapılandırılmış CTFd token'ı ile Discord
  webhook URL'sini maskeler. Flag alanlarındaki flag'ler maskelenmez.
- `--redact`, `--format html` veya `--writeup` ile verilirse tarama başlamadan
  2 koduyla çıkar ve dosya yazmaz.
- Terminal çıktısı, stderr ve `--log-file` maskelenmez ve hassas veri
  içerebilir; yukarıdaki `scan.log` dosyasını maskelenmemiş bir rapor gibi
  koru.
- Kapsam, fazla maskeleme ve tanınmayan biçimler
  [Maskelenmiş raporlar](REPORTING.md#maskelenmiş-raporlar---redact)
  bölümünde listelenir.

### Flag çıkış kodunu kullan

```bash
printf '%s\n' 'An ordinary synthetic note.' > no-flag.txt
dayi scan no-flag.txt --quiet --flag-exit-code --output no-flag-report.txt
printf '%s\n' "$?"
```

Örnek `2` yazdırır. `--flag-exit-code` verilirse başarılı tarama flag
bulduğunda 0, bulamadığında 2 koduyla biter. Seçenek yoksa iki başarılı
durum da 0 döner. Çalışma ve çıktı hataları 1, iptal 130 döndürür. Komut
satırı kullanım hataları da 2 döndürebilir. Seçeneği geçerli bir komutla
kullan ve ayrım önemliyse rapora bak. Sessiz mod ve standart çıktıya JSON
ile birlikte çalışır.

### Alışılmadık ad taşıyan dosyayı tara

```bash
cp sample.txt sample.data
dayi scan sample.data --flag 'CTF\{[^}]+\}' --full-scan
dayi doctor --lang en
dayi plugins list --json
```

Yönlendirme dosya içeriğine göre yapılır. Challenge farklı bir flag biçimi
kullanıyorsa sınırlı bir özel desen ver. `--full-scan` ilk bildirilen
flag'den sonra taramayı sürdürür ve eklenti koşullarıyla sınırları korur.
[Tarama durumuna](REPORTING.md#tarama-durumu) ve
[özel desen sınırlarına](SECURITY_MODEL.md#özel-flag-desenleri---flag) bak.

### AI pilotunu çalıştır ve kayıtlı izden writeup üret

AI pilotunu içeren bir derleme ve sentetik girdi kullan. Sağlayıcıyı iki komutta da açıkça seçebilirsin.

```bash
dayi ai sample.txt --question "İşareti bul." --provider test --output trace-test.json
dayi ai sample.txt --question "İşareti bul." --provider auto --output trace-auto.json
```

`test` çevrimdışı çalışır ve yerel araçları sabit sırayla seçer.
`OPENAI_API_KEY` boş olmayan bir değer içeriyorsa `auto` OpenAI’ı seçer.
Değişken tanımlı değilse, boşsa veya yalnızca boşluk içeriyorsa `test` sağlayıcısını
kullanır. OpenAI sağlayıcısı için `integration` ek bağımlılığı gerekir.

Her OpenAI isteği model adını, karar talimatlarını ve araç seçimi şemasını
içerir. `input` alanında kullanılabilir araç kimlikleri ve açıklamaları,
soru, varsa ipucu, bayt cinsinden dosya boyutu ve önceki gözlemler bulunur.
Her gözlemde araç kimliği, durum, sonuç indeksi, çıkış kodu, geçen süre ve
sınırlı stdout ile stderr önizlemeleri yer alır. Önizlemeler dosyadan okunan
metni içerebilir. Anahtar yetkilendirme başlığında gönderilir. İstekte
`store` değeri `false` olarak ayarlanır.

```bash
dayi ai --trace trace-test.json --writeup-dir writeups
```

Bu komut kayıtlı JSON’u yerelde okur ve sağlayıcı çağrısı yapmadan
`writeup.tr.md` ile `writeup.en.md` üretir. Canlı analiz seçenekleri
`--provider`, `--output` ve `--timeout`, `--trace` ile birlikte reddedilir.

[Başa dön](#turkish)
