# Analysis capabilities / Analiz kapsamı

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

This guide describes v4.6.0 and the current `main` branch. See the [version comparison](../README.md#release-and-main) for what changed since v4.5.2.

### What it analyzes

| Area | Coverage |
|---|---|
| **Images** | JPEG, PNG, BMP, GIF, TIFF, WebP, PNM; metadata, strings, embedded files, LSB-oriented analysis, OCR, and QR |
| **Text steganography** | Bacon, whitespace, zero-width Unicode, homoglyphs, acrostic and structural channels, ghost text, Hex/Base64 nesting |
| **Documents** | DOCX/DOCM, XLSX/XLSM, PPTX/PPTM, ODT/ODS/ODP, and RTF concealment, metadata, comments, relationships, media, and embedded objects |
| **Archives** | ZIP discovery, bounded extraction, extensionless ZIP carving, contextual password attempts, streamed wordlists |
| **PDF** | Metadata, bounded page text, empty-password encrypted documents, flags, and passive artifacts |
| **OLE and macros** | Bounded VBA source extraction from supported OLE and OpenXML containers |
| **PCAP/PCAPNG** | Streamed Raw, ICMP, DNS, HTTP, flags, passive artifacts, and bounded carving of recognized payloads |
| **Passive artifacts** | URLs, IP addresses, conservative domains, credential hints, coordinates, and printable encoded hints |

#### Registered pipeline

The current registry describes:

- **22 registered plugins**
- **12 concurrent-phase operations**
- dynamic plugin discovery and validation
- clean degradation when optional runtimes are unavailable

Common integrations:

```text
exiftool · exiv2 · strings · binwalk · zsteg · steghide
stegseek · outguess · Tesseract · OpenCV/pyzbar/zbarimg
pypdf · oletools · Scapy
```

#### Advanced local analysis

The core `text_stego_scanner` works from detected text rather than filename
extensions. It scores zero-width Unicode, letter-case binary ASCII,
whitespace/SNOW, Bacon-style, homoglyph, acrostic/structural, ghost-text, and
nested Hex/Base64 candidates. Findings keep their plugin and decoder-chain
attribution. Analysis runs without network access; decoded content is data and
is never executed. ANSI/bidi/control characters are escaped before display.

Text analysis accepts at most **8 MiB** of source data, examines at most **4
million** decoded characters, retains at most **512 candidates**, limits each
candidate output to **64 KiB**, follows nested decoding to **depth 3**, and caps
aggregate decoded data at **16 MiB**.

Document analysis covers PDF, OpenXML/Office packages (DOCX/DOCM, XLSX/XLSM,
PPTX/PPTM), OLE/legacy documents when the optional parser supports them,
OpenDocument (ODT/ODS/ODP), RTF, and plain text routed to the appropriate local
analyzer. The `document_stego_scanner` inspects hidden styles, comments,
revisions, headers/footers, alt text, metadata, relationships, media, and
embedded objects. External relationships are reported only; macros, formulas,
fields, scripts, and embedded executables are never run or fetched.

OpenXML processing caps packages at **128 MiB**, members at **5,000**, each
member at **32 MiB**, aggregate uncompressed data at **256 MiB**, and each XML
member at **16 MiB**. Extraction caps media at **100**, embedded objects at
**50**, and recursive document traversal at **depth 3**. Results retain package
member and mechanism attribution. These analyzers are heuristic and
format/corpus dependent; they do not claim complete rendering or legacy-format
compatibility.

#### OCR and QR controls

Use `--ocr-lang` to select installed Tesseract languages and
`--ocr-exhaustive` for the slower bounded preprocessing schedule. OCR remains
heuristic: stylized, damaged, or low-contrast text may not decode. The schedule
accepts at most 20 source images, 20 variants and 30 invocations per image, and
**200 OCR invocations** overall. Each invocation is limited to **15 seconds**
and 1 MiB of text; aggregate OCR text is capped at 8 MiB. A source image is
limited to 64 MiB and 50 million decoded pixels. Large exhaustive inputs may
need a plugin timeout of 60 seconds or more, for example `--timeout 60`.

The passive `qr_scanner` uses OpenCV, pyzbar, and zbarimg backends when
available. Decoded QR URLs, commands, archives, and embedded data are reported
or analyzed within existing limits but are never opened, fetched, or executed.
The registered pipeline remains **22 registered plugins**, including **12
concurrent plugins**.

### Design principles

- **Content-based routing:** file signatures are preferred over filename extensions.
- **Bounded execution:** parsers, archives, OCR, documents, packets, recursion, and subprocesses have explicit limits.
- **Passive by default:** discovered URLs and commands are reported, not opened or executed.
- **No active document content:** macros, formulas, fields, embedded executables, and external relationships are never executed or fetched.
- **Deterministic reporting:** plugin order, attribution, and JSON-capable diagnostics support repeatable runs.
- **Graceful degradation:** missing optional tools reduce coverage without breaking the core CLI.

[Back to top](#english)

---

## Turkish

Bu kılavuz v4.6.0 sürümünü ve güncel `main` dalını anlatır. v4.5.2'den bu yana değişenler için [sürüm karşılaştırmasına](../README.md#sürüm-ve-main) bak.

### Neleri analiz eder?

| Alan | Kapsam |
|---|---|
| **Görseller** | JPEG, PNG, BMP, GIF, TIFF, WebP, PNM; metadata, strings, embedded dosyalar, LSB odaklı analiz, OCR ve QR |
| **Metin steganografisi** | Bacon, whitespace, zero-width Unicode, homoglyph, acrostic ve yapısal kanallar, ghost text, iç içe Hex/Base64 |
| **Dokümanlar** | DOCX/DOCM, XLSX/XLSM, PPTX/PPTM, ODT/ODS/ODP ve RTF gizleme yöntemleri, metadata, yorumlar, ilişkiler, medya ve embedded objeler |
| **Arşivler** | ZIP keşfi, sınırlı extraction, uzantısız ZIP carving, bağlamsal parola denemeleri, streamed wordlist |
| **PDF** | Metadata, sınırlı sayfa metni, boş parolalı şifreli belgeler, flag ve pasif artifact taraması |
| **OLE ve makrolar** | Desteklenen OLE ve OpenXML container'lardan sınırlı VBA source extraction |
| **PCAP/PCAPNG** | Streamed Raw, ICMP, DNS, HTTP, flag, pasif artifact ve tanınan payload carving |
| **Pasif artifact'ler** | URL, IP, kontrollü domain, credential hint, koordinat ve yazdırılabilir encoded hint |

#### Kayıtlı pipeline

Güncel Dayı:

- **22 kayıtlı plugin**
- **12 CONCURRENT aşama işlemi**
- dinamik plugin keşfi ve doğrulama
- optional runtime eksik olduğunda temiz degradation

Yaygın entegrasyonlar:

```text
exiftool · exiv2 · strings · binwalk · zsteg · steghide
stegseek · outguess · Tesseract · OpenCV/pyzbar/zbarimg
pypdf · oletools · Scapy
```

#### Gelişmiş yerel analiz

Çekirdek `text_stego_scanner`, dosya uzantısı yerine algılanan metin üzerinde
çalışır. Zero-width Unicode, harf büyüklüğüne dayalı binary ASCII,
whitespace/SNOW, Bacon-style, homoglyph, akrostiş/yapısal, ghost-text ve iç içe
Hex/Base64 adaylarını puanlar. Bulgular plugin ve decoder-chain attribution
bilgisini korur. Analiz ağ erişimi olmadan çalışır; çözülen içerik veri olarak
kalır ve çalıştırılmaz. ANSI/bidi/control karakterleri gösterimden önce escape
edilir.

Metin analizi en fazla **8 MiB** kaynak, **4 milyon** decoded karakter ve **512
aday** işler; aday çıktısını **64 KiB**, iç içe çözmeyi **depth 3** ve toplam
decoded veriyi **16 MiB** ile sınırlar.

Belge analizi PDF, OpenXML/Office paketleri (DOCX/DOCM, XLSX/XLSM, PPTX/PPTM),
optional parser desteklediğinde OLE/eski belgeler, OpenDocument (ODT/ODS/ODP),
RTF ve uygun yerel analizöre yönlendirilen düz metni kapsar.
`document_stego_scanner`; gizli stiller, yorumlar, revizyonlar, header/footer,
alt text, metadata, ilişkiler, medya ve gömülü nesneleri inceler. Harici
ilişkiler yalnızca raporlanır; makrolar, formüller, field'lar, scriptler ve
gömülü executable'lar çalıştırılmaz veya fetch edilmez.

OpenXML işlemleri paketleri **128 MiB**, üyeleri **5.000**, her üyeyi **32 MiB**,
toplam açılmış veriyi **256 MiB** ve her XML üyesini **16 MiB** ile sınırlar.
Extraction sırasında medya sayısı **100**, gömülü nesne sayısı **50** ve recursive
belge geçişi **depth 3** ile sınırlıdır. Bulgular paket üyesi ve mekanizma
attribution bilgisini korur. Bu analizler heuristic ve format/corpus bağımlıdır;
eksiksiz render veya eski-format uyumluluğu iddia etmez.

#### OCR ve QR kontrolleri

Kurulu Tesseract dillerini `--ocr-lang` ile seçin; daha yavaş fakat sınırlı
preprocessing planını `--ocr-exhaustive` ile açın. OCR heuristic bir analizdir;
stilize, hasarlı veya düşük kontrastlı metin çözülemeyebilir. Plan en fazla 20
kaynak görsel, görsel başına 20 variant ve 30 invocation, toplamda **200 OCR
invocation** çalıştırır. Her invocation **15 saniye** ve 1 MiB metinle, toplam
OCR metni 8 MiB ile sınırlıdır. Kaynak görsel sınırı 64 MiB ve 50 milyon decoded
pikseldir. Büyük exhaustive girdiler için `--timeout 60` gibi 60 saniye veya
daha uzun plugin timeout gerekebilir.

Pasif `qr_scanner`, hazır olduğunda OpenCV, pyzbar ve zbarimg backend'lerini
kullanır. QR'dan çözülen URL, komut, arşiv ve gömülü veriler mevcut sınırlar
içinde raporlanır veya incelenir; asla açılmaz, fetch edilmez veya çalıştırılmaz.
Kayıtlı pipeline **22 kayıtlı plugin** ve bunların **12 concurrent plugin**
işlemini korur.

### Tasarım ilkeleri

- **İçerik tabanlı yönlendirme:** dosya imzaları, dosya uzantısından önce gelir.
- **Sınırlı çalışma:** parser, arşiv, OCR, doküman, paket, recursion ve subprocess işlemleri açık limitlere sahiptir.
- **Varsayılan olarak pasif:** bulunan URL ve komutlar raporlanır; açılmaz veya çalıştırılmaz.
- **Aktif doküman içeriği yok:** makro, formül, field, embedded executable ve external relationship çalıştırılmaz veya fetch edilmez.
- **Deterministik raporlama:** plugin sırası, attribution ve JSON diagnostic çıktıları tekrarlanabilir çalışmayı destekler.
- **Temiz degradation:** optional araçların eksikliği core CLI'yi bozmaz.

[Başa dön](#turkish)
