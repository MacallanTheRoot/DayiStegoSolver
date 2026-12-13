# Security model / Güvenlik modeli

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

This guide describes v4.6.0 and the current `main` branch. See the [version comparison](../README.md#release-and-main) for what changed since v4.5.2. See the [security policy](../SECURITY.md) for vulnerability reporting.

### Security model

Dayı processes untrusted CTF files, so analysis is deliberately constrained. It rejects or limits path traversal, symlink escapes, decompression bombs, oversized archive members, excessive image dimensions, oversized OCR/PDF/Office/RTF/PCAP inputs, recursive decoding, unsafe terminal control data, and lingering subprocesses after timeouts.

No local forensic tool can provide a complete sandbox guarantee. Use a disposable VM or container for unknown files and keep third-party tools updated.

External tools start with resource limits that the programs they start inherit:
4 GiB of address space per process, 3,600 seconds of CPU time per process and
512 MiB per written file. If they cannot be applied, the tool is not started.
They bound the memory and CPU time of each tool process that misbehaves on a
crafted file and the size of each file it writes. They are not a sandbox, and they do not limit how
much binwalk extracts in total while it runs, how many processes a tool starts,
or what it can read. Dayı applies them with util-linux `prlimit`
(`/usr/bin/prlimit` or `/bin/prlimit`) and otherwise through a short-lived
Python process, which adds about 10 ms to each tool start. Lower limits that
already apply to Dayı are kept. `dayi doctor` version checks run without these
limits.

External tools and the programs they start do not receive `DAYI_CTFD_TOKEN`
or `DAYI_DISCORD_WEBHOOK_URL`. On POSIX systems (verified on Linux) Dayı's
isolated workers and the programs they start do not receive them either; a
short start-up step that replaces itself with the worker briefly holds them.
On Windows, workers still start with both variables. Other credentials in
your environment can still reach tools and workers. Run Dayı with an
environment that contains only credentials the scan needs.

#### Isolated workers on Linux

Parser workers and the custom flag-regex worker have deadlines and bounded
messages. The parser worker returns results through a restricted decoder
that accepts only permitted classes. The parent reconstructs errors from
data using a fixed set of exception types. Allowed result objects may still
carry unexpected field values and cause a plugin failure. A worker can end
the scan with `KeyboardInterrupt` (exit 130) or `SystemExit` (its exit code).

On POSIX, the Python parser worker, flag-regex worker, and multiprocessing
resource tracker start without the two integration secrets listed above.
Linux tests inspect their initial environment. Other POSIX platforms use the
same start-up path, which has been verified on Linux.

On POSIX, parser workers limit address space, CPU time, writes to 256 MiB per
file, and open descriptors to 64. The regex worker limits address space and
CPU time. Lower limits that already apply to Dayı are kept. If a limit cannot
be applied, the worker stops before it reads the input, as external tools do,
and the failure reaches Dayı in place of a result. Plugins handle it like any
other worker failure: PDF, OLE and PCAP report a skipped result, document and
text analysis an error result, and OCR an error for the image; QR decoding
treats it as no symbols found. The regex worker records a
`flag_regex_worker_failure` analysis limit and matches nothing. A CTFd or
Discord request sent through a worker is reported as a failed delivery. Windows has no
such limits, so workers there run without them.
Deadlines and process cleanup apply on every platform. Workers can read and write with the user's filesystem permissions and
can use the network. Prefer a disposable VM or the
[network-disabled container workflow](INSTALLATION.md#container). Treat
retained extracted files as untrusted and avoid opening them on the host.

Run Dayı through the installed `dayi` command. `python -m dayi` normally puts
the current directory first on Python's import path; Dayı removes that entry
before it imports optional modules such as Pillow or OpenCV, unless the `dayi`
package itself was loaded from the current directory (a source checkout).
Python imports the `dayi` package and its own start-up modules before any Dayı
code runs, so a `dayi/` directory or start-up module planted in the current
directory is outside this protection; `python -P -m dayi` (Python 3.11+)
avoids it. Isolated worker processes start a new interpreter in the current
directory. On Python 3.11 and newer they start with `PYTHONSAFEPATH=1` and do
not search the current directory. The setting is in Dayı's environment only
while a worker starts, so another program Dayı launches at that moment can
inherit it too, and each worker passes it on to the programs it starts. Python
3.10 has no such setting, and `python -E` ignores it; in those cases the
worker's start-up program removes the current-directory entry before it imports
`multiprocessing`. Plugins are loaded only from the installed `dayi.tools`
package. Installed Python packages and the optional writeup exporter run as
trusted code; Dayı does not sandbox them.

### Custom flag patterns (`--flag`)

*Time-limited matching in a separate worker was added in v4.6.0. v4.5.2
already accepted `--flag` patterns with the same validation.*

A custom pattern is a Python `re` regular expression. Python cannot interrupt
a running match, and a pattern that looks harmless, such as `F.*L.*A.*G.*\}`,
can run for minutes or longer on long, almost-matching text. Custom patterns
are therefore limited in two ways:

- **Validation** (unchanged from 4.5.2): patterns longer than 512 characters,
  back-references, lookaround and nested ambiguous repeats such as `(a+)+` are
  rejected before the scan starts (exit code 1). This check is a heuristic;
  passing it does not mean a pattern is fast.
- **Bounded execution**: every match of a custom pattern in Dayı's main
  process runs in a separate worker process, one per scan. A match gets at
  most 5 seconds, or less when the scan budget is almost used up; then the
  worker is killed and the next input gets a fresh one. All custom-pattern
  work in a scan (worker start-up, matching, communication and stopping a
  worker) shares a time budget of `--timeout` seconds; when it is used up, the
  remaining inputs are not searched with the pattern. The budget is capped at
  one hour: a larger or non-finite `--timeout` (`inf`, `nan`) gives
  custom-pattern matching a one-hour budget, while the tools keep their usual
  `--timeout`. Every wait for the worker during a match, including sending it
  an input and reading its results, ends at the per-match limit, and waiting
  for a worker to start ends after 30 seconds; a worker that stops responding
  is killed. A single input longer than 16 Mi characters is not
  searched (no current input source produces one).

Matching behaviour is unchanged: the same pattern and flags, the full matched
text, unique values in first-occurrence order, at most 1,024 per input. Flags
found before a match was stopped are kept, and early stop and `--full-scan`
work as before. The built-in pattern used without `--flag` is not affected.

A stopped or skipped match is not a "no flag" result. It is listed under
`analysis_limits` (see [Analysis limits](REPORTING.md#analysis-limits)); the scan still
ends as `completed` or `early_stopped`, and the tool result is not marked as
timed out.

Limitations:

- The worker adds a short start-up per scan and some inter-process overhead
  to every match of a custom pattern. The start-up counts against the budget,
  so a `--timeout` shorter than the worker start-up (a fraction of a second,
  longer on a loaded machine) leaves no time for custom-pattern matching in the
  main process; the skipped inputs are reported as
  `flag_regex_budget_exhausted`.
- A match made from the asyncio event loop blocks the loop until it ends. It
  can also first wait for another match in progress or for a worker start, so
  the wait is bounded by the time left in the scan budget rather than by the
  5-second per-match limit, and Ctrl+C can take that long to act. The scan
  budget itself can be exceeded once, by at most one worker start-up (up to
  30 seconds) plus stopping a worker (about one second). Starting the worker
  process and waiting for a killed worker to exit are bounded by the operating
  system rather than by these deadlines.
- If the Dayı process itself is killed (for example with SIGKILL) during a
  match, Dayı cannot stop the worker; its CPU-time limit (the budget plus
  7 seconds, at most about one hour) ends it.
- Programs that use `build_flag_pattern_config(...).compiled` outside
  `DayiRunner` get a 60-second budget for that object until they call
  `start_scan()`; `close()` stops the worker. The object provides only
  `pattern`, `flags` and `finditer` (full-match `group(0)`), not `search`,
  `match`, `findall` or `sub`. The worker is started with `spawn`, which
  imports the program's main module again, so a script must keep its scan
  call and other side effects under `if __name__ == "__main__":`. A
  `DayiRunner` plugin view kept after its scan ended is refused (reported as
  `flag_regex_worker_failure`) and cannot use the next scan's budget.
- OutGuess brute force accepts a candidate output only with strong evidence
  (the flag, a known file signature or readable text). If no candidate was
  accepted, at least one output was rejected and custom-pattern matching in
  that plugin was reduced, the result says `Bulunan şifre: Belirsiz` instead
  of `Yok`: a rejected output may have contained the flag. The candidate is
  still not accepted; the reduction is listed in `analysis_limits`. Steghide
  brute force does not depend on the pattern to accept a password.
- Text-steganography, document and pytesseract OCR analysis already run in
  isolated child processes. There the pattern is matched inside that child and
  is bounded only by that plugin's own timeout, not by the regex budget.
- Programs that pass their own `re.Pattern` to `DayiRunner`, or use
  `compile_pattern` directly, are not bounded; use
  `build_flag_pattern_config`.
- Bounded execution needs POSIX `poll()` (Linux is the supported platform).
  Without it, custom-pattern matching in the main process is turned off and
  reported as `flag_regex_worker_failure`.
- This bounds the time spent on custom-pattern matching. It is not a deadline
  for the whole scan (each tool keeps its own `--timeout`) and not a complete
  protection against denial of service.

[Back to top](#english)

---

## Turkish

Bu kılavuz v4.6.0 sürümünü ve güncel `main` dalını anlatır. v4.5.2'den bu yana değişenler için [sürüm karşılaştırmasına](../README.md#sürüm-ve-main) bak. Güvenlik açığı bildirmek için [güvenlik politikasına](../SECURITY.md#güvenlik-politikası) bak.

### Güvenlik modeli

Dayı güvenilmeyen CTF dosyalarını işler. Bu nedenle path traversal, symlink escape, decompression bomb, büyük arşiv üyeleri, aşırı görsel boyutları, büyük OCR/PDF/Office/RTF/PCAP girdileri, kontrolsüz recursive decoding, terminal control karakterleri ve timeout sonrası kalan subprocess'ler sınırlandırılır veya reddedilir.

Hiçbir yerel forensics aracı tam sandbox garantisi vermez. Bilinmeyen dosyaları disposable VM veya container içinde analiz et ve üçüncü taraf araçları güncel tut.

Harici araçlar, kendi başlattıkları programlara da geçen kaynak sınırlarıyla
başlar: süreç başına 4 GiB adres alanı, süreç başına 3.600 saniye CPU süresi ve
yazılan dosya başına 512 MiB. Sınırlar uygulanamazsa araç başlatılmaz.
Bu sınırlar, hazırlanmış bir dosyada hatalı davranan her araç sürecinin bellek
ve CPU süresini ve yazdığı her dosyanın boyutunu sınırlar. Bir sandbox
değildir; binwalk'un çalışırken toplamda ne kadar çıkardığını, bir aracın kaç
süreç başlattığını veya neyi okuyabildiğini sınırlamaz. Dayı bu sınırları
util-linux `prlimit` (`/usr/bin/prlimit` veya `/bin/prlimit`) ile, o yoksa kısa
ömürlü bir Python süreciyle uygular; bu her araç başlangıcına yaklaşık 10 ms
ekler. Dayı için zaten geçerli olan daha düşük sınırlar korunur. `dayi doctor`
sürüm kontrolleri bu sınırlar olmadan çalışır.

Harici araçlar ve onların başlattığı programlar `DAYI_CTFD_TOKEN` ve
`DAYI_DISCORD_WEBHOOK_URL` değişkenlerini almaz. POSIX sistemlerde (Linux'ta
doğrulandı) Dayı'nın izole worker'ları ve onların başlattığı programlar da bu
değişkenleri almaz; kendini worker ile değiştiren kısa bir başlangıç adımı
bunları kısa süreliğine tutar. Windows'ta worker'lar bu iki değişkenle
başlamaya devam eder.
Ortamındaki diğer kimlik bilgileri araçlara ve işçilere ulaşabilir.
Dayı'yı yalnız tarama için gereken kimlik bilgilerini içeren bir ortamda çalıştır.

#### Linux'ta ayrı çalışan işçiler

Ayrıştırıcı işçileri ve özel flag deseni işçisi süre ve mesaj boyutu sınırları
kullanır. Ana süreç, ayrıştırıcı işçisinin sonucunu yalnız izin verilen
sınıfları kabul eden bir çözücüyle okur. Hata verisini sabit bir istisna türü
kümesinden yeniden oluşturur. İzin verilen sonuç nesneleri yine de
beklenmedik alan değerleri taşıyabilir ve eklenti hatasına yol açabilir.
Bir işçi, `KeyboardInterrupt` (çıkış 130) veya `SystemExit` (seçtiği çıkış
kodu) ile taramayı sonlandırabilir.

POSIX'te ayrıştırıcı işçisi, flag deseni işçisi ve multiprocessing kaynak
izleyicisi yukarıdaki iki entegrasyon sırrı olmadan başlar. Linux testleri
bu süreçlerin ilk ortamını denetler. Diğer POSIX platformları da Linux'ta
doğrulanan aynı başlatma yolunu kullanır.

POSIX'te ayrıştırıcı işçileri adres alanını ve CPU süresini sınırlar, dosya
başına yazmayı 256 MiB ve açık dosya tanıtıcılarını 64 ile sınırlar. Desen
işçisi adres alanını ve CPU süresini sınırlar. Dayı'ya zaten uygulanan daha
düşük sınırlar korunur. Bir sınır uygulanamazsa işçi, harici araçlarda olduğu
gibi girdiyi okumadan durur ve hata, sonuç yerine Dayı'ya iletilir. Eklentiler
bunu diğer işçi hataları gibi ele alır: PDF, OLE ve PCAP atlandı sonucu,
belge ve metin analizi hata sonucu bildirir, OCR ise o görsel için hata
kaydeder; QR çözümleme bunu sembol bulunmadı olarak değerlendirir. Desen
işçisi `flag_regex_worker_failure` analiz sınırı kaydeder ve eşleşme yapmaz.
İşçi üzerinden gönderilen bir CTFd veya Discord isteği başarısız gönderim
olarak bildirilir. Windows'ta bu sınırlar yoktur; işçiler
orada bunlar olmadan çalışır. Süre sınırları ve süreç temizliği her platformda
uygulanır. İşçiler kullanıcının
dosya sistemi yetkileriyle okuyup yazabilir ve ağı kullanabilir. Tek
kullanımlık bir sanal makineyi veya [ağsız konteyneri](INSTALLATION.md#konteyner)
tercih et. Saklanan çıkarılmış dosyaları güvenilmeyen veri olarak ele al ve ana
makinede açmaktan kaçın.

Dayı'yı kurulu `dayi` komutuyla çalıştır. `python -m dayi` normalde bulunduğun
klasörü Python'un import yolunun başına koyar; Dayı, Pillow veya OpenCV gibi
isteğe bağlı modülleri içe aktarmadan önce bu girdiyi kaldırır. `dayi` paketinin
kendisi bulunduğun klasörden yüklendiyse (kaynak checkout) girdi kalır. Python,
Dayı kodu çalışmadan önce `dayi` paketini ve kendi başlangıç modüllerini içe
aktarır; bu yüzden bulunduğun klasöre bırakılmış bir `dayi/` klasörü veya
başlangıç modülü bu korumanın dışındadır. `python -P -m dayi` (Python 3.11+)
bunu önler. İzole worker süreçleri bulunduğun klasörde yeni bir yorumlayıcı
başlatır. Python 3.11 ve sonrasında bu süreçler `PYTHONSAFEPATH=1` ile başlar ve
bulunduğun klasörde modül aramaz. Bu ayar Dayı'nın ortamında yalnızca worker
başlarken bulunur; Dayı'nın o anda başlattığı başka bir program da onu
devralabilir ve her worker onu kendi başlattığı programlara aktarır. Python
3.10'da böyle bir ayar yoktur, `python -E` ise onu yok sayar; bu durumlarda
worker'ın başlangıç programı `multiprocessing`'i içe aktarmadan önce bulunduğun
klasör girdisini kaldırır. Eklentiler yalnızca kurulu `dayi.tools` paketinden
yüklenir. Kurulu Python paketleri ve isteğe bağlı writeup exporter'ı güvenilen
kod olarak çalışır; Dayı onları sandbox içinde çalıştırmaz.

### Özel flag desenleri (`--flag`)

*Ayrı bir işçide süre sınırlı eşleştirme v4.6.0 ile eklendi. v4.5.2 de
`--flag` desenlerini aynı doğrulamayla kabul ediyordu.*

Özel desen bir Python `re` düzenli ifadesidir. Python çalışmakta olan bir
eşleştirmeyi kesemez; `F.*L.*A.*G.*\}` gibi zararsız görünen bir desen, uzun ve
neredeyse eşleşen bir metinde dakikalarca veya daha uzun sürebilir. Bu yüzden
özel desenler iki şekilde sınırlandırılır:

- **Doğrulama** (4.5.2 ile aynı): 512 karakterden uzun desenler, geri
  referanslar, lookaround ve `(a+)+` gibi iç içe belirsiz tekrarlar tarama
  başlamadan reddedilir (çıkış kodu 1). Bu kontrol sezgiseldir; kontrolden
  geçmek desenin hızlı olduğu anlamına gelmez.
- **Sınırlı çalıştırma**: özel desenin Dayı ana sürecindeki her eşleştirmesi,
  tarama başına bir tane olan ayrı bir işçi süreçte çalışır. Bir eşleştirmeye
  en fazla 5 saniye, tarama bütçesi bitmek üzereyse daha az süre verilir;
  ardından işçi öldürülür ve sonraki girdi için yeni bir işçi başlatılır. Bir
  taramadaki tüm özel desen işleri (işçi başlatma, eşleştirme, süreçler arası
  iletişim ve işçiyi durdurma) `--timeout` saniyelik ortak bir süre bütçesini
  paylaşır; bütçe bitince kalan girdiler bu desenle aranmaz. Bütçe en fazla
  bir saattir: daha büyük veya sonlu olmayan bir `--timeout` (`inf`, `nan`)
  özel desen eşleştirmesine bir saatlik bütçe verir; araçlar `--timeout`
  değerini her zamanki gibi kullanır. Bir eşleştirme sırasında işçiye girdi
  gönderme ve sonuçlarını okuma dahil işçiyi her bekleyiş eşleştirme başına
  sınırda, bir işçinin başlamasını bekleme 30 saniyede biter; yanıt vermeyen
  bir işçi öldürülür. 16 Mi karakterden uzun tek bir girdi aranmaz
  (mevcut girdi kaynaklarının hiçbiri böyle bir girdi üretmez).

Eşleştirme davranışı değişmedi: aynı desen ve bayraklar, eşleşen metnin
tamamı, ilk görülme sırasına göre tekil değerler, girdi başına en fazla 1.024.
Bir eşleştirme durdurulmadan önce bulunan flag'ler korunur; erken durma ve
`--full-scan` eskisi gibi çalışır. `--flag` verilmeden kullanılan yerleşik
desen bundan etkilenmez.

Durdurulan veya atlanan bir eşleştirme "flag yok" sonucu değildir.
`analysis_limits` altında listelenir (bkz. [Analiz sınırları](REPORTING.md#analiz-sınırları));
tarama yine `completed` veya `early_stopped` olarak biter ve araç sonucu
zaman aşımına uğramış olarak işaretlenmez.

Sınırlamalar:

- İşçi, tarama başına kısa bir başlatma süresi ve özel desenin her
  eşleştirmesine bir miktar süreçler arası iletişim maliyeti ekler. Başlatma
  süresi bütçeden düşer; bu yüzden işçinin başlama süresinden (saniyenin bir
  kısmı, yüklü bir makinede daha uzun) kısa bir `--timeout`, ana süreçte özel
  desen eşleştirmesine süre bırakmaz; atlanan girdiler
  `flag_regex_budget_exhausted` olarak raporlanır.
- asyncio olay döngüsünden yapılan bir eşleştirme bitene kadar döngüyü
  bekletir. Önce sürmekte olan başka bir eşleştirmeyi veya bir işçinin
  başlamasını da bekleyebileceği için bu bekleme 5 saniyelik eşleştirme
  sınırıyla değil, tarama bütçesinde kalan süreyle sınırlıdır; Ctrl+C'nin
  etkisi bu kadar gecikebilir. Tarama bütçesi bir kez, en fazla bir işçi
  başlatması (en fazla 30 saniye) ile bir işçiyi durdurma (yaklaşık bir
  saniye) kadar aşılabilir. İşçi sürecinin başlatılması ve öldürülen bir
  işçinin çıkışının beklenmesi bu sürelerle değil, işletim sistemiyle
  sınırlıdır.
- Bir eşleştirme sırasında Dayı sürecinin kendisi öldürülürse (örneğin
  SIGKILL ile) işçiyi Dayı durduramaz; işçiyi CPU süresi sınırı (bütçe artı
  7 saniye, en fazla yaklaşık bir saat) sonlandırır.
- `build_flag_pattern_config(...).compiled` nesnesini `DayiRunner` dışında
  kullanan programlar, `start_scan()` çağırana kadar o nesne için 60 saniyelik
  bir bütçe alır; `close()` işçiyi durdurur. Nesne yalnız `pattern`, `flags` ve
  `finditer` (tam eşleşme, `group(0)`) sağlar; `search`, `match`, `findall`
  veya `sub` sağlamaz. İşçi `spawn` ile başlatılır ve bu, programın ana
  modülünü yeniden içe aktarır; bu yüzden bir betik tarama çağrısını ve diğer
  yan etkili kodunu `if __name__ == "__main__":` altında tutmalıdır. Taraması
  bitmiş bir `DayiRunner` eklenti görünümü sonradan kullanılırsa reddedilir
  (`flag_regex_worker_failure` olarak raporlanır) ve sonraki taramanın
  bütçesini kullanamaz.
- OutGuess kaba kuvvet denemesi bir aday çıktıyı yalnız güçlü kanıtla (flag,
  bilinen bir dosya imzası veya okunabilir metin) kabul eder. Hiçbir aday
  kabul edilmediyse, en az bir çıktı reddedildiyse ve o eklentide özel desen
  eşleştirmesi azaldıysa sonuç `Yok` yerine `Bulunan şifre: Belirsiz` der:
  reddedilen bir çıktıda flag olabilir. Aday yine kabul edilmez; azalma
  `analysis_limits` altında listelenir. Steghide kaba kuvvet denemesi bir
  parolayı kabul etmek için desene bağlı değildir.
- Metin steganografisi, belge ve pytesseract OCR analizi zaten yalıtılmış
  alt süreçlerde çalışır. Orada desen o alt süreçte eşleştirilir ve yalnız o
  eklentinin kendi zaman aşımıyla sınırlanır, regex bütçesiyle değil.
- `DayiRunner`'a kendi `re.Pattern` nesnesini veren veya `compile_pattern`'ı
  doğrudan kullanan programlar sınırlanmaz; `build_flag_pattern_config`
  kullanılmalıdır.
- Sınırlı çalıştırma POSIX `poll()` gerektirir (desteklenen platform
  Linux'tur). Bu olmadan ana süreçte özel desen eşleştirmesi kapatılır ve
  `flag_regex_worker_failure` olarak raporlanır.
- Bu, özel desen eşleştirmesine harcanan süreyi sınırlar. Taramanın tamamı
  için bir süre sınırı değildir (her araç kendi `--timeout` değerini kullanır)
  ve hizmet engellemeye karşı tam bir koruma değildir.

[Başa dön](#turkish)
