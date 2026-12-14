"""Messages for the CLI and terminal presentation."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Literal

from dayi.message_translations import TRANSLATIONS

MessageMode = Literal["tr", "neutral", "en"]
_mode: ContextVar[MessageMode] = ContextVar("dayi_message_mode", default="tr")


def message_mode() -> MessageMode:
    """Return the presentation mode for the current invocation."""
    return _mode.get()


@contextmanager
def use_message_mode(mode: MessageMode) -> Iterator[None]:
    """Keep the selected presentation local to a CLI invocation and its tasks."""
    token = _mode.set(mode)
    try:
        yield
    finally:
        _mode.reset(token)

_TR: dict[str, str] = {
    # CLI
    "cli.help.brute_force_limit": (
        "Python brute-force araçları (steghide_bf, outguess_bf) için denenecek maksimum şifre sayısı. 0 ="
        " sınırsız (tehlikeli!). Varsayılan: 1000. stegseek sınırı yok, onunla dene."
    ),
    "cli.help.challenge_id": "CTFd challenge ID'si. Flag bu challenge'a karşı gönderilir.",
    "cli.help.challenge_name": "Challenge adı (Discord embed'de görünür). Varsayılan: 'Dayı Auto-Solve'",
    "cli.help.ctfd_allow_http": (
        "Uzak bir CTFd sunucusuna şifresiz HTTP ile bağlanmaya bilerek izin ver. Token ve flag'ler ağda "
        "açık metin gider; TLS doğrulaması HTTPS adreslerde kapanmaz."
    ),
    "cli.help.ctfd_token": (
        "CTFd API token (Profil → API Token sayfasından alınır). Gizli değerler için DAYI_CTFD_TOKEN "
        "kullanılması önerilir."
    ),
    "cli.help.ctfd_url": (
        "CTFd platform URL (örn: https://ctf.example.com). Flag otomatik gönderilir. HTTPS zorunlu; "
        "şifresiz HTTP yalnız bu makine (localhost, 127.0.0.0/8, ::1) için veya --ctfd-allow-http ile."
    ),
    "cli.help.ctfshit_path": (
        "İsteğe bağlı ctfshitcli checkout yolu. Verilmezse DAYI_CTFSHIT_PATH ve kurulu csl-ctfshitcli "
        "paketi denenir; yakındaki checkout'lar otomatik yüklenmez."
    ),
    "cli.help.description": "Dayı Stego Solver v{version} — CTF Steganography Brute-force & Analysis Tool",
    "cli.help.doctor": "Çekirdek kurulumu ve isteğe bağlı kabiliyetleri denetle",
    "cli.help.doctor_ctfshit_path": (
        "Doctor için isteğe bağlı ctfshitcli checkout yolu. Verilmezse DAYI_CTFSHIT_PATH ve kurulu "
        "csl-ctfshitcli paketi denetlenir; doctor exporter kodunu içe aktarmaz."
    ),
    "cli.help.doctor_description": (
        "Ağ erişimi veya hedef taraması yapmadan Python, paket, harici araç ve isteğe bağlı modül "
        "durumunu denetle."
    ),
    "cli.help.doctor_json": "Tanı sonucunu kararlı JSON olarak stdout'a yaz",
    "cli.help.flag": "Aranacak özel flag regex deseni. Verilmezse yerleşik yaygın CTF desenleri kullanılır",
    "cli.help.flag_exit_code": "Tarama tamamlandığında flag varsa 0, yoksa 2 koduyla çık.",
    "cli.help.format": "Rapor formatı: txt (varsayılan), json veya html",
    "cli.help.redact": "TXT ve JSON raporlarındaki (stdout'a yazılan JSON dahil) gizli değerleri maskele: kimlik bilgisi değerleri, URL kullanıcı bilgisi, sorgu değerleri ve parça kısmı ile --ctfd-token, --webhook, DAYI_CTFD_TOKEN veya DAYI_DISCORD_WEBHOOK_URL ile verilen CTFd token'ı ve Discord webhook URL'si. Flag alanlarındaki flag'ler maskelenmez. HTML (--format html) ve Markdown (--writeup) maskelenmez ve --redact ile birlikte kullanılamaz. Terminal çıktısı, stderr ve --log-file maskelenmez ve hassas veri içerebilir. Ayrıntılar: docs/REPORTING.md.",
    "cli.error.redact_unsupported": '--redact yalnızca TXT ve JSON raporlarını korur. HTML (--format html) ve Markdown (--writeup) çıktısı maskelenmediği için --redact ile birlikte kullanılamaz.',
    "cli.help.full_scan": (
        "Onaylı flag bulunduktan sonra durma; uygun tüm eklentileri çalıştır. Atlama kuralları, süre ve "
        "kaynak sınırları aynen geçerlidir; tarama daha uzun sürebilir"
    ),
    "cli.help.integration_description": "Flag bulunduğunda anında CTFd'ye gönder veya Discord'a bildir.",
    "cli.help.integration_title": "Otomasyon / Integration (v2.0)",
    "cli.help.lang": "Çıktı dili (tr veya en). Varsayılan: tr.",
    "cli.help.log_file": "Log dosyası yolu (isteğe bağlı)",
    "cli.help.neutral": "Kişiselleştirilmiş ifadeler olmadan Türkçe çıktı. --lang en ile İngilizce kullanılır.",
    "cli.help.ocr_exhaustive": "Güvenlik sınırlarını koruyarak ek OCR dönüş/işleme geçişlerini çalıştır",
    "cli.help.ocr_language": "Tesseract dil paketi ifadesi (örn: eng, tur, eng+tur). Varsayılan: eng",
    "cli.help.output": "Çıktı dosyasının adı (uzantısız). Varsayılan: dayi_rapor",
    "cli.help.ai": "Yerel dosya analizini AI seçimiyle yürüt",
    "cli.help.plugins": "Dinamik eklenti registry'sini güvenli biçimde incele",
    "cli.help.plugins_description": (
        "Paket içindeki güvenilir eklenti tanımlarını keşfet; runner veya harici araç çalıştırmadan kayıt"
        " ve uygunluk durumunu göster."
    ),
    "cli.help.plugins_json": "Eklenti listesini kararlı JSON olarak stdout'a yaz",
    "cli.help.plugins_list": "Kayıtlı eklentileri ve keşif sorunlarını listele",
    "cli.help.quiet": "Standart çıktıda yalnız flag'leri göster. Uyarılar ve hatalar stderr'e yazılır.",
    "cli.help.require_wordlist": (
        "İstenen wordlist çözülemezse taramayı başlatmadan hata ver. Varsayılan davranış wordlist olmadan"
        " kısıtlı taramaya devam etmektir"
    ),
    "cli.help.scan": "Bir hedef dosyada steganografi ve forensics taraması çalıştır",
    "cli.help.scan_description": (
        "Hedef dosyayı tara. --flag verilmezse Dayı yaygın CTF flag öneklerini muhafazakâr biçimde arar."
    ),
    "cli.help.scan_examples": """
Örnekler / Examples:
  dayi scan photo.jpg
  dayi scan photo.jpg --flag "CTF{.*?}" --wordlist rockyou.txt
  dayi scan --flag "FLAG{.*?}" --output sonuc --format json image.png
        """,
    "cli.help.target": "Analiz edilecek hedef dosya (görsel, ses, vb.)",
    "cli.help.threads": "Brute-force için eş zamanlı işlem sayısı. Varsayılan: 8",
    "cli.help.timeout": "Her araç için maksimum bekleme süresi (saniye). Varsayılan: 60",
    "cli.help.verbose": "Ayrıntılı debug çıktısı",
    "cli.help.webhook": (
        "Discord incoming webhook URL. Bulunan her flag için embed mesaj gönderir. Gizli değerler için "
        "DAYI_DISCORD_WEBHOOK_URL kullanılması önerilir."
    ),
    "cli.help.wordlist": "Şifreli araçlar için wordlist dosyası (örn: rockyou.txt)",
    "cli.help.workspace": (
        "Benzersiz analiz çalışma alanlarının oluşturulacağı üst klasör. Varsayılan: sistem geçici dizini"
    ),
    "cli.help.writeup": (
        "Otomatik Markdown write-up dosyasının kaydedileceği yol. Örn: writeup.md — ctfshit varsa zengin "
        "format, yoksa yedek format kullanılır."
    ),
    "cli.help.writeup_description": "Analiz bittikten sonra otomatik Markdown write-up belgesi oluştur.",
    "cli.help.writeup_title": "Write-up Üretimi (v3.0)",
    "cli.metavar.output": "ÇIKTI",
    "cli.metavar.target": "DOSYA",
    "cli.metavar.timeout": "SANIYE",
    "cli.output.error_details": "{reason} ({filename})",
    "cli.output.invalid_json": "[✗] Yeğenim rapor geçerli JSON olarak serileştirilemedi.",
    "cli.output.log_error": "[✗] Yeğenim log dosyasını açamadım, taramaya başlamıyorum: {details}",
    "cli.output.reason.hard-link": "dosyanın başka sabit bağlantıları var; eklemek onları da değiştirir",
    "cli.output.reason.invalid-name": "geçerli bir dosya adı yok",
    "cli.output.reason.not-directory": "yoldaki bir bileşen klasör değil",
    "cli.output.reason.not-regular": "hedef normal bir dosya değil",
    "cli.output.reason.source-alias": (
        "rapor yolu tarama girdisi ile aynı dosyayı gösteriyor. Farklı bir çıktı yolu seç"
    ),
    "cli.output.reason.symlink": "hedef bir sembolik bağlantı; takip etmiyorum",
    "cli.output.reason.symlink-parent": "yoldaki bir klasör sembolik bağlantı; takip etmiyorum",
    "cli.output.reason.unsupported-platform": "bu platformda güvenli yazma desteklenmiyor",
    "cli.output.report_error": "[✗] Yeğenim raporu yazamadım: {details}",
    "cli.output.stdout_error": "[✗] Yeğenim standart çıktıya yazamadım: {reason}",
    "cli.output.stdout_alias": "[✗] Standart çıktı ve bir çıktı dosyası aynı dosyayı kullanıyor: {path}",
    "cli.output.report_ready": "\n[✓] Rapor hazır yeğenim! → {path}",
    "cli.output.writeup_error": "[✗] Yeğenim write-up dosyasını yazamadım: {details}",
    "cli.output.writeup_builtin_stream": "Standart çıktı ayrıldığında Markdown için yerleşik yazıcı kullanılır.",
    "cli.output.writeup_started": "[*] Write-up hazırlanıyor... Dayı kalemini eline aldı yeğenim!",
    "cli.plugins.inspection_failed": "[✗] Yeğenim eklenti registry'si incelenemedi: {error}",
    "cli.scan.active": "Aktif",
    "cli.scan.brute_force_limit": "[*] BF Limit      : {limit}",
    "cli.scan.brute_force_unlimited": "Sınırsız (dikkat!)",
    "cli.scan.challenge_id_status": "[*] Challenge ID  : {status}",
    "cli.scan.configured": "Yapılandırıldı",
    "cli.scan.ctfd_status": "[*] CTFd          : {status}",
    "cli.scan.disabled": "Devre dışı",
    "cli.scan.flag_pattern": "[*] Flag deseni   : {pattern}",
    "cli.scan.full_scan": "[*] Tam tarama  : Açık (flag bulununca durmayacağım)",
    "cli.scan.input_missing": "[✗] Yeğenim '{target}' diye bir dosya yok ortada. Doğru yolu ver bana!",
    "cli.scan.input_not_file": "[✗] '{target}' bir dosya değil. Klasör mü verdin bana?!",
    "cli.scan.interrupted": "\n[!] Yeğenim, Ctrl+C aldım. Çıkıyorum ama raporu yazdım!",
    "cli.scan.invalid_pattern": "[✗] Geçersiz regex deseni! Düzgün bir tane ver bana, ben büyücü değilim.",
    "cli.scan.not_specified": "Belirtilmedi",
    "cli.scan.pattern_source": "[*] Desen kaynağı : {source}",
    "cli.scan.ready": "[*] Hazırım yeğenim! Dosyayı teslim et, gerisini Dayı halleder...\n",
    "cli.scan.starting": "[*] Tarama başlıyor... Sabret yeğenim, Dayı çalışıyor.\n",
    "cli.scan.system_temp": "Sistem geçici dizini",
    "cli.scan.target": "[*] Hedef dosya   : {target}",
    "cli.scan.threads": "[*] BF Threads    : {threads}",
    "cli.scan.timeout": "[*] Timeout       : {seconds}s per tool",
    "cli.scan.webhook_status": "[*] Webhook       : {status}",
    "cli.scan.wordlist": "[*] Wordlist      : {path}",
    "cli.scan.wordlist_missing": "yok",
    "cli.scan.wordlist_requested": "[*] İstenen wordlist: {path}",
    "cli.scan.wordlist_required": (
        "[✗] --require-wordlist etkin ancak kullanılabilir wordlist yok (istenen: {requested_label}). "
        "--wordlist ile geçerli bir dosya ver."
    ),
    "cli.scan.wordlist_resolved": "[*] Çözülen wordlist: {path}",
    "cli.scan.wordlist_unavailable": (
        "[!] İstenen wordlist çözülemedi; MAIN_FALLBACK/steghide_main_bf ve MAIN_FINAL/outguess_main_bf "
        "devre dışı. Kısıtlı tarama devam edecek."
    ),
    "cli.scan.workspace_error": (
        "[✗] Yeğenim çalışma alanı klasörü hazırlanamadı: {error}. Yazılabilir bir klasör ver."
    ),
    "cli.scan.workspace_parent": "[*] Workspace üstü: {path}",
    "cli.validation.nonnegative": "value must not be negative",
    "cli.validation.positive": "value must be greater than zero",

    # Persona
    "persona.banner.flag_found": """
╔══════════════════════════════════════════════════════════════╗
║  🎯  FLAG BULUNDU! İşte bu yeğenim, tam gaz devam!  🎯      ║
╚══════════════════════════════════════════════════════════════╝
""",
    "persona.banner.no_flags": """
╔══════════════════════════════════════════════════════════════╗
║  😤  Flag bulunamadı... Ama Dayı'nın raporu hazır.          ║
║  Manuel incelemeye geçebilirsin yeğenim.                     ║
╚══════════════════════════════════════════════════════════════╝
""",
    "persona.banner.start": """
    ____  ___   __  ______
   / __ \\/ _ | \\/ / /  _/
  / / / / /| | \\  / / /
 / /_/ / ___ | / / / /
/_____/_/ _|_|/_/___/

  Dayı Stego Solver v{version}  —  "Hallederiz Yeğenim" Edition
  ════════════════════════════════════════════════════════
  Dev by MacallanTheRoot · https://github.com/MacallanTheRoot
""",
    "persona.plain.concurrent_started": (
        "[runner] Ortalık karışacak yeğenim! {count} eklenti aynı anda çalışıyor, sıkı dur..."
    ),
    "persona.plain.flag": "    🚩 {flag}{suffix}",
    "persona.plain.phase_finished": "[runner] {phase} turu tamamlandı yeğenim.",
    "persona.plain.phase_started": "[runner] {phase} turu başladı yeğenim; {count} eklenti sırada.",
    "persona.rich.attempts": "{attempted} deneme",
    "persona.rich.default_source": "Dayı taraması",
    "persona.rich.fallback": "[!] Yeğenim Rich arayüzü kurulamadı; düz ekrana dönüyorum. ({error})",
    "persona.rich.finished_title": "Tarama Tamamlandı",
    "persona.rich.flag_column": "Flag",
    "persona.rich.flag_title": "🎯 FLAG BULUNDU — İşte bu yeğenim!",
    "persona.rich.hint_title": "Dayı İpucu",
    "persona.rich.no_flags": "Flag bulunamadı. Ama Dayı'nın raporu hazır; manuel incelemeye geçebilirsin yeğenim.",
    "persona.rich.source_column": "Kaynak",
    "persona.rich.warning_title": "Dayı Uyarısı",

    # Runner
    "runner.artifact.label.base64": "Base64 metni",
    "runner.artifact.label.coordinates_decimal": "ondalık koordinat",
    "runner.artifact.label.coordinates_dms": "DMS koordinatı",
    "runner.artifact.label.credential": "kimlik bilgisi ipucu",
    "runner.artifact.label.domain": "alan adı",
    "runner.artifact.label.ipv4": "IPv4 adresi",
    "runner.artifact.label.ipv6": "IPv6 adresi",
    "runner.artifact.label.url": "URL",
    "runner.artifact_decoded": " | çözülen önizleme: {preview!r}",
    "runner.artifact_found": (
        "[!] Yeğenim bak burada bir {label} buldum, buraları bir eşele; sonraki aşama bu olabilir! "
        "[{source}] [possible] → {preview!r}{decoded}"
    ),
    "runner.cancelled": (
        "\n[!] Yeğenim acelen var galiba, durdurduk! Ama o ana kadar bulduklarımı rapora yazıyorum... Boşa"
        " gitmez hiçbir şey!"
    ),
    "runner.concurrent_plugin_crashed": "[runner] '{plugin_id}' eklentisi çöktü: {error}",
    "runner.invalid_source_label": (
        "[runner] '{plugin_id}' kaynak etiketi bozuk çıktı yeğenim, araç adını yazıyorum. ({error})"
    ),
    "runner.lifecycle_error": "[runner] Analiz yaşam döngüsü tökezledi yeğenim: {error}",
    "runner.mini.no_tokens": "[runner] Metadata çıktısından aday token bulunamadı, mini-wordlist turu atlanıyor.",
    "runner.mini.no_redundant_plugins": "yok",
    "runner.mini.not_found": (
        "[runner] Mini-wordlist turunda şifre bulunamadı. Asıl wordlist'e geçiyorum, sabret yeğenim..."
    ),
    "runner.mini.succeeded": "[runner] 🎯 Mini-wordlist işe yaradı! Dedim ya yeğenim, şifre dosyanın içindeydi!",
    "runner.mini.succeeded_skip_redundant": (
        "[runner] 🏆 Mini-wordlist şifreyi buldu! Registry'de mini başarıdan sonra gereksiz ilan edilen "
        "eklentiler çalıştırılmayacak: {plugins}. Bağımsız ana faz eklentilerini yine değerlendiriyorum "
        "yeğenim."
    ),
    "runner.mini.tokens_collected": (
        "[runner] Yeğenim, dosyanın sağından solundan {count} kelime topladım (temizlenmiş). Bence şifre "
        "bunlardan biri, ana wordlist'e girmeden önce şunları bir deneyeyim..."
    ),
    "runner.no_concurrent_plugins": "[runner] Çalışacak concurrent eklenti bulunamadı yeğenim.",
    "runner.notification_cancel_failed": "[runner] Bildirim kuyruğu durdurulamadı; tarama yine kapanıyor.",
    "runner.notification_drain_error": (
        "[runner] Yeğenim bildirim kuyruğu kapanırken tökezledi; raporu yine kurtarıyorum. ({error})"
    ),
    "runner.notification_start_failed": "[runner] Bildirim görevi başlatılamadı; tarama devam ediyor.",
    "runner.phase_empty_after_skips": (
        "[runner] {phase} fazında çalışacak eklenti kalmadı; kayıtlı atlama kurallarını uyguladım "
        "yeğenim."
    ),
    "runner.plugin_failed": "[runner] '{plugin_id}' eklentisinde beklenmedik hata: {error}",
    "runner.plugin_skipped_after_dependency": (
        "[runner] '{successful_dependency}' başarılı oldu; '{plugin_id}' turunu atlıyorum yeğenim."
    ),
    "runner.plugin_timeout": "[runner] '{plugin_id}' eklentisinin süre bütçesi doldu: {error}",
    "runner.success_evaluator_failed": (
        "[runner] '{plugin_id}' başarı denetimi bozuk çıktı yeğenim, başarısız sayıyorum. ({error})"
    ),
    "runner.ui_failed": "[!] Yeğenim terminal süsü tökezledi; düz ekrana dönüyorum. ({error})",
    "runner.workspace_retained": (
        "[+] Yeğenim, içinden işe yarar dosyalar çıktı; emanetleri burada sakladım: {workspace_path}"
    ),

    # Tools
    "tools.intro": "Araç çalıştırılıyor: {tool}",
    "tools.error.default": "[!] Bir şeyler ters gitti ama ben yılmam yeğenim. Devam ediyorum...",
    "tools.intro.binwalk": "[+] Dosyanın karnı şişmiş gibi duruyor. Binwalk ile içini yokluyorum...",
    "tools.intro.exiftool": "[+] Ver o dosyayı bana yeğenim, ben hallederim... Exiftool ile röntgeni çekiliyor...",
    "tools.intro.exiv2": "[+] EXIF metadata'sının altına bakıyorum, exiv2 ile şüpheli meta avı...",
    "tools.intro.outguess": "[+] Outguess devreye girdi, bu iş hallolmadan gitmez...",
    "tools.intro.outguess_bf": "[+] Outguess'e de wordlist veriyorum, bu kadar inat olmaz...",
    "tools.intro.steghide": "[+] Şifreli kapı mı? Korkmam, steghide ile çalıyorum...",
    "tools.intro.steghide_bf": "[+] Brute-force zamanı yeğenim! Steghide'a wordlist'i seriyorum...",
    "tools.intro.stegseek": "[+] Stegseek ile wordlist'i salıyorum, ta-da-da-da-da...",
    "tools.intro.strings": "[+] Strings ile dosyanın sırlarını konuşturmaya çalışıyorum, sabreyle...",
    "tools.intro.zsteg": "[+] PNG/BMP'ye bakalım dedim. Zsteg çantadan çıkıyor...",
    "tools.skip.binwalk": "[-] Binwalk kurulu değil. 'sudo apt install binwalk' desen iyi olur. Devam...",
    "tools.skip": "Araç kullanılamıyor, atlandı: {tool}",
    "tools.skip.exiftool": "[-] Yeğenim sistemde exiftool yok, onu bir kur da gel. Geçiyorum...",
    "tools.skip.exiv2": "[-] Exiv2 kurulmamış. 'sudo apt install exiv2' ile halledersin. Atlıyorum...",
    "tools.skip.outguess": "[-] Outguess yok mu sistemde? 'sudo apt install outguess' ile çözersin. Geçiyorum...",
    "tools.skip.outguess_bf": "[-] Outguess brute-force atlandı (tool yok). Devam...",
    "tools.skip.steghide": "[-] Steghide kurulu değil. 'sudo apt install steghide' demeliydin. Atlıyorum...",
    "tools.skip.steghide_bf": "[-] Steghide brute-force atlandı (tool yok). Devam...",
    "tools.skip.stegseek": "[-] Stegseek bulunamadı. GitHub'dan derle veya indirip kur. Devam...",
    "tools.skip.strings": "[-] Strings bulunamadı?! Bu sistemde neler oluyor? Atlıyorum...",
    "tools.skip.zsteg": "[-] Yeğenim sistemde zsteg yok, 'gem install zsteg' yap da gel. Geçiyorum...",
    "tools.success.default": "[✓] Bitti. Çıktıyı inceliyorum...",

    # Scan and integration diagnostics
    "chi_square.uniformity_hint": (
        "[!] Yeğenim, bu dosyanın piksellerinde bir bit yeniği var! "
        "LSB'lerde şifreli veri olma ihtimali: %{score:.2f}"
    ),
    "ocr.text_found": "[!] Yeğenim, görselin içinde gizli bir yazı yakaladım: {preview}",
    "reporter.export_resolution_failed": (
        "[reporter] ctfshit exporter çözümlenemedi (%s); yerleşik Markdown çıktısı kullanılıyor."
    ),
    "reporter.export_failed": (
        "[reporter] ctfshit exporter başarısız (%s); yerleşik Markdown çıktısı kullanılıyor."
    ),
    "reporter.export_unreadable": (
        "[reporter] ctfshit exporter çıktısı okunamadı (%s); yerleşik Markdown çıktısı kullanılıyor."
    ),
    "binwalk.flags": "[binwalk] Çıkarılan dosyalarda {total_flags} flag bulundu! Yeğenim içinden bir şeyler çıktı!",
    "binwalk.limit": "[binwalk] Çıkarım güvenlik sınırını aştı yeğenim: {exc}",
    "chi_square.failed": "[chi_square] Hesap şaştı yeğenim: {exc}",
    "chi_square.skipped": "[-] Chi-square turu atlandı yeğenim: {reason}",
    "chi_square.start": "[+] Piksellerin nabzını ölçüyorum yeğenim, LSB dağılımına bir bakalım...",
    "chi_square.timeout": "[-] Chi-square hesabı {timeout}s sınırını aştı yeğenim; işçiyi temizleyip sıradakine geçtim.",
    "integration.after_close": "[integrations] Durdurulduktan sonra başlamadan bırakılan gönderim: {skipped}.",
    "integration.allowed_http": "[integrations] --ctfd-allow-http açık: uzak CTFd'ye şifresiz HTTP ile bağlanıyorum; token ve flag'ler ağda açık metin gider.",
    "integration.attempt_limit": "[integrations] {label} için tarama başına {limit} deneme sınırına geldik yeğenim; sonraki flag'leri oraya yollamıyorum, hepsi raporda duruyor.",
    "integration.bad_challenge_id": "[integrations] DAYI_CTFD_CHALLENGE_ID geçersiz; CTFd kanalı devre dışı bırakılabilir.",
    "integration.bad_ctfd_url": "[integrations] CTFd URL geçersiz ({ctfd_url_error}); CTFd kanalı devre dışı.",
    "integration.bad_webhook_url": "[integrations] Discord webhook URL geçersiz ({webhook_url_error}); Discord kanalı devre dışı.",
    "integration.deadline": "[integrations] {timeout}s içinde bildirimler bitmedi, devam ediyoruz. Ağ yavaş olabilir, sorun değil yeğenim.",
    "integration.dropped": "[integrations] Tarama durdu; sırada bekleyen {dropped} gönderimi yapmıyorum yeğenim.",
    "integration.failed": "[integrations] {label} bildirimi başarısız: {category}",
    "integration.incomplete_ctfd": "[integrations] CTFd yapılandırması eksik veya geçersiz; CTFd kanalı devre dışı.",
    "integration.internal": "[integrations] Bildirim gönderimi başarısız: internal",
    "integration.interrupted": "[integrations] Bildirimler yarıda kaldı: sıradaki {dropped} gönderim yapılmadı, {interrupted} gönderim yarıda kesildi.",
    "integration.loopback_http": "[integrations] CTFd bu makinede (loopback) şifresiz HTTP ile çalışıyor; proxy kullanılmadan doğrudan bağlanıyorum.",
    "integration.queue": "[integrations] 🚨 Müjde! {tool_name} bir flag buldu. Yapılandırılmış servislere yolluyorum, dayın hallediyor...",
    "integration.refused_http": "[integrations] Uzak CTFd adresi şifresiz HTTP kullanıyor; token ağda açık metin gider, bu yüzden reddettim. HTTPS kullan ya da riski bilerek --ctfd-allow-http ver. CTFd kanalı devre dışı.",
    "integration.rejected": "[integrations] {label} bildirimi HTTP {status} ile reddedildi.",
    "integration.sent": "[integrations] {label} bildirimi gönderildi.",
    "integration.start_failed": "[integrations] Bildirim görevi başlatılamadı: internal",
    "integration.suppressed": "[integrations] Gönderim sınırı yüzünden servise gitmeyen flag sayısı: {counts}. Hepsi yerel raporda.",
    "integration.transport": "[integrations] Entegrasyon aktif, transport: {transport}. Flag bulunca müjdeyi hemen vereceğim yeğenim!",
    "integration.undelivered": "[integrations] Sıradaki {dropped} gönderim yapılamadan kaldı.",
    "lsb.flag": "[lsb_py] 🎯 LSB ({label}) ile flag bulundu: {flag} — İşte bu yeğenim!",
    "lsb.format": "[-] Yeğenim bu dosya {fmt_label} formatında, LSB analizim sadece PNG ve BMP'ye bakıyor. Atlıyorum...",
    "lsb.format_other": "[-] Yeğenim bu dosya {format_description} formatında; LSB turunu atıyorum.",
    "lsb.limit": "[-] Yeğenim LSB piksel sınırına takıldı: {exc}",
    "lsb.no_data": "[lsb_py] Hiçbir LSB modunda anlamlı veri çıkmadı.",
    "lsb.no_data_bounded": "[lsb_py] Hiçbir LSB modunda anlamlı veri çıkmadı yeğenim.",
    "lsb.pixels": "[lsb_py] Piksel verisi çıkarılamadı, dosya bozuk mu yoksa desteklenmeyen alt format mı yeğenim?",
    "lsb.start": "[+] Stegsolve gibi ama bende Java yok yeğenim, kendi LSB analizimle {format} dosyasına bakıyorum...",
    "lsb.start_bounded": "[+] Stegsolve gibi ama Java'sız yeğenim; {format} piksellerini güvenli sınırlarla didikliyorum...",
    "ole.empty": "[-] Yeğenim Office dosyasını didikledim; saklı VBA makrosu çıkmadı.",
    "ole.failed": "[-] Yeğenim Office sandığının kilidi dağıldı, okuyamadım: {exc}",
    "ole.format": "[-] Yeğenim bu kap olevba'nın tanıdığı Office türü değil: {exc}",
    "ole.limit": "[-] Yeğenim Office güvenlik sınırına takıldı: {exc}",
    "ole.missing": "[-] Yeğenim makro büyüteci çantada yok; oletools kurulursa Office sandığını da eşelerim.",
    "ole.start": "[+] Yeğenim, bu eski püskü Office dosyasının içinde makro virüsü mü var, bir bakalım...",
    "outguess.attempts": "[outguess_bf] {total_tested} şifre denendi...",
    "outguess.bf_format": "[-] Yeğenim bu dosya {fmt_label}, outguess brute-force'u atlıyorum...",
    "outguess.bf_limit": "[outguess_bf] Yeğenim bu Python'la rockyou'yu baştan sona denemek aylar sürer, ben ilk {bf_limit} şifreyi deniyorum. Daha fazlası için stegseek'e bak!",
    "outguess.flags": "[outguess] 🎯 Çıkarılan dosyada {count} flag bulundu!",
    "outguess.format": "[-] Yeğenim bu dosya {fmt_label} formatında, outguess sadece JPEG'e bakar, boşuna yormayalım aleti. Atlıyorum...",
    "outguess.password": "[outguess_bf] 🎯 Şifre bulundu: '{pw}' — Yeğenim bu işi hallettik!",
    "outguess.unverified": "[outguess] Çıktı üretildi ama güçlü çıkarma kanıtı doğrulanamadı; başarı saymıyorum.",
    "pcap.failed": "[-] Yeğenim ağ kaydı cızırtıya boğuldu, okuyamadım: {exc}",
    "pcap.limit": "[-] Yeğenim PCAP güvenlik sınırına takıldı: {exc}",
    "pcap.missing": "[-] Yeğenim ağ stetoskopu çantada yok; Scapy kurulursa paketlerin fısıltısını da dinlerim.",
    "pcap.start": "[+] Yeğenim, ağda kim kiminle fısıldaşmış bir bakalım, pcap dosyasını dinlemeye aldım...",
    "pdf.failed": "[-] Yeğenim PDF'in cildi dağıldı, okuyamadım: {exc}",
    "pdf.limit": "[-] Yeğenim PDF güvenlik sınırına takıldı: {exc}",
    "pdf.missing": "[-] Yeğenim PDF büyüteci çantada yok; pypdf kurulursa sayfaların arasına da bakarım.",
    "pdf.password": "[pdf_scanner] Boş anahtar PDF kilidine uymadı yeğenim. ({exc})",
    "pdf.start": "[+] Yeğenim, PDF'in sayfalarını tek tek çeviriyorum, satır aralarına bakıyorum...",
    "registry.invalid_plugin": "[!] Yeğenim, tools klasörüne attığın şu '{module_name}' eklentisi bozuk çıktı, onu es geçiyorum. ({detail})",
    "reporter.export_unavailable": "[reporter] Zengin ctfshit exporter kullanılamıyor; yerleşik Markdown çıktısı kullanılıyor.",
    "reporter.export_unsolved": "[reporter] writeup_exporter 'çözülmüş challenge bulunamadı' dedi. Yedek Markdown'a geçiyorum yeğenim...",
    "reporter.export_written": "[reporter] 📝 Makaleni de yazdım yeğenim, at bloguna, havan olsun! → {output_md_path}",
    "reporter.json": "[reporter] JSON rapor yazıldı → {output_path}",
    "reporter.markdown": "[reporter] Yedek Markdown write-up yazıldı → {output_path}",
    "reporter.txt": "[reporter] TXT rapor yazıldı → {output_path}",
    "scanner.budget": "[scanner] Yeğenim flag desenine ayırdığım süre bütçesi bitti; kalan girdileri bu desenle taramıyorum, rapora eksik tarama olarak yazıyorum.",
    "scanner.extraction_limit": "[scanner] Yeğenim çıkarılan dosya tarama sınırına ulaştı; kalanları güvenlik için es geçiyorum.",
    "scanner.input_timeout": "[scanner] Yeğenim flag deseni bu girdide süre sınırını aştı; eşleştiriciyi durdurdum, girdi eksik tarandı.",
    "scanner.invalid_regex": "[scanner] Flag regex deseni geçersiz yeğenim: {exc}",
    "scanner.partial_file": "[scan_file] Yeğenim {filepath} dosyasını parça parça taradım ama tamamını tarayamadım; rapora eksik tarama olarak yazıyorum.",
    "scanner.unsafe_regex": "[scanner] Yeğenim bu flag deseni güvenli regex sınırlarını aşıyor; iç içe tekrar, geri referans ve lookaround kullanma.",
    "steghide.attempts": "[steghide_bf] {total_tested} şifre denendi...",
    "steghide.bf_format": "[-] Yeğenim bu dosya {fmt_label}, steghide brute-force'u atlıyorum...",
    "steghide.bf_limit": "[steghide_bf] Yeğenim bu Python'la rockyou'yu baştan sona denemek aylar sürer, ben ilk {bf_limit} şifreyi deniyorum. Daha fazlası için stegseek'e bak!",
    "steghide.flags": "[steghide] Boş şifreyle dosya çıkarıldı ve {count} flag bulundu!",
    "steghide.format": "[-] Yeğenim bu dosya {fmt_label} formatında, steghide buna yaramaz, boşuna yormayalım aleti. Atlıyorum...",
    "steghide.password": "[steghide_bf] 🎯 Şifre bulundu: '{pw}' — Yeğenim bu işi hallettik!",
    "stegseek.flags": "[stegseek] 🎯 Çıkarılan dosyada {count} flag bulundu!",
    "stegseek.format": "[-] Yeğenim bu dosya {fmt_label} formatında, stegseek buna yaramaz, boşuna yormayalım aleti. Atlıyorum...",
    "tool_process.timeout": "[{tool_name}] Süre doldu! ({timeout}s) — prosesi kademeli olarak öldürüyorum yeğenim...",
    "wordlist.read_failed": "[wordlist] Wordlist açılamadı yeğenim ({wordlist_path}): {exc}",
    "zip.no_password": "[zip_cracker] {protected_count} kilitli ZIP buldum ama anahtar uymadı yeğenim.",
    "zip.password": "[!] Yeğenim, zulanın kilidini kırdım! Arşiv şifresi: {safe_password}",
    "zip.unencrypted": "[zip_cracker] Binwalk'un çıkaramadığı şifresiz ZIP dosyasını Dayı özel olarak çıkartıyor...",
    "zsteg.format": "[-] Yeğenim bu dosya {fmt_label} formatında, zsteg buna yaramaz, boşuna yormayalım aleti. Atlıyorum...",

    # Scan and integration diagnostics
    "artifact.decoded": " | çözülen: {preview}",
    "ole.artifact": "[!] Yeğenim, makronun satır arasında bir {artifact_type} buldum: {preview}{decoded}",
    "ole.macros": "[!] Yeğenim, Office sandığında VBA makro izi buldum; {macro_count} kaynak modülü çıkardım!",
    "pcap.artifact": "[!] Yeğenim, ağ trafiğinde bir {artifact_type} yakaladım: {preview}{decoded}",
    "pcap.carved": "[!] Yeğenim, ağ paketlerinin içinden {file_count} dosya çıkardım; zulanın devamı burada olabilir!",
    "pdf.artifact": "[!] Yeğenim, PDF'in satır arasında bir {artifact_type} buldum: {preview}{decoded}",
    "pdf.locked_hint": "[!] Yeğenim, PDF kilitli çıktı; boş anahtar da uymadı, bu turu es geçiyorum.",
    "pdf.unlocked_hint": "[!] Yeğenim, PDF kilitliymiş ama boş anahtar kapıyı açtı; sayfaları taramaya devam ettim.",
    "scanner.worker_failed": "[scanner] Yeğenim flag deseni işçisi beklenmedik şekilde durdu; bu taramada desenle eşleştirme kapalı.",
    "scanner.worker_start": "[scanner] Yeğenim flag deseni işçisi başlatılamadı: {exc!r}",

    # Scan and integration diagnostics
    "doctor.capabilities": "Python capabilities",
    "doctor.cli": "  CLI entry point: {status}",
    "doctor.core": "Core",
    "doctor.core_status": "  Status: {status}",
    "doctor.executable": "  Python executable: {path}",
    "doctor.healthy": "[+] Yeğenim çekirdek CLI çalışır durumda; eksikler yalnızca isteğe bağlı kabiliyetleri etkiler.",
    "doctor.hint.line": "    Kurulum önerisi: {hint}",
    "doctor.hint.outguess": "Debian paket bilgisi: https://packages.debian.org/trixie/outguess",
    "doctor.hint.package": "Dağıtımınızın Debian/Kali deposunda {package} paketini arayın.",
    "doctor.hint.zsteg": "RubyGems üzerinde zsteg paketini arayın: https://rubygems.org/gems/zsteg",
    "doctor.max_python": "  Maximum Python: {version}",
    "doctor.min_python": "  Minimum Python: {version}",
    "doctor.overall": "Overall: {status}",
    "doctor.package": "  Package: {path}",
    "doctor.title": "Dayı Doctor",
    "doctor.tools": "External tools",
    "doctor.unhealthy": "[✗] Yeğenim çekirdek kurulum sağlıklı değil; Python ve paket bilgilerini düzeltmeden taramaya güvenme.",
    "doctor.version": "  Dayı: {version}",
    "plugins.columns": "ID                       Phase              Priority  Availability  Requirements",
    "plugins.dependencies": "Dependencies",
    "plugins.discovery_issues": "Discovery issues",
    "plugins.inspection": "[+] Yeğenim bu liste kayıtlı tanımları gösterir; eklenti runner'ları ve harici araçlar çalıştırılmadı.",
    "plugins.issues": "Discovery issues: {count}",
    "plugins.none": "  none",
    "plugins.registered": "Registered plugins: {count}",
    "plugins.skip_on_phase": "    skip if phase succeeds: ",
    "plugins.skip_on_plugin": "    skip if plugin succeeds: ",
    "plugins.title": "Dayı Plugins",
}


def message(key: str, /, *, fallback: str | None = None, **fields: object) -> str:
    """Render a catalog entry using named fields supplied as data."""
    if key in _TR:
        template = _TR[key]
    elif fallback is not None:
        return fallback
    else:
        raise KeyError(key)
    mode = message_mode()
    if mode != "tr" and key in TRANSLATIONS:
        neutral, english = TRANSLATIONS[key]
        template = english if mode == "en" else neutral
    return template.format_map(fields) if fields else template
