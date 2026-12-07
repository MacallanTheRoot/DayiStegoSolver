"""Default Turkish messages for the CLI and terminal presentation."""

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
    "cli.help.format": "Rapor formatı: txt (varsayılan), json veya html",
    "cli.help.full_scan": (
        "Onaylı flag bulunduktan sonra durma; uygun tüm eklentileri çalıştır. Atlama kuralları, süre ve "
        "kaynak sınırları aynen geçerlidir; tarama daha uzun sürebilir"
    ),
    "cli.help.integration_description": "Flag bulunduğunda anında CTFd'ye gönder veya Discord'a bildir.",
    "cli.help.integration_title": "Otomasyon / Integration (v2.0)",
    "cli.help.log_file": "Log dosyası yolu (isteğe bağlı)",
    "cli.help.ocr_exhaustive": "Güvenlik sınırlarını koruyarak ek OCR dönüş/işleme geçişlerini çalıştır",
    "cli.help.ocr_language": "Tesseract dil paketi ifadesi (örn: eng, tur, eng+tur). Varsayılan: eng",
    "cli.help.output": "Çıktı dosyasının adı (uzantısız). Varsayılan: dayi_rapor",
    "cli.help.plugins": "Dinamik eklenti registry'sini güvenli biçimde incele",
    "cli.help.plugins_description": (
        "Paket içindeki güvenilir eklenti tanımlarını keşfet; runner veya harici araç çalıştırmadan kayıt"
        " ve uygunluk durumunu göster."
    ),
    "cli.help.plugins_json": "Eklenti listesini kararlı JSON olarak stdout'a yaz",
    "cli.help.plugins_list": "Kayıtlı eklentileri ve keşif sorunlarını listele",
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
    "cli.output.report_ready": "\n[✓] Rapor hazır yeğenim! → {path}",
    "cli.output.writeup_error": "[✗] Yeğenim write-up dosyasını yazamadım: {details}",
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
}


def message(key: str, /, *, fallback: str | None = None, **fields: object) -> str:
    """Return the Turkish message with any named fields substituted."""
    if fallback is not None and key not in _TR:
        return fallback
    template = _TR[key]
    return template.format_map(fields) if fields else template
