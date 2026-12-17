"""Persona-free Turkish and English variants for the terminal catalog."""

# Each entry pairs neutral Turkish with English. Keys shared by all modes live
# only in messages.py. Named fields can move within a sentence.
TRANSLATIONS: dict[str, tuple[str, str]] = {
    "cli.help.lang": ("Çıktı dili (tr veya en). Varsayılan: tr.",
                      "Output language (tr or en). Default: tr."),
    "cli.help.neutral": ("Türkçe çıktıyı kişiselleştirilmiş ifadeler olmadan göster.",
                         "Use neutral Turkish. With --lang en, use English."),
    "cli.help.brute_force_limit": (
        "Python parola denemeleri için üst sınır (steghide_bf, outguess_bf). 0 = sınırsız. Varsayılan: 1000.",
        "Maximum password attempts for Python tools (steghide_bf, outguess_bf). 0 = unlimited. Default: 1000.",
    ),
    "cli.help.challenge_id": ("Flag gönderilecek CTFd challenge kimliği.",
                              "CTFd challenge ID used for flag submission."),
    "cli.help.challenge_name": ("Discord bildiriminde gösterilen challenge adı. Varsayılan: 'Dayı Auto-Solve'.",
                                "Challenge name shown in the Discord notification. Default: 'Dayı Auto-Solve'."),
    "cli.help.ctfd_allow_http": (
        "Uzak CTFd sunucusuna şifresiz HTTP ile bağlanmaya izin ver. Token ve flag'ler açık metin gider.",
        "Allow unencrypted HTTP to a remote CTFd server. Tokens and flags travel in plaintext. "
        "HTTPS certificate verification remains enabled.",
    ),
    "cli.help.ctfd_token": ("CTFd API token değeri. Gizli değerler için DAYI_CTFD_TOKEN kullanın.",
                           "CTFd API token. Use DAYI_CTFD_TOKEN for credentials."),
    "cli.help.ctfd_url": (
        "Flag gönderimi için CTFd adresi. HTTPS kullanın. HTTP, loopback veya --ctfd-allow-http ile kullanılabilir.",
        "CTFd URL for automatic flag submission. Use HTTPS. HTTP requires loopback or --ctfd-allow-http.",
    ),
    "cli.help.ctfshit_path": (
        "İsteğe bağlı ctfshitcli yolu. Ardından DAYI_CTFSHIT_PATH ve kurulu paket denenir.",
        "Optional ctfshitcli checkout. Otherwise use DAYI_CTFSHIT_PATH or the installed package. "
        "Nearby checkouts are never loaded automatically.",
    ),
    "cli.help.description": ("Dayı Stego Solver v{version} — CTF steganografi analiz aracı",
                             "Dayı Stego Solver v{version} — CTF steganography analysis tool"),
    "cli.help.doctor": ("Kurulumu ve isteğe bağlı bileşenleri denetle.",
                        "Check the core installation and optional capabilities."),
    "cli.help.doctor_ctfshit_path": (
        "Denetlenecek isteğe bağlı ctfshitcli yolu. Exporter kodu içe aktarılmaz.",
        "Optional ctfshitcli checkout to inspect. Otherwise check DAYI_CTFSHIT_PATH and the installed package. "
        "The exporter is never imported.",
    ),
    "cli.help.doctor_description": (
        "Python, paket, harici araç ve isteğe bağlı modülleri çevrimdışı denetle.",
        "Check Python, package, external tools and optional modules without network access or a target scan.",
    ),
    "cli.help.doctor_json": ("Tanı sonucunu JSON olarak standart çıktıya yaz.",
                             "Write stable diagnostics JSON to stdout."),
    "cli.help.flag": ("Özel flag düzenli ifadesi. Varsayılan olarak yaygın CTF desenleri kullanılır.",
                      "Custom flag regex. Built-in common CTF patterns are used by default."),
    "cli.help.flag_exit_code": (
        "Tarama tamamlandığında flag varsa 0, yoksa 2 koduyla çık.",
        "After a completed scan, exit with 0 when a flag was found or 2 when none was found.",
    ),
    "cli.help.format": ("Rapor biçimi: txt (varsayılan), json veya html.",
                        "Report format: txt (default), json or html."),
    "cli.help.redact": ("TXT ve JSON raporlarındaki (stdout'a yazılan JSON dahil) gizli değerleri maskele: kimlik bilgisi değerleri, URL kullanıcı bilgisi, sorgu değerleri ve parça kısmı ile --ctfd-token, --webhook, DAYI_CTFD_TOKEN veya DAYI_DISCORD_WEBHOOK_URL ile verilen CTFd token'ı ve Discord webhook URL'si. Flag alanlarındaki flag'ler maskelenmez. HTML (--format html) ve Markdown (--writeup) maskelenmez ve --redact ile birlikte kullanılamaz. Terminal çıktısı, stderr ve --log-file maskelenmez ve hassas veri içerebilir. Ayrıntılar: docs/REPORTING.md.", 'Mask secrets in TXT and JSON reports, including JSON written to stdout: credential values, URL user info, query values and fragments, and the CTFd token and Discord webhook URL from --ctfd-token, --webhook, DAYI_CTFD_TOKEN or DAYI_DISCORD_WEBHOOK_URL. Flags are not masked in flag fields. HTML (--format html) and Markdown (--writeup) are not redacted and cannot be combined with --redact. Terminal output, stderr and --log-file are not redacted and can contain sensitive data. See docs/REPORTING.md.'),
    "cli.error.redact_unsupported": ('--redact yalnızca TXT ve JSON raporlarını korur. HTML (--format html) ve Markdown (--writeup) çıktısı maskelenmediği için --redact ile birlikte kullanılamaz.', '--redact protects only TXT and JSON reports. HTML (--format html) and Markdown (--writeup) output is not redacted, so neither can be combined with --redact.'),
    "cli.help.full_scan": (
        "İlk flag sonrasında uygun eklentileri çalıştır. Atlama kuralları, süre ve kaynak sınırları geçerlidir.",
        "Run all eligible plugins after a flag is found. Skip rules, timeouts and resource limits still apply.",
    ),
    "cli.help.integration_description": (
        "Flag bulunduğunda CTFd'ye gönder veya Discord'a bildir.",
        "Submit flags to CTFd or notify Discord as they are found.",
    ),
    "cli.help.integration_title": ("Otomasyon", "Integrations"),
    "cli.help.log_file": ("İsteğe bağlı günlük dosyası.", "Optional log file."),
    "cli.help.ocr_exhaustive": ("Güvenlik sınırları içinde ek OCR geçişlerini çalıştır.",
                                "Run additional OCR rotations and preprocessing within the safety limits."),
    "cli.help.ocr_language": ("Tesseract dil paketi (örn. eng, tur, eng+tur). Varsayılan: eng.",
                              "Tesseract language pack expression (e.g. eng, tur, eng+tur). Default: eng."),
    "cli.help.output": ("Rapor dosyasının adı (uzantısız). Varsayılan: dayi_rapor.",
                        "Report path without an extension. Default: dayi_rapor."),
    "cli.help.ai": ("Yerel dosya analizini AI seçimiyle yürüt.", "Run local file analysis with AI tool selection."),
    "cli.help.plugins": ("Eklenti kayıtlarını güvenli biçimde incele.", "Inspect the plugin registry safely."),
    "cli.help.plugins_description": (
        "Paket içindeki güvenilir eklenti tanımlarını incele.",
        "Inspect trusted plugin definitions without running the scan pipeline or external tools.",
    ),
    "cli.help.plugins_json": ("Eklenti listesini JSON olarak standart çıktıya yaz.",
                              "Write the stable plugin listing as JSON to stdout."),
    "cli.help.plugins_list": ("Eklentileri ve keşif sorunlarını listele.",
                              "List registered plugins and discovery issues."),
    "cli.help.quiet": ("Standart çıktıya yalnız flag'leri yaz. Uyarılar ve hatalar stderr'e yazılır.",
                       "Print only flags to stdout. Warnings and errors go to stderr."),
    "cli.help.require_wordlist": ("İstenen sözcük listesi bulunamazsa taramayı başlatma.",
                                  "Fail before scanning if the requested wordlist is unavailable."),
    "cli.help.scan": ("Hedef dosyada steganografi analizi yap.", "Scan a file for steganography evidence."),
    "cli.help.scan_description": ("Hedef dosyayı tara. Varsayılan olarak yaygın CTF flag desenleri aranır.",
                                  "Scan the target file. By default, common CTF flag patterns are searched."),
    "cli.help.scan_examples": (
        '\nÖrnekler:\n  dayi scan photo.jpg\n  dayi scan photo.jpg --format json\n',
        '\nExamples:\n  dayi scan photo.jpg\n  dayi scan photo.jpg --format json\n',
    ),
    "cli.help.target": ("Analiz edilecek hedef dosya.", "Target file to analyze."),
    "cli.help.threads": ("Eş zamanlı parola denemesi sayısı. Varsayılan: 8.",
                         "Concurrent password workers. Default: 8."),
    "cli.help.timeout": ("Her araç için süre sınırı (saniye). Varsayılan: 60.",
                         "Timeout per tool in seconds. Default: 60."),
    "cli.help.verbose": ("Ayrıntılı hata ayıklama çıktısı.", "Enable debug output."),
    "cli.help.webhook": ("Discord webhook adresi. Gizli değerler için DAYI_DISCORD_WEBHOOK_URL kullanın.",
                         "Discord webhook URL for flag notifications. Use DAYI_DISCORD_WEBHOOK_URL for credentials."),
    "cli.help.wordlist": ("Parola denemeleri için sözcük listesi.", "Password wordlist (e.g. rockyou.txt)."),
    "cli.help.workspace": ("Analiz çalışma alanlarının üst dizini. Varsayılan: sistem geçici dizini.",
                           "Parent for unique scan workspaces. Default: system temporary directory."),
    "cli.help.writeup": ("Markdown inceleme raporunun kaydedileceği yol.",
                         "Path for the Markdown write-up. Uses the built-in writer when ctfshit is unavailable."),
    "cli.help.writeup_description": ("Tarama tamamlandığında Markdown raporu oluştur.",
                                     "Generate a Markdown write-up after the scan."),
    "cli.help.writeup_title": ("Markdown raporu", "Markdown write-up"),
    "cli.metavar.output": ("ÇIKTI", "OUTPUT"),
    "cli.metavar.target": ("DOSYA", "FILE"),
    "cli.metavar.timeout": ("SANİYE", "SECONDS"),
    "cli.output.invalid_json": ("Rapor geçerli JSON olarak yazılamadı.", "The report could not be serialized as valid JSON."),
    "cli.output.log_error": ("Günlük dosyası açılamadı. Tarama başlatılmadı: {details}",
                            "Could not open the log file. Scan not started: {details}"),
    "cli.output.reason.hard-link": ("dosyanın birden fazla sabit bağlantısı var",
                                    "appending would modify other hard links to the file"),
    "cli.output.reason.invalid-name": ("geçerli bir dosya adı yok", "no valid file name"),
    "cli.output.reason.not-directory": ("yoldaki bir bileşen dizin değil", "a path component is not a directory"),
    "cli.output.reason.not-regular": ("hedef normal bir dosya değil", "destination is not a regular file"),
    "cli.output.reason.source-alias": ("rapor yolu tarama girdisini gösteriyor. Farklı bir çıktı yolu seçin",
                                       "report path refers to the scan input. Choose a different output path"),
    "cli.output.reason.symlink": ("hedef sembolik bağlantı", "destination is a symbolic link"),
    "cli.output.reason.symlink-parent": ("üst dizin sembolik bağlantı", "a parent directory is a symbolic link"),
    "cli.output.reason.unsupported-platform": ("platform güvenli yazmayı desteklemiyor",
                                                "platform does not support safe output"),
    "cli.output.report_error": ("Rapor yazılamadı: {details}", "Could not write report: {details}"),
    "cli.output.stdout_error": ("Standart çıktıya yazılamadı: {reason}", "Could not write to stdout: {reason}"),
    "cli.output.stdout_alias": (
        "Standart çıktı ve bir çıktı dosyası aynı dosyayı kullanıyor: {path}",
        "Redirected stdout shares an output file: {path}",
    ),
    "cli.output.report_ready": ("\nRapor yazıldı: {path}", "\nReport written: {path}"),
    "cli.output.writeup_error": ("Markdown raporu yazılamadı: {details}", "Could not write the Markdown report: {details}"),
    "cli.output.writeup_builtin_stream": (
        "Standart çıktı ayrıldığında Markdown için yerleşik yazıcı kullanılır.",
        "This scan reserves stdout and uses the built-in Markdown renderer.",
    ),
    "cli.output.writeup_started": ("Markdown raporu hazırlanıyor.", "Preparing the Markdown write-up."),
    "cli.plugins.inspection_failed": ("Eklenti kayıtları incelenemedi: {error}", "Could not inspect the plugin registry: {error}"),
    "cli.scan.active": ("Etkin", "Enabled"),
    "cli.scan.brute_force_limit": ("Parola denemesi sınırı: {limit}", "Password attempt limit: {limit}"),
    "cli.scan.brute_force_unlimited": ("Sınırsız", "Unlimited"),
    "cli.scan.challenge_id_status": ("Challenge kimliği: {status}", "Challenge ID: {status}"),
    "cli.scan.configured": ("Yapılandırıldı", "Configured"),
    "cli.scan.ctfd_status": ("CTFd: {status}", "CTFd: {status}"),
    "cli.scan.disabled": ("Devre dışı", "Disabled"),
    "cli.scan.flag_pattern": ("Flag deseni: {pattern}", "Flag pattern: {pattern}"),
    "cli.scan.full_scan": ("Tam tarama etkin.", "Full scan enabled."),
    "cli.scan.input_missing": ("Girdi dosyası bulunamadı: {target}", "Input file not found: {target}"),
    "cli.scan.input_not_file": ("Girdi normal bir dosya değil: {target}", "Input is not a regular file: {target}"),
    "cli.scan.interrupted": ("\nTarama kesildi (Ctrl+C).", "\nScan interrupted (Ctrl+C)."),
    "cli.scan.invalid_pattern": ("Geçersiz flag deseni.", "Invalid flag pattern."),
    "cli.scan.not_specified": ("Belirtilmedi", "Not specified"),
    "cli.scan.pattern_source": ("Desen kaynağı: {source}", "Pattern source: {source}"),
    "cli.scan.ready": ("Taranacak dosya hazırlanıyor.\n", "Preparing input for scanning.\n"),
    "cli.scan.starting": ("Tarama başladı.\n", "Scan started.\n"),
    "cli.scan.system_temp": ("Sistem geçici dizini", "System temporary directory"),
    "cli.scan.target": ("Hedef dosya: {target}", "Target file: {target}"),
    "cli.scan.threads": ("Parola denemesi işçisi: {threads}", "Password workers: {threads}"),
    "cli.scan.timeout": ("Araç başına süre sınırı: {seconds} sn", "Timeout per tool: {seconds}s"),
    "cli.scan.webhook_status": ("Webhook: {status}", "Webhook: {status}"),
    "cli.scan.wordlist": ("Sözcük listesi: {path}", "Wordlist: {path}"),
    "cli.scan.wordlist_missing": ("bulunamadı", "unavailable"),
    "cli.scan.wordlist_requested": ("İstenen sözcük listesi: {path}", "Requested wordlist: {path}"),
    "cli.scan.wordlist_required": ("--require-wordlist etkin ve geçerli sözcük listesi bulunamadı: {requested_label}",
                                  "--require-wordlist was set, but no usable wordlist was found: {requested_label}"),
    "cli.scan.wordlist_resolved": ("Çözümlenen sözcük listesi: {path}", "Resolved wordlist: {path}"),
    "cli.scan.wordlist_unavailable": ("Sözcük listesi bulunamadı. İlgili eklentiler atlanacak.",
                                     "Wordlist unavailable. Plugins that require it will be skipped."),
    "cli.scan.workspace_error": ("Çalışma alanı hazırlanamadı: {error}. Yazılabilir bir dizin belirtin.",
                                 "Could not prepare the workspace: {error}. Choose a writable directory."),
    "cli.scan.workspace_parent": ("Çalışma alanı üst dizini: {path}", "Workspace parent: {path}"),
    "cli.validation.nonnegative": ("değer negatif olamaz", "value must not be negative"),
    "cli.validation.positive": ("değer sıfırdan büyük olmalı", "value must be greater than zero"),
    "persona.banner.start": ("Dayı Stego Solver v{version}", "Dayı Stego Solver v{version}"),
    "persona.banner.flag_found": ("Flag bulundu.", "Flag found."),
    "persona.banner.no_flags": ("Flag bulunamadı. Bulgular için raporu inceleyin.",
                                 "No flags found. Review the report for findings."),
    "persona.plain.concurrent_started": ("Eş zamanlı çalışan eklenti sayısı: {count}.",
                                         "Running {count} plugins concurrently."),
    "persona.plain.flag": ("    {flag}{suffix}", "    {flag}{suffix}"),
    "persona.plain.phase_finished": ("{phase} aşaması tamamlandı.", "{phase} phase completed."),
    "persona.plain.phase_started": ("{phase} aşaması başladı. Eklenti sayısı: {count}.",
                                    "{phase} phase started with {count} plugins."),
    "persona.rich.attempts": ("{attempted} deneme", "{attempted} attempts"),
    "persona.rich.default_source": ("Tarama", "Scan"),
    "persona.rich.fallback": ("Rich arayüzü başlatılamadı. Düz çıktı kullanılacak. ({error})",
                              "Rich could not start. Using plain output. ({error})"),
    "persona.rich.finished_title": ("Tarama tamamlandı", "Scan complete"),
    "persona.rich.flag_title": ("Flag bulundu", "Flag found"),
    "persona.rich.hint_title": ("İpucu", "Hint"),
    "persona.rich.no_flags": ("Flag bulunamadı. Bulgular için raporu inceleyin.",
                              "No flags found. Review the report for findings."),
    "persona.rich.source_column": ("Kaynak", "Source"),
    "persona.rich.warning_title": ("Uyarı", "Warning"),
    "runner.artifact.label.base64": ("Base64 metni", "Base64 text"),
    "runner.artifact.label.coordinates_decimal": ("ondalık koordinat", "decimal coordinates"),
    "runner.artifact.label.coordinates_dms": ("DMS koordinatı", "DMS coordinates"),
    "runner.artifact.label.credential": ("kimlik bilgisi ipucu", "credential hint"),
    "runner.artifact.label.domain": ("alan adı", "domain name"),
    "runner.artifact.label.ipv4": ("IPv4 adresi", "IPv4 address"),
    "runner.artifact.label.ipv6": ("IPv6 adresi", "IPv6 address"),
    "runner.artifact_decoded": (" | Çözülen önizleme: {preview!r}", " | Decoded preview: {preview!r}"),
    "runner.artifact_found": ("{label} [{source}] [possible]: {preview!r}{decoded}",
                              "{label} [{source}] [possible]: {preview!r}{decoded}"),
    "runner.cancelled": ("\nTarama iptal edildi. O ana kadarki bulgular rapora yazılıyor.",
                         "\nScan cancelled. Findings so far will be written to the report."),
    "runner.concurrent_plugin_crashed": ("'{plugin_id}' eklentisi durdu: {error}", "Plugin '{plugin_id}' crashed: {error}"),
    "runner.invalid_source_label": (
        "'{plugin_id}' geçersiz kaynak etiketi üretti. Araç adı kullanılacak. ({error})",
        "Plugin '{plugin_id}' returned an invalid source label. Using the tool name. ({error})",
    ),
    "runner.lifecycle_error": ("Tarama durdu: {error}", "Scan failed: {error}"),
    "runner.mini.no_redundant_plugins": ("yok", "none"),
    "runner.mini.no_tokens": ("Üstveride parola adayı bulunamadı. Kısa liste turu atlandı.",
                              "No password candidates in metadata. Skipping the mini-wordlist phase."),
    "runner.mini.not_found": ("Kısa listeyle parola bulunamadı. Ana liste denenecek.",
                              "The mini-wordlist found no password. Trying the main wordlist."),
    "runner.mini.succeeded": ("Kısa listedeki parola doğrulandı.", "A password from the mini-wordlist worked."),
    "runner.mini.succeeded_skip_redundant": (
        "Kısa liste başarılı oldu. Gereksiz eklentiler atlandı: {plugins}.",
        "The mini-wordlist succeeded. Skipping redundant plugins: {plugins}.",
    ),
    "runner.mini.tokens_collected": ("Üstveriden {count} parola adayı alındı.",
                                     "Collected {count} password candidates from metadata."),
    "runner.no_concurrent_plugins": ("Uygun eş zamanlı eklenti bulunamadı.", "No eligible concurrent plugins."),
    "runner.notification_cancel_failed": ("Bildirim kuyruğu durdurulamadı. Tarama kapanıyor.",
                                           "Could not stop the notification queue. The scan is shutting down."),
    "runner.notification_drain_error": ("Bildirim kuyruğu kapanamadı. Rapor yine yazılacak. ({error})",
                                        "Could not finish the notification queue. The report will still be written. ({error})"),
    "runner.notification_start_failed": ("Bildirim görevi başlatılamadı. Tarama sürüyor.",
                                          "Could not start notification delivery. The scan will continue."),
    "runner.phase_empty_after_skips": ("{phase} aşamasında uygun eklenti kalmadı.", "No eligible plugins remain in {phase}."),
    "runner.plugin_failed": ("'{plugin_id}' eklentisinde hata: {error}", "Plugin '{plugin_id}' failed: {error}"),
    "runner.plugin_skipped_after_dependency": (
        "'{plugin_id}' atlandı çünkü '{successful_dependency}' başarılı oldu.",
        "Skipping '{plugin_id}' because '{successful_dependency}' succeeded.",
    ),
    "runner.plugin_timeout": ("'{plugin_id}' süre sınırına ulaştı: {error}", "Plugin '{plugin_id}' timed out: {error}"),
    "runner.success_evaluator_failed": ("'{plugin_id}' başarı denetimi başarısız oldu. ({error})",
                                        "Plugin '{plugin_id}' success check failed. ({error})"),
    "runner.ui_failed": ("Terminal arayüzünde hata. Düz çıktı kullanılacak. ({error})",
                         "Terminal UI failed. Using plain output. ({error})"),
    "runner.workspace_retained": ("Çıkarılan dosyalar burada saklandı: {workspace_path}",
                                   "Extracted files were retained at: {workspace_path}"),
    "tools.error.default": ("Araç çalıştırılamadı. Tarama sürüyor.", "Tool failed. The scan will continue."),
    "tools.intro": ("Araç çalıştırılıyor: {tool}", "Running tool: {tool}"),
    "tools.skip": ("Araç kullanılamıyor, atlandı: {tool}", "Tool unavailable, skipped: {tool}"),
    "tools.success.default": ("Araç tamamlandı. Çıktı inceleniyor.", "Tool finished. Checking its output."),

    # Scan and integration diagnostics
    "chi_square.uniformity_hint": (
        "LSB tekdüzelik ölçümü: %{score:.2f}. Gizli veri olasılığı için inceleyin.",
        "LSB uniformity score: {score:.2f}%. Inspect for possible hidden data.",
    ),
    "ocr.text_found": ("OCR metni bulundu: {preview}", "OCR text found: {preview}"),
    "reporter.export_resolution_failed": (
        "[reporter] ctfshit exporter çözümlenemedi (%s). Yerleşik Markdown kullanılacak.",
        "[reporter] Could not resolve the ctfshit exporter (%s). Using built-in Markdown.",
    ),
    "reporter.export_failed": (
        "[reporter] ctfshit exporter başarısız (%s). Yerleşik Markdown kullanılacak.",
        "[reporter] The ctfshit exporter failed (%s). Using built-in Markdown.",
    ),
    "reporter.export_unreadable": (
        "[reporter] ctfshit çıktısı okunamadı (%s). Yerleşik Markdown kullanılacak.",
        "[reporter] Could not read ctfshit output (%s). Using built-in Markdown.",
    ),
    "binwalk.flags": (
        "[binwalk] Çıkarılan dosyalarda {total_flags} flag bulundu.",
        "[binwalk] Found {total_flags} flags in extracted files.",
    ),
    "binwalk.limit": (
        "[binwalk] Çıkarım güvenlik sınırı aşıldı: {exc}",
        "[binwalk] Extraction exceeded a safety limit: {exc}",
    ),
    "chi_square.failed": (
        "[chi_square] Hesaplama başarısız: {exc}",
        "[chi_square] Calculation failed: {exc}",
    ),
    "chi_square.skipped": (
        "[chi_square] Analiz atlandı: {reason}",
        "[chi_square] Analysis skipped: {reason}",
    ),
    "chi_square.start": (
        "[chi_square] Piksel dağılımı inceleniyor.",
        "[chi_square] Checking the pixel distribution.",
    ),
    "chi_square.timeout": (
        "[chi_square] Süre sınırı aşıldı ({timeout}s). İşçi sonlandırıldı.",
        "[chi_square] Timed out ({timeout}s). The worker was stopped.",
    ),
    "integration.after_close": (
        "[integrations] Kapatıldıktan sonra başlatılmayan gönderim: {skipped}.",
        "[integrations] Deliveries skipped after shutdown: {skipped}.",
    ),
    "integration.allowed_http": (
        "[integrations] Uzak CTFd adresine şifresiz HTTP ile bağlanılacak. Token ve flag'ler açık metin gönderilecek.",
        "[integrations] Remote CTFd uses unencrypted HTTP. Tokens and flags will be sent in plaintext.",
    ),
    "integration.attempt_limit": (
        "[integrations] {label} için tarama başına {limit} deneme sınırı doldu. Kalan flag'ler yerel raporda.",
        "[integrations] Reached the {limit}-attempt limit for {label}. Remaining flags are in the local report.",
    ),
    "integration.bad_challenge_id": (
        "[integrations] DAYI_CTFD_CHALLENGE_ID geçersiz. CTFd devre dışı kalabilir.",
        "[integrations] DAYI_CTFD_CHALLENGE_ID is invalid. CTFd may be disabled.",
    ),
    "integration.bad_ctfd_url": (
        "[integrations] CTFd adresi geçersiz ({ctfd_url_error}). Kanal devre dışı.",
        "[integrations] Invalid CTFd URL ({ctfd_url_error}). The channel is disabled.",
    ),
    "integration.bad_webhook_url": (
        "[integrations] Discord webhook adresi geçersiz ({webhook_url_error}). Kanal devre dışı.",
        "[integrations] Invalid Discord webhook URL ({webhook_url_error}). The channel is disabled.",
    ),
    "integration.deadline": (
        "[integrations] Bildirimler {timeout}s içinde tamamlanmadı.",
        "[integrations] Notifications did not complete within {timeout}s.",
    ),
    "integration.dropped": (
        "[integrations] Tarama durdu. Sıradaki {dropped} gönderim iptal edildi.",
        "[integrations] Scan stopped. Cancelled {dropped} queued deliveries.",
    ),
    "integration.failed": (
        "[integrations] {label} bildirimi başarısız: {category}",
        "[integrations] {label} notification failed: {category}",
    ),
    "integration.incomplete_ctfd": (
        "[integrations] CTFd yapılandırması eksik veya geçersiz. Kanal devre dışı.",
        "[integrations] CTFd configuration is incomplete or invalid. The channel is disabled.",
    ),
    "integration.internal": (
        "[integrations] Bildirim gönderimi başarısız: internal",
        "[integrations] Notification delivery failed: internal",
    ),
    "integration.interrupted": (
        "[integrations] {dropped} sıradaki gönderim iptal edildi, {interrupted} etkin gönderim kesildi.",
        "[integrations] Cancelled {dropped} queued deliveries and interrupted {interrupted} in-flight deliveries.",
    ),
    "integration.loopback_http": (
        "[integrations] Yerel CTFd adresine proxy olmadan şifresiz HTTP bağlantısı kurulacak.",
        "[integrations] Connecting directly to loopback CTFd over unencrypted HTTP, without a proxy.",
    ),
    "integration.queue": (
        "[integrations] {tool_name} bir flag bildirdi. Gönderim sıraya alındı.",
        "[integrations] {tool_name} reported a flag. Delivery queued.",
    ),
    "integration.refused_http": (
        "[integrations] Uzak CTFd adresi şifresiz HTTP kullanıyor. Kanal devre dışı. HTTPS kullanın veya riski kabul ederek --ctfd-allow-http belirtin.",
        "[integrations] Remote CTFd uses unencrypted HTTP. The channel is disabled. Use HTTPS or explicitly accept plaintext token transmission with --ctfd-allow-http.",
    ),
    "integration.rejected": (
        "[integrations] {label} bildirimi HTTP {status} ile reddedildi.",
        "[integrations] {label} rejected the notification with HTTP {status}.",
    ),
    "integration.sent": (
        "[integrations] {label} bildirimi gönderildi.",
        "[integrations] {label} notification delivered.",
    ),
    "integration.start_failed": (
        "[integrations] Bildirim görevi başlatılamadı: internal",
        "[integrations] Could not start notification delivery: internal",
    ),
    "integration.suppressed": (
        "[integrations] Gönderim sınırı nedeniyle gönderilmeyen flag'ler: {counts}. Yerel raporda bulunurlar.",
        "[integrations] Flags withheld by delivery limits: {counts}. They are in the local report.",
    ),
    "integration.transport": (
        "[integrations] Bildirimler etkin. İletim yöntemi: {transport}.",
        "[integrations] Notifications enabled. Transport: {transport}.",
    ),
    "integration.undelivered": (
        "[integrations] Sıradaki {dropped} gönderim tamamlanmadı.",
        "[integrations] {dropped} queued deliveries did not complete.",
    ),
    "lsb.flag": (
        "[lsb_py] LSB ({label}) ile flag bulundu: {flag}",
        "[lsb_py] Flag found with LSB ({label}): {flag}",
    ),
    "lsb.format": (
        "[lsb] {fmt_label} biçimi atlandı. LSB analizi PNG ve BMP destekler.",
        "[lsb] Skipped {fmt_label}. LSB analysis supports PNG and BMP.",
    ),
    "lsb.format_other": (
        "[lsb] {format_description} biçimi atlandı.",
        "[lsb] Skipping LSB analysis for {format_description}.",
    ),
    "lsb.limit": (
        "[lsb] Piksel sınırına ulaşıldı: {exc}",
        "[lsb] Pixel limit reached: {exc}",
    ),
    "lsb.no_data": (
        "[lsb_py] LSB verisi bulunamadı.",
        "[lsb_py] No usable data found in any LSB mode.",
    ),
    "lsb.no_data_bounded": (
        "[lsb_py] LSB verisi bulunamadı.",
        "[lsb_py] No usable data found in any LSB mode.",
    ),
    "lsb.pixels": (
        "[lsb_py] Piksel verisi okunamadı.",
        "[lsb_py] Could not read pixel data.",
    ),
    "lsb.start": (
        "[lsb] {format} dosyasında LSB analizi başlatıldı.",
        "[lsb] Starting LSB analysis on {format}.",
    ),
    "lsb.start_bounded": (
        "[lsb] {format} pikselleri güvenlik sınırları içinde inceleniyor.",
        "[lsb] Analyzing {format} pixels within safety limits.",
    ),
    "ole.empty": (
        "[ole] VBA makrosu bulunamadı.",
        "[ole] No VBA macros found.",
    ),
    "ole.failed": (
        "[ole] Office dosyası okunamadı: {exc}",
        "[ole] Could not read the Office file: {exc}",
    ),
    "ole.format": (
        "[ole] Office türü desteklenmiyor: {exc}",
        "[ole] Unsupported Office type: {exc}",
    ),
    "ole.limit": (
        "[ole] Office güvenlik sınırına ulaşıldı: {exc}",
        "[ole] Office safety limit reached: {exc}",
    ),
    "ole.missing": (
        "[ole] oletools kurulu değil. Office makro analizi atlandı.",
        "[ole] oletools is unavailable. Skipping Office macro analysis.",
    ),
    "ole.start": (
        "[ole] Office makroları inceleniyor.",
        "[ole] Analyzing Office macros.",
    ),
    "outguess.attempts": (
        "[outguess_bf] {total_tested} parola denendi.",
        "[outguess_bf] Tried {total_tested} passwords.",
    ),
    "outguess.bf_format": (
        "[outguess_bf] {fmt_label} biçimi atlandı.",
        "[outguess_bf] Skipped {fmt_label}.",
    ),
    "outguess.bf_limit": (
        "[outguess_bf] İlk {bf_limit} parola denenecek. Daha fazlası için stegseek kullanılabilir.",
        "[outguess_bf] Trying the first {bf_limit} passwords. Use stegseek for larger wordlists.",
    ),
    "outguess.flags": (
        "[outguess] Çıkarılan dosyada {count} flag bulundu.",
        "[outguess] Found {count} flags in the extracted file.",
    ),
    "outguess.format": (
        "[outguess] {fmt_label} biçimi atlandı. OutGuess JPEG destekler.",
        "[outguess] Skipped {fmt_label}. OutGuess supports JPEG.",
    ),
    "outguess.password": (
        "[outguess_bf] Parola bulundu: '{pw}'",
        "[outguess_bf] Password found: '{pw}'",
    ),
    "outguess.unverified": (
        "[outguess] Çıkarım çıktısı doğrulanamadı.",
        "[outguess] Extraction output could not be verified.",
    ),
    "pcap.failed": (
        "[pcap] Paket kaydı okunamadı: {exc}",
        "[pcap] Could not read the packet capture: {exc}",
    ),
    "pcap.limit": (
        "[pcap] Güvenlik sınırına ulaşıldı: {exc}",
        "[pcap] Safety limit reached: {exc}",
    ),
    "pcap.missing": (
        "[pcap] Scapy kurulu değil. Paket analizi atlandı.",
        "[pcap] Scapy is unavailable. Skipping packet analysis.",
    ),
    "pcap.start": (
        "[pcap] Paket kaydı inceleniyor.",
        "[pcap] Analyzing the packet capture.",
    ),
    "pdf.failed": (
        "[pdf] Dosya okunamadı: {exc}",
        "[pdf] Could not read the file: {exc}",
    ),
    "pdf.limit": (
        "[pdf] Güvenlik sınırına ulaşıldı: {exc}",
        "[pdf] Safety limit reached: {exc}",
    ),
    "pdf.missing": (
        "[pdf] pypdf kurulu değil. PDF analizi atlandı.",
        "[pdf] pypdf is unavailable. Skipping PDF analysis.",
    ),
    "pdf.password": (
        "[pdf_scanner] Boş parola kabul edilmedi. ({exc})",
        "[pdf_scanner] The empty password was rejected. ({exc})",
    ),
    "pdf.start": (
        "[pdf] PDF sayfaları inceleniyor.",
        "[pdf] Analyzing PDF pages.",
    ),
    "registry.invalid_plugin": (
        "'{module_name}' eklentisi yüklenemedi ve atlandı. ({detail})",
        "Could not load plugin '{module_name}'. Skipping it. ({detail})",
    ),
    "reporter.export_unavailable": (
        "[reporter] ctfshit exporter kullanılamıyor. Yerleşik Markdown kullanılacak.",
        "[reporter] ctfshit exporter unavailable. Using built-in Markdown output.",
    ),
    "reporter.export_unsolved": (
        "[reporter] Exporter çözülen challenge bulamadı. Yerleşik Markdown kullanılacak.",
        "[reporter] The exporter found no solved challenge. Using built-in Markdown output.",
    ),
    "reporter.export_written": (
        "[reporter] Markdown raporu yazıldı: {output_md_path}",
        "[reporter] Markdown report written: {output_md_path}",
    ),
    "reporter.json": (
        "[reporter] JSON raporu yazıldı: {output_path}",
        "[reporter] JSON report written: {output_path}",
    ),
    "reporter.markdown": (
        "[reporter] Yerleşik Markdown raporu yazıldı: {output_path}",
        "[reporter] Built-in Markdown report written: {output_path}",
    ),
    "reporter.txt": (
        "[reporter] TXT raporu yazıldı: {output_path}",
        "[reporter] TXT report written: {output_path}",
    ),
    "scanner.budget": (
        "[scanner] Flag deseni süre bütçesi tükendi. Kalan girdiler eşleştirilmeyecek ve eksik tarama kaydedilecek.",
        "[scanner] Flag pattern time budget exhausted. Remaining inputs will be skipped and the limit recorded.",
    ),
    "scanner.extraction_limit": (
        "[scanner] Çıkarılan dosya tarama sınırına ulaşıldı. Kalanlar atlandı.",
        "[scanner] Extracted-file scan limit reached. Skipping remaining files.",
    ),
    "scanner.input_timeout": (
        "[scanner] Flag deseni süre sınırını aştı. Eşleştirici durduruldu ve tarama eksik kaldı.",
        "[scanner] The flag pattern timed out on this input. Matching stopped and the scan is incomplete.",
    ),
    "scanner.invalid_regex": (
        "[scanner] Flag deseni geçersiz: {exc}",
        "[scanner] Invalid flag pattern: {exc}",
    ),
    "scanner.partial_file": (
        "[scan_file] Dosya kısmen tarandı ve sınır rapora kaydedilecek: {filepath}",
        "[scan_file] File partially scanned. The limit will be recorded: {filepath}",
    ),
    "scanner.unsafe_regex": (
        "[scanner] Flag deseni güvenlik sınırlarını aşıyor. İç içe tekrar, geri referans ve lookaround desteklenmiyor.",
        "[scanner] Flag pattern exceeds safety limits. Nested repetition, backreferences and lookarounds are unsupported.",
    ),
    "steghide.attempts": (
        "[steghide_bf] {total_tested} parola denendi.",
        "[steghide_bf] Tried {total_tested} passwords.",
    ),
    "steghide.bf_format": (
        "[steghide_bf] {fmt_label} biçimi atlandı.",
        "[steghide_bf] Skipped {fmt_label}.",
    ),
    "steghide.bf_limit": (
        "[steghide_bf] İlk {bf_limit} parola denenecek. Daha fazlası için stegseek kullanılabilir.",
        "[steghide_bf] Trying the first {bf_limit} passwords. Use stegseek for larger wordlists.",
    ),
    "steghide.flags": (
        "[steghide] Dosya boş parolayla çıkarıldı. {count} flag bulundu.",
        "[steghide] Extracted with an empty password and found {count} flags.",
    ),
    "steghide.format": (
        "[steghide] {fmt_label} biçimi desteklenmiyor ve atlandı.",
        "[steghide] Unsupported format {fmt_label}, skipped.",
    ),
    "steghide.password": (
        "[steghide_bf] Parola bulundu: '{pw}'",
        "[steghide_bf] Password found: '{pw}'",
    ),
    "stegseek.flags": (
        "[stegseek] Çıkarılan dosyada {count} flag bulundu.",
        "[stegseek] Found {count} flags in the extracted file.",
    ),
    "stegseek.format": (
        "[stegseek] {fmt_label} biçimi desteklenmiyor ve atlandı.",
        "[stegseek] Unsupported format {fmt_label}, skipped.",
    ),
    "tool_process.timeout": (
        "[{tool_name}] Süre sınırı aşıldı ({timeout}s). İşlem sonlandırılıyor.",
        "[{tool_name}] Timed out ({timeout}s). Stopping the process.",
    ),
    "wordlist.read_failed": (
        "[wordlist] Sözcük listesi açılamadı ({wordlist_path}): {exc}",
        "[wordlist] Could not open wordlist ({wordlist_path}): {exc}",
    ),
    "zip.no_password": (
        "[zip_cracker] {protected_count} parola korumalı ZIP bulundu. Uygun parola bulunamadı.",
        "[zip_cracker] Found {protected_count} password-protected ZIP archives. No password worked.",
    ),
    "zip.password": (
        "[zip_cracker] Arşiv parolası bulundu: {safe_password}",
        "[zip_cracker] Archive password found: {safe_password}",
    ),
    "zip.unencrypted": (
        "[zip_cracker] Şifresiz ZIP dosyası çıkarılıyor.",
        "[zip_cracker] Extracting an unencrypted ZIP archive.",
    ),
    "zsteg.format": (
        "[zsteg] {fmt_label} biçimi desteklenmiyor ve atlandı.",
        "[zsteg] Unsupported format {fmt_label}, skipped.",
    ),

    # Scan and integration diagnostics
    "artifact.decoded": (
        " / Çözülen: {preview}",
        " / Decoded: {preview}",
    ),
    "ole.artifact": (
        "[ole] Makroda {artifact_type} bulundu: {preview}{decoded}",
        "[ole] Found {artifact_type} in a macro: {preview}{decoded}",
    ),
    "ole.macros": (
        "[ole] {macro_count} VBA kaynak modülü çıkarıldı.",
        "[ole] Extracted {macro_count} VBA source modules.",
    ),
    "pcap.artifact": (
        "[pcap] Ağ trafiğinde {artifact_type} bulundu: {preview}{decoded}",
        "[pcap] Found {artifact_type} in network traffic: {preview}{decoded}",
    ),
    "pcap.carved": (
        "[pcap] Ağ paketlerinden {file_count} dosya çıkarıldı.",
        "[pcap] Extracted {file_count} files from network packets.",
    ),
    "pdf.artifact": (
        "[pdf] {artifact_type} bulundu: {preview}{decoded}",
        "[pdf] Found {artifact_type}: {preview}{decoded}",
    ),
    "pdf.locked_hint": (
        "[pdf] Belge şifreli. Boş parola kabul edilmedi ve analiz atlandı.",
        "[pdf] Document is encrypted. The empty password failed and analysis was skipped.",
    ),
    "pdf.unlocked_hint": (
        "[pdf] Boş parola kabul edildi. Analiz devam ediyor.",
        "[pdf] The empty password worked. Analysis continued.",
    ),
    "scanner.worker_failed": (
        "[scanner] Flag deseni işçisi beklenmedik şekilde durdu. Eşleştirme devre dışı.",
        "[scanner] The flag matching worker exited unexpectedly. Matching was disabled for this scan.",
    ),
    "scanner.worker_start": (
        "[scanner] Flag deseni işçisi başlatılamadı: {exc!r}",
        "[scanner] Could not start the flag matching worker: {exc!r}",
    ),

    # Scan and integration diagnostics
    "doctor.capabilities": (
        "Python yetenekleri",
        "Python capabilities",
    ),
    "doctor.cli": (
        "  CLI giriş noktası: {status}",
        "  CLI entry point: {status}",
    ),
    "doctor.core": (
        "Çekirdek",
        "Core",
    ),
    "doctor.core_status": (
        "  Durum: {status}",
        "  Status: {status}",
    ),
    "doctor.executable": (
        "  Python çalıştırılabilir dosyası: {path}",
        "  Python executable: {path}",
    ),
    "doctor.healthy": (
        "Çekirdek CLI çalışır durumda. Eksikler yalnızca isteğe bağlı bileşenleri etkiler.",
        "The core CLI is operational. Missing dependencies affect optional capabilities only.",
    ),
    "doctor.hint.line": ("    Kurulum önerisi: {hint}", "    Install hint: {hint}"),
    "doctor.hint.outguess": (
        "Debian paket bilgisi: https://packages.debian.org/trixie/outguess",
        "See the Debian OutGuess package: https://packages.debian.org/trixie/outguess",
    ),
    "doctor.hint.package": (
        "Dağıtımınızın Debian/Kali deposunda {package} paketini arayın.",
        "Look for the {package} package in your Debian/Kali release repositories.",
    ),
    "doctor.hint.zsteg": (
        "RubyGems üzerinde zsteg paketini arayın: https://rubygems.org/gems/zsteg",
        "See the zsteg package on RubyGems: https://rubygems.org/gems/zsteg",
    ),
    "doctor.max_python": (
        "  En yüksek Python sürümü: {version}",
        "  Maximum Python: {version}",
    ),
    "doctor.min_python": (
        "  En düşük Python sürümü: {version}",
        "  Minimum Python: {version}",
    ),
    "doctor.overall": (
        "Genel durum: {status}",
        "Overall: {status}",
    ),
    "doctor.package": (
        "  Paket: {path}",
        "  Package: {path}",
    ),
    "doctor.title": (
        "Dayı Kurulum Tanısı",
        "Dayı Doctor",
    ),
    "doctor.tools": (
        "Harici araçlar",
        "External tools",
    ),
    "doctor.unhealthy": (
        "Çekirdek kurulum sağlıklı değil. Taramadan önce Python ve paket kurulumunu düzeltin.",
        "The core installation is unhealthy. Fix the Python and package installation before scanning.",
    ),
    "doctor.version": (
        "  Dayı: {version}",
        "  Dayı: {version}",
    ),
    "plugins.columns": (
        "Kimlik                   Aşama              Öncelik   Durum          Gereksinimler",
        "ID                       Phase              Priority  Availability  Requirements",
    ),
    "plugins.dependencies": (
        "Bağımlılıklar",
        "Dependencies",
    ),
    "plugins.discovery_issues": (
        "Keşif sorunları",
        "Discovery issues",
    ),
    "plugins.inspection": (
        "Kayıtlı eklentiler listelendi. Eklentiler ve harici araçlar çalıştırılmadı.",
        "Listed registered plugins. Plugin runners and external tools were not executed.",
    ),
    "plugins.issues": (
        "Keşif sorunları: {count}",
        "Discovery issues: {count}",
    ),
    "plugins.none": (
        "  yok",
        "  none",
    ),
    "plugins.registered": (
        "Kayıtlı eklentiler: {count}",
        "Registered plugins: {count}",
    ),
    "plugins.skip_on_phase": (
        "    Aşama başarılı olursa atla: ",
        "    skip if phase succeeds: ",
    ),
    "plugins.skip_on_plugin": (
        "    Eklenti başarılı olursa atla: ",
        "    skip if plugin succeeds: ",
    ),
    "plugins.title": (
        "Dayı Eklentileri",
        "Dayı Plugins",
    ),
}
