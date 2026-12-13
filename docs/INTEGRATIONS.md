# Integrations / Entegrasyonlar

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

This guide describes v4.6.0 and the current `main` branch. See the [version comparison](../README.md#release-and-main) for what changed since v4.5.2.

Dayı writes a built-in Markdown report. It can optionally:

- use a validated `csl-ctfshitcli` installation for richer writeups;
- submit discovered flags to a configured CTFd instance;
- send independent Discord notifications.

Configuration is selected independently for each field: an explicit CLI value
wins over a nonblank environment value, followed by the default or disabled
state. For example, `--challenge-id 43` overrides only the challenge ID.

| Purpose | CLI option | Environment variable |
|---|---|---|
| CTFd base URL | `--ctfd-url` | `DAYI_CTFD_URL` |
| CTFd API token | `--ctfd-token` | `DAYI_CTFD_TOKEN` |
| CTFd challenge ID | `--challenge-id` | `DAYI_CTFD_CHALLENGE_ID` |
| Discord webhook | `--webhook` | `DAYI_DISCORD_WEBHOOK_URL` |
| Notification challenge name | `--challenge-name` | `DAYI_CHALLENGE_NAME` |
| Optional writeup checkout | `--ctfshit-path` | `DAYI_CTFSHIT_PATH` |

Prefer environment variables for secrets. Real tokens and webhook URLs must not
be placed in process listings, shell history, terminal logs, screenshots, or
committed files. The following non-secret placeholders exercise local validation with no network requests:

```bash
env DAYI_CTFD_URL=https://ctfd.example \
  DAYI_CTFD_TOKEN=TOKEN_REDACTED \
  DAYI_CTFD_CHALLENGE_ID=42 \
  DAYI_DISCORD_WEBHOOK_URL=https://discord.example/webhook \
  DAYI_CHALLENGE_NAME='Example challenge' \
  dayi doctor --json
```

At manager creation Dayı selects usable aiohttp, otherwise stdlib urllib; that
transport selection is fixed for the scan. CTFd and Discord are dispatched
independently, and an integration failure never invalidates a completed scan.
`csl-ctfshitcli` is used only for rich Markdown writeups; Discord and CTFd do
not depend on it, and built-in Markdown is the writeup fallback.

The rich writeup exporter is third-party Python code and runs with your
permissions. Dayı loads it only from the checkout given by `--ctfshit-path` or
`DAYI_CTFSHIT_PATH`, or from an installed `csl-ctfshitcli` distribution whose
`src` package and `src/writeup_exporter.py` are located in that distribution
before any of its code runs. A `ctfshitcli` or `ctfshit` checkout next to or
inside a Dayı source checkout is not used automatically; pass its path if you
trust it. Give an absolute path: a relative one is resolved from the current
directory each time Dayı runs. `dayi doctor` checks the configured checkout or
the installed distribution from its files and metadata only and never imports
the exporter, so an exporter that fails while importing still shows as
available there; the writeup then falls back to built-in Markdown.

Discord webhook URLs require HTTPS. CTFd URLs require HTTPS too, with one
exception: a CTFd running on the same machine (`localhost`, `127.0.0.0/8` or
`::1`, written literally) may use plain HTTP, and Dayı connects to it directly,
never through a proxy. The name `localhost` is resolved by the system (normally
`/etc/hosts`), so it is only as trustworthy as that local configuration.

This is a breaking change: a plain-HTTP URL for any other host is rejected
unless you pass `--ctfd-allow-http`. A rejected URL only disables CTFd
submission, with a warning; the scan itself still runs and every flag is still
reported locally. The option has no environment-variable form. Over plain HTTP
the CTFd token and every submitted flag cross the network unencrypted, where
anyone on the path can read or change them, so the option provides no
confidentiality; use it only on a network you trust. With the urllib transport,
a proxy configured in the environment (`HTTP_PROXY`) also receives such a
request, token included. The option does not turn off certificate verification
for HTTPS URLs. HTTPS only protects the connection: it does not make the server
or what it accepts trustworthy, and it does not hide a token passed with
`--ctfd-token` from other local users who can list processes, so prefer
`DAYI_CTFD_TOKEN`.

CTFd host names must be ASCII (use the punycode form). When Dayı is used as a
library, `IntegrationManager` and `build_integration` take `ctfd_allow_http`
(default `False`), and the validated `ctfd_url` is read-only. `dayi doctor`
reports a remote plain-HTTP CTFd URL as invalid because the opt-in applies only
to scans. URL userinfo, query strings, and fragments are rejected, redirects are
blocked, requests use bounded timeouts, and CTFd response reads are bounded.
`dayi doctor` validates local configuration only; it does not test endpoints,
credentials, or reachability. Notification secrets are not added to TXT, JSON,
or Markdown reports.

Each scan makes at most 5 CTFd submission attempts and at most 10 Discord
delivery attempts, with at most 2 requests in flight per service. Failed
deliveries are not retried, and every attempt counts against the limit. Flags
beyond the limits are not sent, but they still appear in the terminal output
and in every report, and the log states how many were held back. After Ctrl+C,
queued notifications are dropped; requests already in flight may finish. At
the end of a scan Dayı waits up to 15 seconds for notifications; anything
still queued or in flight after that is dropped, and the log says how many.

Confidence labels are for reporting. An OCR-repaired flag that passes the configured pattern can still be submitted. Review [evidence confidence](REPORTING.md#evidence-confidence) before sending candidates to an event with limited attempts.

[Back to top](#english)

---

## Turkish

Bu kılavuz v4.6.0 sürümünü ve güncel `main` dalını anlatır. v4.5.2'den bu yana değişenler için [sürüm karşılaştırmasına](../README.md#sürüm-ve-main) bak.

Dayı yerleşik Markdown raporu üretir. İsteğe bağlı olarak:

- daha zengin writeup için doğrulanmış `csl-ctfshitcli` kurulumu kullanabilir;
- bulunan flag'leri yapılandırılmış CTFd sunucusuna gönderebilir;
- bağımsız Discord bildirimi gönderebilir.

Yapılandırma her alan için ayrı seçilir: açık CLI değeri boş olmayan ortam
değişkeninden, ortam değeri de varsayılan veya devre dışı durumdan önceliklidir. Örneğin `--challenge-id 43` yalnız challenge kimliğini değiştirir.

| Amaç | CLI seçeneği | Ortam değişkeni |
|---|---|---|
| CTFd temel URL | `--ctfd-url` | `DAYI_CTFD_URL` |
| CTFd API token | `--ctfd-token` | `DAYI_CTFD_TOKEN` |
| CTFd challenge ID | `--challenge-id` | `DAYI_CTFD_CHALLENGE_ID` |
| Discord webhook | `--webhook` | `DAYI_DISCORD_WEBHOOK_URL` |
| Bildirim challenge adı | `--challenge-name` | `DAYI_CHALLENGE_NAME` |
| Optional writeup checkout | `--ctfshit-path` | `DAYI_CTFSHIT_PATH` |

Secret değerler için ortam değişkenlerini tercih edin. Gerçek token ve webhook
URL'lerini process listesi, shell history, terminal logu, ekran görüntüsü veya
commit edilmiş dosyalara koymayın. Aşağıdaki değerler örnektir. `doctor` ağ bağlantısı kurmadan yalnızca yerel
yapılandırmayı denetler.

```bash
env DAYI_CTFD_URL=https://ctfd.example \
  DAYI_CTFD_TOKEN=TOKEN_REDACTED \
  DAYI_CTFD_CHALLENGE_ID=42 \
  DAYI_DISCORD_WEBHOOK_URL=https://discord.example/webhook \
  DAYI_CHALLENGE_NAME='Example challenge' \
  dayi doctor --json
```

Manager oluşturulurken kullanılabilir aiohttp seçilir, yoksa stdlib urllib
kullanılır; transport seçimi tarama boyunca sabittir. CTFd ve Discord bağımsız
gönderilir ve entegrasyon hatası tamamlanmış taramayı geçersiz kılmaz.
`csl-ctfshitcli` yalnız zengin Markdown writeup için kullanılır; Discord ve CTFd
ona bağlı değildir ve yerleşik Markdown fallback olarak kalır.

Zengin writeup exporter'ı üçüncü taraf Python kodudur ve senin izinlerinle
çalışır. Dayı onu yalnızca `--ctfshit-path` veya `DAYI_CTFSHIT_PATH` ile verilen
checkout'tan ya da `src` paketi ve `src/writeup_exporter.py` dosyası, kodu
çalışmadan önce o dağıtımın içinde bulunan kurulu bir `csl-ctfshitcli`
dağıtımından yükler. Dayı kaynak checkout'unun yanındaki veya içindeki
`ctfshitcli` ya da `ctfshit` checkout'u otomatik kullanılmaz; ona güveniyorsan
yolunu açıkça ver. Mutlak yol kullan: göreli bir yol, Dayı her çalıştığında
bulunduğun klasöre göre çözülür. `dayi doctor`, yapılandırılmış checkout'u veya kurulu
dağıtımı yalnızca dosyaları ve metadata'sı üzerinden denetler ve exporter'ı
asla içe aktarmaz; bu yüzden içe aktarılırken hata veren bir exporter orada
kullanılabilir görünür, writeup ise yerleşik Markdown'a döner.

Discord webhook URL'leri HTTPS gerektirir. CTFd URL'leri de HTTPS gerektirir;
tek istisna aynı makinede çalışan bir CTFd'dir (`localhost`, `127.0.0.0/8` veya
`::1`, adres olarak yazılmış): bu durumda şifresiz HTTP kullanılabilir ve Dayı
proxy kullanmadan doğrudan bağlanır. `localhost` adını sistem çözer (genelde
`/etc/hosts`); dolayısıyla bu yerel yapılandırma kadar güvenilirdir.

Bu uyumluluğu bozan bir değişikliktir: başka bir sunucu için şifresiz HTTP
adresi, `--ctfd-allow-http` verilmedikçe reddedilir. Reddedilen adres yalnız
CTFd gönderimini bir uyarıyla kapatır; tarama yine çalışır ve her flag yerelde
raporlanır. Bu seçeneğin ortam değişkeni karşılığı yoktur. Şifresiz HTTP'de CTFd
token'ı ve gönderilen her flag ağda açık metin gider; yoldaki herkes okuyabilir
veya değiştirebilir, yani seçenek gizlilik sağlamaz. Bu seçeneği yalnız
güvendiğin bir ağda kullan. urllib transport'u kullanılırken ortamda tanımlı bir
proxy (`HTTP_PROXY`) de bu isteği token'la birlikte alır. Seçenek HTTPS
adreslerinde sertifika doğrulamasını kapatmaz. HTTPS yalnız bağlantıyı korur:
sunucuyu veya kabul ettiklerini güvenilir yapmaz ve `--ctfd-token` ile verilen
token'ı süreç listesini görebilen yerel kullanıcılardan gizlemez; bu yüzden
`DAYI_CTFD_TOKEN` tercih edilmelidir.

CTFd sunucu adları ASCII olmalıdır (punycode biçimini kullan). Dayı kütüphane
olarak kullanıldığında `IntegrationManager` ve `build_integration`
`ctfd_allow_http` parametresini alır (varsayılan `False`) ve doğrulanmış
`ctfd_url` salt okunurdur. `dayi doctor`, uzak bir şifresiz HTTP CTFd adresini
geçersiz gösterir; çünkü bu izin yalnız taramalar için geçerlidir. URL userinfo,
query string ve fragment alanları reddedilir; redirect engellenir, istek
timeout'ları ve CTFd cevap okumaları sınırlıdır. `dayi doctor` yalnızca yerel
yapılandırmayı doğrular; endpoint, credential veya erişilebilirlik testi yapmaz.
Bildirim secret'ları TXT, JSON veya Markdown raporlarına eklenmez.

Her tarama en fazla 5 CTFd gönderim denemesi ve en fazla 10 Discord bildirim
denemesi yapar; servis başına aynı anda en fazla 2 istek açıktır. Başarısız
gönderimler tekrar denenmez ve her deneme sınırdan düşer. Sınırı aşan flag'ler
gönderilmez, ama terminal çıktısında ve tüm raporlarda yer almaya devam eder;
log kaç flag'in gönderilmediğini söyler. Ctrl+C sonrasında kuyruktaki
bildirimler gönderilmez; o anda sürmekte olan istekler tamamlanabilir. Tarama
sonunda Dayı bildirimler için en fazla 15 saniye bekler; bundan sonra hâlâ
sırada veya yolda olanlar bırakılır ve log kaç tane olduğunu söyler.

Güven sınıfları raporlama içindir. Yapılandırılmış desene uyan OCR ile düzeltilmiş flag yine gönderilebilir. Deneme sayısı sınırlı bir etkinliğe aday göndermeden önce [kanıtın güven düzeyini](REPORTING.md#kanıtın-güven-düzeyi) gözden geçir.

[Başa dön](#turkish)
