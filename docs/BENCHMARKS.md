# Benchmarks / Kıyaslamalar

[English](#english) · [Türkçe](#turkish) · [README](../README.md)

## English

The [benchmark tools](https://github.com/MacallanTheRoot/DayiStegoSolver/tree/main/benchmarks) can generate a public
synthetic corpus and exercise actual Dayı scans. The benchmark guide defines
correctness and execution-health metrics. No benchmark scores are published
here.

### Local private regression

Private corpora, manifests, and reports must stay outside this repository.
Never commit challenge samples or exact flags, and redact filenames, paths,
payloads, and flag values from public reports. Real private regressions remain
read-only and local; deterministic synthetic fixtures are required for code
changes committed to the repository.

The local harness is explicitly bounded and configures no network access for
Dayı's notification integrations. To restrict network access by external
analyzers, follow the [security model](SECURITY_MODEL.md#english).

```bash
export DAYI_PRIVATE_CORPUS=/path/outside/repository/corpus
output=$(mktemp -d)
python scripts/run_private_regression.py \
  --input "$DAYI_PRIVATE_CORPUS" \
  --output "$output" \
  --manifest /path/outside/repository/expectations.json \
  --timeout 180 --max-files 500 --anonymize --redact-flags
```

Use `--show-flags` only for an explicitly local report. The harness classifies
timeouts, parser failures, unsupported inputs, and missing tools separately;
its exit status reports harness/configuration failure rather than how many
challenges were solved. It does not execute decoded payloads. Synthetic tests
are required for fixes; private challenge data must never become a fixture.

[Back to top](#english)

---

## Turkish

[Kıyaslama araçları](https://github.com/MacallanTheRoot/DayiStegoSolver/tree/main/benchmarks) herkese açık sentetik bir
veri kümesi üretir ve gerçek Dayı taramaları çalıştırır. Kıyaslama kılavuzu
doğruluk ve çalışma sağlığı ölçütlerini tanımlar. Burada kıyaslama sonucu
yayımlanmıyor.

### Yerel özel regresyon

Özel corpus, manifest ve raporlar bu repository'nin dışında kalmalıdır.
Challenge örneklerini veya tam flag değerlerini commit etmeyin; public
raporlarda dosya adı, yol, payload ve flag değerlerini redact edin. Gerçek özel
regresyonlar read-only ve yerel kalır; repository'ye yalnız deterministik
sentetik fixture ve testler eklenir.

Yerel test aracı belirli sınırlarla çalışır ve Dayı bildirimleri için ağ
erişimi yapılandırmaz. Harici analiz araçlarının ağ erişimini sınırlamak
için [güvenlik modeline](SECURITY_MODEL.md#turkish) bak.

```bash
export DAYI_PRIVATE_CORPUS=/path/outside/repository/corpus
output=$(mktemp -d)
python scripts/run_private_regression.py \
  --input "$DAYI_PRIVATE_CORPUS" \
  --output "$output" \
  --manifest /path/outside/repository/expectations.json \
  --timeout 180 --max-files 500 --anonymize --redact-flags
```

`--show-flags` seçeneğini yalnız yerel kalacak bir rapor için kullan.
Harness timeout, parser hatası, unsupported girdi ve eksik araçları ayrı
sınıflandırır. Çıkış durumu çözülen challenge sayısını değil harness veya
yapılandırma hatasını bildirir. Decoded payload çalıştırılmaz. Düzeltmeler
sentetik testlerle doğrulanmalı; özel challenge verisi fixture olmamalıdır.

[Başa dön](#turkish)
