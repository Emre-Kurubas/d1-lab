# SENG 491 MVP — Uygulama Mimarisi (M0–M5)

Grup 03 · Sürüm 0.2 · 14.12.2026 · v0.1'in (05.12.2026, PDF) yerine geçer · Ekip incelemesine açık

## 0. Bu belge ne?

491 MVP'sinin (en küçük çalışan ürün) nasıl kurulduğunu ve neyin kaldığını anlatır. Kaynakları:
SDD v0.3 (modüller M1–M7), SRS v0.4 ve bu repodaki kod. Kod ile belge ayrışırsa **kod doğrudur**;
belge bir PR ile düzeltilir. Bu belge de kod gibi PR ile değişir.

İki ayrı "M" var, karışmasın:

- **Kilometre taşları:** M0 … M5. Ne zaman ne bitecek.
- **SDD modülleri:** "Modül 1 Web UI", "Modül 2 API" gibi. Kodun hangi parçası. Bunlara hep "Modül" denir.

v0.1'den farklar belgenin sonunda: [Ek A](#ek-a-v01den-v02ye-değişenler).

### 0.1 Durum (14.12.2026)

| Taş | Ne | Durum | Nerede |
|---|---|---|---|
| M0 | Hazırlık, kapsam, araç sürümleri | Bitti | `tools/versions.lock`, `scripts/` |
| M1 | Test firmware'i + cevap anahtarı | Bitti | `firmware/lab-fw/` |
| M2 | Tam boru hattı, komut satırı | Bitti | `backend/app/`, `python -m app.cli` |
| M3 | Panel | Bitti | `frontend/src/` |
| M4 | Birleştirme + değerlendirme | Bitti, ölçüm yapıldı (bkz. 6.4) | `backend/evaluator/` |
| M5 | Toparlama, demo | Açık | bkz. bölüm 7 |

"Zaman kalırsa" listesinden JSON dışa aktarma, çalıştırma silme ve süre sınırı da yapıldı. Yapılmayan
tek kalem *reveal* (değeri gösterme). Kesme sırasında zaten ilk sıradaydı.

Testler: `cd backend && python -m pytest -q`, 71 test. Araçlar kuruluysa biri Gitleaks, TruffleHog ve
Grype'ı gerçekten çalıştırır.

### 0.2 Akış

```
Tarayıcı (React)                     Arka uç (FastAPI, 127.0.0.1:8000)
────────────────                     ─────────────────────────────────────────────
1. firmware.bin + sbom.cdx.json ──►  POST /api/runs ─► doğrula ─► run kaydı (in_progress)
   ◄── 202 {"run_id": 7}                                  │ (arka plan iş parçacığı)
2. 2 sn'de bir GET /api/runs/7 ──►   extraction ─► custom_scanner ─► gitleaks ─► trufflehog
   ◄── adımların durumu                    └──────────────► assembly (birleştirme)
3. state = finished olunca           cve_matching (SBOM ─► Grype, çevrimdışı)
   bulgu listesi + detay             └─► SQLite: run, step, secret_finding, detector_hit,
                                             sbom_component, cve_finding

Komut satırı:  python -m app.cli analyze lab-fw.bin --sbom lab-fw.cdx.json   (aynı boru hattı)
               python -m evaluator.evaluate --key answer_key.v1.json --runs 2 3 4
               ─► TP / FP / FN, precision / recall ─► evaluation_result tablosu
```

### 0.3 Takvim

Dönem 28 Eylül Pazartesi başladı. Bugün 12. haftanın ilk günü.

| Taş | Ne | Tarih | Plana göre kim (SDD Proje Planı) |
|---|---|---|---|
| M0 | Hazırlık, kapsam onayı | 6–8 Ara | Hepsi |
| M1 | Test firmware'i + cevap anahtarı | 7–11 Ara (hf 11) | Sertaç |
| M2 | Komut satırında tam boru hattı | 7–18 Ara (hf 11–12) | Emre (çıkarma), Sertaç (sırlar), Can (CVE) |
| M3 | Panel | 7–18 Ara (hf 11–12) | Şahin |
| M4 | Birleştirme + değerlendirme | 16–23 Ara (hf 12–13) | Hepsi; değerlendirme Can |
| M5 | Toparlama, demo | 21–27 Ara (hf 13) | Hepsi |
| — | Sunum | hf 14 (28 Ara – 1 Oca) | Hepsi |

### 0.4 Kapsam

| Mutlaka (hepsi var) | Zaman kalırsa | 491'de yok (492'ye) |
|---|---|---|
| Firmware + SBOM yükleme, doğrulama | Süre sınırı (var) | Yapay zekâ asistanı, MCP, agent işleri |
| Metin çıkarma + kaynak haritası | JSON dışa aktarma (var) | Cihazdan flash okuma |
| 3 dedektör: kendi kurallarımız, Gitleaks, TruffleHog | Çalıştırma silme (var) | Rapor indirme |
| Birleştirme (aynı sır tek satır) | Dedektör bazında görünüm düğmesi (yok) | Router imajı |
| CVE eşleme (Grype) | Değeri gösterme, reveal (yok) | Erişilebilirlik (reachability) analizi |
| Adım durumları + sonuç (outcome) | | |
| Panel: yükleme, ilerleme, liste, detay | | |
| Tek aktif çalıştırma (409) | | |
| Değerlendirme: precision / recall | | |

### 0.5 Ekibin karar vermesi gerekenler

1. **İş sahipliği ve commit kuralı.** Ders her üyeden commit istiyor. M1, M2'nin komut satırı ve M4,
   plandaki sahiplerinden bağımsız olarak tek bir dalda yazıldı. M5'te herkesin gerçek ve görünür
   bir işi olmalı (bkz. 7). "API ve koşu yöneticisi kimde?" sorusu da artık bir sahiplik sorusu:
   kod var, onu kimin savunacağına karar verin.
2. **Yayınlanan çift.** `dist/lab-fw.bin` ve `dist/lab-fw.cdx.json` GitHub Release'e mi, ekip
   sürücüsüne mi konacak? Repoya konmaz (bkz. 3.4).
3. **CVE verisi.** Sunumdaki ölçümden önce `grype db update` kimde ve ne zaman yapılacak? Veri
   değişirse önceki ölçümle tekrar sayılmaz (bkz. 6.3).
4. **Adjudication.** Ölçümde anahtar dışında bulgu çıkarsa kararı kim verecek ve kim inceleyecek?
   Son ölçümde böyle bir bulgu çıkmadı.

## 1. Terimler

| Terim | Anlamı, örnekle |
|---|---|
| Firmware imajı | Cihaza yüklenen derlenmiş program. Bizde `lab-fw.bin`, 249 KB. |
| Gömülü sır (hard-coded secret) | Koda yazılmış şifre ya da anahtar. Örnek: firmware içinde düz metin `"wifi_pass":"Lab-491-…"`. |
| SBOM | "Malzeme listesi": firmware'in hangi kütüphanenin hangi sürümünü içerdiği. Örnek: zlib 1.2.12. |
| CVE | Bilinen bir güvenlik açığının kimliği. Örnek: CVE-2022-37434, zlib 1.2.12 ve öncesinde bir taşma. |
| CPE / purl | Bir kütüphaneyi tarif eden standart ad. CVE veritabanı eşleştirmeyi bununla yapar. |
| Bayt aralığı | Bulgunun dosyadaki yeri. Örnek: 25732–27410. |
| Parmak izi | Sırrın kendisi yerine saklanan anahtarlı özeti (HMAC). Aynı sır = aynı parmak izi; parmak izinden sır geri bulunamaz. |
| Cevap anahtarı | "Bu firmware'de şu 3 sır ve şu 5 CVE var" listesi. Sadece değerlendirme okur. |
| Negatif kontrol | Bilerek konmuş, sır *olmayan* bir şey (bizde genel bir sertifika). Raporlanırsa yanlış alarmdır. |
| Adjudication | Anahtarda olmayan bir bulgu için bir kişinin verdiği karar: "bu sır değil". |
| TP / FP / FN | Doğru bulgu / yanlış alarm / kaçırılan. |
| Precision | Bulduklarımızın ne kadarı doğru: TP ÷ (TP + FP). |
| Recall | Gerçekte olanların ne kadarını bulduk: TP ÷ (TP + FN). |
| HTTP 202 / 409 / 422 | 202 = "aldım, arkada çalışıyorum"; 409 = "başka analiz sürüyor"; 422 = "dosyan geçersiz". |

## 2. M0 — Hazırlık (bitti)

- Araç sürümleri `tools/versions.lock` içinde sabit: Python 3.11, Node 22.12, Gitleaks 8.21.2,
  TruffleHog 3.88.0, Grype 0.122.1. ESP-IDF v5.5.6 ve esp-idf-sbom 1.5.0 `firmware/lab-fw/build.sh` içinde.
- `scripts/install_tools.sh` / `.ps1` araçları `tools/bin` altına kurar; `scripts/check_tools.*` sürümleri yazar.
- Kapsam tablosu 0.4'te. Grype seçildi (SDD OI-14). Süre sınırı 600 sn, `FWSEC_RUN_TIME_LIMIT_S` ile değişir (OI-15).
- Analiz araçları Linux, Windows ve macOS'ta çalışır. Firmware derlemesi için sadece Docker gerekir.

## 3. M1 — Test malzemesi (bitti)

Amaç: içine bilerek sahte sır konmuş, kendi derlediğimiz bir ESP32 firmware'i ve "doğru cevaplar"
listesi. Cihaz gerekmez: firmware dosya olarak analiz edilir. Ayrıntılar ve komutlar:
[`firmware/lab-fw/README.md`](../firmware/lab-fw/README.md).

### 3.1 Teknik tuzaklar (hepsi çözüldü)

- **Değişken adı derlenince kaybolur.** `const char *WIFI_PASS = "…"` derlenince içeride sadece
  değer kalır. Bu yüzden her sır, derlemeden sağ çıkan bir metnin içinde durur: gömülü bir JSON
  yapılandırması, bir HTTP başlığı metni, gömülü bir PEM dosyası.
- **Kullanılmayan sabiti derleyici siler.** Her sır kullanılır. `main/net.c` ayrı bir dosyada
  durduğu için derleyici metinlerin aslında gönderilmediğini göremez ve onları imajda tutar.
- **6 karakterden kısa metinler çıkarılmaz.** `finalize_answer_key.py`, her sırrın her satırının
  aracın metin çıkarma kuralıyla göründüğünü derlemeden sonra kontrol eder. Görünmüyorsa derleme
  hata verir.
- **TruffleHog ayrıştıramadığı özel anahtarı atar.** S2 gerçek, geçerli bir RSA anahtarı. N1 de
  geçerli bir CA sertifikası. İkisini de OpenSSL doğruladı.

### 3.2 Konanlar

| No | Kategori | Nasıl durur | Ölçülen sonuç |
|---|---|---|---|
| S1 | password | `config_default.json` içinde `"wifi_pass":"…"` | Sadece kendi kuralımız (CS-PWD-01) |
| S2 | private_key | `device_key.pem` (EMBED_TXTFILES) | Üçü de: CS-PEM-01, Gitleaks `private-key`, TruffleHog `PrivateKey` |
| S3 | api_key | `"Authorization: Bearer ghp_…"` başlık metni | Gitleaks `github-pat`, TruffleHog `Github` |
| N1 | (sır değil) | `ca_cert.pem`, genel bir CA sertifikası | Hiçbiri (doğru) |

Değerleri `gen_secrets.py` sabit tohumla (491) ve saf Python ile üretir: her makinede aynı değerler
çıkar. OpenSSL kullanılmadı çünkü tohumlanamıyor. Değerler Git'e girmez: repoda anahtar biçiminde
metin olsaydı GitHub'ın sır taraması ve bizim Gitleaks'imiz onu "sır" sanardı.

### 3.3 CVE'li bileşenler

| Bileşen | Sürüm | Anahtardaki CVE | Not |
|---|---|---|---|
| zlib | 1.2.12 | CVE-2022-37434 | `components/zlib` |
| cJSON | 1.7.10 | CVE-2019-11834 | CPE üreticisi `davegamble` olmalı, yoksa Grype bulmaz |
| libexpat | 2.4.3 | CVE-2022-25235, CVE-2022-23852 | `components/expat` |
| freertos | 10.5.1 | CVE-2024-28115 | ESP-IDF'nin kendi bileşeni. ARM MPU portlarına ait bir açık, ESP32'yi etkilemez: "eşleşme = kullanılabilir açık" değildir (FR-CVE-005). |

v0.1'deki mbedtls CVE'si çıkarıldı. Firmware mbedtls'i kullanmadığı için kütüphane imaja bağlanmıyor
ve SBOM onu haklı olarak listelemiyor (`--rem-unused`). Kütüphaneler sabit sürüm ve SHA-256 ile
indirilir (`fetch_components.py`); kaynakları Git'e girmez. Grype bu SBOM'da toplam 66 eşleşme
buluyor. Fazlası yanlış alarm sayılmaz, çünkü sadece CVE recall ölçülüyor (SDD Tablo 5-1).

"3 erişilebilir, 2 erişilemez" ayrımı 491'de iddia edilmez. Hangi kütüphane fonksiyonlarının
çağrıldığı `main.c`'de yazılı. Örneğin expat'te `XML_Parse`, `XML_GetBuffer`'ı içeriden çağırır;
yani "çağırmadık, o hâlde erişilemez" demek doğru olmaz. Bu, 492'deki erişilebilirlik analizinin işi.

### 3.4 Derleme ve yayınlanan çift

```bash
# running-skeleton/ içinden
docker run --rm -v "$PWD:/project" -w /project/firmware/lab-fw -e BUILD_DIR=/tmp/build \
    espressif/idf:v5.5.6 bash build.sh
```

Sıra: kaynakları indir → sırları üret → `idf.py build` → esp-idf-sbom ile CycloneDX 1.6 SBOM →
`finalize_answer_key.py`. Sonuç `dist/` altındaki çift ve tamamlanmış cevap anahtarıdır.

- **İmaj yeniden üretilebilir.** `CONFIG_APP_REPRODUCIBLE_BUILD` ve sabit `PROJECT_VER` ile iki ayrı
  sıfırdan derleme bayt bayt aynı `lab-fw.bin` verdi (SHA-256 `da6a1854…`).
- **SBOM yeniden üretilemez.** esp-idf-sbom her seferinde yeni bir `serialNumber` ve `timestamp`
  yazar. Anahtar, birlikte tamamlandığı SBOM'un hash'ini tutar. Bu yüzden ölçüm **yayınlanan
  çiftle** yapılır; yeniden derleyen yeni anahtarla çalışır.
- Çift repoya konmaz (içinde sahte sırlar var). Release'e ya da ekip sürücüsüne konur; hash'leri
  `firmware/lab-fw/README.md` içinde.

### 3.5 Cevap anahtarı

`backend/evaluator/keys/answer_key.v1.json`. `gen_secrets.py` başlatır, `finalize_answer_key.py`
tamamlar. Git'e girmez, çünkü değerleri tutar.

```json
{
  "version": "1.0",
  "firmware_sha256": "<lab-fw.bin>",
  "sbom_sha256": "<lab-fw.cdx.json>",
  "text_fully_reviewed": false,
  "secrets": [
    {"key_id": "S1", "category": "password",    "value": "<gen_secrets.py>"},
    {"key_id": "S2", "category": "private_key", "value": "<PEM>"},
    {"key_id": "S3", "category": "api_key",     "value": "ghp_<...>"}
  ],
  "negative_controls": [
    {"key_id": "N1", "kind": "certificate", "byte_start": 27416, "byte_end": 28534}
  ],
  "cves": [{"component": "zlib", "version": "1.2.12", "cve_id": "CVE-2022-37434"}, "..."],
  "adjudications": []
}
```

v0.1'den iki fark var:

- **N1 bayt aralığıyla tanınır.** v0.1'de N1'in ne değeri ne yeri vardı; "N1 raporlanırsa yanlış
  alarm" kuralı (FR-MEA-011) bu yüzden uygulanamıyordu.
- **Kararlar ayrı bir dosyada durur.** Adjudication'lar Git'te, değersiz bir dosyada tutulur:
  `firmware/lab-fw/adjudications.v1.json`. Anahtar her derlemede yeniden üretildiğinden, kararlar
  anahtarın içinde olsaydı insan emeği silinirdi. Dosya `firmware_sha256` ile imaja bağlıdır.

## 4. M2 — Boru hattı (bitti)

### 4.1 Adımlar

| Sıra | Adım (`step.name`) | Girdi | Çıktı | Neye bağlı |
|---|---|---|---|---|
| 1 | extraction | firmware.bin | text.txt, source_map.txt | — |
| 2 | custom_scanner | text.txt | Hit listesi | extraction |
| 3 | gitleaks | text.txt | Hit listesi | extraction |
| 4 | trufflehog | text.txt | Hit listesi | extraction |
| 5 | assembly | başarılı dedektörlerin Hit'leri | secret_finding, detector_hit | en az bir başarılı dedektör |
| 6 | cve_matching | sbom.json | sbom_component, cve_finding | — (çıkarmaya bağlı değil) |

`step.finding_count` adıma göre farklı şey sayar: extraction'da metin satırı, dedektörlerde Hit,
assembly'de bulgu, cve_matching'de CVE eşleşmesi. Sayı sadece adım başarılıysa yazılır; başarısız
bir adımda boştur, asla 0 değildir.

### 4.2 Sonuç (outcome) kuralları

Kod: `backend/app/outcome.py`.

- Bir adımın başarısız olması asla "0 bulgu" demek değildir. Çıkarma başarısızsa 2–4 `not_run` olur.
- Süre dolarsa o anki adım ve sonrakiler `timed_out`, sonuç `timed_out` olur. Biten dedektörlerin bulguları kaydedilir.
- Ne bir dedektör ne de CVE eşleme başarılıysa sonuç `failed`.
- En az bir dedektör başarılıysa ama assembly başarısızsa sonuç `failed`.
- Hepsi başarılıysa ve her bulgunun yeri bulunduysa sonuç `completed`.
- Diğer durumlar `completed_with_partial_results` olur. Örnekler: sadece TruffleHog düştü; sadece CVE
  eşleme başarılı oldu; bir bulgunun yeri bulunamadı. Gerekçe `outcome_reason` alanında yazılı.
- Uygulama analiz sırasında kapanırsa, açılışta o çalıştırma `failed: interrupted` olur. O anki
  adım `failed`, başlamamışlar `not_run` olur. Komut satırında Ctrl+C de aynı sonucu verir.

### 4.3 Dedektörler, parmak izi, konum

- `Hit` alanları: `detector`, `rule_id`, `native_category`, `category`, `value` (sadece bellekte),
  `first_line`, `last_line`, `byte_start`, `byte_end`. `value_status` ve `location_status` bunlardan
  türetilir. Kod: `backend/app/detectors/common.py`.
- **CS-PEM-01** BEGIN satırından END satırına kadar bloğun tamamını değer olarak alır. Sadece başlık
  satırı alınsaydı her anahtarın parmak izi aynı olurdu ve bulgu diğer dedektörlerinkiyle birleşmezdi.
  Anahtar verisi var ama END satırı yoksa değer ayrıştırılamamış sayılır (`not_isolated`).
- **Gürültü filtresi** (`backend/app/detectors/filters.py`) üç dedektörün sonucuna da uygulanır. İçinde anahtar
  verisi olmayan BEGIN/END satırlarını (Mbed TLS kullanan imajlarda kütüphanenin kendi metinleri) ve yer
  tutucuları (`<your-password>`, `%s`) eler. Elenen sayı `step.ignored_count` alanında durur ve gösterilir.
- Kural seti sürümü 0.3 (filtre dahil). Kural değişirse sürüm artar, çünkü sonuçları değiştirir.
- Gitleaks: `gitleaks dir … --exit-code 2` (0 = bulgu yok, 2 = bulgu var, başka = başarısız).
  TruffleHog: `filesystem … --no-verification --fail` (0 / 183 / başka). Çıktısı JSON Lines.
  `--no-verification` şart: doğrulama açıkken TruffleHog bulduğu anahtarı gerçek serviste dener.
- Parmak izi: `data/fingerprint.key` (ilk açılışta üretilen rastgele 32 bayt) ile HMAC-SHA256. PEM'de
  boşluklar atılır, diğer değerlerde baştaki ve sondaki boşluk ile tırnak atılır. Anahtar makineye
  özeldir ve Git'e girmez.
- Ham araç çıktıları (`data/runs/<id>/`) değer içerir. Git'e girmez, loglanmaz, API'den çıkmaz.

### 4.4 CVE eşleme

- Grype'ın verdiği önem derecesi, EPSS, bilinen istismar (CISA KEV) ve düzeltilmiş sürüm saklanır. Liste bunlara
  göre sıralanır; hiçbir CVE gizlenmez. Her bileşen için `update_to`, verideki bütün düzeltmeleri içeren en düşük
  sürümdür. Düzeltilmiş sürümün boş olması "düzeltme yok" demek değildir: veride yazmıyordur.
  ESP-IDF ile gelen bileşenlere (ör. FreeRTOS) sürüm önerilmez; `comes_with` alanı ESP-IDF'in güncelleneceğini söyler.
- Grype çevrimdışı çalışır: `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_CHECK_FOR_APP_UPDATE=false` ve
  **`GRYPE_DB_VALIDATE_AGE=false`**. Sonuncusu olmadan Grype 5 günden eski veritabanını reddeder; araç
  veritabanını analiz sırasında hiç güncellemediği için son `grype db update`'ten 5 gün sonra her
  analiz düşüyordu. Verinin yaşı `run.cve_snapshot` alanında görünür.
- `grype db update` bakım işidir, analizin parçası değildir (FR-CVE-004).
- Adı, sürümü ya da CPE/purl'ü eksik bileşen `not_evaluated` olur ve sebebi yazılır (bizim SBOM'da
  `component-main`). GHSA kimliği gelirse karşılığı olan CVE kimliği kaydedilir.
- Panelde CVE tablosunun altında şu not hep görünür (FR-CVE-005): *"A match means the component
  version has a known vulnerability. It does not mean the vulnerability can be exploited on this device."*

### 4.5 Tek aktif çalıştırma ve komut satırı

- Sunucu içindeki kilit tek süreçte geçerlidir: uvicorn tek worker ile çalışır.
- `python -m app.cli analyze <bin> --sbom <sbom>` aynı boru hattını arayüzsüz çalıştırır ve
  çalıştırmayı aynı veritabanına yazar. Panel ve değerlendirme onu da görür.
- Komut satırı ile sunucu birbirinin çalıştırmasını veritabanından görür. Biri sürerken öbürü
  başlatılamaz: sunucu 409 döner, komut satırı çıkış kodu 2 ile durur. Komut satırı açılışta
  "yarım kalmış" çalıştırmaları kapatmaz, çünkü o sırada sunucu birini çalıştırıyor olabilir.
- Çıkış kodları: 0 = `completed`, 1 = başka bir sonuç, 2 = reddedildi (hiçbir şey oluşmaz).

### 4.6 Veritabanı

Tablolar `backend/app/store.py` içinde: `run`, `step`, `secret_finding`, `detector_hit`,
`sbom_component`, `cve_finding`, `deleted_run`; değerlendirmenin tablosu `evaluation_result` (6.3).
Hiçbir tabloda sır değeri yok (FR-DAT-004). Eski bir `runs.db`'ye eksik sütunlar açılışta eklenir.
Silinen bir çalıştırmanın kimliği tekrar kullanılmaz.

## 5. M3 — Panel (bitti)

| İstek | Ne yapar | Cevap |
|---|---|---|
| `GET /api/runs` | Eski çalıştırmalar, en yeni önce | 200, kısa liste |
| `POST /api/runs` (form: `firmware`, `sbom`) | Doğrular, çalıştırmayı başlatır | 202 `{"run_id": 7}` · 422 geçersiz dosya · 409 başka analiz sürüyor |
| `GET /api/runs/{id}` | Bir çalıştırmanın tamamı | 200 · 404 |
| `GET /api/runs/{id}/export` | Sürümlü JSON dosyası | 200 · 409 sürerken |
| `DELETE /api/runs/{id}` | Çalıştırmayı ve dosyalarını siler | 204 · 409 sürerken |

- Sözleşme: `docs/api-contract.md` ve `frontend/src/mocks/`.
  `tests/test_api.py::test_run_answer_matches_the_ui_contract` gerçek cevabın anahtarlarını
  sahte veriyle karşılaştırır; biri değişirse test kırılır.
- Panel her değeri `••••••••` olarak çizer. Parmak izi ve ham araç çıktısı API'ye hiç konmaz.
- Başarısız adım "failed: sebep" olarak görünür, 0 olarak değil. Sayfa yenilense de çalıştırma
  kaybolmaz, çünkü veritabanından gelir.
- Sunucu sadece `127.0.0.1` / `localhost`'a gelen istekleri cevaplar. Başka bir siteden gelen
  değiştirici istek 403 alır.

## 6. M4 — Değerlendirme (bitti)

Arayüzü yok, komut satırından çalışır (SDD 4.6). Kod: `backend/evaluator/`.

```bash
python -m evaluator.evaluate --key evaluator/keys/answer_key.v1.json --runs 2 3 4 \
    --adjudications ../firmware/lab-fw/adjudications.v1.json
```

### 6.1 Ayrılık

- `evaluator/` paketi `app/`'ten hiçbir şey içe aktarmaz. Cevap anahtarı boru hattına hiç ulaşmaz
  (FR-MEA-003). Bunu bir test, ayrı bir süreçte `app` modülünün yüklenmediğine bakarak doğrular.
- `fingerprint()` fonksiyonunun değerlendirmede kendi kopyası var. İki kopyanın aynı sonucu verdiğini
  bir test kontrol eder: biri değişirse test kırılır.
- Parmak izi makineye özel anahtarla hesaplandığı için **değerlendirme, çalıştırmaları yapan
  makinede yapılır** (`data/fingerprint.key`).

### 6.2 Kurallar

1. **Sır eşleştirme:** Anahtardaki her değerin parmak izi, bulgunun parmak iziyle karşılaştırılır.
   Eşleşen bulgu TP, eşleşmeyen anahtar satırı FN olur.
2. **Anahtarda olmayan bulgu** şu üç durumda FP sayılır:
   - Negatif kontrolün bayt aralığıyla çakışıyorsa (örneğin N1).
   - Adjudication dosyasında `not_secret` kararı varsa.
   - Anahtarda `text_fully_reviewed: true` yazıyorsa.

   Bunların hiçbiri yoksa bulgu **değerlendirilemedi** sayılır (FR-MEA-028). Değerlendiricinin çıktısı
   bu bulguları bayt aralıklarıyla listeler.
3. **Precision gerektiğinde aralık olarak yazılır.** Değerlendirilemeyen bulgu varsa precision tek
   bir sayı olamaz: "hepsi yanlış alarm" ile "hiçbiri yanlış alarm değil" arasında bir aralık olarak
   gösterilir, örneğin `0.60-0.75`. v0.1'deki örnek, değerlendirilemeyen 1 bulgu varken
   "precision 1.00" gösteriyordu; bu yanıltıcıydı.
4. **Dedektör bazında** aynı hesap, sadece o dedektörün bulgularıyla yapılır. Adımı başarısız olan
   dedektör o çalıştırmada "değerlendirilemedi" olur, 0 değil. Birleşik sonuçta hangi dedektörlerin
   eksik olduğu yazılır.
5. **CVE recall:** Anahtardaki (bileşen, sürüm, CVE) üçlülerinden kaçı `cve_finding` içinde var.
   CVE eşleme başarısızsa bu ölçüm "değerlendirilemedi" olur.
6. **Tekrar kontrolü:** Sadece `completed` çalıştırmalar tekrar sayılır (Tablo 5-1). Şunların aynı
   olması gerekir: imaj ve SBOM hash'leri, araç sürümleri, kural seti, ayarlar ve CVE verisi. Farklı
   olan alan adıyla yazılır. Kısmi çalıştırmalar değerlendirilir ama tekrar sayılmaz. İmajı ya da
   SBOM'u anahtardakinden farklı olan çalıştırma hiç değerlendirilmez. Silinmiş çalıştırmalar
   ayrıca listelenir.
7. Sonuç `evaluation_result` tablosuna yazılır. Tabloda değer yok, sadece sayılar ve anahtar kimlikleri
   var. Tablonun `run`'a yabancı anahtarı yok: çalıştırma silinse de sonuç kalır (FR-DAT-009).

### 6.3 `evaluation_result`

`id`, `created_at`, `answer_key_version`, `answer_key_sha256`, `adjudications_sha256`, `run_ids`
(JSON: kimlik, sonuç, sayıldı mı), `deleted_run_ids`, `metrics` (JSON: basılan sonucun tamamı).

### 6.4 Ölçülen sonuç (14.12.2026)

Gitleaks 8.21.2, TruffleHog 3.88.0, Grype 0.122.1, CVE verisi 06.12.2026. Üç `completed`
çalıştırma, tekrar koşulları aynı, üçünün sonucu da aynı:

| | TP | FP | FN | precision | recall | bulduğu |
|---|---|---|---|---|---|---|
| Birleşik | 3 | 0 | 0 | 1.00 | 1.00 | S1, S2, S3 |
| custom_scanner | 2 | 0 | 1 | 1.00 | 0.67 | S1, S2 |
| gitleaks | 2 | 0 | 1 | 1.00 | 0.67 | S2, S3 |
| trufflehog | 2 | 0 | 1 | 1.00 | 0.67 | S2, S3 |

- N1 raporlanmadı (doğru).
- CVE recall 5 / 5. Toplam 66 eşleşme var.
- Anahtar dışında bulgu çıkmadı, bu yüzden precision aralık değil, tek bir sayı.
- TruffleHog olmadan yapılan bir çalıştırma `completed_with_partial_results` oldu. Değerlendirme o
  çalıştırmada TruffleHog'u "değerlendirilemedi" yazdı ve çalıştırmayı tekrar saymadı.

Sunum için ölçülmüş cümle: **"Tek bir araç sırların üçte ikisini buldu, üçü birlikte hepsini."**
Sunumdan önce aynı ölçüm güncel CVE verisiyle yeniden yapılır (0.5, madde 3).

## 7. M5 — Toparlama (açık, hf 13)

| İş | Ayrıntı |
|---|---|
| Yayın | `dist/` çiftini Release'e ya da sürücüye koyun; hash'ler `firmware/lab-fw/README.md` içinde. |
| Son ölçüm | `grype db update` → 3 çalıştırma → değerlendirme. Çıktıyı ve `evaluation_result` kimliğini sunuma koyun. |
| Ekran görüntüleri | Start, Results (sürerken + bitmiş), detay paneli, değerlendirme çıktısı → `docs/screenshots/`. |
| Demo videosu | 2–3 dk: yükle → ilerleme → bulgular → detay → terminalde değerlendirme. Ekranda sahte değerler dışında bir şey görünmemeli. |
| Commit kontrolü | `git shortlog -sn main`: dört üyenin adı görünmeli. Gerçek işler: README bölümleri, ekran görüntüleri, son ölçüm, demo videosu, sunum slaytları, bir test. |
| Sunum | Mimari şekli (0.2), ölçüm tablosu (6.4), "neyi bilerek yapmadık" (0.4), 492 planı (agent / MCP, erişilebilirlik). |
| Etiket | `v0.1-mvp` git etiketi. Sunumda gösterilen sürüm sabit kalır. |

Bitti sayılır, eğer: repoyu yeni klonlayan ve kodu yazmamış bir ekip üyesi, README'yi izleyerek
30 dakikada demoyu çalıştırabiliyor.

## 8. Riskler

| Risk | Durum |
|---|---|
| Firmware'e eski kütüphane eklemek uzun sürer | Kapandı: zlib, cJSON ve expat derleniyor. |
| `sbom-create` CycloneDX üretmiyor | Kapandı: ESP-IDF v5.5.6'da `idf.py sbom-create` yok; esp-idf-sbom 1.5.0 `--format cyclonedx-json` ile CycloneDX 1.6 üretiyor. |
| Grype bir bileşeni tanımıyor | Kapandı: CPE üreticileri düzeltildi (cJSON `davegamble`), 5 CVE'nin 5'i eşleşti. |
| Grype eski veritabanını reddediyor | Kapandı: `GRYPE_DB_VALIDATE_AGE=false` (4.4). |
| CVE verisi güncellenince sonuç değişir | Açık: son ölçüm sunumdan hemen önce bir kez yapılır; `cve_snapshot` farkı tekrar kontrolünde görünür. |
| Yeniden derlenen SBOM'un hash'i değişir | Bilinen davranış: ölçüm yayınlanan çiftle yapılır (3.4). |
| Zaman biter | Kesilecek: reveal (zaten yok), dedektör görünüm düğmesi (zaten yok). Kesilmeyecek: 3 dedektör, CVE, ilerleme, değerlendirme (hepsi var). |

## Ek A. v0.1'den v0.2'ye değişenler

| v0.1 | v0.2 |
|---|---|
| Durum 05.12 tarihli; "hiçbir şey henüz yazılmadı" | Durum 14.12 tarihli; M0–M4 bitti (0.1) |
| Tek bir kişiye hitap eden bölümler ("senin kısmın", "ilk üç adım") | Çıkarıldı; açık sorular ekip kararı olarak 0.5'te |
| N1'in anahtarda yeri yoktu; FP kuralı uygulanamıyordu | N1 bayt aralığıyla tanınıyor (3.5) |
| Değerlendirilemeyen bulgu varken precision tek sayı | Precision aralık olarak yazılıyor (6.2) |
| Parmak izi anahtarı ve "hangi makine" yazılı değildi | Aynı makine kuralı ve kopya eşitliği testi (6.1) |
| Adjudication'lar üretilen anahtarın içinde | Git'te, değersiz, ayrı bir dosyada (3.5) |
| CS-PEM-01 tek satırlık başlık regex'i gibi anlatılıyordu | BEGIN…END bloğunun tamamı (4.3) |
| `Hit` tanımında konum alanları yoktu | Eklendi (4.3) |
| "Hiçbir dedektör başarılı değilse failed" | CVE eşleme başarılıysa kısmi sonuç (4.2, koddaki kural) |
| `idf.py sbom-create --format cyclonedx-json` | esp-idf-sbom 1.5.0 (3.4) |
| "Derleme her makinede aynı çıkmayabilir" | İmaj aynı çıkıyor; SBOM çıkmıyor (3.4) |
| mbedtls CVE-2023-43615 | freertos CVE-2024-28115; mbedtls imajda yok (3.3) |
| "3 erişilebilir, 2 erişilemez" | 491'de iddia edilmiyor (3.3) |
| `tests/test_contract.py` | Sözleşme testi `test_api.py` içinde (5) |
| Grype yaş kontrolü yoktu | `GRYPE_DB_VALIDATE_AGE=false` (4.4) |
| Komut satırı ve sunucu aynı anda çalıştırma başlatabiliyordu | Veritabanı üzerinden tek aktif çalıştırma (4.5) |
