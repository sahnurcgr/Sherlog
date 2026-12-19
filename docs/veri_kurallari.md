# SherLog – Veri Kuralları

Bu belge, `veri_inceleme.py` çıktılarına (14 Aralık 2026) dayanarak iki veri setinin nasıl okunacağını, eşleneceğini ve temizleneceğini tanımlar. ColumnMapper, Importer, RowValidator, LabelCorrector ve FeatureMatrixBuilder bu kurallara göre yazılır; Test Belgesi'ndeki F1 senaryoları da buradan çıkar.

**Karar bekliyor** işaretli maddeler ekipçe netleştirilip bu belgeye işlenecek.

---

## 1. Kaynak dosyalar

| Veri seti | Sürüm | Dosyalar | Akış |
|---|---|---|---|
| CIC-IDS2017 | Engelen vd. (WTMC 2021) düzeltilmiş sürüm | monday, tuesday, wednesday, thursday, friday `.csv` | 2.099.976 |
| UNSW-NB15 | Ham CSV'ler | `UNSW-NB15_1.csv` … `_4.csv` + `NUSW-NB15_features.csv` | 2.540.047 |

- CIC için özgün "GeneratedLabelledFlows" sürümü **kullanılmıyor**: zaman dakika çözünürlüğünde, 12 saatlik yazım hatası var ve etiketler hatalı.
- UNSW'nin hazır `training-set` / `testing-set` dosyaları **kullanılmıyor**: IP ve zaman sütunları yok.
- Ham dosyalar `data/raw/cic/` ve `data/raw/unsw/` altında durur. Yolları `config.yaml` belirler; Git'e girmez.

---

## 2. Okuma ve numaralandırma (Importer)

### 2.1 Okuma

| | CIC-IDS2017 | UNSW-NB15 |
|---|---|---|
| Kodlama | UTF-8 | `utf-8-sig`. 1. dosyanın ilk satırında BOM var; düz UTF-8 ile okunursa ilk IP `﻿59.166.0.0` olur. |
| Başlık satırı | Var | Yok. Sütun adları `NUSW-NB15_features.csv` dosyasının `Name` sütunundan alınır. |
| Sütun adı temizliği | Gerekmiyor | Adlar küçük harfe çevrilir ve **içlerindeki** boşluklar silinir (özellik dosyasında `ct_src_ ltm` yazıyor). |
| Sütun sayısı | 91 | 49. Farklı sayıda alan içeren satır hatalıdır. |

### 2.2 Dosya sırası ve kayıt numarası (FR-02)

Kayıt numarası dosya sırasına ve dosyadaki satır sırasına göre verilir. Bu sıra her çalıştırmada aynı olmalıdır.

- **CIC:** `monday → tuesday → wednesday → thursday → friday`. Alfabetik sıra kullanılmaz; alfabetik sırada friday ilk gelir. Numaralar `L0000001`'den başlar.
- **UNSW:** `_1 → _2 → _3 → _4`. Numaralar `L5000001`'den başlar ve `L7540047`'de biter; 7 hane yeterli.
- `row_no` dosyadaki satır numarasıdır. CIC'de başlıktan sonraki ilk satır 1'dir, UNSW'de dosyanın ilk satırı 1'dir.

### 2.3 SHA-256 (FR-03)

- Satırın UTF-8 bayt dizisinden hesaplanır; satır sonu (`\r\n` / `\n`) ve dosya başındaki BOM özete girmez.
- Hesaplama temizlikten (boşluk kırpma, etiket düzeltme vb.) **önce** yapılır.
- Bir satır UTF-8 olarak çözülemezse cp1252 ile çözülür, UTF-8'e çevrilir ve SHA-256 bu bayt dizisinden hesaplanır (tasarım belgesi 7.1, FR-03). Günlüğe uyarı yazılır. İncelenen iki veri setinde böyle satır yok, ama kural genel olarak kalır.

---

## 3. Ortak alanlar (ColumnMapper)

SRS 3.2.3'teki ortak alanlar şöyle eşlenir. Diğer sütunlar ortak ada eşlenmez; ham satırda kalır ve modele kendi adıyla girer.

| Ortak alan | CIC-IDS2017 (Engelen) | UNSW-NB15 | Dönüşüm |
|---|---|---|---|
| `dataset` | – | – | `"CIC-IDS2017"` / `"UNSW-NB15"` |
| `timestamp` | `Timestamp` | `stime` | İkisi de UTC. CIC: `YYYY-AA-GG SS:DD:ss.mmmmmm` metni; UNSW: Unix zamanı (saniye). Ortak biçim: ISO 8601, UTC. |
| `src_ip` | `Src IP` | `srcip` | Geçerli IPv4 olmalı |
| `dst_ip` | `Dst IP` | `dstip` | Geçerli IPv4 olmalı |
| `src_port` | `Src Port` | `sport` | Bkz. 3.1 |
| `dst_port` | `Dst Port` | `dsport` | Bkz. 3.1 |
| `protocol` | `Protocol` (sayı) | `proto` (ad) | Bkz. 3.2 |
| `duration` | `Flow Duration` | `dur` | Saniyeye çevrilir. CIC değeri mikrosaniyedir (÷ 1.000.000); UNSW değeri zaten saniyedir. |
| `src_pkts` | `Total Fwd Packet` | `spkts` | |
| `dst_pkts` | `Total Bwd packets` | `dpkts` | |
| `src_bytes` | `Total Length of Fwd Packet` | `sbytes` | |
| `dst_bytes` | `Total Length of Bwd Packet` | `dbytes` | |
| `label` | `Label` ≠ BENIGN → 1 | `label` | 0 = normal, 1 = saldırı. LabelCorrector'dan sonra hesaplanır. |
| `attack_type` | `Label` | `attack_cat` | Bkz. bölüm 4 |

### 3.1 Port

| Değer | Örnek | Sonuç |
|---|---|---|
| Ondalık sayı, 0–65535 | `53` | Geçerli |
| Onaltılık, 0–65535 | `0x000b` → 11, `0xcc09` → 52233 | Sayıya çevrilir, geçerli |
| Onaltılık, 65535'ten büyük | `0x20205321` | Satır **hatalı** (`port_okunamiyor`) |
| `-` | Yalnızca UNSW, 9 satır, ICMP ve ESP | Satır **hatalı** (`port_okunamiyor`). Port değeri uydurulmaz. |
| Diğer | | Satır **hatalı** (`port_okunamiyor`) |

### 3.2 Protokol

Ortak biçim küçük harfli protokol adıdır: CIC'de `6 → tcp`, `17 → udp`, `1 → icmp`. Diğer sayılar metin olarak saklanır. UNSW değerleri olduğu gibi küçük harfle alınır.

---

## 4. Etiketler

### 4.1 CIC-IDS2017 – "Attempted" akışlar (LabelCorrector, FR-06)

- `Attempted Category` değeri **−1'den farklı** olan akışların etiketi `BENIGN` yapılır. Bu, veri setinin yazarlarının önerisidir. "Attempted" etiketleri hiçbir koşulda ayrı bir sınıf olarak kullanılmaz.
- Düzeltme `config.yaml`'dan açılıp kapatılabilir. Kapalıyken `" - Attempted"` eki silinerek akış asıl saldırı etiketine katılır.
- Toplam 11.979 akış: Botnet 4.067; Web Attack 1.952; Infiltration 45; Patator 39; DoS 5.876.
- İçe aktarma raporunda, BENIGN yapılan akış sayısı saldırı türüne göre ayrı ayrı yazılır.

### 4.2 Etiket adları

| Veri seti | Ham değer | Ortak `attack_type` |
|---|---|---|
| CIC | `BENIGN` | `Normal` |
| UNSW | boş (`label = 0` olan satırların tamamı) | `Normal` |
| UNSW | `' Fuzzers'`, `' Fuzzers '`, `' Reconnaissance '`, `' Shellcode '` | Baştaki ve sondaki boşluklar kırpılır |
| UNSW | `Backdoors` (1. dosya), `Backdoor` (2–4. dosyalar) | `Backdoor` |

Kontrol kuralı: UNSW'de `label = 1` ise `attack_cat` boş olmamalı, `label = 0` ise boş olmalıdır. İncelemede dört dosyada da sayılar bire bir tuttu; tutmayan satır hatalı sayılır.

### 4.3 Sınıf boyutları (Attempted → BENIGN sonrası)

**CIC-IDS2017:** Normal 1.594.545; DoS Hulk 158.468; Portscan 159.066; DDoS 95.144; Infiltration – Portscan 71.767; DoS GoldenEye 7.567; FTP-Patator 3.972; DoS Slowloris 3.859; SSH-Patator 2.961; DoS Slowhttptest 1.740; Botnet 736; Web Attack – Brute Force 73; Infiltration 36; Web Attack – XSS 18; Web Attack – SQL Injection 13; Heartbleed 11.

**UNSW-NB15:** Normal 2.218.764; Generic 215.481; Exploits 44.525; Fuzzers 24.246; DoS 16.353; Reconnaissance 13.987; Analysis 2.677; Backdoor 2.329; Shellcode 1.511; Worms 174.

### 4.4 Karar bekliyor

1. **Web Attack türleri:** Üç türün toplamı 104 akış. Öneri: tek bir `Web Attack` sınıfında birleştirmek. Ayrı kalırlarsa %15'lik test kümesine XSS'ten 2–3 akış düşer.
2. **Infiltration – Portscan (71.767):** Ayrı sınıf mı kalacak, yoksa `Portscan`'e mi katılacak?
3. **Çok küçük türler (Heartbleed 11, Infiltration 36):** "Görülmemiş" tür olarak yalnızca teste mi konacak, yoksa sonuçlarda "çok az örnek" notuyla mı raporlanacak?
4. **Görülmemiş saldırı türleri (FR-10):** Her veri setinden en az bir tür seçilecek. CIC için adaylar: Botnet, Infiltration – Portscan. UNSW için adaylar: Worms (174), Shellcode (1.511), Backdoor (2.329). Seçim H03-02'den önce yapılmalı.

---

## 5. Satır durumu (RowValidator, FR-05)

| Durum | Koşul | Neden kodu |
|---|---|---|
| `boş` | Tüm alanlar boş | – |
| `hatalı` | Alan sayısı beklenenden farklı | `alan_sayisi` |
| `hatalı` | Ortak alanlardan biri eksik ya da okunamıyor (zaman, IP, protokol) | `eksik_alan` |
| `hatalı` | Port okunamıyor ya da 0–65535 dışında | `port_okunamiyor` |
| `hatalı` | Sayısal bir alanda `Infinity` / `-Infinity` ya da `NaN` | `inf_nan` |
| `hatalı` | Süre negatif | `negatif_sure` |
| `hatalı` | UNSW `label` ile `attack_cat` çelişiyor | `etiket_celiski` |
| `geçerli` | Yukarıdakilerin hiçbiri değil | – |

İncelemede bulunan sayılar:
- **CIC (Engelen):** Infinity 10 satır (`Flow Bytes/s`, `Flow Packets/s`). NaN, negatif süre, boş satır ve okunamayan port yok.
- **UNSW:** `-` port 9, aralık dışı onaltılık port birkaç satır. Boş satır ve negatif süre yok.

**İsteğe bağlı sütunlardaki boş değerler (bos_deger_say.py, 14 Aralık 2026):** UNSW'de `is_ftp_login`, `ct_ftp_cmd` ve `ct_flw_http_mthd` sütunları çok sayıda satırda boş (`''` ya da `' '`):

| Dosya | Boş değerli satır | Bunlardaki saldırı |
|---|---|---|
| `_1` | 0 | 0 |
| `_2` | 312.799 | 52.749 (dosyadaki saldırıların tamamı) |
| `_3` | 700.001 (tamamı) | 157.425 |
| `_4` | 440.044 (tamamı) | 88.894 |
| Toplam | 1.452.844 (%57) | 299.068 (saldırıların %93'ü) |

Boşluk etikete değil kayıt oturumuna bağlı görünüyor: 1. dosyada (Ocak oturumu) hiç yok, Şubat oturumunda neredeyse her satırda var.

**Karar:** Bu satırlar **geçerli** sayılır; isteğe bağlı sütunlardaki boş değer satır durumunu etkilemez. Bu üç sütun öznitelik matrisinden çıkarılır (bkz. 7.2). Gerekçe:
- Satırları hatalı saymak saldırıların %93'ünü siler.
- 0 ile doldurmak, modelin "değer boş → Şubat oturumu → saldırı olasılığı yüksek" kısayolunu öğrenmesine yol açar. Zamana göre bölmede eğitim ağırlıklı olarak Ocak'tan, test Şubat'tan geldiği için bu ayrıca dağılım kaymasına neden olur.
- Üç sütun yalnızca FTP ve HTTP bağlantıları için anlamlı; çıkarılmaları genel tespiti zayıflatmaz.

CIC (Engelen) dosyalarında boş hücre denetimi ayrıca yapılmalı.

**Not:** SRS 3.2.3'teki `records` tablosunda hata nedenini tutacak bir alan yok, ama FR-05 nedenlerin raporlanmasını istiyor. Ya tabloya `status_reason` alanı eklenmeli ya da nedenler yalnızca içe aktarma raporunda tutulmalı.

---

## 6. Zaman sırası

- İki veri setinde de dosyalar zamana göre **sıralı değil**.
- Zaman sırası gereken her yerde (WindowFeatureBuilder, TemporalSplitter, ReplayRunner) akışlar `timestamp`, ardından `record_id` ile sıralanır. Aynı zamanı paylaşan akışların (CIC'de %0,1–2,8) sırası böylece her çalıştırmada aynı olur.
- Kayıt numarası zaman sırasıyla değil, dosya sırasıyla verilir (bkz. 2.2).
- **UNSW iki kayıt oturumundan oluşuyor:** 22 Ocak 2015 ve 17–18 Şubat 2015. 2. dosya iki oturumu da içeriyor. Zamana göre bölmede eğitim kümesi ağırlıklı olarak Ocak'tan, test kümesi Şubat'tan gelir. Bu durum raporda belirtilmeli.
- Engelen'in CIC zamanları özgün veriden 3 saat ileride; yani UTC'dir. İki veri seti de UTC olarak saklanır; arayüzde zamanın UTC olduğu belirtilir.

---

## 7. Öznitelik matrisi (FeatureMatrixBuilder, FR-08)

### 7.1 Kesinlikle çıkarılacak sütunlar

| CIC-IDS2017 | UNSW-NB15 | Neden |
|---|---|---|
| `id` | – | Satır kimliği |
| `Flow ID` | – | IP ve porttan türetilmiş |
| `Src IP`, `Dst IP`, `Src Port`, `Dst Port` | `srcip`, `dstip`, `sport`, `dsport` | FR-08 |
| `Timestamp` | `stime`, `ltime` | FR-08 |
| `Label`, `Attempted Category` | `label`, `attack_cat` | Etiket ve etiketten türetilmiş bilgi; modele girerse etiket sızıntısı olur |

`Attempted Category` bağlama da girmez (FR-31).

### 7.2 Önerilen çıkarmalar

- **UNSW `stcpb`, `dtcpb`:** Rastgele TCP başlangıç sıra numaraları, davranış bilgisi taşımaz.
- **UNSW `is_ftp_login`, `ct_ftp_cmd`, `ct_flw_http_mthd`:** Satırların %57'sinde boş ve boşluk kayıt oturumuna bağlı (bkz. bölüm 5). Bu karar verildi; çıkarılır.

### 7.3 Karar bekliyor – UNSW TTL sütunları

`sttl`, `dttl` ve `ct_state_ttl` UNSW-NB15'te saldırı ile normal trafiği neredeyse tek başına ayırıyor. Bunun nedeni saldırıların değil test ortamının bir özelliği olması (literatürde "kısayol öğrenme" olarak tartışılıyor). Önerilen yol: H03-01'de bu sütunlarla ve bunlar olmadan iki kısa deneme yapılır; sonuç belirgin biçimde değişiyorsa sütunlar çıkarılır ve karar raporda gerekçelendirilir.

### 7.4 Kategorik sütunlar

UNSW `proto`, `state` ve `service` sayısallaştırılır. Kodlama yalnızca eğitim kümesinden öğrenilir; eğitimde görülmeyen değerler "bilinmeyen" koduna düşer. CIC `Protocol` zaten sayıdır.

### 7.5 Yeni CIC öznitelikleri

Engelen sürümünde özgün veride olmayan sütunlar var: `Fwd RST Flags`, `Bwd RST Flags`, `ICMP Code`, `ICMP Type`, `Total TCP Flow Time`. Bunlar davranış bilgisi taşıdığı için modele girebilir.

---

## 8. Belgelerde güncellenecek yerler

Bu kurallar SRS ve tasarım belgesinde aşağıdaki değişiklikleri gerektiriyor. Değişiklikler danışmana bildirilmeli.
Tüm projedeki belgeden sapmaların özeti ve durumu: [kararlar.md](kararlar.md).

- **Veri seti tanımı:** "CIC-IDS2017, Engelen vd. (2021) düzeltilmiş sürümü"; UNSW için ham CSV'ler.
- **FR-06 ve LabelCorrector:** Görevi "Attempted Category ≠ −1 olan akışları BENIGN yapar; yapılandırmadan kapatılabilir" olarak güncellenecek.
- **ColumnMapper:** 12 saatlik zaman dönüşümü ve CIC için cp1252 maddeleri çıkacak; Src/Dst sütun adları, UNSW BOM'u ve onaltılık port dönüşümü eklenecek.
- **FeatureMatrixBuilder:** Çıkarılan sütunlara `id` ve `Attempted Category` eklenecek; TTL kararı işlenecek.
- **`records` tablosu:** Hata nedeni alanı (bkz. bölüm 5).
- **Sınıf birleştirmeleri ve görülmemiş türler:** Bölüm 4.4'teki kararlar.
- **Plan:** H01-01'den "12 saatlik CIC zamanı" çıkacak; H02-02 (LabelCorrector) basitleşecek.
