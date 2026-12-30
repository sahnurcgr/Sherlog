# Karar günlüğü

SRS'ten, tasarım belgesinden ya da dönem planından **farklı** yaptığımız her şey burada kayıtlıdır.
Amaç: ikimiz de aynı şeyi bilelim; rapor, sunum ve danışman için tek bir liste olsun.

**Nasıl kullanılır**

- Belgede yazandan farklı bir şey yapmaya karar verildiğinde, o değişikliğin PR'ında bu dosyaya yeni bir madde eklenir.
- Henüz karar verilmediyse madde "Karar bekliyor" durumuyla eklenir; karar verilince aynı madde güncellenir (silinmez).
- Ayrıntılı kurallar başka bir belgedeyse (ör. `veri_kurallari.md`) burada yalnızca özet ve bağlantı olur.
- PR'ı inceleyen kişi bu dosyadaki değişikliği de okur; itiraz varsa PR'da yazar.

**Durumlar:** Karar verildi · Karar bekliyor · Vazgeçildi

| No | Tarih | Konu | Belgede ne yazıyor | Ne yapıyoruz | Neden | Etkilediği | Durum |
|---|---|---|---|---|---|---|---|
| K-01 | Ara 2026 | CIC-IDS2017 sürümü | Özgün CIC-IDS2017 (GeneratedLabelledFlows) | Engelen vd. (2021) düzeltilmiş sürümü | Özgün sürümde zaman dakika çözünürlüğünde, 12 saatlik yazım hatası var, etiketler hatalı | SRS veri seti tanımı, ColumnMapper, plan H01-01 ("12 saatlik CIC zamanı" maddesi gereksiz) | Karar verildi |
| K-02 | Ara 2026 | UNSW-NB15 dosyaları | Belirtilmemiş | Ham CSV'ler (`UNSW-NB15_1..4.csv`); hazır training/testing-set kullanılmıyor | Hazır kümelerde IP ve zaman sütunları yok | SRS veri seti tanımı | Karar verildi |
| K-03 | Ara 2026 | "Attempted" etiketleri (FR-06) | LabelCorrector etiket düzeltir | `Attempted Category` ≠ −1 olan akışlar BENIGN yapılır; yapılandırmadan kapatılabilir | Engelen sürümünün yazarlarının önerisi | FR-06, LabelCorrector, plan H02-02 (basitleşir) | Karar verildi |
| K-04 | Ara 2026 | Modelden çıkarılan sütunlar | IP, port, zaman, etiket çıkarılır | Ayrıca CIC `id`, `Attempted Category` ve UNSW `is_ftp_login`, `ct_ftp_cmd`, `ct_flw_http_mthd` çıkarılır | Kimlik/etiket sızıntısı; UNSW'de %57 boş ve boşluk kayıt oturumuna bağlı | FeatureMatrixBuilder (H03-01) | Karar verildi |
| K-05 | Ara 2026 | `records` tablosunda hata nedeni | SRS 3.2.3'te alan yok; FR-05 nedenlerin raporlanmasını istiyor | Öneri: `status_reason` alanı eklenir | Neden kayıtla birlikte, değişmez biçimde kalır | SRS 3.2.3, RecordStore (H01-06), RowValidator (H02-01) | Karar bekliyor (H02-01'den önce) |
| K-06 | Ara 2026 | CIC sınıf birleştirmeleri ve görülmemiş türler | — | Web Attack birleştirme, Infiltration – Portscan, çok küçük türler, FR-10 görülmemiş tür seçimi | Az örnekli sınıflar | FR-10, TemporalSplitter (H03-02) | Karar bekliyor (H03-02'den önce) |
| K-07 | Ara 2026 | UNSW TTL sütunları | — | Öneri: H03-01'de sütunlu/sütunsuz deneme; fark büyükse çıkarılır | Test ortamına özgü kısayol öğrenme riski | FeatureMatrixBuilder (H03-01) | Karar bekliyor |

Ayrıntılar: K-01–K-04, K-06, K-07 için [veri_kurallari.md](veri_kurallari.md) (bölüm 1, 4, 7, 8); K-05 için aynı belgenin 5. bölümü.
