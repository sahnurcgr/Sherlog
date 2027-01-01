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
| K-05 | Ara 2026 | `records` tablosunda hata nedeni | SRS 3.2.3'te alan yok; FR-05 nedenlerin raporlanmasını istiyor | `records` tablosuna `status_reason` alanı eklenir | Neden kayıtla birlikte, değişmez biçimde kalır | SRS 3.2.3, RecordStore (H01-06), RowValidator (H02-01) | Karar verildi |
| K-06 | Ara 2026 | CIC sınıf birleştirmeleri ve görülmemiş türler | — | Web Attack birleştirme, Infiltration – Portscan, çok küçük türler, FR-10 görülmemiş tür seçimi | Az örnekli sınıflar | FR-10, TemporalSplitter (H03-02) | Karar bekliyor (H03-02'den önce) |
| K-07 | Ara 2026 | UNSW TTL sütunları | — | Öneri: H03-01'de sütunlu/sütunsuz deneme; fark büyükse çıkarılır | Test ortamına özgü kısayol öğrenme riski | FeatureMatrixBuilder (H03-01) | Karar bekliyor |
| K-08 | Ara 2026 | Depo fonksiyonları | Tasarım 4.1.1: `RecordStore.get(kayit_no)`, `query(ip, başlangıç, bitiş)`; `ResultStore.save(tablo, satırlar)`, `get(tablo, koşul)` | Genel fonksiyonlar yerine işe özel fonksiyonlar. RecordStore: `records_for_context`, `get_records` (etiketsiz), `missing_ids` (DB-01), `get_source_record` (tam kayıt). ResultStore: her tablo için ekleme/okuma, `get_incident`, `alerts_for_incident`, `incidents_by_summary_status`, `set_summary_status`, `change_status` | SQL paketlere sızmaz; etiketin dil modeline gitmesi fonksiyon düzeyinde engellenir | Tasarım 4.1.1, H01-06 | Karar verildi |
| K-09 | Ara 2026 | Bağlamdaki IP | FR-25: "olay IP'sine ait" kayıtlar | Yalnızca `src_ip` = olayın IP'si olan akışlar | Olaylar kaynak IP'ye göre gruplanıyor; FR-25'in yorumu | FR-25, ContextCollector (H03-04) | Karar verildi |
| K-10 | Ara 2026 | `sentence_decisions.section` | SRS 3.2.3'te alan yok | Cümlenin özetin hangi başlığında olduğu `section` alanında tutulur | Özet başlıklardan ve cümlelerden oluşuyor | SRS 3.2.3, H01-06 | Karar verildi |
| K-11 | Ara 2026 | Durum kodları | Tasarımda ayrı bir dosya yok | Satır, olay ve özet durumları, doğrulayıcı kararları, `alert_type`, `severity` sabit ASCII kodlar olarak `veri_tipleri.py`'de | Yazım hatalarını önlemek; kodlar tek yerde | H01-06 | Karar verildi |
| K-12 | Oca 2027 | Bağlamda kayıt gruplama (FR-26, FR-27, FR-29) | Her kayıt ayrı satır, en fazla 20 kayıt; atıf numarasını model yazar | Aynı kaynak, hedef, protokol ve porta ait kayıtlar tek satır (B1, B2…); model grup kodunu yazar, kayıt numaralarını kod ekler. Çok portlu çiftler tek tarama grubu olur | 60 kayıtlı iki olayda model numaraları yazarken yanıt yarım kaldı, gruplamayla tamamlandı | RecordGrouper, ContextCollector, PromptBuilder, arayüzde atıf gösterimi | Karar verildi |
| K-13 | Oca 2027 | Verifier notları (FR-35) | Yalnızca üç karar ve gerekçe | Kararı değiştirmeyen notlar eklendi: değerler farklı kayıtlarda, standart dışı yazım, servis portu uyuşmuyor | Kesin karar verilemeyen durumda doğru cümle işaretlenmesin, analist yine uyarılsın | Verifier, sentence_decisions, arayüz | Karar verildi |
| K-14 | Oca 2027 | Serbest port yazımları ve sözlük (FR-36) | Yalnızca tanımlı biçimler | "80 numaralı hedef portu", "80. porta" gibi yazımlar okunur; servis ve saldırı adları `config.yaml`'daki sözlükle tanınır | Model tanımlı biçimlere uymuyor | EntityExtractor, config.yaml | Karar verildi |
| K-15 | Oca 2027 | "İşaretli" kararının kapsamı (FR-35) | Atıf yok, atıf bağlamda yok ya da değer kayıtla uyuşmuyor | Okunamayacak kadar bozuk değer ("yrmi portuna", "port 8O") içeren cümle de işaretlenir; gerekçesi ayrıdır (`UNRECOGNIZED_VALUE`), `verify.flag_unrecognized` ile kapatılabilir | Denetlenemeyen değere "doğrulandı" denmesin; "doğrulanamadı" ise değer içermeyen yorum cümleleri içindir | Verifier, yeniden üretim (FR-37), arayüzde gerekçe metni | Karar verildi |
| K-16 | Oca 2027 | Yazıyla yazılmış sayılar (FR-36) | Yalnızca rakamla tanımlı biçimler | "dört yüz", "dort yuz", "dortyuz" 400'e çevrilip atıflı kaydın portlarıyla karşılaştırılır; eşleşirse doğrulandı + not. Harfi bozuk sayı tahmin edilmez (K-15). Port aralığı 0–65535'tir (TCP ve UDP'de port alanı 16 bit) | Doğru cümle yalnızca yazımı yüzünden işaretlenmesin; çevrilen sayı kayıtla karşılaştırıldığı için yanlış çevirme riski düşük | EntityExtractor, Verifier | Karar verildi |
| K-17 | Oca 2027 | Kaynak/hedef yönü (FR-35) | Yalnızca değerlerin kayıtta olup olmadığına bakılır | Cümledeki kaynak ya da hedef atıflı kayıtların hepsinde karşı taraftaysa ve cümle bağlantı başlatmayı anlatıyorsa işaretli (`DIRECTION_REVERSED`); yanıt trafiğinde ya da başka fiilde yalnızca not (`DIRECTION_UNCERTAIN`); öneri cümlesinde denetlenmez | Saldıran ile hedefin yer değiştirmesi analisti yanlış yönlendirir. Yön ekten okunur; yön eki olmayan cümlede ("X, Y ile bağlantı kurdu") terslik görülmez | Verifier, EntityExtractor, yeniden üretim (FR-37) | Karar verildi |

Ayrıntılar: K-01–K-04, K-06, K-07 için [veri_kurallari.md](veri_kurallari.md) (bölüm 1, 4, 7, 8); K-05 için aynı belgenin 5. bölümü.
