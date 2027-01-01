# EntityExtractor: çözülmeyen durumlar

EntityExtractor okuyabildiği değeri okur, okuyamadığını `unrecognized` ya da `unexplained` listesiyle bildirir.
Değerin doğru olup olmadığına karar vermez. Aşağıdaki durumlar bilerek sonraki adımlara bırakılmıştır.
Karar sütunundakiler öneridir; Verifier kararları kesinleşince güncellenir.

## 1. Bildiriyor ama okumuyor

| Örnek | Çıktı | Nerede çözülecek |
|---|---|---|
| `80 prtuna`, `80 e`, `111 porta` | uyarı, sayı belli | Verifier: sayı atıflı kaydın portuysa kabul, not düşülür |
| `seksen portuna`, `dort yuz prtuna`, `yediye` | uyarı, sayının değeri belli | Verifier: atıflı kaydın portuysa kabul, not düşülür |
| `yrmi prtuna`, `yrmiye` (harfi bozuk sayı) | uyarı, değer yok | Çevrilmez; Verifier işaretler |
| `yedi kapısına` (ne saydığı belirsiz, eksiz sayı) | `written` listesi | Verifier not düşer |
| `saat 14.05`, `5 Temmuz 2017` | uyarı | PromptBuilder: zaman biçimi istenir |
| `10.0.0.0/24`, `10.0.0.x`, IPv6 | uyarı | Verifier işaretler |
| Yarım kalmış atıf (`[L239`) | uyarı | SummaryParser: yarım kalan yanıt biçim hatası sayılır |

## 2. Sessizce kaçıyor

| Örnek | Neden | Nerede çözülecek |
|---|---|---|
| `ymi portuna`, `uc portuna` | Sayı adı tanınamayacak kadar bozuk ya da başka bir kelimeyle aynı (`uc` = uç) | Sınırlılık |
| `bir`, `ona`, `ondan` | Günlük dilde sayı değil sıfat ya da zamir | Sınırlılık |
| Sözlükte olmayan ya da bozuk yazılmış ad (`Kerberos`, `SSHH`) | Sözlük sınırlı | Gerçek özetlerde görülünce `config.yaml`'a eklenir |
| `aynı IP`, `aynı porta`, `biraz sonra` | Değer önceki cümlede | PromptBuilder: değer her cümlede açık yazılır |
| `port eighty` | Türkçe dışı yazım | SummaryParser: Türkçe olmayan yanıt yakalanır |
| Yabancı alfabe (Qwen bir denemede Çinceye geçti) | Extractor dile bakmaz | SummaryParser |

## 3. Değeri okuyor ama anlamını bilmiyor

| Örnek | Çıktı | Nerede çözülecek |
|---|---|---|
| `port 80'e bağlanmadı` | 80 | Sınırlılık |
| `port 443 yerine port 80` | 443 ve 80 | Verifier: kayıtta olmayan değer işaretlenir; ikisi de kayıttaysa kaçar |
| `DDoS saldırısı değildir` | DoS/DDoS | Bilinmeyen anomalide yine işaretlenir (FR-30) |
| Portların ya da IP'lerin yer değiştirmesi | değerler tek tek doğru | Verifier: değerler tek bir kayıtta birlikte mi? |
| Yön eki olmayan ters cümle: `X, Y ile bağlantı kurdu`, `X tarafından Y tarandı`, `X, Y sunucusunda 22 portuna bağlandı` | yön okunmaz | PromptBuilder: kaynak `'dan`, hedef `'e` ile istenir; uymayan cümle kaçar (sınırlılık) |
| `X'in 22 portuna bağlandığı görüldü` | yön okunmaz (`'in` bağlananı da gösterebilir) | Sınırlılık |
| Yanlış sayım (`59 kez` yerine `95 kez`) | `counts` listesinde | Verifier: bağlamdaki hazır sayımla karşılaştırma |
| Yorumun doğruluğu | değer yok | Analist |

## Ölçüm (1 Ocak 2027)

Qwen2.5-7B'nin 7 gerçek olay için yazdığı 50 cümle, biçim kısıtı olmadan:

| | İlk hal | Son hal |
|---|---|---|
| Uyarı alan cümle | 36 | 6 |
| Okunan port | 13 | 92 |
| Bağlamda olmayan port | 0 | 0 |

Kalan 6 uyarının hepsi yarım kalan yanıtlardandır. Son düzeltmeler bu 50 cümleye bakılarak yapıldığı için
sonuç iyimserdir; yeni cümlelerle yeniden ölçülmelidir.

Yön denetimi (K-17), gerçek kayıtlardan dört kalıpla üretilmiş cümleler:

| | Sonuç |
|---|---|
| Kaynağı ve hedefi ters 1184 cümle | 892'si işaretlendi (%75) |
| Doğru 1184 cümle | Hiçbiri işaretlenmedi |

Kaçan 292 cümlenin hepsi `sunucusunda` kalıbındandır. Oran kalıplara bağlıdır; Qwen'in gerçek ters
cümlelerindeki oran bilinmiyor. Sentetik hata aracına (H02-05) kaçan yazımlar da konmalıdır.
