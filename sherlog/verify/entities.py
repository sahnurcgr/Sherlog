"""EntityExtractor: özet cümlesinden atıf, IP, port ve zaman değerlerini çıkarır (FR-36).

Yalnızca çıkarma yapar; değerlerin atıf yapılan kayıtlarla karşılaştırılması Verifier'ın işidir.
Desteklenen biçimler (tasarım belgesi, F6):

- Atıf:  [L0000042]  (L + 7 rakam, her atıf ayrı köşeli parantezde)
- IP:    192.168.10.50  (noktalı IPv4)
- Port:  "port 80", "192.168.10.50:80", "80 numaralı port", "80/tcp", "80/udp".
         Qwen'in sık kullandığı yazımlar da okunur: "80 numaralı hedef portu", "80 portuna",
         "80. porta", "443, 80 ve 123 portlarına".
- Zaman: "2017-07-05 14:05:12", "2017-07-05 14:05", "14:05", "14:05:12".
         ISO 8601 yazımı da tanınır: "2017-07-05T14:05:12.315195+00:00", "...Z".

Değerler cümledeki ilk görülme sırasıyla ve her biri bir kez döndürülür.

IP, port ya da zamana benzeyen ama tanımlı biçimde yazılmamış ya da geçersiz olan parçalar
(ör. "999.1.1.1", "port 70000", "25:61", "111 porta", "saat 14.05") `unrecognized` listesine
konur. Verifier bunlarla cümleyi işaretleyebilir; değerlendirmede biçim tanınma oranı
bu listeden hesaplanır (tasarım belgesi 7.1, FR-35/36).

Hiçbir desene uymayan ama değer olabilecek parçalar `unexplained` listesine konur: sayım
("120 bağlantı") ya da oran ("%14.05") olarak açıklanamayan her rakam, yazıyla yazılmış port
ve saatler ("yirmi numaralı port"), servis adıyla anılan portlar ("SSH portu") ve belirsiz
zamanlar ("gece yarısı"). Yazıyla yazılmış sayının karşılığı adayın `value` alanına konur: "dört yüz",
"dort yuz" ve "dortyuz" 400'dür. Harfi bozuk sayı ("yrmi") çevrilmez, yalnızca bildirilir.

Yazıyla sayıların büyüğü küçüğü ayrılmaz. Ne saydığı anlaşılmayan eksiz sayılar ("yedi kapısına")
`written` listesine girer; bunlar değer de sayım da olabilir.

`counts` cümledeki sayımları, `sources` ve `targets` ise ekten ya da önündeki kelimeden okunan
IP yönünü verir: "10.0.0.5'ten" kaynak, "10.0.0.9'a" hedef.

`services` ve `attacks` config.yaml'daki sözlükle (verify.services, verify.attacks) bulunan servis ve
saldırı adlarıdır: "SSH ile" -> SSH (22), "kaba kuvvet" -> Brute Force. Yapılandırma verilmezse boştur.
Extractor'ın bilerek çözmediği durumlar: docs/extractor_sinirlari.md.
"""
from __future__ import annotations

import difflib
import ipaddress
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, time, timedelta

from sherlog.core.config import Config

# [L0000042]: köşeli parantez, büyük L, tam 7 rakam
_ATIF = re.compile(r"\[(L\d{7})\]")

# Tarih ve saat: 2017-07-05 14:05:12 (ayraç boşluk ya da T; saniye, kesir ve zaman dilimi
# eki isteğe bağlı). Zaman dilimi eki (Z, +00:00) eşleşmeye dahil edilir ki "00:00" ayrıca
# saat sanılmasın. Veri setlerindeki bütün zamanlar UTC'dir; başka dilim UTC'ye çevrilir.
# Eksi yönlü ek yalnızca T'li yazımda kabul edilir: "2017-07-05 14:05-14:10" bir aralıktır.
_TARIH_SAAT = re.compile(
    r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?:(T)|,?\s+(?:saat\s+)?)(\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?"
    r"(Z|\+\d{2}:?\d{2}|(?(4)-\d{2}:?\d{2}|(?!)))?(?!\d|:\d)"
)

# IPv4 adayı: dört sayı grubu. Önünde rakam/nokta, arkasında rakam ya da ".rakam" olmamalı
# (1.2.3.4.5 gibi beş parçalı sayılar IP sayılmaz). Geçerlilik ipaddress ile ayrıca denetlenir.
# Bitişik harf de olmamalı: "l0.0.0.5" içinden 0.0.0.5 okunmasın.
_IP = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\dOolI]|\.\d)")

# IP:port, ör. 10.0.0.5:4405
_IP_PORT = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})(?![\dOolI])")

# "port 80", "Port 443", "port 22'ye" ("port 8O" port 8 diye okunmaz)
_PORT_KELIME = re.compile(r"\bport\s+(\d{1,5})(?![\dOolI])", re.IGNORECASE)

# "80 numaralı port", "80 numaralı porta"
_PORT_NUMARALI = re.compile(r"(?<![\d.:])(\d{1,5})\s+numaral[ıi]\s+port", re.IGNORECASE)

# Qwen'in sık kullandığı yazımlar. Sayı ile "port" arasına bir niteleyici girebilir.
_PORT_NITELEYICI = r"(?:(?:kaynak|hedef|tcp|udp|ssh|https?|ftp|dns|smtp|rdp)\s+)?"
_SAYI_LISTESI = r"(?<![\w.:,/-])((?:\d{1,5}\s*,\s*)*\d{1,5}(?:\s*,?\s+(?:ve|veya|ile)\s+\d{1,5})?)"
_PORT_SERBEST = (
    # "80 numaralı hedef portuna", "21 ve 80 numaralı portlar", "80 nolu porta"
    re.compile(
        _SAYI_LISTESI + r"\s+(?:numaral[ıi]|no['’]?\s?lu)\s+" + _PORT_NITELEYICI + r"port\w*", re.IGNORECASE
    ),
    # "443, 80 ve 123 portlarına", "80 ve 443 port numaralarına"
    re.compile(_SAYI_LISTESI + r"\s+" + _PORT_NITELEYICI + r"port(?:lar\w*|\s+numara\w*)", re.IGNORECASE),
    # "443 portuna", "80 hedef portu". "111 porta" ve "10 portu taradı" sayım da olabilir, okunmaz.
    re.compile(
        r"(?<![\w.:,/-])(\d{1,5})\s+" + _PORT_NITELEYICI
        + r"port(?:una|unda|undan|unun|unu|uyla|u)\b(?!\s+(?:tara|dene|yokla|kapsa|kullan|açık|kapalı))",
        re.IGNORECASE
    ),
    # "58159, 33806 ve 61296. portlara"
    re.compile(_SAYI_LISTESI + r"\.\s*" + _PORT_NITELEYICI + r"(?-i:portlar)\w*", re.IGNORECASE),
    # "HTTP portu 80'ye" ("portu 80 kez denedi" sayımdır)
    re.compile(
        r"\b(?:ssh|https?|ftp|dns|smtp|rdp|smb|telnet|mysql)\s+port\w+\s+(\d{1,5})(?![\w.:,/-])"
        r"(?!\s+(?:kez|kere|defa|adet|tane|bağlantı|istek|paket))", re.IGNORECASE
    ),
    # "80. porta", "25.port üzerinden". Cümle başındaki "3. Port" madde numarasıdır.
    re.compile(
        r"(?<=[^\w.:,/-])(?<!^)(\d{1,5})\.\s*" + _PORT_NITELEYICI + r"(?-i:port)(?:[^\W\d]+\b|(?!\w|\s+\d))",
        re.IGNORECASE
    ),
)

# "80/tcp", "53/UDP"
_PORT_PROTOKOL = re.compile(r"(?<![\d.:])(\d{1,5})/(?:tcp|udp)\b", re.IGNORECASE)

# --- Tanınmayan aday desenleri (tanımlı biçimlerin dışındaki yazımlar) ---------------------
# "111 porta", "10 portu taradı"
# "10 port tarandı" ve "10 portun tamamı" port sayısıdır, aday sayılmaz.
_PORT_SAYIMI = (
    r"(?:port(?=\s+(?:tara|dene|yokla|açık|kapalı))|portun(?=\s+(?:tamamı|hepsi|tümü|çoğu|yarısı)))"
)
_ADAY_SAYI_PORT = re.compile(
    r"(?<![\d.:])(\d{1,5})\s+(?!" + _PORT_SAYIMI + r")port\w*", re.IGNORECASE
)
# "portu 80", "portuna 443" (ekli "port" kelimesinin ardından sayı)
_ADAY_PORTEK_SAYI = re.compile(r"\bport\w+\s+(\d{1,5})(?!\d)", re.IGNORECASE)
# "portlarına 120 bağlantı" sayımdır; bu ayrım _SAYIM_KELIMESI ile extract içinde yapılır.
# "port numarası 8080"
_ADAY_PORT_NUMARASI = re.compile(r"\bport\s+numaras\w*\s+(\d{1,5})(?!\d)", re.IGNORECASE)
# "port 80, 443 ve 8080": ilk port tanınır, listenin devamı aday olur (her port ayrı yazılmalı).
# Arkasından sayım kelimesi gelen sayı port sayılmaz: "port 80 ve 120 bağlantı".
# Türkçede sayıdan sonra gelen ad çoğul olmaz: "6 adres" sayımdır, "10.0.0.5 ve 6 adresleri" değildir.
_SAYIM_KELIMESI = (
    r"(?:['’]\w+\s+(?:fazla|çok|az|yakın)\s+|(?:kadar|civarında)\s+)?"
    r"(?:(?:farklı|ayrı|yeni|toplam|başarılı|başarısız|şüpheli|ardışık|benzersiz|adet|tane|giriş|oturum"
    r"|tcp|udp|icmp|syn|http|https|ssh|ftp|dns)\s+)*"
    r"(?:(?:(?<=farklı )|(?<=ayrı ))(?:(?:hedef|kaynak)\s+)?port\w*"
    r"|(?!\w*l[ae]r)(?:bağlantı(?!\s+noktas)|paket|akış|istek|isteğ|kayıt|kayd|uyarı|sunucu|bayt|byte"
    r"|saniye|dakika|hafta|yıl|hedef(?!in[ea])|kaynak|kaynağ|deneme|giriş|oturum|olay|kullanıcı|yönetici|analist"
    r"|kişi|cihaz|adres|saldırı|hata|puan|sorgu|yanıt|cevap|öznitelik|özniteliğ|karakter|hane|aşama|adım"
    r"|kural|satır|dosya|komut|hesa[bp]|parola|neden|tür|gün(?!ü\b))\w*\b"
    r"(?!\s+(?:portu|bağlantı\s+noktas))|kat[ıi]\w*"
    r"|(?:kez|kere|defa|adet|tane|kat|kb|mb|gb|ms|sn|dk|saat|saatlik|ip)\b|" + _PORT_SAYIMI + r")"
)
_PORT_LISTE_DEVAMI = re.compile(
    r"(?:\s*(?:,|\bve\b|\bile\b)\s*\d{1,5}(?![\d.:])(?!\s*" + _SAYIM_KELIMESI + r"))+",
    re.IGNORECASE,
)
# "TCP 80", "udp 53"
_ADAY_PROTOKOL_SAYI = re.compile(r"\b(?:tcp|udp)\s+(\d{1,5})(?!\d)", re.IGNORECASE)
# Noktalı saat: "saat 14.05", "14.05'te". Ondalık sayılarla ("%14.05", "3.5 MB") karışmasın diye
# yalnızca önünde "saat" kelimesi ya da arkasında kesme işaretli ek varsa aday sayılır.
_ADAY_NOKTALI_SAAT = re.compile(
    r"(?:\bsaat\s+(?:[01]?\d|2[0-3])\.[0-5]\d(?![\d.]))"
    r"|(?:(?<![\w.:])(?:[01]?\d|2[0-3])\.[0-5]\d\s*-\s*(?:[01]?\d|2[0-3])\.[0-5]\d(?![\d.]))"
    r"|(?:(?<![\w.:])(?:[01]?\d|2[0-3])\.[0-5]\d(?=['’][a-zçğıöşü]+))",
    re.IGNORECASE,
)

# Yalnızca saat: 14:05, 9:30, 14:05:59. Önünde rakam, nokta ya da iki nokta olmamalı
# (IP:port içindeki "5:44" gibi parçalar saat sayılmaz).
_SAAT = re.compile(r"(?<![\d.:])(\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?!\d|:\d)")
# Saatin ardından gelip anlamını değiştiren ek: "2:05 PM", "14:05+03:00"
_SAAT_EKI = re.compile(r"\s*(?:[ap]\.?m\b\.?|ö[sö]\b|\+\d{2}:?\d{2})", re.IGNORECASE)

# --- Açıklanmayan parçalar (yukarıdaki desenlerin hiçbirine uymayanlar) ----------------------
_SAYIM = re.compile(r"\s*" + _SAYIM_KELIMESI, re.IGNORECASE)

_RAKAM_ADI = (
    r"(?:sıfır|bir|iki|üç|dört|dörd|beş|altmış|altı|yedi|sekiz|dokuz|on|yirmi|otuz|kırk|elli"
    r"|yetmiş|seksen|doksan|yüz|bin)"
)
_ONLUK = r"(?:yirmi|otuz|kırk|elli|altmış|yetmiş|seksen|doksan)"
_SAYI_ADI = _RAKAM_ADI + r"(?:\s*" + _RAKAM_ADI + r")*"
_SAYI_EKI = r"(?:['’]?(?:[ydt]?[ea]n?|y?d[iıuü]r?|t[iıuü]r|y[iıuü]))?\b"  # "ikiye", "dörtte", "ikidir"
_PORT_ADI = r"(?:port|bağlantı\s+noktas)"
# "bir portuna" (herhangi bir port) ve "yirmi port tarandı" (sayım) bilerek dışarıda bırakılır.
_PORT_EKLI = r"port(?:una|unda|undan|unun|uyla|uydu)\b"

_ACIKLANMAYAN = (
    # Bozuk atıf: "[L42]", "[l0000042]", "(L0000042)", "[LO000042]"
    ("atif", re.compile(r"\bL(?=\w*\d)[\dO]+\b(?!\.\d)", re.IGNORECASE)),
    # Bozuk IP: "10.0.0.x", "10[.]0[.]0[.]5", "10,0,0,5", "l0.0.0.5", "10.0.0 .5"
    ("ip", re.compile(
        r"(?<![\w.])(?=\S*\d)(?:[\dOolIxX*]{1,3}(?:\[\.\]|\(\.\)|\s?\.\s?|,)){3}"
        r"[\dOolIxX*]{1,3}(?!\w|\.\d)"
    )),
    # Yazıyla IP: "on nokta sıfır nokta sıfır nokta beş"
    ("ip", re.compile(r"\b" + _SAYI_ADI + r"(?:\s+nokta\s+" + _SAYI_ADI + r")+", re.IGNORECASE)),
    # IPv6: "fe80::1"
    ("ip", re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{1,4}(?!\w)", re.IGNORECASE)),
    # Tanımlı biçim dışındaki tarihler: "05.07.2017", "5 Temmuz 2017", "5 Tem", "2017-07-05"
    ("zaman", re.compile(
        r"(?<![\d.])(?:\d{1,2}[./-]\d{1,2}[./-]\d{4}|\d{4}[./-]\d{1,2}[./-]\d{1,2})(?!\d|\.\d)"
        r"|\b\d{1,2}\s+(?:oca|şub|mar|nis|may|haz|tem|ağu|eyl|eki|kas|ara)"
        r"(?:k|at|t|an|ıs|iran|muz|stos|ül|m|ım|lık)?\b(?:\s+\d{4})?", re.IGNORECASE
    )),
    # "5 dakika sonra", "saat14"
    ("zaman", re.compile(
        r"\b\d+\s*(?:saniye|sn|dakika|dk|saat|gün)\s+(?:sonra|önce)\b|\bsaat\d+", re.IGNORECASE
    )),
    # "port: 80", "port (80)", "port no 80", "port80", "port 8O", "TCP/80". Sayımdan önce aranır
    # ki "port: 80 bağlantı aldı" cümlesindeki 80, bağlantı sayısı sanılmasın.
    ("port", re.compile(
        r"\bport(?:\s+(?:no|numaras\w*))?[\s:=/#(\"'“-]*\d\w*"
        r"|\bport\w+?\s*[:=/#(\"“]\s*\d\w*"
        r"|\b(?:tcp|udp)(?:\s*[:=/#(-]\s*)?\d\w*", re.IGNORECASE
    )),
    # "80 bağlantı noktasına", "bağlantı noktası 80", "yrmi numaralı port", "80 numaralı bağlantı noktası"
    ("port", re.compile(
        r"\d+\s+bağlantı\s+noktas\w*(?!\w|\s+(?:tara|dene|yokla|açık|kapalı))"
        r"|\bbağlantı\s+noktas\w*\s*:?\s*\d+"
        r"|(?:\b" + _SAYI_ADI + r"|\S+)\s+(?:numaral[ıi]|no['’]?\s?lu)\s+"
        + _PORT_NITELEYICI + _PORT_ADI + r"\w*", re.IGNORECASE
    )),
    # "port yirmi iki", "seksen portuna", "yirminci port"
    ("port", re.compile(
        r"\bport(?:u|\s+no|\s+numaras\w*)?\s+(?!bir\b)" + _SAYI_ADI + _SAYI_EKI
        + r"(?!" + _SAYIM.pattern + r")"
        r"|\bbağlantı\s+noktası\s+(?!bir\b)" + _SAYI_ADI + _SAYI_EKI
        + r"|\b(?!bir\s+port)" + _SAYI_ADI + r"\s+" + _PORT_EKLI
        + r"|\b" + _SAYI_ADI + r"[ıiuü]?nc[ıiuü]\s+port\w*", re.IGNORECASE
    )),
    # "SSH portu", "RDP'nin portu", "MySQL servisinin portu", "veritabanı portuna"
    ("port", re.compile(
        r"\b(?:ssh|https?|s?ftp|dns|smtp|rdp|smb|telnet|mysql|mssql|postgresql|oracle|redis|mongodb|ldap"
        r"|kerberos|snmp|ntp|sip|vnc|imap|pop3|web|veri\s?tabanı)(?:['’]\w+)?"
        r"(?:\s+(?:servis|hizmet|protokol|sunucu)\w*)?"
        r"(?:\s+(?:portu|portlar|bağlantı\s+noktas)\w*|\s+için\s+(?:\w+\s+)?port\b)", re.IGNORECASE
    )),
    # Listede olmayan ad: cümle içinde büyük harfle başlıyorsa ("10.0.0.5 Nmap portuna")
    ("port", re.compile(
        r"(?<=\s)(?!(?:TCP|UDP|IP|SYN|ICMP)\b)[A-ZÇĞİÖŞÜ]\w+(?:['’]\w+)?\s+port(?:u|lar\w*)(?:n\w+)?\b"
    )),
    # "saat on dörtte"
    ("zaman", re.compile(
        r"\bsaat\s+(?:tam\s+|yaklaşık\s+)?(?!bir\b)" + _SAYI_ADI + _SAYI_EKI + r"(?!" + _SAYIM.pattern + r")",
        re.IGNORECASE
    )),
    # "gece yarısı", "öğleden sonra", "dün"
    ("zaman", re.compile(
        r"\b(?:gece\s+yarısı\w*|öğleden\s+(?:sonra|önce)|öğle(?:n|yin)?|akşam\w*|sabah\w*"
        r"|dün|bugün|ertesi\s+gün|ikindi\w*|geçen\s+(?:hafta|gün|ay|pazar|pazartesi|salı|çarşamba|perşembe"
        r"|cuma|cumartesi))\b", re.IGNORECASE
    )),
    # "temmuzun beşinde"
    ("zaman", re.compile(
        r"\b(?:ocak|ocağ|şubat|mart|nisan|mayıs|haziran|temmuz|ağustos|eylül|ekim|kasım|aralı[kğ])\w*\s+"
        + _SAYI_ADI + r"\w*", re.IGNORECASE
    )),
)
# Yazıyla sayı: "yirmi", "dört yüz kırk üç", "yirmi ikiye", "seksenlik". Tek kelimelik diğer sayılar
# _TEK_SAYI_ADI ile aranır.
_YAZIYLA_SAYI = re.compile(
    r"\b(?:(?:" + _RAKAM_ADI + r"\s*)*" + _ONLUK + r"(?:\s*" + _RAKAM_ADI + r")*(?!lerce|larca)['’]?\w{0,6}"
    r"|(?!bir\b)" + _RAKAM_ADI + r"(?:\s*" + _RAKAM_ADI + r")+" + _SAYI_EKI + r")\b", re.IGNORECASE
)
_YAKLASIK = re.compile(r"\s+(?:yakın|varan|ulaş|çık)", re.IGNORECASE)
# Değer taşımayan rakamlar: "CVE-2017-0144", "MS17-010", bilinen adlar ("v2.10", "IPv4"),
# "%14.05", "0.97" (puan), "SYN bayrağı 1", "1. adım", cümle başındaki madde numarası.
# Bilinmeyen bir kelimeye yapışık sayı ("sunucu33371") burada sayılmaz, bildirilir.
_DEGER_DEGIL = re.compile(
    r"\bCVE-\d{4}-\d+\b|\bMS\d{2}-\d{3}\b"
    r"|\b(?:v|ipv|http/?|tlsv?|smbv?|sslv?|sha-?|md|base|aes-?|rc|x|qwen|windows)\d+(?:\.\d+){0,2}(?!\w|\.\d)"
    r"|\blog4\w+|(?<![\d.,])0[.,]\d+(?![\d.,]*\d)|\bbayra[kğ]\w*\s+[01]\b"
    r"|\byüzde\s+" + _SAYI_ADI + r"\b"
    r"|\b(?:puan|skor|eşi[kğ]|oran)\w*(?:\s+(?:değer\w*|olan))?\s*:?\s+\d+[.,]\d+"
    r"|(?:%|\byüzde)\s*\d+(?:[.,]\d+)?|\d+(?:[.,]\d+)?\s*%"
    r"|\b\d+\.\s+(?:adım|aşama|madde)|^\s*\d{1,2}[.)]\s+(?!port|bağlantı|kay[ıd])",
    re.IGNORECASE,
)
# Kalan sayılar; "20-25" ve "1.200" tek parça alınır.
_SAYI = re.compile(r"\d+(?:[.,:/–-]\d+)*")
# "farklı hedef port sayısı 27'dir", "uyarı sayısı: 14"
# "kaynak bayt 564", "5 ila 5.724 saniye", "4902 ile 4924 arası paket"
_SAYISI = re.compile(
    r"\bsayısı\s*:?\s*\d+(?:[.,]\d+)*(?![\d:])"
    r"|(?<!\d )\b(?:kaynak|hedef|toplam|ortalama)\s+(?:bayt|paket)\s*[:=]?\s*\d+(?:[.,]\d+)*(?![\d:])"
    r"|(?<![\d.,])\d+(?:[.,]\d+)*\s+ila\s+\d+(?:[.,]\d+)*\s+(?:saniye|sn|dakika|bayt|paket)\w*"
    r"|(?<![\d.,])\d+(?:[.,]\d+)*\s+ile\s+\d+(?:[.,]\d+)*\s+aras\w+\s+(?:saniye|bayt|paket)\w*", re.IGNORECASE
)
# Bozuk sayı kelimesi: "port yrmi", "yrmi portu", "dötr portuna"; sözlüğe benzerlikle aranır.
# Araya doğru yazılmış sayı adları girebilir: "ellli üç portu".
_PORT_YANI = re.compile(
    r"\bport\s+(?:" + _RAKAM_ADI + r"\s+)*(?!alt\b)([^\W\d]{3,})"
    r"|\b(?!alt\b)([^\W\d]{3,})(?=\s+(?:" + _RAKAM_ADI + r"\s+)*(?:numara\s+)?" + _PORT_NITELEYICI + r"port)",
    re.IGNORECASE
)
_BENZERLIK_KELIMELERI = ("yirmi", "otuz", "kırk", "elli", "altmış", "yetmiş", "seksen", "doksan", "sekiz",
                         "dokuz", "yedi", "dört", "altı", "yüz")
_BENZERLIK_ESIGI = 0.8
# Tek kelimelik sayı: ekliyse ("yediye") değer sayılır, eksizse ("iki aşamalı") `written` listesine girer.
# "bir" belgisiz sıfat, "ona/onu/ondan" zamir, "yüzden/yüzde" bağlaç ve orandır; sayı sayılmaz.
_TEK_SAYI_ADI = re.compile(
    r"\b(?!(?:on(?:[au]|dan?)|yüz(?:de|den|ü))\b)(?:sıfır|iki|üç|dört|dörd|beş|altı|yedi|sekiz|dokuz|on|yüz|bin)"
    r"(['’]?(?:y?[ea]|[dt][ea]n?|y?[iıuü])\b)?(?!\w|['’]\w)", re.IGNORECASE
)
# Bozuk yazım cümlenin her yerinde aranır ("yrmi prtuna", "yrmiye", "yrmiiki"); ek atılarak da denenir.
_KELIME = re.compile(r"[^\W\d]{3,}")
_SAYI_ADI_EKI = re.compile(r"(?:y?[ea]|[dt][ea]n?|y?[iıuü])$", re.IGNORECASE)
_TAM_SAYI_ADI = re.compile(_SAYI_ADI, re.IGNORECASE)
# Sayı adına benzeyen gerçek kelimeler
_SAYI_DEGIL = re.compile(
    r"alt(?:t[ae]n?|ın\w*)?|belli\w*|elle|kır[ıi][kl]\w*|kalmış|doku(?!z)\w*|yirik|yedir\w*", re.IGNORECASE
)
# Türkçe harfsiz yazım: "dort", "bes". "uc" kelimesi "uç" da olabileceği için burada yok.
_HARFSIZ_SAYI_ADLARI = {"sifir", "dort", "bes", "alti", "yuz", "kirk", "altmis", "yetmis"}

# --- Yazıyla sayıyı rakama çevirme (yalnızca doğru yazılmış ya da Türkçe harfsiz yazılmış adlar) ---
_HARF_SADELESTIR = str.maketrans("ıöüşğç", "iousgc")
_BIRLER = ("", "bir", "iki", "uc", "dort", "bes", "alti", "yedi", "sekiz", "dokuz")
_ONLAR = ("", "on", "yirmi", "otuz", "kirk", "elli", "altmis", "yetmis", "seksen", "doksan")
_SADE_SAYI_ADI = re.compile(
    "|".join(sorted({*_BIRLER[1:], *_ONLAR[1:], "dord", "sifir", "yuz", "bin"}, key=len, reverse=True))
)
_KELIME_EKLI = re.compile(r"[^\W\d]+(?:['’]\w+)?")

# --- IP'nin yönü -----------------------------------------------------------------------------
_IP_ADI = r"(?:\s+(?:ip['’]?s|adres|sunucusu?|kaynağ|hedef|kaynak)\s*)"
_KAYNAK_EKI = re.compile(
    r"(?::\d{1,5})?(?:['’][dt][ae]n\b|" + _IP_ADI + r"[iıuü]?n[dt][ae]n\b|\s+(?:adresten|sunucudan)\b"
    r"|\s*(?:→|->))", re.IGNORECASE
)
# "10.0.0.9'a ait", "10.0.0.9'a göre" ve "10.0.0.9 adrese sahip" yön bildirmez.
_HEDEF_EKI = re.compile(
    r"(?::\d{1,5})?(?:['’]y?[ae]|" + _IP_ADI + r"[iıuü]?n[ae]|\s+(?:adrese|sunucuya))\b"
    r"(?!\s+(?:ait|göre|sahip|ilişkin|dair)\b)", re.IGNORECASE
)
# "10.0.0.9'un 22 portuna" hedeftir. "10.0.0.5'in 22 portuna bağlandığı" cümlesinde ise ek bağlananı
# gösterir; bu yüzden ardından -dığı ya da -ması ekli bir fiil geliyorsa yön okunmaz.
_HEDEF_PORTU = re.compile(
    r"(?::\d{1,5})?(?:['’]n?[ıiuü]n|" + _IP_ADI + r"[iıuü]?n[ıiuü]n)\b"
    r"(?:(?!\bkaynak|\d{1,3}\.\d)[^;\[]){0,60}?\b(?:po?rt(?:una|larına)|port\s+\d+['’]s[ıi]n[ae])\b"
    r"(?!.*\w(?:[dt][ıiuü]ğ[ıiuü]|m[ae]s[ıi]))", re.IGNORECASE
)
_KAYNAK_ONU = re.compile(r"\bkaynak(?:\s+(?:ip|adres)\w*)?\s*:?\s*$", re.IGNORECASE)
_HEDEF_ONU = re.compile(r"(?:\bhedef(?:\s+(?:ip|adres)\w*)?\s*:?|→|->)\s*$", re.IGNORECASE)


@dataclass(frozen=True)
class TimeValue:
    """Cümlede geçen bir zaman. Yalnızca saat yazılmışsa date None'dır."""

    date: date | None
    time: time
    text: str


@dataclass(frozen=True)
class Candidate:
    """Cümleden bir parça: türü ("ip", "port", "zaman", "atif", "sayi", "sayim") ve metni."""

    kind: str
    text: str
    value: int | None = field(default=None, compare=False)  # yazıyla sayının karşılığı


@dataclass(frozen=True)
class Term:
    """Sözlükte bulunan ad: sözlükteki adı, cümledeki yazımı ve (servisse) olağan portları."""

    name: str
    text: str
    ports: tuple[int, ...] = ()


@dataclass
class Entities:
    """Bir cümleden çıkarılan değerler."""

    citations: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    times: list[TimeValue] = field(default_factory=list)
    unrecognized: list[Candidate] = field(default_factory=list)
    unexplained: list[Candidate] = field(default_factory=list)
    counts: list[Candidate] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    written: list[str] = field(default_factory=list)
    services: list[Term] = field(default_factory=list)
    attacks: list[Term] = field(default_factory=list)


def _ekle(liste: list, deger) -> None:
    """Değeri, listede yoksa sona ekler (sıra korunur, tekrar olmaz)."""
    if deger not in liste:
        liste.append(deger)


def _gecerli_ip(metin: str) -> bool:
    try:
        ipaddress.IPv4Address(metin)  # 999.1.1.1 ve 010.0.0.1 gibi değerleri reddeder
    except ValueError:
        return False
    return True


def _gecerli_port(metin: str) -> int | None:
    deger = int(metin)
    return deger if 0 <= deger <= 65535 else None


def _saat(s: str, d: str, sn: str | None) -> time | None:
    try:
        return time(int(s), int(d), int(sn) if sn else 0)
    except ValueError:  # 25:61 gibi geçersiz saatler
        return None


def _utc(tarih: date, saat: time, dilim: str | None) -> tuple[date, time] | None:
    """Zaman dilimi eki varsa zamanı UTC'ye çevirir; ek geçersizse None döner."""
    if not dilim or dilim == "Z":
        return tarih, saat
    sa, dk = int(dilim[1:3]), int(dilim[-2:])
    if sa > 14 or dk > 59:
        return None
    fark = timedelta(hours=sa, minutes=dk)
    try:
        an = datetime.combine(tarih, saat) - (fark if dilim[0] == "+" else -fark)
    except OverflowError:
        return None
    return an.date(), an.time()


def _ortula(metin: str, bas: int, son: int) -> str:
    """Bulunan parçayı aynı uzunlukta boşlukla değiştirir; sonraki aramalar onu bir daha görmez."""
    return metin[:bas] + " " * (son - bas) + metin[son:]


def _bozuk_sayi_adi(kelime: str) -> bool:
    """Kelime, harf hatalı yazılmış bir sayı adı mı ("yrmi", "dötr")? Hangi sayı olduğu aranmaz."""
    kelime = kelime.lower()
    if difflib.get_close_matches(kelime, _BENZERLIK_KELIMELERI, n=1, cutoff=_BENZERLIK_ESIGI):
        return True
    return any(kelime[0] == ad[0] and sorted(kelime) == sorted(ad) for ad in _BENZERLIK_KELIMELERI)


def _sayi_kelimeleri(sayi: int) -> list[str]:
    """Sayının okunuşu: 443 -> dort yuz kirk uc."""
    if sayi == 0:
        return ["sifir"]
    binler, kalan = divmod(sayi, 1000)
    yuzler, kalan = divmod(kalan, 100)
    ad = (_sayi_kelimeleri(binler) if binler > 1 else []) + (["bin"] if binler else [])
    ad += ([_BIRLER[yuzler]] if yuzler > 1 else []) + (["yuz"] if yuzler else [])
    return ad + [a for a in (_ONLAR[kalan // 10], _BIRLER[kalan % 10]) if a]


def _sayi_adlari(kelime: str) -> list[str] | None:
    """Kelimeyi sayı adlarına ayırır: "dortyuz" -> dort, yuz; "yirmiikiye" -> yirmi, iki."""
    kelime = re.split("['’]", kelime.lower())[0]
    for aday in (kelime, _SAYI_ADI_EKI.sub("", kelime)):
        aday = aday.translate(_HARF_SADELESTIR)
        adlar = _SADE_SAYI_ADI.findall(aday)
        if adlar and "".join(adlar) == aday:
            return ["dort" if a == "dord" else a for a in adlar]
    return None


def _yazidan_sayi(adlar: list[str]) -> int | None:
    """Sayı adlarının karşılığı; sıra geçerli bir okunuş değilse ("iki seksen") None."""
    toplam = ara = 0
    for ad in adlar:
        if ad == "bin":
            toplam, ara = toplam + (ara or 1) * 1000, 0
        elif ad == "yuz":
            ara = (ara or 1) * 100
        elif ad in _BIRLER:
            ara += _BIRLER.index(ad)
        elif ad in _ONLAR:
            ara += _ONLAR.index(ad) * 10
    sayi = toplam + ara
    return sayi if sayi <= 999_999 and _sayi_kelimeleri(sayi) == adlar else None


def _yazili_sayilar(metin: str) -> list[tuple[int, int, int | None]]:
    """Art arda gelen sayı kelimelerinin yeri ve değeri; içinde bozuk kelime varsa değer None'dır."""
    gruplar: list[list] = []  # [başlangıç, bitiş, adlar ya da None]
    for m in _KELIME_EKLI.finditer(metin):
        adlar = _sayi_adlari(m.group(0))
        if adlar is None and not _bozuk_yazili_sayi(m.group(0)):
            continue
        if gruplar and not metin[gruplar[-1][1]:m.start()].strip():
            onceki = gruplar[-1][2]
            gruplar[-1][1] = m.end()
            gruplar[-1][2] = None if onceki is None or adlar is None else onceki + adlar
        else:
            gruplar.append([m.start(), m.end(), adlar])
    return [(bas, son, None if adlar is None else _yazidan_sayi(adlar)) for bas, son, adlar in gruplar]


def _bozuk_yazili_sayi(kelime: str) -> bool:
    """Kelime bozuk yazılmış bir sayı mı: yalın ("yrmi"), ekli ("yrmiye") ya da bitişik ("yrmiiki")?"""
    kelime = kelime.lower()
    if _SAYI_DEGIL.fullmatch(kelime) or _TAM_SAYI_ADI.fullmatch(kelime):
        return False
    govde = _SAYI_ADI_EKI.sub("", kelime)
    if _TAM_SAYI_ADI.fullmatch(govde):
        return False  # doğru yazılmış ekli sayı; _TEK_SAYI_ADI'nin işi
    if {kelime, govde} & _HARFSIZ_SAYI_ADLARI or _bozuk_sayi_adi(kelime):
        return True
    adlar = _sayi_adlari(kelime)
    if adlar and len(adlar) > 1 and _yazidan_sayi(adlar) is not None:  # "dortyuz"
        return True
    if len(govde) >= 4 and _bozuk_sayi_adi(govde):
        return True
    for i in range(4, len(kelime) - 1):  # bitişik: bozuk + doğru ya da doğru + bozuk
        sol, sag = kelime[:i], kelime[i:]
        if _TAM_SAYI_ADI.fullmatch(sag) and _bozuk_sayi_adi(sol):
            return True
        if len(sag) >= 4 and _TAM_SAYI_ADI.fullmatch(sol) and _bozuk_sayi_adi(sag):
            return True
    return False


def _aciklanmayanlar(kalan: str) -> tuple[list[Candidate], list[Candidate], list[str]]:
    """Tanınan parçaları örtülmüş metinden açıklanmayanları, sayımları ve eksiz sayı adlarını çıkarır."""
    bulunan, sayim, yazili = [], [], []
    yazili_sayilar = _yazili_sayilar(kalan)
    for tur, desen in _ACIKLANMAYAN:
        for m in desen.finditer(kalan):
            bulunan.append((m.start(), Candidate(tur, m.group(0).strip())))
            kalan = _ortula(kalan, m.start(), m.end())
    for m in _PORT_YANI.finditer(kalan):
        if not _YAZIYLA_SAYI.match(m.group(1) or m.group(2)) and _bozuk_sayi_adi(m.group(1) or m.group(2)):
            bulunan.append((m.start(), Candidate("port", m.group(0))))
            kalan = _ortula(kalan, m.start(), m.end())
    for m in _DEGER_DEGIL.finditer(kalan):
        kalan = _ortula(kalan, m.start(), m.end())
    for m in _YAZIYLA_SAYI.finditer(kalan):
        devam = _SAYIM.match(kalan, m.end())
        if devam:
            sayim.append(Candidate("sayim", kalan[m.start():devam.end()]))
        elif not _YAKLASIK.match(kalan, m.end()):
            bulunan.append((m.start(), Candidate("sayi", m.group(0))))
        kalan = _ortula(kalan, m.start(), devam.end() if devam else m.end())
    for m in _KELIME.finditer(kalan):
        if _bozuk_yazili_sayi(m.group(0)):
            devam = _SAYIM.match(kalan, m.end())
            if devam:
                sayim.append(Candidate("sayim", kalan[m.start():devam.end()]))
            else:
                bulunan.append((m.start(), Candidate("sayi", m.group(0))))
    for m in _TEK_SAYI_ADI.finditer(kalan):
        devam = _SAYIM.match(kalan, m.end())
        if devam:
            sayim.append(Candidate("sayim", kalan[m.start():devam.end()]))
        elif m.group(1):
            bulunan.append((m.start(), Candidate("sayi", m.group(0))))
        elif m.group(0) not in yazili:
            yazili.append(m.group(0))
    for m in _SAYISI.finditer(kalan):
        sayim.append(Candidate("sayim", m.group(0)))
        kalan = _ortula(kalan, m.start(), m.end())
    for m in _SAYI.finditer(kalan):
        devam = _SAYIM.match(kalan, m.end())
        if devam:
            sayim.append(Candidate("sayim", kalan[m.start():devam.end()]))
        else:
            bulunan.append((m.start(), Candidate("sayi", m.group(0))))
    adaylar = []
    for bas, aday in sorted(bulunan, key=lambda b: b[0]):
        if not re.search(r"\d", aday.text):
            degerler = [v for b, s, v in yazili_sayilar if b < bas + len(aday.text) and bas < s]
            if len(degerler) == 1:
                aday = replace(aday, value=degerler[0])
        adaylar.append(aday)
    return adaylar, sayim, yazili


def _sozluk_deseni(terim: str) -> re.Pattern:
    """Sözlükteki kökü arayan desen. Kısa adlar ("dos", "ssh") tam kelime olmalı, uzunlar ek alabilir."""
    govde = r"\s+".join(re.escape(p) for p in terim.split())
    son = r"\w*" if len(terim) > 5 else r"\b"
    return re.compile(r"(?<![\w-])" + govde + son + r"(?!/?\d)", re.IGNORECASE)


def _sozlukte_ara(sozluk: list[tuple[re.Pattern, str, tuple]], cumle: str) -> tuple[list[Term], list]:
    """Cümledeki sözlük adlarını (görülme sırasıyla) ve yerlerini döndürür; uzun terim önceliklidir."""
    bulunan, kalan = [], cumle
    for desen, ad, portlar in sozluk:
        for m in desen.finditer(kalan):
            bulunan.append((m.start(), m.end(), Term(ad, m.group(0), portlar)))
            kalan = _ortula(kalan, m.start(), m.end())
    terimler = []
    for _, _, terim in sorted(bulunan, key=lambda b: b[0]):
        if terim.name not in [t.name for t in terimler]:
            terimler.append(terim)
    return terimler, [(bas, son) for bas, son, _ in bulunan]


class EntityExtractor:
    """Özet cümlesinden atıf, IP, port ve zaman değerlerini düzenli ifadelerle çıkarır."""

    def __init__(self, config: Config | None = None):
        servisler = config.get("verify.services", {}) if config else {}
        saldirilar = config.get("verify.attacks", {}) if config else {}
        servis = [(t, ad, tuple(s["ports"])) for ad, s in servisler.items() for t in s["terms"]]
        saldiri = [(t, ad, ()) for ad, terimler in saldirilar.items() for t in terimler]
        self._servisler, self._saldirilar = (
            [(_sozluk_deseni(t), ad, p) for t, ad, p in sorted(liste, key=lambda x: -len(x[0]))]
            for liste in (servis, saldiri)
        )

    def extract(self, cumle: str) -> Entities:
        sonuc = Entities()
        kalan = cumle  # bulunan parçalar burada boşlukla örtülür

        for m in _ATIF.finditer(kalan):
            _ekle(sonuc.citations, m.group(1))

        # 1) Tam tarih-saat: önce bunlar aranır ki içlerindeki saat ikinci kez sayılmasın.
        for m in _TARIH_SAAT.finditer(kalan):
            yil, ay, gun, _, s, d, sn, dilim = m.groups()
            saat = _saat(s, d, sn)
            try:
                tarih = date(int(yil), int(ay), int(gun))
            except ValueError:
                tarih = None
            an = _utc(tarih, saat, dilim) if saat is not None and tarih is not None else None
            ek = _SAAT_EKI.match(kalan, m.end())
            son = ek.end() if ek else m.end()
            if an is not None and not ek:
                _ekle(sonuc.times, TimeValue(*an, m.group(0)))
            else:
                _ekle(sonuc.unrecognized, Candidate("zaman", kalan[m.start():son]))
            kalan = _ortula(kalan, m.start(), son)

        # 2) IP:port: önce bunlar aranır ki port kısmı saat sanılmasın.
        for m in _IP_PORT.finditer(kalan):
            if _gecerli_ip(m.group(1)):
                _ekle(sonuc.ips, m.group(1))
                port = _gecerli_port(m.group(2))
                if port is not None:
                    _ekle(sonuc.ports, port)
                else:
                    _ekle(sonuc.unrecognized, Candidate("port", m.group(0)))
            else:
                _ekle(sonuc.unrecognized, Candidate("ip", m.group(0)))
            kalan = _ortula(kalan, m.start(), m.end())

        # 3) Tek başına IP'ler.
        for m in _IP.finditer(kalan):
            if _gecerli_ip(m.group(1)):
                _ekle(sonuc.ips, m.group(1))
            else:
                _ekle(sonuc.unrecognized, Candidate("ip", m.group(1)))
            kalan = _ortula(kalan, m.start(), m.end())

        # 4) Port yazımları: "port N", "N numaralı port", "N/tcp"; sonra serbest yazımlar.
        port_bulunanlar = []
        liste_adaylari = []
        for desen in (_PORT_KELIME, _PORT_NUMARALI, _PORT_PROTOKOL):
            for m in desen.finditer(kalan):
                port_bulunanlar.append((m.start(), m.group(1), m.group(0)))
                kalan = _ortula(kalan, m.start(), m.end())
                if desen is _PORT_KELIME:
                    devam = _PORT_LISTE_DEVAMI.match(kalan, m.end())
                    if devam:
                        liste_adaylari.append((devam.start(), Candidate("port", devam.group(0).strip())))
                        kalan = _ortula(kalan, devam.start(), devam.end())
        for desen in _PORT_SERBEST:
            for m in desen.finditer(kalan):
                for sayi in re.finditer(r"\d+", m.group(1)):
                    port_bulunanlar.append((m.start(1) + sayi.start(), sayi.group(0), m.group(0)))
                kalan = _ortula(kalan, m.start(), m.end())
        for _, metin, tum in sorted(port_bulunanlar):
            port = _gecerli_port(metin)
            if port is not None:
                _ekle(sonuc.ports, port)
            else:
                _ekle(sonuc.unrecognized, Candidate("port", tum))

        # 5) Yalnızca saat.
        for m in _SAAT.finditer(kalan):
            if not kalan[m.start():m.end()].strip():
                continue  # önceki saatin eki olarak örtüldü ("+03:00")
            saat = _saat(*m.groups())
            ek = _SAAT_EKI.match(kalan, m.end())
            son = ek.end() if ek else m.end()
            if saat is not None and not ek:
                _ekle(sonuc.times, TimeValue(None, saat, m.group(0)))
            else:
                _ekle(sonuc.unrecognized, Candidate("zaman", kalan[m.start():son]))
            kalan = _ortula(kalan, m.start(), son)

        # 6) Tanınmayan adaylar: tanımlı biçimler örtüldükten sonra kalan metinde aranır.
        adaylar = list(liste_adaylari)
        for tur, desen in (
            ("port", _ADAY_PORT_NUMARASI),
            ("port", _ADAY_SAYI_PORT),
            ("port", _ADAY_PORTEK_SAYI),
            ("port", _ADAY_PROTOKOL_SAYI),
            ("zaman", _ADAY_NOKTALI_SAAT),
        ):
            for m in desen.finditer(kalan):
                if desen is _ADAY_PORTEK_SAYI and _SAYIM.match(kalan, m.end()):
                    continue  # "portlarına 120 bağlantı": sayı porta değil sayıma ait
                adaylar.append((m.start(), Candidate(tur, m.group(0).strip())))
                kalan = _ortula(kalan, m.start(), m.end())
        for _, aday in sorted(adaylar, key=lambda a: a[0]):
            _ekle(sonuc.unrecognized, aday)

        # 7) Açıklanmayan parçalar ve sayımlar: geçerli atıflar da örtülür, kalan metin denetlenir.
        for m in _ATIF.finditer(kalan):
            kalan = _ortula(kalan, m.start(), m.end())
        sonuc.services, yerler = _sozlukte_ara(self._servisler, cumle)
        sonuc.attacks, _ = _sozlukte_ara(self._saldirilar, cumle)
        for bas, son in yerler:  # sözlükte bulunan servis adı ("SSH portu") artık açıklanmış sayılır
            kalan = _ortula(kalan, bas, son)
        aciklanmayan, sayim, sonuc.written = _aciklanmayanlar(kalan)
        for aday in aciklanmayan:
            _ekle(sonuc.unexplained, aday)
        for aday in sayim:
            _ekle(sonuc.counts, aday)

        # 8) IP'nin yönü: önce ekine, ek yoksa önündeki kelimeye bakılır.
        for m in _IP.finditer(cumle):
            if not _gecerli_ip(m.group(1)):
                continue
            if _KAYNAK_EKI.match(cumle, m.end()):
                _ekle(sonuc.sources, m.group(1))
            elif _HEDEF_EKI.match(cumle, m.end()):
                _ekle(sonuc.targets, m.group(1))
            elif _KAYNAK_ONU.search(cumle, 0, m.start()):
                _ekle(sonuc.sources, m.group(1))
            elif _HEDEF_ONU.search(cumle, 0, m.start()) or _HEDEF_PORTU.match(cumle, m.end()):
                _ekle(sonuc.targets, m.group(1))

        # IP ve IP:port farklı adımlarda bulunduğu için cümledeki sıraya göre yeniden diz.
        sonuc.ips.sort(key=cumle.find)
        return sonuc
