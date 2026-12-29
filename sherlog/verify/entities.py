"""EntityExtractor: özet cümlesinden atıf, IP, port ve zaman değerlerini çıkarır (FR-36).

Yalnızca çıkarma yapar; değerlerin atıf yapılan kayıtlarla karşılaştırılması Verifier'ın işidir.
Desteklenen biçimler (tasarım belgesi, F6):

- Atıf:  [L0000042]  (L + 7 rakam, her atıf ayrı köşeli parantezde)
- IP:    192.168.10.50  (noktalı IPv4)
- Port:  "port 80", "192.168.10.50:80", "80 numaralı port", "80/tcp", "80/udp"
- Zaman: "2017-07-05 14:05:12", "2017-07-05 14:05", "14:05", "14:05:12".
         ISO 8601 yazımı da tanınır: "2017-07-05T14:05:12.315195+00:00", "...Z".

Değerler cümledeki ilk görülme sırasıyla ve her biri bir kez döndürülür.

IP, port ya da zamana benzeyen ama tanımlı biçimde yazılmamış ya da geçersiz olan parçalar
(ör. "999.1.1.1", "port 70000", "25:61", "80 portuna", "saat 14.05") `unrecognized` listesine
konur. Verifier bunlarla cümleyi işaretleyebilir; değerlendirmede biçim tanınma oranı
bu listeden hesaplanır (tasarım belgesi 7.1, FR-35/36).

Hiçbir desene uymayan ama değer olabilecek parçalar `unexplained` listesine konur: sayım
("120 bağlantı") ya da oran ("%14.05") olarak açıklanamayan her rakam, yazıyla yazılmış port
ve saatler ("yirmi numaralı port"), servis adıyla anılan portlar ("SSH portu") ve belirsiz
zamanlar ("gece yarısı"). Değer tahmin edilmez, yalnızca bildirilir.

`counts` cümledeki sayımları, `sources` ve `targets` ise ekten ya da önündeki kelimeden okunan
IP yönünü verir: "10.0.0.5'ten" kaynak, "10.0.0.9'a" hedef.
"""
from __future__ import annotations

import difflib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta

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

# "80/tcp", "53/UDP"
_PORT_PROTOKOL = re.compile(r"(?<![\d.:])(\d{1,5})/(?:tcp|udp)\b", re.IGNORECASE)

# --- Tanınmayan aday desenleri (tanımlı biçimlerin dışındaki yazımlar) ---------------------
# "80 portuna", "443 portu", "22 portlarına"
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
    r"(?:(?:farklı|ayrı|yeni|toplam|başarılı|başarısız|şüpheli|ardışık|benzersiz|adet|giriş|oturum"
    r"|tcp|udp|icmp|syn|http|https|ssh|ftp|dns)\s+)*"
    r"(?:(?:(?<=farklı )|(?<=ayrı ))(?:(?:hedef|kaynak)\s+)?port\w*"
    r"|(?!\w*l[ae]r)(?:bağlantı(?!\s+noktas)|paket|akış|istek|isteğ|kayıt|kayd|uyarı|sunucu|bayt|byte"
    r"|saniye|dakika|hafta|yıl|hedef(?!in[ea])|kaynak|kaynağ|deneme|giriş|oturum|olay|kullanıcı|yönetici|analist"
    r"|kişi|cihaz|adres|saldırı|hata|puan|sorgu|yanıt|cevap|öznitelik|özniteliğ|karakter|hane|aşama|adım"
    r"|kural|satır|dosya|komut|hesa[bp]|parola|neden|tür|gün(?!ü\b))\w*\b"
    r"(?!\s+(?:portu|bağlantı\s+noktas))|kat[ıi]\w*"
    r"|(?:kez|kere|defa|adet|kat|kb|mb|gb|ms|sn|dk|saat|saatlik|ip)\b|" + _PORT_SAYIMI + r")"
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
        r"|(?:\b" + _SAYI_ADI + r"|\S+)\s+(?:numaral[ıi]|no['’]?\s?lu)\s+" + _PORT_ADI + r"\w*", re.IGNORECASE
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
# Yazıyla sayı: "yirmi", "dört yüz kırk üç", "yirmi ikiye", "seksenlik". Tek başına küçük sayılar
# ("iki aşamalı", "bir porta") günlük dilde çok geçtiği için burada aranmaz.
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
_SAYISI = re.compile(r"\bsayısı\s*:?\s*\d+(?:[.,]\d+)*(?![\d:])", re.IGNORECASE)
# Bozuk sayı kelimesi: "port yrmi", "yrmi portu", "dötr portuna"; sözlüğe benzerlikle aranır.
# Araya doğru yazılmış sayı adları girebilir: "ellli üç portu".
_PORT_YANI = re.compile(
    r"\bport\s+(?:" + _RAKAM_ADI + r"\s+)*(?!alt\b)([^\W\d]{3,})"
    r"|\b(?!alt\b)([^\W\d]{3,})(?=\s+(?:" + _RAKAM_ADI + r"\s+)*(?:numara\s+)?port)", re.IGNORECASE
)
_BENZERLIK_KELIMELERI = ("yirmi", "otuz", "kırk", "elli", "altmış", "yetmiş", "seksen", "doksan", "sekiz",
                         "dokuz", "yedi", "dört", "altı", "yüz")
_BENZERLIK_ESIGI = 0.8

# --- IP'nin yönü -----------------------------------------------------------------------------
_IP_ADI = r"(?:\s+(?:ip['’]?s|adres|sunucusu?|kaynağ|hedef|kaynak)\s*)"
_KAYNAK_EKI = re.compile(
    r"(?::\d{1,5})?(?:['’][dt][ae]n\b|" + _IP_ADI + r"[iıuü]?n[dt][ae]n\b|\s*(?:→|->))", re.IGNORECASE
)
# "10.0.0.9'a ait" ve "10.0.0.9'a göre" yön bildirmez.
_HEDEF_EKI = re.compile(
    r"(?::\d{1,5})?(?:['’]y?[ae]|" + _IP_ADI + r"[iıuü]?n[ae])\b(?!\s+(?:ait|göre)\b)", re.IGNORECASE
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


def _aciklanmayanlar(kalan: str) -> tuple[list[Candidate], list[Candidate]]:
    """Tanınan parçaları örtülmüş metinden (açıklanmayanlar, sayımlar) listelerini çıkarır."""
    bulunan, sayim = [], []
    for tur, desen in _ACIKLANMAYAN:
        for m in desen.finditer(kalan):
            bulunan.append((m.start(), Candidate(tur, m.group(0).strip())))
            kalan = _ortula(kalan, m.start(), m.end())
    for m in _PORT_YANI.finditer(kalan):
        if not _YAZIYLA_SAYI.match(m.group(1) or m.group(2)) and _bozuk_sayi_adi(m.group(1) or m.group(2)):
            bulunan.append((m.start(), Candidate("port", m.group(0))))
    for m in _DEGER_DEGIL.finditer(kalan):
        kalan = _ortula(kalan, m.start(), m.end())
    for m in _YAZIYLA_SAYI.finditer(kalan):
        devam = _SAYIM.match(kalan, m.end())
        if devam:
            sayim.append(Candidate("sayim", kalan[m.start():devam.end()]))
        elif not _YAKLASIK.match(kalan, m.end()):
            bulunan.append((m.start(), Candidate("sayi", m.group(0))))
    for m in _SAYISI.finditer(kalan):
        sayim.append(Candidate("sayim", m.group(0)))
        kalan = _ortula(kalan, m.start(), m.end())
    for m in _SAYI.finditer(kalan):
        devam = _SAYIM.match(kalan, m.end())
        if devam:
            sayim.append(Candidate("sayim", kalan[m.start():devam.end()]))
        else:
            bulunan.append((m.start(), Candidate("sayi", m.group(0))))
    return [aday for _, aday in sorted(bulunan, key=lambda b: b[0])], sayim


class EntityExtractor:
    """Özet cümlesinden atıf, IP, port ve zaman değerlerini düzenli ifadelerle çıkarır."""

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

        # 4) Port yazımları: "port N", "N numaralı port", "N/tcp".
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
        aciklanmayan, sayim = _aciklanmayanlar(kalan)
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
            elif _HEDEF_ONU.search(cumle, 0, m.start()):
                _ekle(sonuc.targets, m.group(1))

        # IP ve IP:port farklı adımlarda bulunduğu için cümledeki sıraya göre yeniden diz.
        sonuc.ips.sort(key=cumle.find)
        return sonuc
