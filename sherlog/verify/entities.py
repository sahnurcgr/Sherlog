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
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date, time

# [L0000042]: köşeli parantez, büyük L, tam 7 rakam
_ATIF = re.compile(r"\[(L\d{7})\]")

# Tarih ve saat: 2017-07-05 14:05:12 (ayraç boşluk ya da T; saniye, kesir ve zaman dilimi
# eki isteğe bağlı). Zaman dilimi eki (Z, +00:00) eşleşmeye dahil edilir ki "00:00" ayrıca
# saat sanılmasın. Veri setlerindeki bütün zamanlar UTC'dir.
_TARIH_SAAT = re.compile(
    r"(?<!\d)(\d{4})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?(?![\d:])"
)

# IPv4 adayı: dört sayı grubu. Önünde rakam/nokta, arkasında rakam ya da ".rakam" olmamalı
# (1.2.3.4.5 gibi beş parçalı sayılar IP sayılmaz). Geçerlilik ipaddress ile ayrıca denetlenir.
_IP = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\d|\.\d)")

# IP:port, ör. 10.0.0.5:4405
_IP_PORT = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})(?!\d)")

# "port 80", "Port 443", "port 22'ye"
_PORT_KELIME = re.compile(r"\bport\s+(\d{1,5})(?!\d)", re.IGNORECASE)

# "80 numaralı port", "80 numaralı porta"
_PORT_NUMARALI = re.compile(r"(?<![\d.:])(\d{1,5})\s+numaral[ıi]\s+port", re.IGNORECASE)

# "80/tcp", "53/UDP"
_PORT_PROTOKOL = re.compile(r"(?<![\d.:])(\d{1,5})/(?:tcp|udp)\b", re.IGNORECASE)

# --- Tanınmayan aday desenleri (tanımlı biçimlerin dışındaki yazımlar) ---------------------
# "80 portuna", "443 portu", "22 portlarına"
_ADAY_SAYI_PORT = re.compile(r"(?<![\d.:])(\d{1,5})\s+port\w*", re.IGNORECASE)
# "portu 80", "portuna 443" (ekli "port" kelimesinin ardından sayı)
_ADAY_PORTEK_SAYI = re.compile(r"\bport\w+\s+(\d{1,5})(?!\d)", re.IGNORECASE)
# "port numarası 8080"
_ADAY_PORT_NUMARASI = re.compile(r"\bport\s+numaras\w*\s+(\d{1,5})(?!\d)", re.IGNORECASE)
# "port 80, 443 ve 8080": ilk port tanınır, listenin devamı aday olur (her port ayrı yazılmalı).
# Arkasından sayım kelimesi gelen sayı port sayılmaz: "port 80 ve 120 bağlantı".
_SAYIM_KELIMESI = (
    r"(?:bağlantı|paket|akış|kez|kere|adet|istek|kayıt|uyarı|sunucu|bayt|byte|kb|mb|gb"
    r"|saniye|sn|dakika|dk|saat)"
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
_SAAT = re.compile(r"(?<![\d.:])(\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?![\d:])")


@dataclass(frozen=True)
class TimeValue:
    """Cümlede geçen bir zaman. Yalnızca saat yazılmışsa date None'dır."""

    date: date | None
    time: time
    text: str


@dataclass(frozen=True)
class Candidate:
    """Tanınmayan aday: türü ("ip", "port", "zaman") ve cümledeki metni."""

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


def _ortula(metin: str, bas: int, son: int) -> str:
    """Bulunan parçayı aynı uzunlukta boşlukla değiştirir; sonraki aramalar onu bir daha görmez."""
    return metin[:bas] + " " * (son - bas) + metin[son:]


class EntityExtractor:
    """Özet cümlesinden atıf, IP, port ve zaman değerlerini düzenli ifadelerle çıkarır."""

    def extract(self, cumle: str) -> Entities:
        sonuc = Entities()
        kalan = cumle  # bulunan parçalar burada boşlukla örtülür

        for m in _ATIF.finditer(kalan):
            _ekle(sonuc.citations, m.group(1))

        # 1) Tam tarih-saat: önce bunlar aranır ki içlerindeki saat ikinci kez sayılmasın.
        for m in _TARIH_SAAT.finditer(kalan):
            yil, ay, gun, s, d, sn = m.groups()
            saat = _saat(s, d, sn)
            try:
                tarih = date(int(yil), int(ay), int(gun))
            except ValueError:
                tarih = None
            if saat is not None and tarih is not None:
                _ekle(sonuc.times, TimeValue(tarih, saat, m.group(0)))
            else:
                _ekle(sonuc.unrecognized, Candidate("zaman", m.group(0)))
            kalan = _ortula(kalan, m.start(), m.end())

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
            saat = _saat(*m.groups())
            if saat is not None:
                _ekle(sonuc.times, TimeValue(None, saat, m.group(0)))
            else:
                _ekle(sonuc.unrecognized, Candidate("zaman", m.group(0)))
            kalan = _ortula(kalan, m.start(), m.end())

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
                adaylar.append((m.start(), Candidate(tur, m.group(0).strip())))
                kalan = _ortula(kalan, m.start(), m.end())
        for _, aday in sorted(adaylar, key=lambda a: a[0]):
            _ekle(sonuc.unrecognized, aday)

        # IP ve IP:port farklı adımlarda bulunduğu için cümledeki sıraya göre yeniden diz.
        sonuc.ips.sort(key=cumle.find)
        return sonuc
