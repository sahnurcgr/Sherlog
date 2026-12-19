"""ColumnMapper: ham satırı SRS 3.2.3'teki ortak alanlara çevirir (FR-01).

Kurallar: docs/veri_kurallari.md, bölüm 3 ve 4.2.

ColumnMapper satırın geçerli olup olmadığına karar vermez. Okuyamadığı ya da
çelişkili bulduğu her şeyi `problems` listesine bir neden koduyla yazar; satır
durumunu (geçerli / boş / hatalı) bu listeye bakarak RowValidator belirler.
"""
from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

CIC = "CIC-IDS2017"
UNSW = "UNSW-NB15"

# Neden kodları (veri_kurallari.md, bölüm 5)
BOS = "bos"
ALAN_SAYISI = "alan_sayisi"
EKSIK_ALAN = "eksik_alan"
PORT_OKUNAMIYOR = "port_okunamiyor"
ETIKET_CELISKI = "etiket_celiski"

NORMAL = "Normal"

# CIC'de protokol numara olarak gelir; ortak biçim küçük harfli addır.
_PROTOKOL_ADI = {1: "icmp", 6: "tcp", 17: "udp"}

# Ortak alan -> veri setindeki sütun adı
_CIC_SUTUN = {
    "timestamp": "Timestamp",
    "src_ip": "Src IP",
    "dst_ip": "Dst IP",
    "src_port": "Src Port",
    "dst_port": "Dst Port",
    "protocol": "Protocol",
    "duration": "Flow Duration",
    "src_pkts": "Total Fwd Packet",
    "dst_pkts": "Total Bwd packets",
    "src_bytes": "Total Length of Fwd Packet",
    "dst_bytes": "Total Length of Bwd Packet",
    "label": "Label",
}
_UNSW_SUTUN = {
    "timestamp": "stime",
    "src_ip": "srcip",
    "dst_ip": "dstip",
    "src_port": "sport",
    "dst_port": "dsport",
    "protocol": "proto",
    "duration": "dur",
    "src_pkts": "spkts",
    "dst_pkts": "dpkts",
    "src_bytes": "sbytes",
    "dst_bytes": "dbytes",
    "label": "label",
    "attack_cat": "attack_cat",
}


def required_columns(dataset: str) -> list[str]:
    """Ortak alanlara eşlenen, dosyada bulunması zorunlu sütun adları."""
    if dataset == CIC:
        return list(_CIC_SUTUN.values())
    if dataset == UNSW:
        return list(_UNSW_SUTUN.values())
    raise ValueError(f"Bilinmeyen veri seti: {dataset}")


# UNSW attack_cat yazım farkları (boşluklar ayrıca kırpılır)
_UNSW_SALDIRI_ADI = {"Backdoors": "Backdoor"}


@dataclass
class MappedRow:
    """Bir satırın ortak alanları. Okunamayan alan None kalır ve nedeni problems'e yazılır."""

    timestamp: Optional[str] = None  # ISO 8601, UTC
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    duration: Optional[float] = None  # saniye
    src_pkts: Optional[float] = None
    dst_pkts: Optional[float] = None
    src_bytes: Optional[float] = None
    dst_bytes: Optional[float] = None
    label: Optional[int] = None  # 0 normal, 1 saldırı
    attack_type: Optional[str] = None
    problems: list[str] = field(default_factory=list)

    def _sorun(self, kod: str) -> None:
        if kod not in self.problems:
            self.problems.append(kod)


# --------------------------------------------------------------------------- yardımcılar
def _bos_mu(deger: Optional[str]) -> bool:
    return deger is None or deger.strip() == ""


def parse_port(deger: Optional[str]) -> Optional[int]:
    """'80', '0x000b' -> sayı. '-', boş, okunamayan ya da 0-65535 dışındaki değer -> None."""
    if _bos_mu(deger):
        return None
    metin = deger.strip()
    try:
        port = int(metin, 16) if metin.lower().startswith("0x") else int(metin)
    except ValueError:
        return None
    return port if 0 <= port <= 65535 else None


def parse_float(deger: Optional[str]) -> Optional[float]:
    """Sayıya çevirir. 'Infinity' ve 'NaN' olduğu gibi döner (RowValidator işaretler)."""
    if _bos_mu(deger):
        return None
    try:
        return float(deger.strip())
    except ValueError:
        return None


def parse_ip(deger: Optional[str]) -> Optional[str]:
    if _bos_mu(deger):
        return None
    try:
        return str(ipaddress.IPv4Address(deger.strip()))
    except ValueError:
        return None


def _iso_utc(zaman: datetime) -> str:
    return zaman.astimezone(timezone.utc).isoformat(timespec="microseconds")


def parse_cic_time(deger: Optional[str]) -> Optional[str]:
    """Engelen CIC zamanı: '2017-07-07 11:59:50.315195' (UTC) -> ISO 8601."""
    if _bos_mu(deger):
        return None
    try:
        zaman = datetime.fromisoformat(deger.strip())
    except ValueError:
        return None
    if zaman.tzinfo is None:
        zaman = zaman.replace(tzinfo=timezone.utc)
    return _iso_utc(zaman)


def parse_unix_time(deger: Optional[str]) -> Optional[str]:
    """UNSW stime: Unix zamanı (saniye) -> ISO 8601, UTC."""
    sayi = parse_float(deger)
    if sayi is None or not math.isfinite(sayi):
        return None
    return _iso_utc(datetime.fromtimestamp(sayi, tz=timezone.utc))


# --------------------------------------------------------------------------- ColumnMapper
class ColumnMapper:
    """Ham satırı (sütun adı -> metin) ortak alanlara çevirir."""

    def map(self, dataset: str, alanlar: dict[str, str]) -> MappedRow:
        satir = MappedRow()
        if all(_bos_mu(v) for v in alanlar.values()):
            satir._sorun(BOS)
            return satir
        if dataset == CIC:
            self._ortak(satir, alanlar, _CIC_SUTUN, parse_cic_time, sure_carpani=1e-6)
            self._cic_etiket(satir, alanlar)
        elif dataset == UNSW:
            self._ortak(satir, alanlar, _UNSW_SUTUN, parse_unix_time, sure_carpani=1.0)
            self._unsw_etiket(satir, alanlar)
        else:
            raise ValueError(f"Bilinmeyen veri seti: {dataset}")
        return satir

    # Ortak alanlar -------------------------------------------------------
    @staticmethod
    def _ortak(satir: MappedRow, alanlar: dict, sutun: dict, zaman_coz, sure_carpani: float) -> None:
        def al(ortak_ad: str) -> Optional[str]:
            return alanlar.get(sutun[ortak_ad])

        satir.timestamp = zaman_coz(al("timestamp"))
        satir.src_ip = parse_ip(al("src_ip"))
        satir.dst_ip = parse_ip(al("dst_ip"))
        if None in (satir.timestamp, satir.src_ip, satir.dst_ip):
            satir._sorun(EKSIK_ALAN)

        satir.src_port = parse_port(al("src_port"))
        satir.dst_port = parse_port(al("dst_port"))
        if satir.src_port is None or satir.dst_port is None:
            satir._sorun(PORT_OKUNAMIYOR)

        satir.protocol = ColumnMapper._protokol(al("protocol"))
        if satir.protocol is None:
            satir._sorun(EKSIK_ALAN)

        sure = parse_float(al("duration"))
        satir.duration = None if sure is None else sure * sure_carpani
        for ad in ("src_pkts", "dst_pkts", "src_bytes", "dst_bytes"):
            setattr(satir, ad, parse_float(al(ad)))
        sayilar = (satir.duration, satir.src_pkts, satir.dst_pkts, satir.src_bytes, satir.dst_bytes)
        if None in sayilar:
            satir._sorun(EKSIK_ALAN)

    @staticmethod
    def _protokol(deger: Optional[str]) -> Optional[str]:
        if _bos_mu(deger):
            return None
        metin = deger.strip()
        if metin.isdigit():
            return _PROTOKOL_ADI.get(int(metin), metin)
        return metin.lower()

    # Etiketler -----------------------------------------------------------
    @staticmethod
    def _cic_etiket(satir: MappedRow, alanlar: dict) -> None:
        """BENIGN -> Normal. 'Attempted' etiketlerine LabelCorrector karar verir (FR-06)."""
        ham = alanlar.get(_CIC_SUTUN["label"])
        if _bos_mu(ham):
            satir._sorun(EKSIK_ALAN)
            return
        ad = ham.strip()
        satir.attack_type = NORMAL if ad.upper() == "BENIGN" else ad
        satir.label = 0 if satir.attack_type == NORMAL else 1

    @staticmethod
    def _unsw_etiket(satir: MappedRow, alanlar: dict) -> None:
        """attack_cat kırpılır; boşsa Normal. label ile çelişirse etiket_celiski."""
        etiket = alanlar.get(_UNSW_SUTUN["label"], "").strip()
        if etiket not in ("0", "1"):
            satir._sorun(EKSIK_ALAN)
            return
        satir.label = int(etiket)
        kategori = (alanlar.get(_UNSW_SUTUN["attack_cat"]) or "").strip()
        kategori = _UNSW_SALDIRI_ADI.get(kategori, kategori)
        satir.attack_type = kategori or NORMAL
        if (satir.label == 1) != (satir.attack_type != NORMAL):
            satir._sorun(ETIKET_CELISKI)
