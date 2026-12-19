"""Importer: ham CSV dosyalarını okur, her satıra kayıt numarası ve SHA-256 verir (FR-01 – FR-03).

Kurallar: docs/veri_kurallari.md, bölüm 2.

Bu sürüm satırları yalnızca sırayla üretir; kayıt deposuna (records.db) yazma
RecordStore hazır olunca eklenecek (H02-01).
"""
from __future__ import annotations

import csv
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

import pandas as pd

from sherlog.core.config import Config
from sherlog.core.run_logger import RunLogger
from sherlog.data.column_mapper import (
    ALAN_SAYISI,
    CIC,
    UNSW,
    ColumnMapper,
    MappedRow,
    required_columns,
)

# FR-02: numaralar veri setine göre buradan başlar
ILK_NUMARA = {CIC: 1, UNSW: 5_000_001}
SON_NUMARA = {CIC: 5_000_000, UNSW: 9_999_999}

# Dosya sırası sabittir (alfabetik değil); kayıt numarası bu sıraya göre verilir.
CIC_GUN_SIRASI = ["monday", "tuesday", "wednesday", "thursday", "friday"]
_UNSW_DOSYA = re.compile(r"UNSW-NB15_(\d)\.csv$", re.IGNORECASE)

_BOM = b"\xef\xbb\xbf"

log = RunLogger.get("data.importer")


class DataImportError(Exception):
    """Dosyalar beklenen düzende değil (eksik, fazla ya da okunamayan dosya)."""


@dataclass
class ImportedRow:
    record_id: str  # L0000042
    dataset: str
    source_file: str
    row_no: int  # dosyadaki veri satırı sırası, 1'den başlar
    raw_line: str  # satır sonu ve BOM çıkarılmış ham satır
    sha256: str
    fields: dict[str, str]  # sütun adı -> ham değer (alan sayısı yanlışsa boş)
    mapped: MappedRow


def record_id(numara: int) -> str:
    return f"L{numara:07d}"


def line_sha256(metin: str) -> str:
    """FR-03: satırın UTF-8 bayt dizisinden, temizlikten önce."""
    return hashlib.sha256(metin.encode("utf-8")).hexdigest()


def decode_line(ham: bytes) -> tuple[str, bool]:
    """Satırı çözer. UTF-8 değilse cp1252 ile çözer; ikinci değer bunu bildirir."""
    try:
        return ham.decode("utf-8"), False
    except UnicodeDecodeError:
        return ham.decode("cp1252", errors="replace"), True


def _satirlar(yol: Path) -> Iterator[tuple[int, str, bool]]:
    """Dosyayı bayt düzeyinde satır satır okur: (dosyadaki satır no, metin, cp1252 mi)."""
    with open(yol, "rb") as f:
        for no, ham in enumerate(f, start=1):
            if no == 1 and ham.startswith(_BOM):
                ham = ham[len(_BOM):]
            ham = ham.rstrip(b"\r\n")
            metin, cp1252 = decode_line(ham)
            yield no, metin, cp1252


def _csv_alanlari(metin: str) -> list[str]:
    return next(csv.reader([metin]), [])


def check_columns(dataset: str, sutunlar: list[str], kaynak: str) -> None:
    """Ortak alanlar için gereken sütunlardan biri yoksa dosyayı hiç okumadan durdurur."""
    eksik = [c for c in required_columns(dataset) if c not in sutunlar]
    if eksik:
        raise DataImportError(f"{kaynak} içinde gerekli sütunlar yok: {', '.join(eksik)}")


# --------------------------------------------------------------------------- dosya bulma
def cic_files(klasor: Path) -> list[Path]:
    """CIC dosyalarını pazartesiden cumaya sıralar. Her gün için tam bir dosya olmalı."""
    dosyalar = sorted(klasor.glob("*.csv"))
    sirali = []
    for gun in CIC_GUN_SIRASI:
        eslesen = [f for f in dosyalar if gun in f.name.lower()]
        if len(eslesen) != 1:
            raise DataImportError(
                f"{klasor} içinde '{gun}' için 1 dosya bekleniyordu, {len(eslesen)} bulundu.")
        sirali.append(eslesen[0])
    fazla = set(dosyalar) - set(sirali)
    if fazla:
        raise DataImportError(f"Beklenmeyen CIC dosyaları: {sorted(f.name for f in fazla)}")
    return sirali


def unsw_files(klasor: Path) -> list[Path]:
    dosyalar = {int(m.group(1)): f for f in klasor.glob("*.csv") if (m := _UNSW_DOSYA.search(f.name))}
    if sorted(dosyalar) != [1, 2, 3, 4]:
        raise DataImportError(
            f"{klasor} içinde UNSW-NB15_1..4.csv bekleniyordu, bulunanlar: {sorted(dosyalar)}")
    return [dosyalar[i] for i in (1, 2, 3, 4)]


def unsw_column_names(klasor: Path) -> list[str]:
    """NUSW-NB15_features.csv'den sütun adları; küçük harf, içteki boşluklar silinmiş."""
    adaylar = [f for f in klasor.glob("*.csv") if "feature" in f.name.lower()]
    if len(adaylar) != 1:
        raise DataImportError(f"{klasor} içinde tek bir NUSW-NB15_features.csv bekleniyordu.")
    tablo = pd.read_csv(adaylar[0], encoding="cp1252")
    tablo.columns = [c.strip() for c in tablo.columns]
    ad_sutunu = next((c for c in tablo.columns if c.lower() == "name"), None)
    if ad_sutunu is None:
        raise DataImportError(f"{adaylar[0].name} içinde 'Name' sütunu yok.")
    return [re.sub(r"\s+", "", str(a)).lower() for a in tablo[ad_sutunu]]


# --------------------------------------------------------------------------- Importer
class Importer:
    def __init__(self, config: Config, mapper: Optional[ColumnMapper] = None):
        self.config = config
        self.mapper = mapper or ColumnMapper()

    def iter_dataset(self, dataset: str) -> Iterator[ImportedRow]:
        if dataset == CIC:
            klasor = self.config.path("paths.cic_raw")
            dosyalar, adlar, basligi_var = cic_files(klasor), None, True
        elif dataset == UNSW:
            klasor = self.config.path("paths.unsw_raw")
            dosyalar, adlar, basligi_var = unsw_files(klasor), unsw_column_names(klasor), False
            check_columns(dataset, adlar, "NUSW-NB15_features.csv")
        else:
            raise ValueError(f"Bilinmeyen veri seti: {dataset}")

        numara = ILK_NUMARA[dataset]
        for yol in dosyalar:
            log.info("%s okunuyor: %s", dataset, yol.name)
            sutunlar = adlar
            satir_no = 0
            cp1252_sayisi = 0
            for dosya_satiri, metin, cp1252 in _satirlar(yol):
                if basligi_var and dosya_satiri == 1:
                    sutunlar = [c.strip() for c in _csv_alanlari(metin)]
                    check_columns(dataset, sutunlar, yol.name)
                    continue
                if numara > SON_NUMARA[dataset]:
                    raise DataImportError(f"{dataset} için kayıt numarası aralığı aşıldı.")
                satir_no += 1
                cp1252_sayisi += cp1252

                degerler = _csv_alanlari(metin)
                if len(degerler) == len(sutunlar):
                    alanlar = dict(zip(sutunlar, degerler))
                    eslenmis = self.mapper.map(dataset, alanlar)
                else:
                    alanlar = {}
                    eslenmis = MappedRow(problems=[ALAN_SAYISI])

                yield ImportedRow(
                    record_id=record_id(numara),
                    dataset=dataset,
                    source_file=yol.name,
                    row_no=satir_no,
                    raw_line=metin,
                    sha256=line_sha256(metin),
                    fields=alanlar,
                    mapped=eslenmis,
                )
                numara += 1
            if cp1252_sayisi:
                log.warning("%s: %d satır UTF-8 değildi, cp1252 ile çözüldü.", yol.name, cp1252_sayisi)
            log.info("%s: %d satır okundu.", yol.name, satir_no)

    def iter_all(self) -> Iterator[ImportedRow]:
        yield from self.iter_dataset(CIC)
        yield from self.iter_dataset(UNSW)
