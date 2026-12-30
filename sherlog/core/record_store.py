"""Kayıt deposu (records.db): şema, tek seferlik yükleme ve salt okunur erişim.

H01-06; DB-01, DB-03, DC-04, SW-03, FR-04. Alanlar SRS 3.2.3'teki `records` bilgi
grubudur, artı `status_reason` (docs/kararlar.md, K-05). Satır durumu ve neden kodları
docs/veri_kurallari.md bölüm 5'teki kurallardır.

Kayıt deposuna yalnızca içe aktarma sırasında bir kez `RecordStore.build` ile yazılır.
Sonra dosya salt okunur yapılır; RecordStore onu her zaman salt okunur bağlantıyla açar.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Optional, Sequence

SCHEMA_VERSION = 1

# Geçici: durum kodları veri_tipleri.py gelince oradan alınacak (K-11).
ROW_STATUSES = ("gecerli", "bos", "hatali")
GECERLI = "gecerli"

RECORDS_TABLE = f"""
CREATE TABLE records (
    record_id     TEXT PRIMARY KEY
                  CHECK (record_id GLOB 'L[0-9][0-9][0-9][0-9][0-9][0-9][0-9]'),
    dataset       TEXT NOT NULL CHECK (dataset IN ('CIC-IDS2017', 'UNSW-NB15')),
    source_file   TEXT NOT NULL,
    row_no        INTEGER NOT NULL CHECK (row_no >= 1),
    raw_line      TEXT NOT NULL,
    sha256        TEXT NOT NULL
                  CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    row_status    TEXT NOT NULL CHECK (row_status IN {ROW_STATUSES}),
    -- Neden kodlarının JSON listesi, ör. ["eksik_alan", "port_okunamiyor"].
    -- Geçerli satırda boş (NULL), diğerlerinde dolu.
    status_reason TEXT CHECK (status_reason IS NULL
                              OR (json_valid(status_reason)
                                  AND json_type(status_reason) = 'array')),

    -- Ortak alanlar (ColumnMapper). Hatalı satırlarda okunamayan alan NULL kalır.
    timestamp     TEXT,     -- ISO 8601, UTC
    src_ip        TEXT,
    dst_ip        TEXT,
    src_port      INTEGER CHECK (src_port BETWEEN 0 AND 65535),
    dst_port      INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
    protocol      TEXT,
    duration      REAL,     -- saniye
    src_pkts      REAL,
    dst_pkts      REAL,
    src_bytes     REAL,
    dst_bytes     REAL,
    label         INTEGER CHECK (label IN (0, 1)),
    attack_type   TEXT,

    UNIQUE (dataset, source_file, row_no),
    CHECK ((row_status = 'gecerli') = (status_reason IS NULL)),
    CHECK (row_status <> 'gecerli' OR (
        timestamp IS NOT NULL AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
        AND src_port IS NOT NULL AND dst_port IS NOT NULL AND protocol IS NOT NULL
        AND duration IS NOT NULL AND duration >= 0
        AND src_pkts IS NOT NULL AND dst_pkts IS NOT NULL
        AND src_bytes IS NOT NULL AND dst_bytes IS NOT NULL
        AND label IS NOT NULL AND attack_type IS NOT NULL))
);
"""

# İndeksler yüklemeden sonra kurulur (milyonlarca satırda yükleme çok daha hızlı).
# Bağlam sorgusu: olayın kaynak IP'si ve zaman aralığı, yalnızca geçerli satırlar (FR-25, K-09).
RECORDS_INDEXES = f"""
CREATE INDEX idx_records_context ON records (src_ip, timestamp)
    WHERE row_status = 'gecerli';
PRAGMA user_version = {SCHEMA_VERSION};
"""

RECORDS_SCHEMA = RECORDS_TABLE + RECORDS_INDEXES

COLUMNS = (
    "record_id", "dataset", "source_file", "row_no", "raw_line", "sha256",
    "row_status", "status_reason", "timestamp", "src_ip", "dst_ip", "src_port",
    "dst_port", "protocol", "duration", "src_pkts", "dst_pkts", "src_bytes",
    "dst_bytes", "label", "attack_type",
)

# Etiketsiz görünüm: dil modeline ve doğrulayıcıya giden alanlar (FR-31, NFR-10).
# label ve attack_type yok; raw_line de yok, çünkü ham satırda etiket sütunu da var.
_ETIKETSIZ = (
    "record_id", "dataset", "row_status", "timestamp", "src_ip", "dst_ip", "src_port",
    "dst_port", "protocol", "duration", "src_pkts", "dst_pkts", "src_bytes", "dst_bytes",
)

_PARCA = 900  # tek sorguda en fazla bu kadar kayıt numarası (SQLite değişken sınırının altında)


class RecordStoreError(Exception):
    """Kayıt deposu bulunamadı, yeniden oluşturulmak istendi ya da beklenen sürümde değil."""


@dataclass(frozen=True)
class RecordRef:
    """Bir kaydın etiketsiz hali (tasarım 5.2): ham satır, SHA-256, etiket ve saldırı türü yok."""

    record_id: str
    dataset: str
    row_status: str
    timestamp: Optional[str]
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: Optional[str]
    duration: Optional[float]
    src_pkts: Optional[float]
    dst_pkts: Optional[float]
    src_bytes: Optional[float]
    dst_bytes: Optional[float]


@dataclass(frozen=True)
class SourceRecord:
    """Kaydın tamamı: arayüzün kaynak kayıt görünümü için (FR-51, FR-52)."""

    record_id: str
    dataset: str
    source_file: str
    row_no: int
    raw_line: str
    sha256: str
    row_status: str
    status_reason: list[str]  # geçerli satırda boş liste
    timestamp: Optional[str]
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: Optional[str]
    duration: Optional[float]
    src_pkts: Optional[float]
    dst_pkts: Optional[float]
    src_bytes: Optional[float]
    dst_bytes: Optional[float]
    label: Optional[int]
    attack_type: Optional[str]


def _zaman(deger: str | datetime) -> str:
    """Sorgu sınırını kayıtlardaki biçime (ISO 8601, UTC, mikrosaniye) çevirir."""
    if isinstance(deger, str):
        deger = datetime.fromisoformat(deger)
    if deger.tzinfo is None:
        deger = deger.replace(tzinfo=timezone.utc)
    return deger.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _parcalar(dizi: Sequence[str]) -> Iterable[Sequence[str]]:
    for i in range(0, len(dizi), _PARCA):
        yield dizi[i:i + _PARCA]


def create_records_db(path: str | Path) -> Path:
    """Boş bir records.db oluşturur (testler ve örnek veritabanı için). Dosya varsa hata verir."""
    yol = Path(path)
    if yol.exists():
        raise FileExistsError(f"{yol} zaten var; kayıt deposu yeniden oluşturulmaz.")
    yol.parent.mkdir(parents=True, exist_ok=True)
    baglanti = sqlite3.connect(yol)
    try:
        baglanti.executescript(RECORDS_SCHEMA)
    finally:
        baglanti.close()
    return yol


class RecordStore:
    """records.db'ye salt okunur erişim (DB-03). Yazma fonksiyonu yoktur."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        if not self.path.exists():
            raise RecordStoreError(f"Kayıt deposu bulunamadı: {self.path}")
        uri = f"file:{self.path.resolve().as_posix()}?mode=ro"
        self._db = sqlite3.connect(uri, uri=True)
        self._db.execute("PRAGMA query_only = ON")
        surum = self._db.execute("PRAGMA user_version").fetchone()[0]
        if surum != SCHEMA_VERSION:
            self._db.close()
            raise RecordStoreError(
                f"{self.path} şema sürümü {surum}, beklenen {SCHEMA_VERSION}.")

    # ------------------------------------------------------------- tek seferlik yükleme
    @classmethod
    def build(cls, path: str | Path, rows: Iterable[Mapping], batch_size: int = 10_000) -> int:
        """Kayıt deposunu bir kez oluşturur, satırları yazar ve dosyayı salt okunur yapar (FR-04).

        rows: her biri COLUMNS'taki adlarla bir eşlem; status_reason liste ya da None.
        Dosya zaten varsa yazmaz, hata verir (ikinci içe aktarma reddedilir).
        Yarıda hata olursa yarım dosya silinir. Yazılan satır sayısını döndürür.
        """
        yol = Path(path)
        if yol.exists():
            raise RecordStoreError(f"{yol} zaten var; kayıt deposu yalnızca bir kez yazılır.")
        yol.parent.mkdir(parents=True, exist_ok=True)
        sql = f"INSERT INTO records ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})"
        db = sqlite3.connect(yol)
        sayi = 0
        try:
            db.execute("PRAGMA journal_mode = OFF")
            db.execute("PRAGMA synchronous = OFF")
            db.executescript(RECORDS_TABLE)
            grup = []
            for satir in rows:
                grup.append(_satir_degerleri(satir))
                if len(grup) >= batch_size:
                    db.executemany(sql, grup)
                    sayi += len(grup)
                    grup.clear()
            if grup:
                db.executemany(sql, grup)
                sayi += len(grup)
            db.commit()
            db.executescript(RECORDS_INDEXES)
            db.close()
        except BaseException:
            db.close()
            yol.unlink(missing_ok=True)
            raise
        os.chmod(yol, stat.S_IREAD)  # yazma izni kaldırılır (tasarım 5.1, DB-03)
        return sayi

    # ------------------------------------------------------------- okuma
    def records_for_context(self, src_ip: str, start: str | datetime,
                            end: str | datetime) -> list[RecordRef]:
        """Bağlam için: kaynak IP'si src_ip olan, [start, end] aralığındaki geçerli akışlar.

        Zaman sırasıyla, etiketsiz döner. Pencereyi (±5 dk) ve 20 satır sınırını
        çağıran taraf uygular (ContextCollector, RowPrioritizer).
        """
        satirlar = self._db.execute(
            f"SELECT {', '.join(_ETIKETSIZ)} FROM records "
            "WHERE row_status = 'gecerli' AND src_ip = ? AND timestamp BETWEEN ? AND ? "
            "ORDER BY timestamp, record_id",
            (src_ip, _zaman(start), _zaman(end)),
        ).fetchall()
        return [RecordRef(*s) for s in satirlar]

    def get_records(self, record_ids: Sequence[str]) -> list[RecordRef]:
        """Doğrulayıcı için: verilen numaraların etiketsiz kayıtları, verilen sırayla.

        Depoda olmayan numaralar sonuçta yer almaz; bunlar için missing_ids kullanılır.
        """
        bulunan: dict[str, RecordRef] = {}
        for parca in _parcalar(list(dict.fromkeys(record_ids))):
            sql = (f"SELECT {', '.join(_ETIKETSIZ)} FROM records "
                   f"WHERE record_id IN ({', '.join('?' * len(parca))})")
            for s in self._db.execute(sql, parca):
                bulunan[s[0]] = RecordRef(*s)
        return [bulunan[n] for n in record_ids if n in bulunan]

    def missing_ids(self, record_ids: Iterable[str]) -> list[str]:
        """DB-01: kayıt deposunda bulunmayan numaraları (ilk görülme sırasıyla) döndürür."""
        sirali = list(dict.fromkeys(record_ids))
        var = set()
        for parca in _parcalar(sirali):
            sql = f"SELECT record_id FROM records WHERE record_id IN ({', '.join('?' * len(parca))})"
            var.update(s[0] for s in self._db.execute(sql, parca))
        return [n for n in sirali if n not in var]

    def get_source_record(self, record_id: str) -> Optional[SourceRecord]:
        """Arayüz için kaydın tamamı (ham satır ve SHA-256 dahil). Yoksa None."""
        s = self._db.execute(
            f"SELECT {', '.join(COLUMNS)} FROM records WHERE record_id = ?", (record_id,)
        ).fetchone()
        if s is None:
            return None
        alanlar = dict(zip(COLUMNS, s))
        alanlar["status_reason"] = json.loads(alanlar["status_reason"] or "[]")
        return SourceRecord(**alanlar)

    # ------------------------------------------------------------- bağlantı
    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "RecordStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _satir_degerleri(satir: Mapping) -> tuple:
    degerler = dict(satir)
    neden = degerler.get("status_reason")
    if isinstance(neden, (list, tuple)):
        degerler["status_reason"] = json.dumps(list(neden), ensure_ascii=False) if neden else None
    return tuple(degerler.get(ad) for ad in COLUMNS)
