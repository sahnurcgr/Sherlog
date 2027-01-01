"""Paketler arasında taşınan ortak veri sınıfları (tasarım belgesi 5.2)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

# Uyarı türleri
BILINEN_SALDIRI = "bilinen_saldiri"
BILINMEYEN_ANOMALI = "bilinmeyen_anomali"

# Cümle kararları (FR-35)
DOGRULANDI = "dogrulandi"
ISARETLI = "isaretli"
DOGRULANAMADI = "dogrulanamadi"


@dataclass(frozen=True)
class RecordRef:
    """Bir kaydın özet adımlarında gereken kısmı; ham satırı ve etiketi taşımaz."""

    record_id: str
    timestamp: datetime  # UTC
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str


@dataclass
class Context:
    """Bir olay için dil modeline verilen kayıtlar."""

    records: list[RecordRef]
    alert_type: str = BILINEN_SALDIRI


@dataclass(frozen=True)
class SentenceDecision:
    """Bir özet cümlesinin kararı. `notes` kararı değiştirmeyen uyarılardır: (kod, Türkçe metin)."""

    sentence: str
    verdict: str
    reason_code: str
    reason: str
    notes: tuple[tuple[str, str], ...] = field(default=())
