"""RecordGrouper: aynı bağlantıya ait kayıtları tek satırda toplar (docs/kararlar.md, K-12).

Dil modeli uzun kayıt numarası listelerini eksik ya da yarım yazıyor. Bu yüzden modele kayıtlar yerine
gruplar (B1, B2, ...) verilir; model yalnızca grup kodunu yazar, kayıt numaralarını `expand` ekler:
"... port 22'ye bağlandı [B1]" -> "... port 22'ye bağlandı [L0000001][L0000002]".
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from sherlog.core.config import Config
from sherlog.core.record_store import RecordRef

_GRUP_ATFI = re.compile(r"\[(B\d+(?:\s*,\s*B\d+)*)\]")


@dataclass(frozen=True)
class RecordGroup:
    """Aynı kaynak, hedef, protokol ve (tarama değilse) aynı hedef porta ait kayıtlar."""

    code: str
    records: tuple[RecordRef, ...]

    def line(self) -> str:
        """Bağlama yazılacak satır."""
        ilk = self.records[0]
        portlar = sorted({r.dst_port for r in self.records if r.dst_port is not None})
        if len(portlar) > 1:
            port = f"{len(portlar)} farklı hedef port (port {portlar[0]} ile port {portlar[-1]} arası)"
        else:
            port = f"port {portlar[0]}" if portlar else "port yok"
        uclar = [datetime.fromisoformat(r.timestamp) for r in (ilk, self.records[-1])]
        zamanlar = [f"{z:%Y-%m-%d %H:%M:%S}" for z in uclar]
        return (f"{self.code} | {ilk.src_ip} → {ilk.dst_ip} | {port} | {ilk.protocol} | "
                f"{len(self.records)} kayıt | {' – '.join(dict.fromkeys(zamanlar))}")


class RecordGrouper:
    def __init__(self, config: Config):
        self._port_siniri = int(config.get("context.max_ports_per_pair"))

    def group(self, records: list[RecordRef]) -> list[RecordGroup]:
        """Kayıtları gruplar. Aynı iki IP arasında çok sayıda hedef port varsa (tarama) tek grup olur."""
        portlar: dict[tuple, set] = {}
        for r in records:
            portlar.setdefault((r.src_ip, r.dst_ip, r.protocol), set()).add(r.dst_port)
        gruplar: dict[tuple, list[RecordRef]] = {}
        for r in sorted(records, key=lambda r: (r.timestamp, r.record_id)):
            cift = (r.src_ip, r.dst_ip, r.protocol)
            tarama = len(portlar[cift]) > self._port_siniri
            gruplar.setdefault((*cift, None if tarama else r.dst_port, tarama), []).append(r)
        return [RecordGroup(f"B{i}", tuple(g)) for i, g in enumerate(gruplar.values(), start=1)]

    @staticmethod
    def expand(metin: str, gruplar: list[RecordGroup]) -> str:
        """Grup kodlarının yerine kayıt numaralarını yazar. Bilinmeyen kod olduğu gibi kalır."""
        numaralar = {g.code: "".join(f"[{r.record_id}]" for r in g.records) for g in gruplar}

        def ac(m: re.Match) -> str:
            return "".join(numaralar.get(kod, f"[{kod}]") for kod in re.findall(r"B\d+", m.group(1)))

        return _GRUP_ATFI.sub(ac, metin)
