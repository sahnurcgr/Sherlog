"""Verifier testleri (FR-35): kararları ve gerekçeleri bilinen cümleler."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sherlog.context.record_grouper import RecordGrouper
from sherlog.core.config import Config
from sherlog.core.record_store import RecordRef, RecordStore
from sherlog.core.veri_tipleri import (
    BILINMEYEN_ANOMALI,
    DOGRULANAMADI,
    DOGRULANDI,
    ISARETLI,
    Context,
)
from sherlog.verify.verifier import Verifier

config = Config.load(Path(__file__).parents[1] / "config.yaml")
verifier = Verifier(config)


def kayit(no, an, kaynak, hedef, kaynak_port, hedef_port, protokol="tcp"):
    """Testte gereken alanlarla bir RecordRef; zaman RecordStore'daki gibi ISO 8601 UTC metnidir."""
    zaman = an.replace(tzinfo=timezone.utc).isoformat(timespec="microseconds")
    return RecordRef(no, "CIC-IDS2017", "gecerli", zaman, kaynak, hedef, kaynak_port, hedef_port, protokol,
                     0.1, 1.0, 1.0, 10.0, 10.0)


L1 = kayit("L0000001", datetime(2017, 7, 5, 14, 5, 12), "10.0.0.5", "10.0.0.7", 50001, 22, "tcp")
L2 = kayit("L0000002", datetime(2017, 7, 5, 14, 9, 0), "10.0.0.9", "10.0.0.7", 50002, 80, "tcp")
L3 = kayit("L0000003", datetime(2017, 7, 5, 23, 59, 50), "10.0.0.5", "10.0.0.7", 50003, 443, "tcp")
baglam = Context([L1, L2, L3])
A1, A2, A3 = "[L0000001]", "[L0000002]", "[L0000003]"


def _karar(cumle, ctx=baglam):
    k = verifier.verify([cumle], ctx)[0]
    return k.verdict, k.reason_code, [kod for kod, _ in k.notes]


@pytest.mark.parametrize("cumle", [
    f"10.0.0.5, 10.0.0.7'nin port 22'sine bağlandı {A1}.",
    f"10.0.0.5, 2017-07-05 14:05:12'de port 22'ye bağlandı {A1}.",
    f"Bağlantı 14:06'da görüldü {A1}.",  # ±60 sn içinde
    f"Bağlantı 00:00:20'de görüldü {A3}.",  # gece yarısı
])
def test_dogrulandi(cumle):
    assert _karar(cumle) == (DOGRULANDI, "ALL_MATCHED", [])


@pytest.mark.parametrize("cumle, kod", [
    ("10.0.0.5 port 22'ye bağlandı.", "NO_CITATION"),
    ("10.0.0.5 port 22'ye bağlandı [L0000099].", "CITATION_NOT_IN_CONTEXT"),
    (f"10.0.0.6 port 22'ye bağlandı {A1}.", "IP_NOT_IN_RECORD"),
    (f"10.0.0.5 port 23'e bağlandı {A1}.", "PORT_NOT_IN_RECORD"),
    (f"10.0.0.5, 14:15:12'de bağlandı {A1}.", "TIME_NOT_IN_RECORD"),
    (f"10.0.0.5, 2017-07-06 14:05:12'de bağlandı {A1}.", "TIME_NOT_IN_RECORD"),
    (f"10.0.0.5 port 22'ye bağlandı {A1}{A2}.", "CITATION_NOT_MATCHED"),
    (f"10.0.0.5 yirmi üç portuna bağlandı {A1}.", "UNRECOGNIZED_VALUE"),
    (f"10.0.0.5 yrmi iki portuna bağlandı {A1}.", "UNRECOGNIZED_VALUE"),
    (f"10.0.0.5 port 8O'e bağlandı {A1}.", "UNRECOGNIZED_VALUE"),
])
def test_isaretli(cumle, kod):
    assert _karar(cumle) == (ISARETLI, kod, [])


def test_dogrulanamadi():
    assert _karar(f"Bu davranış şüphelidir {A1}.") == (DOGRULANAMADI, "NO_VALUE", [])


@pytest.mark.parametrize("yazim", [
    "22 prtuna", "22 e", "22 kapısına", "p22 üzerinden", "22 porta", "yirmi iki portuna", "yirmiiki prtuna",
    "prt yirmiiki ye",
])
def test_standart_disi_yazim_kayittaysa_kabul(yazim):
    assert _karar(f"10.0.0.5 {yazim} bağlandı {A1}.") == (DOGRULANDI, "ALL_MATCHED", ["NONSTANDARD_WRITING"])


def test_standart_disi_yazim_kayitta_yoksa_isaretli():
    assert _karar(f"10.0.0.5 23 prtuna bağlandı {A1}.")[:2] == (ISARETLI, "UNRECOGNIZED_VALUE")


@pytest.mark.parametrize("p1, p2", [(22, 80), (80, 22)])
def test_dagilmis_degerler_not_duser(p1, p2):
    """Yer değiştirmiş portlar doğru cümleden ayırt edilemez; ikisinde de not düşer."""
    cumle = f"10.0.0.5 port {p1}'e, 10.0.0.9 port {p2}'e bağlandı {A1}{A2}."
    assert _karar(cumle) == (DOGRULANDI, "ALL_MATCHED", ["VALUES_IN_DIFFERENT_RECORDS"])


def test_bilinmeyen_anomalide_saldiri_adi():
    cumle = f"10.0.0.5 kaba kuvvet denedi {A1}."
    assert _karar(cumle, Context(baglam.records, BILINMEYEN_ANOMALI))[1] == "ATTACK_NAME_IN_ANOMALY"
    assert _karar(cumle)[0] == DOGRULANDI


def test_servis_portu():
    assert _karar(f"10.0.0.5 SSH ile bağlandı {A1}.") == (DOGRULANDI, "ALL_MATCHED", [])
    assert _karar(f"10.0.0.5 DNS ile bağlandı {A1}.") == (
        DOGRULANDI, "ALL_MATCHED", ["SERVICE_PORT_MISMATCH"])


def test_cok_atifli_tek_baglanti():
    an = datetime(2017, 7, 5, 14, 5, 12)
    kayitlar = [kayit(f"L{i:07d}", an, "10.0.0.5", "10.0.0.7", 40000 + i, 22) for i in range(1, 301)]
    gruplar = RecordGrouper(config).group(kayitlar)
    ctx = Context(kayitlar)
    dogru = RecordGrouper.expand("10.0.0.5, 10.0.0.7'nin port 22'sine bağlandı [B1].", gruplar)
    yanlis = RecordGrouper.expand("10.0.0.5, 10.0.0.7'nin port 443'üne bağlandı [B1].", gruplar)
    assert _karar(dogru, ctx) == (DOGRULANDI, "ALL_MATCHED", [])
    assert _karar(yanlis, ctx)[1] == "PORT_NOT_IN_RECORD"
    assert _karar("10.0.0.5 port 22'ye bağlandı [B9].", ctx)[1] == "NO_CITATION"


def test_kayit_deposundan_okunan_kayit(tmp_path):
    """RecordStore -> RecordGrouper -> Verifier zinciri."""
    satirlar = [{
        "record_id": f"L{i:07d}", "dataset": "CIC-IDS2017", "source_file": "tuesday.csv", "row_no": i,
        "raw_line": "ham", "sha256": "0" * 64, "row_status": "gecerli", "status_reason": None,
        "timestamp": f"2017-07-04T17:34:{i:02d}.000000+00:00", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.7",
        "src_port": 40000 + i, "dst_port": 22, "protocol": "tcp", "duration": 0.1, "src_pkts": 1.0,
        "dst_pkts": 1.0, "src_bytes": 1.0, "dst_bytes": 1.0, "label": 1, "attack_type": "SSH-Patator",
    } for i in range(1, 31)]
    RecordStore.build(tmp_path / "records.db", satirlar)
    with RecordStore(tmp_path / "records.db") as depo:
        kayitlar = depo.records_for_context("10.0.0.5", "2017-07-04T17:30:00", "2017-07-04T17:40:00")
    gruplar = RecordGrouper(config).group(kayitlar)
    assert [len(g.records) for g in gruplar] == [30]
    cumle = RecordGrouper.expand("10.0.0.5, 17:34'te port 22'ye bağlandı [B1].", gruplar)
    assert _karar(cumle, Context(kayitlar)) == (DOGRULANDI, "ALL_MATCHED", [])


def test_yeniden_uretim():
    kararlar = verifier.verify([f"Bu şüphelidir {A1}.", "Atıfsız cümle."], baglam)
    assert verifier.needs_regeneration(kararlar)
    assert not verifier.needs_regeneration(kararlar[:1])


def test_yaziyla_sayi():
    r = kayit("L0000001", datetime(2017, 7, 5, 14, 5, 12), "10.0.0.5", "10.0.0.7", 50001, 400, "tcp")
    for yazim in ("dört yüz", "dort yuz", "dortyuz"):
        assert _karar(f"10.0.0.5 {yazim} portuna bağlandı {A1}.", Context([r])) == (
            DOGRULANDI, "ALL_MATCHED", ["NONSTANDARD_WRITING"])
    assert _karar(f"10.0.0.5 yrmi prtuna bağlandı {A1}.")[:2] == (ISARETLI, "UNRECOGNIZED_VALUE")
    assert _karar(f"10.0.0.5 yedi kapısına bağlandı {A1}.") == (DOGRULANDI, "ALL_MATCHED", ["WRITTEN_NUMBER"])
