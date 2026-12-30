import hashlib

import pytest

from sherlog.core import Config
from sherlog.data import CIC, UNSW, DataImportError, Importer
from sherlog.data.column_mapper import ALAN_SAYISI
from sherlog.data.importer import record_id

CIC_BASLIK = (
    "id,Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,Total Fwd Packet,"
    "Total Bwd packets,Total Length of Fwd Packet,Total Length of Bwd Packet,Label,Attempted Category"
)


def cic_satir(i, gun, etiket="BENIGN"):
    return (f"{i},f{i},192.168.10.{i},5000{i},8.8.8.8,53,17,2017-07-0{gun} 12:00:0{i}.000001,"
            f"1000,1,1,10,10,{etiket},-1")


UNSW_ADLAR = ["srcip", "sport", "dstip", "dsport", "proto", "dur", "stime", "spkts", "dpkts",
              "sbytes", "dbytes", "attack_cat", "Label"]


def unsw_satir(i, port="80"):
    return f"175.45.176.{i},{port},149.171.126.6,80,tcp,0.5,142192741{i},1,1,10,10,,0"


@pytest.fixture
def veri(tmp_path):
    cic = tmp_path / "cic"
    unsw = tmp_path / "unsw"
    cic.mkdir()
    unsw.mkdir()
    # Alfabetik sırada friday ilk gelir; Importer yine de pazartesiden başlamalı.
    for gun_no, gun in enumerate(["monday", "tuesday", "wednesday", "thursday", "friday"], start=3):
        satirlar = [CIC_BASLIK] + [cic_satir(i, gun_no) for i in range(1, 3)]
        (cic / f"{gun}.csv").write_text("\n".join(satirlar) + "\n", encoding="utf-8")
    ozellik = "No.,Name,Type ,Description\n" + "\n".join(
        f"{i},{ad},x,d" for i, ad in enumerate(UNSW_ADLAR, start=1))
    (unsw / "NUSW-NB15_features.csv").write_text(ozellik, encoding="utf-8")
    for n in (1, 2, 3, 4):
        metin = "\n".join(unsw_satir(i) for i in range(1, 3)) + "\n"
        kodlama = "utf-8-sig" if n == 1 else "utf-8"  # 1. dosyada BOM var
        (unsw / f"UNSW-NB15_{n}.csv").write_text(metin, encoding=kodlama)
    (tmp_path / "config.yaml").write_text(
        "seed: 1\npaths:\n  cic_raw: cic\n  unsw_raw: unsw\n  logs: logs\n", encoding="utf-8")
    return Config.load(tmp_path / "config.yaml"), tmp_path


def test_kayit_numarasi_bicimi():
    assert record_id(1) == "L0000001"
    assert record_id(5_000_001) == "L5000001"


def test_cic_dosya_sirasi_ve_numaralar(veri):
    cfg, _ = veri
    satirlar = list(Importer(cfg).iter_dataset(CIC))
    assert len(satirlar) == 10
    assert [s.source_file for s in satirlar[::2]] == [
        "monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv"]
    assert [s.record_id for s in satirlar[:3]] == ["L0000001", "L0000002", "L0000003"]
    assert [s.row_no for s in satirlar[:3]] == [1, 2, 1]  # row_no dosyaya göre
    assert satirlar[0].mapped.problems == []


def test_unsw_numaralar_ve_bom(veri):
    cfg, _ = veri
    satirlar = list(Importer(cfg).iter_dataset(UNSW))
    assert len(satirlar) == 8
    assert satirlar[0].record_id == "L5000001"
    assert satirlar[-1].record_id == "L5000008"
    ilk = satirlar[0]
    assert not ilk.raw_line.startswith("﻿")
    assert ilk.mapped.src_ip == "175.45.176.1"  # BOM atılmasaydı IP geçersiz olurdu
    assert ilk.mapped.problems == []


def test_sha256_tekrarlanabilir_ve_ham_satirdan(veri):
    cfg, _ = veri
    a = list(Importer(cfg).iter_all())
    b = list(Importer(cfg).iter_all())
    assert [(s.record_id, s.sha256) for s in a] == [(s.record_id, s.sha256) for s in b]
    ilk = a[0]
    assert ilk.sha256 == hashlib.sha256(cic_satir(1, 3).encode("utf-8")).hexdigest()
    # BOM ve satır sonu özete girmez
    unsw_ilk = next(s for s in a if s.dataset == UNSW)
    assert unsw_ilk.sha256 == hashlib.sha256(unsw_satir(1).encode("utf-8")).hexdigest()


def test_cp1252_satir_utf8e_cevrilip_ozetlenir(veri):
    cfg, kok = veri
    ham = (cic_satir(1, 6, etiket="Web Attack \x96 Brute Force")).encode("latin-1")  # 0x96 = cp1252 uzun tire
    yol = kok / "cic" / "thursday.csv"
    yol.write_bytes(CIC_BASLIK.encode() + b"\r\n" + ham + b"\r\n")
    satir = next(s for s in Importer(cfg).iter_dataset(CIC) if s.source_file == "thursday.csv")
    assert "Web Attack – Brute Force" in satir.raw_line
    assert satir.sha256 == hashlib.sha256(satir.raw_line.encode("utf-8")).hexdigest()


def test_alan_sayisi_yanlis_satir(veri):
    cfg, kok = veri
    (kok / "cic" / "monday.csv").write_text(CIC_BASLIK + "\n1,2,3\n", encoding="utf-8")
    satir = next(Importer(cfg).iter_dataset(CIC))
    assert satir.mapped.problems == [ALAN_SAYISI]
    assert satir.record_id == "L0000001"  # hatalı satır da numara alır (FR-02)


def test_eksik_gun_dosyasi(veri):
    cfg, kok = veri
    (kok / "cic" / "friday.csv").unlink()
    with pytest.raises(DataImportError):
        list(Importer(cfg).iter_dataset(CIC))


def test_eksik_unsw_dosyasi(veri):
    cfg, kok = veri
    (kok / "unsw" / "UNSW-NB15_3.csv").unlink()
    with pytest.raises(DataImportError):
        list(Importer(cfg).iter_dataset(UNSW))


def test_cic_eksik_sutun_turkce_ileti(veri):
    cfg, kok = veri
    baslik = CIC_BASLIK.replace("Src IP,", "")  # gerekli bir sütun eksik
    (kok / "cic" / "monday.csv").write_text(baslik + "\n" + cic_satir(1, 3) + "\n", encoding="utf-8")
    with pytest.raises(DataImportError, match=r"monday\.csv içinde gerekli sütunlar yok: Src IP"):
        list(Importer(cfg).iter_dataset(CIC))


def test_unsw_eksik_sutun_turkce_ileti(veri):
    cfg, kok = veri
    adlar = [a for a in UNSW_ADLAR if a != "attack_cat"]
    ozellik = "No.,Name,Type ,Description\n" + "\n".join(
        f"{i},{ad},x,d" for i, ad in enumerate(adlar, start=1))
    (kok / "unsw" / "NUSW-NB15_features.csv").write_text(ozellik, encoding="utf-8")
    with pytest.raises(DataImportError, match="gerekli sütunlar yok: attack_cat"):
        list(Importer(cfg).iter_dataset(UNSW))
