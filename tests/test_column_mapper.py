import math

import pytest

from sherlog.data.column_mapper import (
    ALAN_SAYISI,
    BOS,
    CIC,
    EKSIK_ALAN,
    ETIKET_CELISKI,
    PORT_OKUNAMIYOR,
    UNSW,
    ColumnMapper,
    parse_port,
)


def cic_satiri(**degisen):
    alanlar = {
        "Timestamp": "2017-07-07 11:59:50.315195",
        "Src IP": "192.168.10.5",
        "Dst IP": "8.8.8.8",
        "Src Port": "51000",
        "Dst Port": "53",
        "Protocol": "17",
        "Flow Duration": "2500000",
        "Total Fwd Packet": "2",
        "Total Bwd packets": "1",
        "Total Length of Fwd Packet": "120",
        "Total Length of Bwd Packet": "60",
        "Label": "BENIGN",
    }
    alanlar.update(degisen)
    return alanlar


def unsw_satiri(**degisen):
    alanlar = {
        "srcip": "175.45.176.1",
        "sport": "0x000b",
        "dstip": "149.171.126.6",
        "dsport": "80",
        "proto": "TCP",
        "dur": "0.5",
        "stime": "1421927414",
        "spkts": "10",
        "dpkts": "8",
        "sbytes": "1000",
        "dbytes": "800",
        "attack_cat": " Fuzzers ",
        "label": "1",
    }
    alanlar.update(degisen)
    return alanlar


m = ColumnMapper()


def test_cic_ortak_alanlar():
    r = m.map(CIC, cic_satiri())
    assert r.problems == []
    assert r.timestamp == "2017-07-07T11:59:50.315195+00:00"
    assert (r.src_ip, r.dst_ip, r.src_port, r.dst_port) == ("192.168.10.5", "8.8.8.8", 51000, 53)
    assert r.protocol == "udp"
    assert r.duration == pytest.approx(2.5)  # mikrosaniye -> saniye
    assert (r.src_pkts, r.dst_pkts, r.src_bytes, r.dst_bytes) == (2, 1, 120, 60)
    assert (r.label, r.attack_type) == (0, "Normal")


def test_cic_saldiri_ve_attempted_etiketi():
    r = m.map(CIC, cic_satiri(Label="DoS Hulk - Attempted"))
    # Attempted kararını LabelCorrector verir; ColumnMapper etiketi olduğu gibi bırakır
    assert (r.label, r.attack_type) == (1, "DoS Hulk - Attempted")


def test_cic_bilinmeyen_protokol_numarasi_metin_kalir():
    assert m.map(CIC, cic_satiri(Protocol="50")).protocol == "50"


def test_cic_infinity_degeri_korunur():
    r = m.map(CIC, cic_satiri(**{"Total Length of Fwd Packet": "Infinity"}))
    assert math.isinf(r.src_bytes)
    assert r.problems == []  # inf/NaN kararını RowValidator verir


def test_unsw_ortak_alanlar():
    r = m.map(UNSW, unsw_satiri())
    assert r.problems == []
    assert r.timestamp == "2015-01-22T11:50:14.000000+00:00"
    assert r.src_port == 11  # 0x000b
    assert r.protocol == "tcp"
    assert r.duration == pytest.approx(0.5)
    assert (r.label, r.attack_type) == (1, "Fuzzers")


def test_unsw_bos_kategori_normal_ve_backdoors():
    assert m.map(UNSW, unsw_satiri(attack_cat="", label="0")).attack_type == "Normal"
    assert m.map(UNSW, unsw_satiri(attack_cat="Backdoors")).attack_type == "Backdoor"


def test_unsw_etiket_celiskisi():
    assert ETIKET_CELISKI in m.map(UNSW, unsw_satiri(attack_cat="", label="1")).problems
    assert ETIKET_CELISKI in m.map(UNSW, unsw_satiri(attack_cat="DoS", label="0")).problems


@pytest.mark.parametrize(
    "deger, beklenen",
    [("80", 80), ("0x000b", 11), ("0xcc09", 52233), (" 443 ", 443), ("-", None), ("", None),
     ("0x20205321", None), ("70000", None), ("abc", None)],
)
def test_port_cozumleme(deger, beklenen):
    assert parse_port(deger) == beklenen


def test_okunamayan_port_isaretlenir():
    r = m.map(UNSW, unsw_satiri(dsport="-", proto="icmp"))
    assert PORT_OKUNAMIYOR in r.problems
    assert r.dst_port is None


def test_gecersiz_ip_ve_zaman_eksik_alan():
    assert EKSIK_ALAN in m.map(CIC, cic_satiri(**{"Src IP": "999.1.1.1"})).problems
    assert EKSIK_ALAN in m.map(CIC, cic_satiri(Timestamp="7/7/2017 3:30")).problems


def test_tum_alanlari_bos_satir():
    r = m.map(CIC, {k: "" for k in cic_satiri()})
    assert r.problems == [BOS]


def test_bilinmeyen_veri_seti():
    with pytest.raises(ValueError):
        m.map("KDD", {"a": "1"})


def test_alan_sayisi_kodu_tanimli():
    assert ALAN_SAYISI == "alan_sayisi"
