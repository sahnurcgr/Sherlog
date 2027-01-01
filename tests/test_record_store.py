import hashlib
import json
import os
import sqlite3
import stat
from datetime import datetime, timezone

import pytest

from sherlog.core.record_store import (
    SCHEMA_VERSION,
    RecordRef,
    RecordStore,
    RecordStoreError,
    create_records_db,
)


def gecerli_satir(**degisen):
    satir = {
        "record_id": "L0000001",
        "dataset": "CIC-IDS2017",
        "source_file": "monday.csv",
        "row_no": 1,
        "raw_line": "ham satir",
        "sha256": hashlib.sha256(b"ham satir").hexdigest(),
        "row_status": "gecerli",
        "status_reason": None,
        "timestamp": "2017-07-03T12:00:01.000001+00:00",
        "src_ip": "192.168.10.1",
        "dst_ip": "8.8.8.8",
        "src_port": 50001,
        "dst_port": 53,
        "protocol": "udp",
        "duration": 0.001,
        "src_pkts": 1.0,
        "dst_pkts": 1.0,
        "src_bytes": 10.0,
        "dst_bytes": 10.0,
        "label": 0,
        "attack_type": "Normal",
    }
    satir.update(degisen)
    return satir


@pytest.fixture
def db(tmp_path):
    yol = create_records_db(tmp_path / "records.db")
    baglanti = sqlite3.connect(yol)
    yield baglanti
    baglanti.close()


def ekle(db, satir):
    alanlar = ", ".join(satir)
    yerler = ", ".join("?" for _ in satir)
    db.execute(f"INSERT INTO records ({alanlar}) VALUES ({yerler})", list(satir.values()))


def test_sema_ve_surum(db):
    assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    sutunlar = [r[1] for r in db.execute("PRAGMA table_info(records)")]
    assert "status_reason" in sutunlar and len(sutunlar) == 21
    indeksler = [r[1] for r in db.execute("PRAGMA index_list(records)")]
    assert "idx_records_context" in indeksler


def test_var_olan_dosya_ezilmez(tmp_path):
    yol = create_records_db(tmp_path / "records.db")
    with pytest.raises(FileExistsError):
        create_records_db(yol)


def test_gecerli_satir_eklenir(db):
    ekle(db, gecerli_satir())
    assert db.execute("SELECT count(*) FROM records").fetchone()[0] == 1


def test_hatali_satir_neden_ile_eklenir(db):
    ekle(db, {
        "record_id": "L5000001", "dataset": "UNSW-NB15", "source_file": "UNSW-NB15_1.csv",
        "row_no": 1, "raw_line": "1,2,3", "sha256": "a" * 64, "row_status": "hatali",
        "status_reason": json.dumps(["alan_sayisi"]),
    })
    neden = db.execute("SELECT status_reason FROM records").fetchone()[0]
    assert json.loads(neden) == ["alan_sayisi"]


@pytest.mark.parametrize("degisen", [
    {"row_status": "geçerli"},                         # bilinmeyen durum kodu
    {"status_reason": json.dumps(["eksik_alan"])},     # geçerli satırda neden olmaz
    {"row_status": "hatali"},                          # hatalı satırda neden zorunlu
    {"row_status": "hatali", "status_reason": "eksik_alan"},  # JSON listesi değil
    {"src_ip": None},                                  # geçerli satırda ortak alan boş olamaz
    {"duration": -1.0},                                # negatif süre geçerli olamaz
    {"dst_port": 70000},
    {"record_id": "L42"},
    {"sha256": "xyz"},
    {"label": 2},
])
def test_kurala_uymayan_satir_reddedilir(db, degisen):
    with pytest.raises(sqlite3.IntegrityError):
        ekle(db, gecerli_satir(**degisen))


def test_ayni_numara_ve_ayni_dosya_satiri_reddedilir(db):
    ekle(db, gecerli_satir())
    with pytest.raises(sqlite3.IntegrityError):
        ekle(db, gecerli_satir(row_no=2))  # aynı record_id
    with pytest.raises(sqlite3.IntegrityError):
        ekle(db, gecerli_satir(record_id="L0000002"))  # aynı dosya + satır no


# --------------------------------------------------------------------------- RecordStore


def satirlar():
    """İki IP, farklı zamanlar; bir hatalı ve bir boş satır."""
    yield gecerli_satir(record_id="L0000001", row_no=1, src_ip="10.0.0.1",
                        timestamp="2017-07-03T12:00:00.000000+00:00")
    yield gecerli_satir(record_id="L0000002", row_no=2, src_ip="10.0.0.1",
                        timestamp="2017-07-03T12:03:00.000000+00:00", label=1, attack_type="DDoS")
    yield gecerli_satir(record_id="L0000003", row_no=3, src_ip="10.0.0.1",
                        timestamp="2017-07-03T12:20:00.000000+00:00")
    yield gecerli_satir(record_id="L0000004", row_no=4, src_ip="10.0.0.2",
                        timestamp="2017-07-03T12:01:00.000000+00:00")
    yield {"record_id": "L0000005", "dataset": "CIC-IDS2017", "source_file": "monday.csv",
           "row_no": 5, "raw_line": "1,2", "sha256": "b" * 64, "row_status": "hatali",
           "status_reason": ["alan_sayisi"]}
    yield {"record_id": "L0000006", "dataset": "CIC-IDS2017", "source_file": "monday.csv",
           "row_no": 6, "raw_line": ",,,", "sha256": "c" * 64, "row_status": "bos",
           "status_reason": ["bos"]}


@pytest.fixture
def depo(tmp_path):
    yol = tmp_path / "records.db"
    RecordStore.build(yol, satirlar())
    store = RecordStore(yol)
    yield store
    store.close()
    os.chmod(yol, stat.S_IREAD | stat.S_IWRITE)  # geçici klasör silinebilsin


def test_build_yazar_ve_dosyayi_salt_okunur_yapar(tmp_path):
    yol = tmp_path / "records.db"
    assert RecordStore.build(yol, satirlar(), batch_size=4) == 6
    assert not os.access(yol, os.W_OK)
    os.chmod(yol, stat.S_IREAD | stat.S_IWRITE)


def test_ikinci_build_reddedilir(depo):
    with pytest.raises(RecordStoreError):
        RecordStore.build(depo.path, satirlar())


def test_build_hatasinda_yarim_dosya_kalmaz(tmp_path):
    yol = tmp_path / "records.db"
    bozuk = list(satirlar()) + [gecerli_satir(record_id="L0000001")]  # aynı numara
    with pytest.raises(sqlite3.IntegrityError):
        RecordStore.build(yol, bozuk)
    assert not yol.exists()


def test_recordstore_yazamaz(depo):
    """H01-06 bitti ölçütü: RecordStore'a yazma denemesi hata verir."""
    assert not any(ad.startswith(("insert", "save", "update", "delete", "add"))
                   for ad in dir(depo))
    with pytest.raises(sqlite3.OperationalError):
        depo._db.execute("DELETE FROM records")
    with pytest.raises(sqlite3.OperationalError):
        depo._db.execute("UPDATE records SET label = 0")


def test_olmayan_depo(tmp_path):
    with pytest.raises(RecordStoreError):
        RecordStore(tmp_path / "yok.db")


def test_records_for_context(depo):
    kayitlar = depo.records_for_context(
        "10.0.0.1", "2017-07-03T11:55:00+00:00", "2017-07-03T12:05:00+00:00")
    assert [k.record_id for k in kayitlar] == ["L0000001", "L0000002"]  # zaman sırasıyla
    assert all(isinstance(k, RecordRef) for k in kayitlar)
    # etiket, saldırı türü ve ham satır dil modeline gitmez
    for alan in ("label", "attack_type", "raw_line", "sha256"):
        assert not hasattr(kayitlar[0], alan)


def test_records_for_context_datetime_ve_ucler(depo):
    bas = datetime(2017, 7, 3, 12, 0, tzinfo=timezone.utc)
    son = datetime(2017, 7, 3, 12, 20, tzinfo=timezone.utc)
    assert [k.record_id for k in depo.records_for_context("10.0.0.1", bas, son)] == [
        "L0000001", "L0000002", "L0000003"]  # sınırlar dahil
    assert depo.records_for_context("10.9.9.9", bas, son) == []


def test_get_records_verilen_sirayla(depo):
    kayitlar = depo.get_records(["L0000004", "L0009999", "L0000001", "L0000005"])
    assert [k.record_id for k in kayitlar] == ["L0000004", "L0000001", "L0000005"]
    assert kayitlar[2].row_status == "hatali"
    assert not hasattr(kayitlar[0], "label")


def test_missing_ids(depo):
    assert depo.missing_ids(["L0000001", "L0009999", "L0000006", "L0009998", "L0009999"]) == [
        "L0009999", "L0009998"]
    assert depo.missing_ids([]) == []


def test_missing_ids_cok_sayida_numara(depo):
    numaralar = [f"L{i:07d}" for i in range(1, 2001)]  # 900'lük parçalara bölünür
    assert depo.missing_ids(numaralar) == numaralar[6:]


def test_get_source_record(depo):
    kayit = depo.get_source_record("L0000002")
    assert kayit.raw_line == "ham satir" and len(kayit.sha256) == 64
    assert kayit.label == 1 and kayit.attack_type == "DDoS"
    assert kayit.status_reason == []
    assert depo.get_source_record("L0000005").status_reason == ["alan_sayisi"]
    assert depo.get_source_record("L0009999") is None
