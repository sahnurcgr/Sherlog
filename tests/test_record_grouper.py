"""RecordGrouper testleri: aynı bağlantıya ait kayıtların gruplanması ve atıfların açılması."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sherlog.context.record_grouper import RecordGrouper
from sherlog.core.config import Config
from sherlog.core.record_store import RecordRef

grouper = RecordGrouper(Config.load(Path(__file__).parents[1] / "config.yaml"))


def _kayit(no, hedef="10.0.0.9", port=22, sn=0):
    an = datetime(2017, 7, 4, 17, 34, tzinfo=timezone.utc) + timedelta(seconds=sn)
    return RecordRef(f"L{no:07d}", "CIC-IDS2017", "gecerli", an.isoformat(timespec="microseconds"),
                     "10.0.0.5", hedef, 40000 + no, port, "tcp", 0.1, 1.0, 1.0, 10.0, 10.0)


def test_ayni_baglanti_tek_grup():
    gruplar = grouper.group([_kayit(i) for i in range(1, 60)] + [_kayit(60, port=80, sn=5)])
    assert [(g.code, len(g.records)) for g in gruplar] == [("B1", 59), ("B2", 1)]


def test_farkli_hedef_ayri_grup():
    assert len(grouper.group([_kayit(1), _kayit(2, hedef="10.0.0.8")])) == 2


def test_port_taramasi_tek_grup():
    gruplar = grouper.group([_kayit(i, port=i) for i in range(1, 1001)])
    assert len(gruplar) == 1
    assert "1000 farklı hedef port" in gruplar[0].line()


def test_satir_bicimi():
    satir = grouper.group([_kayit(1), _kayit(2, sn=60)])[0].line()
    assert satir == ("B1 | 10.0.0.5 → 10.0.0.9 | port 22 | tcp | 2 kayıt | "
                     "2017-07-04 17:34:00 – 2017-07-04 17:35:00")


def test_atif_acma():
    gruplar = grouper.group([_kayit(1), _kayit(2), _kayit(3, port=80, sn=1)])
    assert grouper.expand("Bağlandı [B1].", gruplar) == "Bağlandı [L0000001][L0000002]."
    assert grouper.expand("Bağlandı [B1, B2].", gruplar) == "Bağlandı [L0000001][L0000002][L0000003]."


def test_bilinmeyen_grup_acilmaz():
    assert grouper.expand("Bağlandı [B9].", grouper.group([_kayit(1)])) == "Bağlandı [B9]."
