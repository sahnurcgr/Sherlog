"""Importer'ı gerçek veride dener: satır sayıları, sorun kodları ve süre.

Kullanım (proje klasöründe, ortam etkinken):
    python notebooks\\importer_dene.py
    python notebooks\\importer_dene.py --ilk 50000      # hızlı deneme için her veri setinden ilk N satır
"""
import argparse
import collections
import itertools
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # proje kökü

from sherlog.core import Config, RunLogger
from sherlog.data import CIC, UNSW, Importer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--ilk", type=int, default=None, help="her veri setinden en fazla bu kadar satır")
    a = ap.parse_args()

    cfg = Config.load(a.config)
    rl = RunLogger(cfg, ad="importer_dene")
    rl.start()
    log = rl.logger
    imp = Importer(cfg)

    for ds in (CIC, UNSW):
        bas = time.perf_counter()
        satirlar = imp.iter_dataset(ds)
        if a.ilk:
            satirlar = itertools.islice(satirlar, a.ilk)
        sayac = collections.Counter()
        ornek = {}
        ilk = son = None
        n = 0
        for s in satirlar:
            n += 1
            ilk = ilk or s.record_id
            son = s.record_id
            for kod in s.mapped.problems or ["sorun_yok"]:
                sayac[kod] += 1
                if kod != "sorun_yok" and kod not in ornek:
                    ornek[kod] = (s.record_id, s.source_file, s.row_no, s.raw_line[:150])
        sure = time.perf_counter() - bas
        log.info("%s: %s satır, %s – %s, %.0f sn", ds, f"{n:,}", ilk, son, sure)
        for kod, adet in sayac.most_common():
            log.info("   %-16s %s", kod, f"{adet:,}")
        for kod, (rid, dosya, no, metin) in ornek.items():
            log.info("   örnek %s: %s %s satır %s | %s", kod, rid, dosya, no, metin)
    log.info("Günlük dosyası: %s", rl.dosya)


if __name__ == "__main__":
    main()
