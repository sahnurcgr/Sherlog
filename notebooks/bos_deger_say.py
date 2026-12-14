"""SherLog - sütun başına boş değer sayımı.

Her sütunda boş ya da yalnızca boşluktan oluşan hücre sayısını ve
en az bir boş hücre içeren satır sayısını verir. Dosyaları değiştirmez.

Kullanım:
    python bos_deger_say.py --unsw data\\raw\\unsw --cikti bos_degerler.txt
    python bos_deger_say.py --cic data\\raw\\cic_engelen --cikti bos_degerler_cic.txt
"""
import argparse
import re
import sys
from pathlib import Path

import pandas as pd

# veri_kurallari.md bölüm 3: ortak alanlara karşılık gelen sütunlar (zorunlu)
ZORUNLU_UNSW = {"srcip", "sport", "dstip", "dsport", "proto", "dur", "stime",
                "spkts", "dpkts", "sbytes", "dbytes", "label"}
ZORUNLU_CIC = {"Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
               "Flow Duration", "Total Fwd Packet", "Total Bwd packets",
               "Total Length of Fwd Packet", "Total Length of Bwd Packet", "Label"}


def unsw_adlari(klasor):
    oz = next((f for f in klasor.rglob("*.csv") if "feature" in f.name.lower()), None)
    if oz is None:
        sys.exit("NUSW-NB15_features.csv bulunamadı.")
    df = pd.read_csv(oz, encoding="cp1252")
    df.columns = [c.strip() for c in df.columns]
    ad = next(c for c in df.columns if c.lower() == "name")
    return [re.sub(r"\s+", "", str(a)).lower() for a in df[ad]]


# Normal trafikte boş olması beklenen sütunlar (etiket bilgisi); sayıma katılmaz
BEKLENEN_BOS = {"attack_cat"}


def say(df, zorunlu, ad):
    bos = df.drop(columns=[c for c in BEKLENEN_BOS if c in df.columns]).apply(lambda s: s.str.strip().eq(""))
    sutun = bos.sum()
    sutun = sutun[sutun > 0].sort_values(ascending=False)
    print(f"\n--- {ad}: {len(df):,} satır")
    if sutun.empty:
        print("Boş hücre yok.")
        return
    print(f"{'sütun':<28}{'boş hücre':>12}  tür")
    for s, n in sutun.items():
        tur = "ZORUNLU" if s in zorunlu else "isteğe bağlı"
        ornek = df.loc[bos[s], s].iloc[0]
        print(f"{s:<28}{n:>12,}  {tur:<13} örnek: {ornek!r}")
    istege = [c for c in sutun.index if c not in zorunlu]
    zor = [c for c in sutun.index if c in zorunlu]
    if istege:
        sadece = bos[istege].any(axis=1)
        if zor:
            sadece &= ~bos[zor].any(axis=1)
        print(f"Yalnızca isteğe bağlı sütunu boş olan satır: {int(sadece.sum()):,}")
    if zor:
        print(f"Zorunlu sütunu boş olan satır: {int(bos[zor].any(axis=1).sum()):,}")
    if "label" in df.columns and istege:
        sat = bos[istege].any(axis=1)
        print("Bu satırların etiket dağılımı (label):", df.loc[sat, "label"].str.strip().value_counts().to_dict())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--unsw")
    ap.add_argument("--cic")
    ap.add_argument("--cikti")
    a = ap.parse_args()
    if a.cikti:
        sys.stdout = open(a.cikti, "w", encoding="utf-8")
    if a.unsw:
        k = Path(a.unsw)
        adlar = unsw_adlari(k)
        for yol in sorted(f for f in k.rglob("*.csv") if re.search(r"UNSW-NB15_\d\.csv$", f.name, re.I)):
            df = pd.read_csv(yol, header=None, names=adlar, dtype=str, keep_default_na=False,
                             encoding="utf-8-sig", low_memory=False)
            say(df, ZORUNLU_UNSW, yol.name)
    if a.cic:
        for yol in sorted(Path(a.cic).glob("*.csv")):
            df = pd.read_csv(yol, dtype=str, keep_default_na=False, low_memory=False)
            say(df, ZORUNLU_CIC, yol.name)
    if not (a.unsw or a.cic):
        ap.print_help()


if __name__ == "__main__":
    main()
