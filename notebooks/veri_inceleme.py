"""SherLog - veri inceleme betiği.

ColumnMapper ve RowValidator yazılmadan önce iki veri setinin
gerçekte neye benzediğini çıkarır. Hiçbir dosyayı değiştirmez.

Kullanım:
    python veri_inceleme.py --cic <CIC CSV klasörü> --unsw <UNSW klasörü> --cikti veri_notlari.txt

--cic : CIC-IDS2017 GeneratedLabelledFlows / TrafficLabelling CSV'lerinin klasörü
--unsw: UNSW-NB15_1.csv ... _4.csv ve NUSW-NB15_features.csv dosyalarının klasörü
"""
import argparse
import collections
import csv
import io
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

ORNEK = 5

# NUSW-NB15_features.csv yoksa kullanılacak 49 sütun adı (UNSW-NB15_1..4.csv sırası)
UNSW_SUTUNLAR = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes",
    "sttl", "dttl", "sloss", "dloss", "service", "sload", "dload", "spkts", "dpkts",
    "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
    "sjit", "djit", "stime", "ltime", "sintpkt", "dintpkt", "tcprtt", "synack", "ackdat",
    "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd",
    "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "label",
]  # her sorun türü için gösterilecek örnek satır sayısı


def baslik(metin):
    print("\n" + "=" * 80 + f"\n{metin}\n" + "=" * 80)


def satir_tara(yol):
    """Dosyayı bayt düzeyinde tarar: UTF-8 olmayan ve tamamen boş satırlar."""
    utf8_degil, bos, toplam = [], 0, 0
    with open(yol, "rb") as f:
        for no, ham in enumerate(f, start=1):
            toplam += 1
            try:
                metin = ham.decode("utf-8")
            except UnicodeDecodeError:
                metin = ham.decode("cp1252", errors="replace")
                if len(utf8_degil) < ORNEK:
                    utf8_degil.append((no, metin.strip()[:120]))
                else:
                    utf8_degil.append((no, None))
            if no > 1 and metin.strip().strip(",") == "":
                bos += 1
    return toplam, bos, utf8_degil


# --------------------------------------------------------------------------- CIC
def cic_incele(klasor):
    dosyalar = sorted(Path(klasor).glob("*.csv"))
    baslik(f"CIC-IDS2017: {len(dosyalar)} dosya")
    if not dosyalar:
        print("CSV bulunamadı.")
        return
    ilk_baslik = None
    for yol in dosyalar:
        print(f"\n--- {yol.name}")
        toplam, bos, utf8 = satir_tara(yol)
        print(f"Satır (başlık dahil): {toplam:,} | tamamen boş satır: {bos:,} | UTF-8 olmayan satır: {len(utf8):,}")
        for no, ornek in utf8[:ORNEK]:
            print(f"   UTF-8 değil, satır {no}: {ornek}")

        with open(yol, "rb") as f:
            ham_baslik = f.readline().decode("utf-8", errors="replace").rstrip("\r\n")
        sutunlar = next(csv.reader([ham_baslik]))
        bosluklu = [s for s in sutunlar if s != s.strip()]
        tekrar = [s for s, n in collections.Counter(c.strip() for c in sutunlar).items() if n > 1]
        print(f"Sütun sayısı: {len(sutunlar)} | başında/sonunda boşluk olan: {len(bosluklu)} | tekrar eden ad: {tekrar or 'yok'}")
        if ilk_baslik is None:
            ilk_baslik = [s.strip() for s in sutunlar]
            print("Sütunlar:", ilk_baslik)
        elif [s.strip() for s in sutunlar] != ilk_baslik:
            print("!! Sütunlar ilk dosyadan farklı.")

        df = pd.read_csv(yol, encoding="cp1252", skipinitialspace=True, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        df = df.dropna(how="all")
        # Engelen vd. (WTMC 2021) sürümü farklı adlar kullanıyor
        df = df.rename(columns={"Src IP": "Source IP", "Src Port": "Source Port",
                                "Dst IP": "Destination IP", "Dst Port": "Destination Port"})
        gerekli = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp", "Label"]
        eksik = [c for c in gerekli if c not in df.columns]
        if eksik:
            print(f"!! Eksik sütun: {eksik}  -> MachineLearningCVE sürümü indirilmiş olabilir.")
            continue

        ts = df["Timestamp"].astype(str)
        print("Timestamp örnekleri:", ts.head(3).tolist(), "...", ts.tail(3).tolist())
        saniyeli = ts.str.count(":").eq(2).mean()
        print(f"Saniye içeren zaman oranı: %{saniyeli*100:.1f}")
        saat = pd.to_numeric(ts.str.extract(r"\s(\d{1,2}):")[0], errors="coerce")
        print("Saat dağılımı (12 saatlik sorunu için; 13+ hiç yoksa öğleden sonra 1-5 olarak yazılmış):")
        print("   ", dict(sorted(collections.Counter(saat.dropna().astype(int)).items())))

        sayisal = df.select_dtypes("number")
        inf = int(sayisal.isin([math.inf, -math.inf]).sum().sum())
        nan = int(sayisal.isna().sum().sum())
        print(f"Sayısal sütunlarda Infinity: {inf:,} | NaN: {nan:,}")
        for s in sayisal.columns:
            n_inf = int(sayisal[s].isin([math.inf, -math.inf]).sum())
            n_nan = int(sayisal[s].isna().sum())
            if n_inf or n_nan:
                print(f"   {s}: inf={n_inf:,} nan={n_nan:,}")
        if "Flow Duration" in df:
            print(f"Negatif Flow Duration: {int((df['Flow Duration'] < 0).sum()):,}")
        for p in ["Source Port", "Destination Port"]:
            sayi = pd.to_numeric(df[p], errors="coerce")
            print(f"{p}: sayıya çevrilemeyen {int(sayi.isna().sum()):,} | 0-65535 dışı {int(((sayi < 0) | (sayi > 65535)).sum()):,}")
        print("Etiketler:")
        for etiket, n in df["Label"].astype(str).value_counts().items():
            print(f"   {etiket!r}: {n:,}")
        if "Attempted Category" in df.columns:
            print("Attempted Category:", df["Attempted Category"].value_counts().to_dict())
        ts_sirali = pd.to_datetime(ts, errors="coerce", dayfirst=False)
        if ts_sirali.notna().any():
            print(f"Zaman sırası: dosya zamana göre sıralı mı? {ts_sirali.is_monotonic_increasing} | "
                  f"aynı zamanı paylaşan akış oranı: %{ts.duplicated().mean()*100:.1f}")


# --------------------------------------------------------------------------- UNSW
def unsw_incele(klasor):
    klasor = Path(klasor)
    baslik("UNSW-NB15")
    adaylar = [f for f in klasor.rglob("*.csv") if "feature" in f.name.lower()]
    ozellik = adaylar[0] if adaylar else None
    if ozellik is None:
        adlar = UNSW_SUTUNLAR
        print("Özellik dosyası (NUSW-NB15_features.csv) yok; betikteki 49 sütun adı kullanılıyor.")
    else:
        oz = pd.read_csv(ozellik, encoding="cp1252")
        oz.columns = [c.strip() for c in oz.columns]
        ad_sutunu = next(c for c in oz.columns if c.lower() == "name")
        adlar = [str(a).strip().lower() for a in oz[ad_sutunu]]
        print(f"Özellik dosyası: {ozellik.name}, {len(adlar)} sütun")
    print("Sütunlar:", adlar)

    dosyalar = sorted(f for f in klasor.rglob("*.csv") if re.search(r"UNSW-NB15_\d\.csv$", f.name, re.I))
    if not dosyalar:
        print("!! UNSW-NB15_1.csv ... _4.csv bulunamadı. training-set/testing-set dosyalarında IP ve zaman yoktur.")
        return
    for yol in dosyalar:
        print(f"\n--- {yol.name}")
        toplam, bos, utf8 = satir_tara(yol)
        print(f"Satır: {toplam:,} (başlık yok) | tamamen boş: {bos:,} | UTF-8 olmayan: {len(utf8):,}")
        with open(yol, "rb") as f:
            ilk = f.readline().decode("utf-8", errors="replace")
        print("İlk satır:", ilk.strip()[:160])
        if "srcip" in ilk.lower():
            print("!! Dosyada başlık satırı var gibi görünüyor.")

        df = pd.read_csv(yol, header=None, encoding="cp1252", low_memory=False, dtype=str)
        if df.shape[1] != len(adlar):
            print(f"!! Dosyada {df.shape[1]} sütun var, ad listesinde {len(adlar)}. Sütun adları eşleşmiyor.")
            continue
        df.columns = adlar
        for p in ["sport", "dsport"]:
            deger = df[p].astype(str).str.strip()
            onaltilik = deger.str.lower().str.startswith("0x")
            tire = deger.eq("-")
            sayi = pd.to_numeric(deger.where(~onaltilik & ~tire), errors="coerce")
            diger = sayi.isna() & ~onaltilik & ~tire
            print(f"{p}: onaltılık {int(onaltilik.sum()):,} | '-' {int(tire.sum()):,} | çevrilemeyen başka değer {int(diger.sum()):,}")
            if onaltilik.any():
                print("   onaltılık örnekler:", deger[onaltilik].unique()[:ORNEK].tolist())
            if tire.any():
                print("   '-' olan satırların protokolleri:", df.loc[tire, "proto"].value_counts().head(8).to_dict())
            if diger.any():
                print("   diğer örnekler:", deger[diger].unique()[:ORNEK].tolist())

        for z in ["stime", "ltime"]:
            v = pd.to_numeric(df[z], errors="coerce")
            if v.notna().any():
                bas = datetime.fromtimestamp(v.min(), tz=timezone.utc)
                son = datetime.fromtimestamp(v.max(), tz=timezone.utc)
                print(f"{z}: {bas:%Y-%m-%d %H:%M:%S} – {son:%Y-%m-%d %H:%M:%S} UTC | sayı olmayan: {int(v.isna().sum()):,}")
        dur = pd.to_numeric(df["dur"], errors="coerce")
        print(f"Negatif dur: {int((dur < 0).sum()):,} | sayı olmayan dur: {int(dur.isna().sum()):,}")
        kat = df["attack_cat"].fillna("<boş>")
        print("attack_cat (ham, boşluklar görünsün diye repr):")
        for k, n in kat.value_counts().items():
            print(f"   {k!r}: {n:,}")
        print("label:", df["label"].value_counts().to_dict())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic")
    ap.add_argument("--unsw")
    ap.add_argument("--cikti", help="sonucun yazılacağı dosya (UTF-8)")
    a = ap.parse_args()
    if a.cikti:
        sys.stdout = open(a.cikti, "w", encoding="utf-8")
    elif sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
    if a.cic:
        cic_incele(a.cic)
    if a.unsw:
        unsw_incele(a.unsw)
    if not (a.cic or a.unsw):
        ap.print_help()


if __name__ == "__main__":
    main()
