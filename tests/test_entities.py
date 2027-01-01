"""EntityExtractor testleri (FR-36).

Her test bir özet cümlesi verir ve cümleden çıkması gereken değerleri yazar.
Beklenen değerler sözlükte verilmeyen türler için boş liste kabul edilir.
"""
import random
from datetime import date, time
from pathlib import Path

import pytest

from sherlog.core.config import Config
from sherlog.verify.entities import (
    Candidate,
    EntityExtractor,
    TimeValue,
    _sayi_adlari,
    _sayi_kelimeleri,
    _yazidan_sayi,
)

ex = EntityExtractor()
sozluklu = EntityExtractor(Config.load(Path(__file__).parents[1] / "config.yaml"))


def _kontrol(cumle, atif=(), ip=(), port=(), zaman=(), taninmayan=()):
    sonuc = ex.extract(cumle)
    assert sonuc.citations == list(atif)
    assert sonuc.ips == list(ip)
    assert sonuc.ports == list(port)
    assert [(z.date, z.time) for z in sonuc.times] == list(zaman)
    assert [(a.kind, a.text) for a in sonuc.unrecognized] == list(taninmayan)


# --- Atıflar ---------------------------------------------------------------

def test_tek_atif():
    _kontrol("Bağlantı reddedildi [L0000042].", atif=["L0000042"])


def test_iki_atif_ayri_parantez():
    _kontrol("İki akış görüldü [L0000042] [L0000043].", atif=["L0000042", "L0000043"])


def test_unsw_numarasi():
    _kontrol("UNSW kaydı [L5000001].", atif=["L5000001"])


def test_ayni_atif_iki_kez_bir_kez_sayilir():
    _kontrol("Aynı kayıt [L0000042] yine [L0000042].", atif=["L0000042"])


def test_alti_haneli_atif_yakalanmaz():
    _kontrol("Eksik hane [L000042].")


def test_sekiz_haneli_atif_yakalanmaz():
    _kontrol("Fazla hane [L00000420].")


def test_tek_parantezde_virgullu_atif_yakalanmaz():
    # İstem şablonu her atıfı ayrı parantezle ister; bu biçim desteklenmez.
    _kontrol("Birleşik atıf [L0000042, L0000043].")


def test_kucuk_harf_l_yakalanmaz():
    _kontrol("Küçük harf [l0000042].")


def test_atifsiz_cumle():
    _kontrol("Bu olayda dikkat çekici bir durum var.")


# --- IP adresleri ----------------------------------------------------------

def test_tek_ip():
    _kontrol("Kaynak 192.168.10.50 adresidir [L0000001].", atif=["L0000001"], ip=["192.168.10.50"])


def test_iki_ip_sirasi_korunur():
    _kontrol("172.16.0.1 adresi 192.168.10.50 adresine bağlandı.", ip=["172.16.0.1", "192.168.10.50"])


def test_turkce_ek_ip_disinda_kalir():
    _kontrol("192.168.10.50'nin portları tarandı.", ip=["192.168.10.50"])


def test_cumle_sonu_noktasi_ip_disinda_kalir():
    _kontrol("Hedef 10.0.0.5.", ip=["10.0.0.5"])


def test_gecersiz_ip_alinmaz():
    _kontrol("Adres 999.1.1.1 görüldü.", taninmayan=[("ip", "999.1.1.1")])


def test_bes_parcali_sayi_ip_sayilmaz():
    _kontrol("Sürüm 1.2.3.4.5 kullanıldı.")


def test_bastaki_sifirli_ip_alinmaz():
    _kontrol("Adres 010.0.0.1 görüldü.", taninmayan=[("ip", "010.0.0.1")])


def test_ayni_ip_bir_kez():
    _kontrol("10.0.0.5 ve yine 10.0.0.5.", ip=["10.0.0.5"])


# --- Portlar ---------------------------------------------------------------

def test_port_kelimesi():
    _kontrol("Hedef port 80 kullanıldı.", port=[80])


def test_port_turkce_ekli():
    _kontrol("Saldırgan port 22'ye yöneldi.", port=[22])


def test_port_buyuk_harf():
    _kontrol("Port 443 açıktı.", port=[443])


def test_ip_port_birlesik():
    _kontrol("Bağlantı 10.0.0.5:4405 adresine gitti.", ip=["10.0.0.5"], port=[4405])


def test_ip_port_saat_sanilmaz():
    _kontrol("10.0.0.15:44 hedefine paket gitti.", ip=["10.0.0.15"], port=[44])


def test_numarali_port():
    _kontrol("Saldırgan 80 numaralı porta istek gönderdi.", port=[80])


def test_port_protokol_yazimi():
    _kontrol("Hedef 53/udp ve 443/TCP portlarıydı.", port=[53, 443])


def test_port_yazimlari_birlikte_sirali():
    _kontrol("Önce 22/tcp, sonra port 80 denendi.", port=[22, 80])


def test_aralik_disi_port_alinmaz():
    _kontrol("Hedef port 70000 olarak görüldü.", taninmayan=[("port", "port 70000")])


def test_alti_haneli_port_alinmaz():
    # "port 123456" desene hiç uymaz (en fazla 5 hane); aday da sayılmaz.
    _kontrol("Hedef port 123456 olarak görüldü.")


def test_ayni_port_bir_kez():
    _kontrol("port 80 ve tekrar port 80.", port=[80])


def test_sayi_tek_basina_port_sayilmaz():
    _kontrol("120 bağlantı açıldı.")


# --- Zamanlar --------------------------------------------------------------

def test_tam_tarih_saat():
    _kontrol("Saldırı 2017-07-05 14:05:12 tarihinde başladı.",
             zaman=[(date(2017, 7, 5), time(14, 5, 12))])


def test_tam_tarih_saniyesiz():
    _kontrol("Saldırı 2017-07-05 14:05 tarihinde başladı.",
             zaman=[(date(2017, 7, 5), time(14, 5))])


def test_iso_t_ayraci():
    _kontrol("Zaman 2017-07-05T14:05:12 olarak kaydedildi.",
             zaman=[(date(2017, 7, 5), time(14, 5, 12))])


def test_saniye_kesiri_atilir():
    _kontrol("Zaman 2017-07-05 14:05:12.315195 idi.",
             zaman=[(date(2017, 7, 5), time(14, 5, 12))])


def test_iso_zaman_dilimi_eki():
    sonuc = ex.extract("Zaman 2017-07-07T11:59:50.315195+00:00 olarak kaydedildi.")
    assert [(z.date, z.time) for z in sonuc.times] == [(date(2017, 7, 7), time(11, 59, 50))]


def test_iso_z_eki():
    _kontrol("Zaman 2017-07-07T11:59:50Z idi.", zaman=[(date(2017, 7, 7), time(11, 59, 50))])


def test_unix_zamani_saat_sayilmaz():
    # UNSW stime ham hali; bağlamda ISO biçimine çevrilir, cümlede görülürse zaman sayılmaz.
    _kontrol("Kayıt 1421927414 anında başladı.")


def test_yalnizca_saat():
    _kontrol("İlk bağlantı 14:05'te kuruldu.", zaman=[(None, time(14, 5))])


def test_saat_saniyeli():
    _kontrol("Son bağlantı 14:05:59'da kesildi.", zaman=[(None, time(14, 5, 59))])


def test_tek_haneli_saat():
    _kontrol("Saat 9:30 civarında başladı.", zaman=[(None, time(9, 30))])


def test_gecersiz_saat_alinmaz():
    _kontrol("Saat 25:61 diye bir zaman yok.", taninmayan=[("zaman", "25:61")])


def test_tarih_icindeki_saat_iki_kez_sayilmaz():
    sonuc = ex.extract("Saldırı 2017-07-05 14:05:12 tarihinde başladı.")
    assert len(sonuc.times) == 1


def test_zaman_metni_saklanir():
    sonuc = ex.extract("İlk bağlantı 14:05'te kuruldu.")
    assert sonuc.times[0].text == "14:05"


# --- Birlikte ----------------------------------------------------------------

def test_tam_cumle():
    _kontrol(
        "172.16.0.1 adresi 14:05'ten itibaren 192.168.10.50'nin port 80'ine 120 bağlantı açtı "
        "[L0000042] [L0000043].",
        atif=["L0000042", "L0000043"],
        ip=["172.16.0.1", "192.168.10.50"],
        port=[80],
        zaman=[(None, time(14, 5))],
    )


def test_hepsi_bir_arada_tarihli():
    _kontrol(
        "2017-07-07 11:59:50 anında 10.0.0.5:443 hedefine SYN gönderildi [L0000100].",
        atif=["L0000100"],
        ip=["10.0.0.5"],
        port=[443],
        zaman=[(date(2017, 7, 7), time(11, 59, 50))],
    )


@pytest.mark.parametrize("cumle", ["", "   ", "Önerilen adımlar: kaynağı engelleyin."])
def test_bos_ya_da_degersiz_cumle(cumle):
    _kontrol(cumle)


def test_sonuc_tipi():
    z = ex.extract("14:05")
    assert isinstance(z.times[0], TimeValue)


# --- Tanınmayan adaylar ------------------------------------------------------

def test_sayim_olabilecek_port_yazimi_aday():
    _kontrol("10.0.0.5'in 111 porta isteği gitti.", ip=["10.0.0.5"], taninmayan=[("port", "111 porta")])
    _kontrol("10.0.0.5 10 portu taradı.", ip=["10.0.0.5"], taninmayan=[("port", "10 portu")])


# Qwen'in gerçek kayıtlardan yazdığı özetlerde en sık görülen yazımlar
@pytest.mark.parametrize("parca, port", [
    ("80 numaralı hedef portuna", [80]), ("55146 numaralı kaynak portu", [55146]),
    ("21 ve 59440 numaralı hedef portu", [21, 59440]), ("22 numaralı SSH portuna", [22]),
    ("80 nolu porta", [80]), ("80 no'lu porta", [80]),
    ("443 portu üzerinden", [443]), ("111 portuna", [111]), ("80 hedef portuna", [80]),
    ("80. porta", [80]), ("80.porta", [80]), ("25. port üzerinden", [25]),
    ("443, 80 ve 123 portlarına", [443, 80, 123]), ("55020 ve 55012 port numaralarına", [55020, 55012]),
    ("15133 numaralı kaynak portuyla 80 numaralı hedef portuna", [15133, 80]),
])
def test_serbest_port_yazimlari(parca, port):
    sonuc = ex.extract(f"10.0.0.5, {parca} bağlandı [L0000042].")
    assert sonuc.ports == port
    assert not sonuc.unrecognized and not sonuc.unexplained


def test_serbest_yazimda_aralik_disi_port_aday():
    _kontrol("70000 numaralı hedef portuna gitti.", taninmayan=[("port", "70000 numaralı hedef portuna")])


def test_madde_numarasi_port_sayilmaz():
    assert ex.extract("3. Port taramalarını inceleyin.").ports == []


def test_tane_sayimdir():
    sonuc = ex.extract("111 portuna yönelik 290 tane bağlantı yapıldı.")
    assert sonuc.ports == [111]
    assert [a.text for a in sonuc.counts] == ["290 tane bağlantı"]
    assert not sonuc.unrecognized and not sonuc.unexplained


def test_portu_sayi_yazimi_aday():
    _kontrol("Hedefin portu 443 idi.", taninmayan=[("port", "portu 443")])


def test_protokol_sayi_yazimi_aday():
    _kontrol("TCP 80 üzerinden bağlantı kuruldu.", taninmayan=[("port", "TCP 80")])


def test_noktali_saat_saat_kelimesiyle_aday():
    _kontrol("Saldırı saat 14.05 sularında başladı.", taninmayan=[("zaman", "saat 14.05")])


def test_noktali_saat_ekli_aday():
    _kontrol("Saldırı 14.05'te başladı.", taninmayan=[("zaman", "14.05")])


def test_gecersiz_tarih_aday():
    _kontrol("Kayıt 2017-13-45 10:00 tarihli.", taninmayan=[("zaman", "2017-13-45 10:00")])


def test_ip_port_aralik_disi_aday():
    # IP geçerli olduğu için alınır; yalnızca port aday olur.
    _kontrol("Hedef 10.0.0.5:70000 idi.", ip=["10.0.0.5"], taninmayan=[("port", "10.0.0.5:70000")])


def test_ondalik_sayi_aday_sayilmaz():
    _kontrol("Trafik %14.05 oranında arttı, 3.5 MB veri aktı.")


def test_port_listesi_devami_aday():
    _kontrol("port 80, 443 ve 8080 tarandı.", port=[80], taninmayan=[("port", ", 443 ve 8080")])


def test_port_ardindan_sayim_aday_sayilmaz():
    _kontrol("port 80 ve 120 bağlantı açıldı.", port=[80])


def test_port_numarasi_yazimi_aday():
    _kontrol("Port numarası 8080 idi.", taninmayan=[("port", "Port numarası 8080")])


def test_noktali_saat_araligi_aday():
    _kontrol("Saldırı 17.30-18.00 arasında sürdü.", taninmayan=[("zaman", "17.30-18.00")])


def test_ekli_surum_numarasi_aday_sayilmaz():
    _kontrol("v2.10'da hata vardı.")


def test_surum_numarasi_aday_sayilmaz():
    _kontrol("Sürüm 1.2.3.4.5 kullanıldı, oran 2.75 idi.")


def test_tanimli_bicimler_aday_uretmez():
    sonuc = ex.extract(
        "2017-07-07 11:59:50 anında 10.0.0.5:443 hedefine, port 80'e ve 22/tcp'ye "
        "14:05'te bağlanıldı [L0000100]."
    )
    assert sonuc.unrecognized == []


def test_aday_tipi():
    z = ex.extract("TCP 80 kullanıldı.")
    assert z.unrecognized == [Candidate("port", "TCP 80")]


# --- Zamanın doğru okunması --------------------------------------------------

@pytest.mark.parametrize("cumle, beklenen", [
    ("2017-07-05T14:05:12+03:00", (date(2017, 7, 5), time(11, 5, 12))),
    ("2017-07-05T01:00:00+03:00", (date(2017, 7, 4), time(22, 0))),  # gün geriye geçer
    ("2017-07-05T14:05:12-03:00", (date(2017, 7, 5), time(17, 5, 12))),
    ("2017-07-05 saat 14:05", (date(2017, 7, 5), time(14, 5))),
    ("2017-07-05, 14:05", (date(2017, 7, 5), time(14, 5))),
])
def test_zaman_utc_ve_ayrac(cumle, beklenen):
    _kontrol(cumle, zaman=[beklenen])


def test_tarihli_aralik_dilim_eki_sanilmaz():
    _kontrol("2017-07-05 14:05-14:10 arası", zaman=[(date(2017, 7, 5), time(14, 5)), (None, time(14, 10))])


@pytest.mark.parametrize("cumle", ["2:05 PM", "14:05+03:00", "2017-07-05 2:05 PM", "2017-07-05T14:05+99:00"])
def test_anlami_belirsiz_saat_okunmaz(cumle):
    _kontrol(cumle, taninmayan=[("zaman", cumle)])


# --- Açıklanmayan parçalar ---------------------------------------------------

def _uyari_var(cumle):
    sonuc = ex.extract(cumle)
    return bool(sonuc.unrecognized or sonuc.unexplained)


@pytest.mark.parametrize("cumle", [
    # port: farklı yazım
    "port: 80", "port (80)", 'port "80"', "port no 80", "port80", "80port",
    "80. port", "TCP/80", "80 TCP", "80'e bağlandı", "80 sunucu portuna",
    "bağlantı noktası 80", "80 numaralı bağlantı noktası", "22 hedef bağlantı noktasına",
    "port: 80 bağlantı aldı",
    # port: liste ve aralık
    "port 80 veya 443", "port 80/443", "port 22-25",
    "portlar: 80, 443", "port aralığı 20-25",
    # port: yazım hatası, harf karışması
    "yrmi numaralı port", "yrmi portuna", "yrmi numaralı hedef portuna", "yrmi hedef portuna",
    "port yrmi", "80 numralı port", "prot 80", "port 8O", "port 2 2",
    # port: yazıyla ya da servis adıyla
    "yirmi numaralı port", "port yirmi iki", "portu yirmi ikiydi", "seksen portuna", "yirminci port",
    "yirmi iki nolu port", "yirmi ikiye bağlandı", "bağlantı noktası yirmi iki", "SSH portu",
    # zaman
    "saat 14'te", "14 saatinde", "14.05 sularında", "14;05", "14 :05", "14:5", "14h05", "saat on dörtte",
    "on dört otuzda bağlandı", "gece yarısı", "öğleden sonra", "dün", "5 dakika sonra", "2017-07-05",
    "05.07.2017 14:05", "2017/07/05 14:05", "5 Temmuz 2017 14:05", "5 Tem 14:05",
    # IP
    "10.0.0", "10.0.0.x", "10.0.0 .5", "10,0,0,5", "10[.]0[.]0[.]5", "10.0.0.5/24", "10.0.0.5-9",
    "l0.0.0.5", "10.0.0.5O", "fe80::1", "on nokta sıfır nokta sıfır nokta beş",
    # atıf
    "[L42]", "[L000042]", "[l0000042]", "[ L0000042 ]", "[L0000042", "(L0000042)", "[LO000042]",
    "[L0000042, L0000043]", "[L0000042-L0000045]", "Kayıt 42", "42. kayda göre",
])
def test_bicim_disi_yazim_sessizce_gecmez(cumle):
    assert _uyari_var(cumle)


@pytest.mark.parametrize("cumle, port", [("port 8O", []), ("10.0.0.5:8O", []), ("l0.0.0.5", [])])
def test_harf_karismis_deger_okunmaz(cumle, port):
    sonuc = ex.extract(cumle)
    assert sonuc.ports == port
    assert "0.0.0.5" not in sonuc.ips


@pytest.mark.parametrize("cumle", [
    "172.16.0.1 adresinden 192.168.10.50 adresine 14:05:12'de port 22 üzerinden bağlanıldı [L0000042].",
    "Toplam 348 bağlantı ve 27 farklı hedef port görülmüştür [L0000042].",
    "Farklı hedef port sayısı 27'dir, uyarı sayısı: 14 [L0000042].",
    "10.0.0.5'in portlarına 120'den fazla bağlantı açıldı.",
    "Uyarı puanı 0.97 ile eşik olan 0.80'in üzerindedir ve eşiğin 2.4 katıdır.",
    "Akış 0.35 saniye sürdü, 1.240 bayt ve 3 MB veri taşındı.",
    "Trafik %14.05, sonra yüzde 60 arttı.",
    "SYN bayrağı 1 olan 45 paket gönderildi.",
    "TLS1.2, IPv4 ve v2.10 kullanıldı; CVE-2017-0144 ve MS17-010 incelendi.",
    "1. 172.16.0.1 adresini izlemeye alın.",
    "Port 22 için iki aşamalı doğrulama etkinleştirin.",
    "Farklı bir porta bağlandı, iki saat sürdü, yirmi port tarandı.",
    "10 port tarandı.",
])
def test_dogru_cumlede_yanlis_alarm_yok(cumle):
    assert not _uyari_var(cumle)


def test_rastgele_yazimda_rakam_kaybolmaz():
    # Hangi kelimeyle yan yana gelirse gelsin, sayı listelerden birinde görünmeli.
    rastgele = random.Random(42)
    parcalar = ["port", "portu", "portuna", "saat", ":", "=", "(", "-", "/", ",", "ve", "numaralı", "TCP",
                "hedef", "'e", "bağlantı", "sunucu", "."]
    for _ in range(5000):
        sayi = str(rastgele.randint(100, 65000))
        secilen = rastgele.choices(parcalar, k=rastgele.randint(1, 5))
        secilen.insert(rastgele.randrange(len(secilen) + 1), sayi)
        cumle = rastgele.choice(["", " "]).join(secilen)
        z = ex.extract(cumle)
        gorulen = [str(p) for p in z.ports] + [a.text for a in z.unrecognized + z.unexplained + z.counts]
        assert any(sayi in metin for metin in gorulen), cumle


# --- Sayım ve yön ------------------------------------------------------------

def test_sayimlar():
    z = ex.extract("120 bağlantı ve 15 farklı port görüldü, uyarı sayısı 14.")
    assert {a.text for a in z.counts} == {"120 bağlantı", "15 farklı port", "sayısı 14"}


@pytest.mark.parametrize("cumle, kaynak, hedef", [
    ("10.0.0.5'ten 10.0.0.9'a bağlantı kuruldu.", ["10.0.0.5"], ["10.0.0.9"]),
    ("10.0.0.5 adresinden 10.0.0.9 adresine gidildi.", ["10.0.0.5"], ["10.0.0.9"]),
    ("10.0.0.5 IP'sinden 10.0.0.9 IP'sine gidildi.", ["10.0.0.5"], ["10.0.0.9"]),
    ("Kaynak IP 10.0.0.5, hedef IP 10.0.0.9'dur.", ["10.0.0.5"], ["10.0.0.9"]),
    ("10.0.0.5:4405 → 10.0.0.9:80", ["10.0.0.5"], ["10.0.0.9"]),
    ("10.0.0.5, 10.0.0.9'a bağlandı.", [], ["10.0.0.9"]),
    ("10.0.0.9'a ait kayıt incelendi.", [], []),
    ("10.0.0.5'in portları tarandı.", [], []),
])
def test_ip_yonu(cumle, kaynak, hedef):
    z = ex.extract(cumle)
    assert z.sources == kaynak
    assert z.targets == hedef


# --- Karışık cümle denemelerinde bulunan açıklar -------------------------------

@pytest.mark.parametrize("cumle", [
    # bozuk yazılmış sayı adı; hangi sayı olduğu tahmin edilmez
    "yrmi portu tarandı", "sksen portu tarandı", "port dötr yüz kırk üç açıktı", "ellli üç portu tarandı",
    "hedef port yiri olarak görüldü", "yüz krk üç portunu denedi", "yirrmi üç numara portuna gitti",
    # yazıyla sayı, alışılmadık kalıp
    "yirmi üç ve yüz on portları tarandı", "elli üç. port denendi", "yirmi iki numaralı kapı",
    "seksenlik port kullanıldı", "portlardan yirmi ikincisi", "port olarak dört yüz kırk üç seçildi",
    "saat tam dört iken", "saat ikiyi beş geçe", "temmuzun beşinde görüldü",
    # araya giren kelime, birden fazla sayı
    "10.0.0.5 adresi 80 12 port denedi", "80 olan porta bağlandı", "port büyük ihtimalle 443",
    "10.0.0.5 ve 6 adresleri bağlandı", "10.0.0.5;23 hedefine gidildi",
    # servis adıyla port
    "RDP'nin portu denendi", "MySQL servisinin portu açıktı", "Redis için kullanılan port açıktı",
    "10.0.0.5 Modbus portunu taradı", "SSH portlarına istek gitti",
])
def test_karisik_yazim_sessizce_gecmez(cumle):
    sonuc = ex.extract(cumle)
    assert sonuc.unrecognized or sonuc.unexplained
    assert sonuc.ports == []  # şüpheli yazımdan port değeri uydurulmaz


@pytest.mark.parametrize("cumle", [
    "10.0.0.5 port 80'e 12 sorgu gönderdi.",
    "En etkili 3 öznitelik incelendi, puan 3.7 olarak hesaplandı.",
    "Son 7 günün kayıtlarını inceleyin, parola en az 12 karakter olsun.",
    "12 portun tamamı kapalıydı, 12 ayrı porta istek gitti.",
    "10.0.0.5 kaynaklı 70 başarısız giriş var.",
    "İki aşamalı doğrulama açın, üç farklı sunucu etkilendi.",
    "10.0.0.5 bir portu tekrar tekrar denedi, diğer portları kapatın.",
    "Hedef portu kapatın.",
    "Trafik yüzde altmış arttı, yüzlerce bağlantı açıldı.",
])
def test_karisik_kumede_yanlis_alarm_yok(cumle):
    assert not _uyari_var(cumle)


def test_yaziyla_sayim():
    assert [a.text for a in ex.extract("Yüz yirmi bağlantı açıldı.").counts] == ["Yüz yirmi bağlantı"]


# --- Sözlük: servis ve saldırı adları --------------------------------------

@pytest.mark.parametrize("cumle, ad, port", [
    ("10.0.0.5 SSH ile bağlandı", "SSH", 22), ("10.0.0.5 HTTPS üzerinden bağlandı", "HTTPS", 443),
    ("10.0.0.5 web sunucusuna bağlandı", "HTTP", 80), ("uzak masaüstü hizmetine girildi", "RDP", 3389),
    ("güvenli web trafiği oluştu", "HTTPS", 443), ("SSH'ye bağlandı", "SSH", 22),
    ("DNS portuna gitti", "DNS", 53),
])
def test_servis_adi(cumle, ad, port):
    sonuc = sozluklu.extract(cumle)
    assert [s.name for s in sonuc.services] == [ad]
    assert port in sonuc.services[0].ports
    assert sonuc.ports == []  # port cümlede yazmıyor; karşılaştırmayı Verifier yapar
    assert not sonuc.unrecognized and not sonuc.unexplained


@pytest.mark.parametrize("cumle, ad", [
    ("Brute force saldırısı yapıldı.", "Brute Force"), ("Kaba kuvvet denemesi görüldü.", "Brute Force"),
    ("DDoS saldırısı olabilir.", "DoS/DDoS"), ("Port taramasına benziyor.", "Port Tarama"),
    ("port scanning saldırısı", "Port Tarama"), ("SQL enjeksiyonu denendi.", "SQL Injection"),
])
def test_saldiri_adi(cumle, ad):
    assert [s.name for s in sozluklu.extract(cumle).attacks] == [ad]


@pytest.mark.parametrize("cumle", [
    "Dosya sunucusu incelenmelidir.", "Bu saldırı analiz edilmelidir.", "10.0.0.5 şüpheli davranış gösterdi.",
])
def test_sozluk_yanlis_eslesmez(cumle):
    sonuc = sozluklu.extract(cumle)
    assert sonuc.services == [] and sonuc.attacks == []


def test_sozluk_yapilandirmasiz_bos():
    sonuc = ex.extract("SSH ile brute force yapıldı.")
    assert sonuc.services == [] and sonuc.attacks == []


def test_sozluk_rakami_gizlemez():
    sonuc = sozluklu.extract("10.0.0.5 SSH 2222 ile bağlandı.")
    assert [a.text for a in sonuc.unexplained] == ["2222"]


@pytest.mark.parametrize("parca, port", [
    ("58159, 33806 ve 61296. portlara", [58159, 33806, 61296]), ("HTTP portu 80'ye", [80]),
    ("50773. porta 80. porttan", [50773, 80]),
])
def test_sirali_ve_servisli_port(parca, port):
    sonuc = sozluklu.extract(f"10.0.0.5, {parca} bağlandı.")
    assert sonuc.ports == port
    assert not sonuc.unrecognized and not sonuc.unexplained


@pytest.mark.parametrize("cumle", [
    "Kaynak bayt 564, kaynak paket 10 görüldü.", "Bağlantılar 5 ila 5.724 saniye sürdü.",
    "4902 ile 4924 arası paket gönderildi.", "HTTP portu 80 kez denendi.",
])
def test_aralik_ve_oznitelik_port_sayilmaz(cumle):
    sonuc = sozluklu.extract(cumle)
    assert sonuc.ports == [] and not sonuc.unexplained


# --- Yazıyla sayılar: büyük küçük ayrımı yok, "port" kelimesi şart değil -----

@pytest.mark.parametrize("parca", [
    "yrmi prtuna", "yrmiye", "yrmiiki prtuna", "yimri kapısına", "yirrmi üzerinden", "sekzen prtuna",
    "yediye", "dokuza", "beşe", "on'a", "bine", "dort yuz portuna", "bes prtuna", "prt yirmiiki ye",
])
def test_yaziyla_sayi_sessizce_gecmez(parca):
    sonuc = ex.extract(f"10.0.0.5 {parca} bağlandı.")
    assert sonuc.unexplained or sonuc.unrecognized


@pytest.mark.parametrize("parca, sayi", [("yedi kapısına", "yedi"), ("iki taraflı olarak", "iki")])
def test_eksiz_sayi_written_listesinde(parca, sayi):
    sonuc = ex.extract(f"10.0.0.5 {parca} bağlandı.")
    assert sonuc.written == [sayi]
    assert not sonuc.unexplained


@pytest.mark.parametrize("cumle", [
    "Bu yüzden ona yönelik trafik belli bir sınırın altında kalmış.",
    "Bağlantı elle kırıldı, dokümana bakın.",
    "Alt ağdan birden fazla istek geldi.", "Onu ve ondan gelen trafiği inceleyin.",
])
def test_sayiya_benzeyen_kelimeler(cumle):
    sonuc = ex.extract(cumle)
    assert not sonuc.unexplained and not sonuc.written


@pytest.mark.parametrize("parca, deger", [
    ("dört yüz portuna", 400), ("dort yuz portuna", 400), ("dortyuz portuna", 400), ("dörtyüz prtuna", 400),
    ("dört yüz kırk üç portuna", 443), ("port yirmi ikiye", 22), ("yirmiikiye", 22), ("yediye", 7),
    ("elli beş bin yüz kırk altı numaralı hedef portuna", 55146), ("seksen seksen portuna", None),
    ("yrmi iki portuna", None), ("yrmi prtuna", None),
])
def test_yaziyla_sayinin_degeri(parca, deger):
    sonuc = ex.extract(f"10.0.0.5 {parca} bağlandı.")
    assert sonuc.unexplained
    assert {a.value for a in sonuc.unexplained} == {deger}


def test_butun_portlar_yazidan_okunur():
    for port in range(65536):
        assert _yazidan_sayi(_sayi_kelimeleri(port)) == port
        assert _sayi_adlari("".join(_sayi_kelimeleri(port))) == _sayi_kelimeleri(port)
