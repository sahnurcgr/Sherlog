"""EntityExtractor testleri (FR-36).

Her test bir özet cümlesi verir ve cümleden çıkması gereken değerleri yazar.
Beklenen değerler sözlükte verilmeyen türler için boş liste kabul edilir.
"""
from datetime import date, time

import pytest

from sherlog.verify.entities import Candidate, EntityExtractor, TimeValue

ex = EntityExtractor()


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

def test_ekli_port_yazimi_aday():
    _kontrol("10.0.0.5'in 80 portuna istek gitti.", ip=["10.0.0.5"], taninmayan=[("port", "80 portuna")])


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
