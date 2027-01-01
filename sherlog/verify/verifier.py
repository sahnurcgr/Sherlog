"""Verifier: özet cümlelerindeki değerleri atıf yapılan kayıtlarla karşılaştırır (FR-35, tasarım 4.1.7).

Kararlar:

- işaretli: atıf yok, atıf bağlamda yok, bir değer atıflı kayıtların hiçbirinde yok, bir atıf
  cümledeki hiçbir değerle eşleşmiyor, bilinmeyen anomalide saldırı adı geçiyor ya da bağlantının
  kaynağı ile hedefi kayıttakinin tersi.
- doğrulandı: cümledeki bütün IP, port ve zamanlar (±tolerans) atıflı kayıtlarda var.
- doğrulanamadı: atıf geçerli, karşılaştırılacak değer yok (yorum ve öneri cümleleri).

Karar yazım biçimine değil kayda bakar: "80 prtuna" yazımı tanınmasa da 80 atıflı kaydın portuysa değer
eşleşmiş sayılır ve not düşülür; yazıyla sayı da ("dört yüz") böyle karşılaştırılır. Verifier cümlenin
gerçekten doğru olduğunu değil, kayıtla uyumunu denetler.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from sherlog.core.config import Config
from sherlog.core.record_store import RecordRef
from sherlog.core.veri_tipleri import (
    BILINMEYEN_ANOMALI,
    DOGRULANAMADI,
    DOGRULANDI,
    ISARETLI,
    Context,
    SentenceDecision,
)
from sherlog.verify.entities import Candidate, EntityExtractor, TimeValue

# Gerekçe kodları
NO_CITATION = "NO_CITATION"
CITATION_NOT_IN_CONTEXT = "CITATION_NOT_IN_CONTEXT"
ATTACK_NAME_IN_ANOMALY = "ATTACK_NAME_IN_ANOMALY"
IP_NOT_IN_RECORD = "IP_NOT_IN_RECORD"
PORT_NOT_IN_RECORD = "PORT_NOT_IN_RECORD"
TIME_NOT_IN_RECORD = "TIME_NOT_IN_RECORD"
UNRECOGNIZED_VALUE = "UNRECOGNIZED_VALUE"
CITATION_NOT_MATCHED = "CITATION_NOT_MATCHED"
ALL_MATCHED = "ALL_MATCHED"
DIRECTION_REVERSED = "DIRECTION_REVERSED"
NO_VALUE = "NO_VALUE"
# Not kodları
VALUES_IN_DIFFERENT_RECORDS = "VALUES_IN_DIFFERENT_RECORDS"
NONSTANDARD_WRITING = "NONSTANDARD_WRITING"
SERVICE_PORT_MISMATCH = "SERVICE_PORT_MISMATCH"
WRITTEN_NUMBER = "WRITTEN_NUMBER"
DIRECTION_UNCERTAIN = "DIRECTION_UNCERTAIN"

# "3.5", "20-25" ve "8O" tek bir port olarak yorumlanamaz.
_TEK_SAYI_DEGIL = re.compile(r"\d\s?[.,:–-]\d|\d[OolI]|[OolI]\d")

# Yön denetimi: bağlantıyı başlatmayı anlatan fiiller, öneri cümleleri ve yanıt trafiği.
_BASLATMA = re.compile(
    r"\bbağlan(?!t)\w+|\bsaldır(?:d|ıl|mış|ıyor|an)\w*|\btara(?:dı|ndı|mış|nmış|yan|yor|nıyor)\w*"
    r"|\b(?:bağlantı|saldırı|istek|isteğ|paket|tarama)\w*\s+(?:\w+\s+){0,2}"
    r"(?:yap|kur|gerçekleş|gönder|gel[dme]|aç[ıtm]|başlat|düzenle)\w*",
    re.IGNORECASE,
)
_OLMUS = re.compile(r"(?:[dt][ıiuü](?:ğ\w+)?|m[ıiuü]ş\w*|[ıiuü]yor\w*)$", re.IGNORECASE)
_ONERI = re.compile(
    r"m[ae]l[ıi](?:d[ıi]r)?\b|\böneril|\btavsiye|\bönemlidir|\bgerek(?:ir|li|mekte|iyor)"
    r"|\b(?:edin|engelleyin|inceleyin|izleyin|yapın|alın)\b", re.IGNORECASE,
)
_YANIT = re.compile(r"\b(?:yanıt|cevap|cevab|geri dön)", re.IGNORECASE)


def _utc(metin: str) -> datetime:
    """Kaydın ISO 8601 zamanını dilim bilgisi olmayan UTC'ye çevirir (cümledeki zamanlar da böyledir)."""
    zaman = datetime.fromisoformat(metin)
    return zaman.astimezone(timezone.utc).replace(tzinfo=None) if zaman.tzinfo else zaman


def _portlar(kayit: RecordRef) -> set[int]:
    return {p for p in (kayit.src_port, kayit.dst_port) if p is not None}


def _ipler(kayit: RecordRef) -> set[str]:
    return {kayit.src_ip, kayit.dst_ip}


class Verifier:
    def __init__(self, config: Config, extractor: EntityExtractor | None = None):
        self._extractor = extractor or EntityExtractor(config)
        self._tolerans = timedelta(seconds=float(config.get("verify.time_tolerance_seconds")))
        self._taninmayani_isaretle = bool(config.get("verify.flag_unrecognized"))

    def verify(self, cumleler: list[str], baglam: Context) -> list[SentenceDecision]:
        kayitlar = {r.record_id: r for r in baglam.records}
        return [self._cumle(c, kayitlar, baglam.alert_type) for c in cumleler]

    @staticmethod
    def needs_regeneration(kararlar: list[SentenceDecision]) -> bool:
        """FR-37: en az bir işaretli cümle varsa özet yeniden üretilmelidir."""
        return any(k.verdict == ISARETLI for k in kararlar)

    # ------------------------------------------------------------------ karşılaştırma
    def _zaman_uyuyor(self, deger: TimeValue, kayit: RecordRef) -> bool:
        """Tarihsiz saat, gece yarısı için kaydın önceki ve sonraki gününde de denenir."""
        an = _utc(kayit.timestamp)
        if deger.date is not None:
            gunler = [deger.date]
        else:
            gunler = [an.date() + timedelta(days=g) for g in (-1, 0, 1)]
        return any(abs(datetime.combine(g, deger.time) - an) <= self._tolerans for g in gunler)

    @staticmethod
    def _port_olarak(aday: Candidate, portlar: set[int]) -> set[int] | None:
        """Yazımı tanınmayan parçadaki sayılar atıflı portlardansa onları, değilse None döndürür."""
        if aday.kind not in ("port", "sayi") or _TEK_SAYI_DEGIL.search(aday.text):
            return None
        sayilar = {int(s) for s in re.findall(r"\d+", aday.text)}
        if not sayilar and aday.value is not None:  # yazıyla: "dört yüz portuna"
            sayilar = {aday.value}
        return sayilar if sayilar and sayilar <= portlar else None

    @staticmethod
    def _yon(cumle: str, kaynaklar: list[str], hedefler: list[str], atifli: list[RecordRef]) -> str | None:
        """Cümledeki yön kayıttakinin tersiyse DIRECTION_REVERSED ya da (emin değilse) DIRECTION_UNCERTAIN.

        Yalnızca atıflı kayıtların hepsinde karşı tarafta olan IP ters sayılır. Öneri cümlesi olmuş bir
        bağlantıyı anlatmadığı için denetlenmez; yanıt trafiğinde yönün ters görünmesi doğaldır.
        """
        src, dst = {r.src_ip for r in atifli}, {r.dst_ip for r in atifli}
        if not (set(hedefler) & (src - dst) or set(kaynaklar) & (dst - src)):
            return None
        fiiller = [m.group(0) for m in _BASLATMA.finditer(cumle)]
        if _ONERI.search(cumle) and not any(_OLMUS.search(f) for f in fiiller):
            return None
        return DIRECTION_REVERSED if fiiller and not _YANIT.search(cumle) else DIRECTION_UNCERTAIN

    def _cumle(self, cumle: str, kayitlar: dict[str, RecordRef], uyari_turu: str) -> SentenceDecision:
        d = self._extractor.extract(cumle)

        def karar(tur: str, kod: str, metin: str, notlar=()) -> SentenceDecision:
            return SentenceDecision(cumle, tur, kod, metin, tuple(notlar))

        if not d.citations:
            return karar(ISARETLI, NO_CITATION, "Cümlede geçerli bir kayıt atfı yok.")
        yok = [a for a in d.citations if a not in kayitlar]
        if yok:
            return karar(ISARETLI, CITATION_NOT_IN_CONTEXT, f"Atıf yapılan {yok[0]} bağlamda yok.")
        if uyari_turu == BILINMEYEN_ANOMALI and d.attacks:
            return karar(ISARETLI, ATTACK_NAME_IN_ANOMALY,
                         f"Bilinmeyen anomali olayında saldırı adı geçiyor: {d.attacks[0].text}")

        atifli = [kayitlar[a] for a in d.citations]
        ipler = set().union(*map(_ipler, atifli))
        portlar = set().union(*map(_portlar, atifli))
        for ip in d.ips:
            if ip not in ipler:
                return karar(ISARETLI, IP_NOT_IN_RECORD, f"Cümledeki {ip} IP'si atıf yapılan kayıtta yok.")
        for port in d.ports:
            if port not in portlar:
                return karar(ISARETLI, PORT_NOT_IN_RECORD, f"Cümledeki port {port} atıf yapılan kayıtta yok.")
        for zaman in d.times:
            if not any(self._zaman_uyuyor(zaman, r) for r in atifli):
                return karar(ISARETLI, TIME_NOT_IN_RECORD,
                             f"Cümledeki {zaman.text} zamanı atıf yapılan kayıtla uyuşmuyor.")

        yon = self._yon(cumle, d.sources, d.targets, atifli)
        if yon == DIRECTION_REVERSED:
            return karar(ISARETLI, DIRECTION_REVERSED,
                         "Cümledeki kaynak ve hedef, atıf yapılan kayıttakinin tersi.")

        notlar = []
        if yon == DIRECTION_UNCERTAIN:
            notlar.append((DIRECTION_UNCERTAIN, "Kaynak ve hedef kayıttakinin tersi olabilir; kontrol edin."))
        cumle_portlari = set(d.ports)
        for aday in d.unrecognized + d.unexplained:
            bulunan = self._port_olarak(aday, portlar)
            if bulunan is not None:
                if bulunan <= cumle_portlari:
                    continue  # aynı sayı iki parça halinde bildirilmiş ("dort yuz")
                cumle_portlari |= bulunan
                notlar.append((NONSTANDARD_WRITING,
                               f"'{aday.text}' standart yazılmamış; atıf yapılan kayıttaki portla eşleşti."))
            elif self._taninmayani_isaretle:
                return karar(ISARETLI, UNRECOGNIZED_VALUE,
                             f"Cümledeki '{aday.text}' anlaşılamadı ve kayıtla karşılaştırılamadı.")

        for sayi in d.written:
            notlar.append((WRITTEN_NUMBER, f"Yazıyla yazılmış '{sayi}' sayısı kayıtla karşılaştırılamadı."))
        for servis in d.services:
            if not portlar & set(servis.ports):
                notlar.append((SERVICE_PORT_MISMATCH,
                               f"{servis.name} genelde port {servis.ports[0]} kullanır, kayıtta yok."))

        cumle_ipleri = set(d.ips)
        if not (cumle_ipleri or cumle_portlari or d.times):
            return karar(DOGRULANAMADI, NO_VALUE, "Cümlede kayıtla karşılaştırılacak değer yok.", notlar)

        for r in atifli:
            if not (cumle_ipleri & _ipler(r) or cumle_portlari & _portlar(r)
                    or any(self._zaman_uyuyor(z, r) for z in d.times)):
                return karar(ISARETLI, CITATION_NOT_MATCHED,
                             f"Atıf yapılan {r.record_id} cümledeki hiçbir değerle eşleşmiyor.")
        if not any(cumle_ipleri <= _ipler(r) and cumle_portlari <= _portlar(r) for r in atifli):
            notlar.append((VALUES_IN_DIFFERENT_RECORDS,
                           "IP ve portlar farklı kayıtlardan geliyor; eşleşmelerini kontrol edin."))
        return karar(DOGRULANDI, ALL_MATCHED, "Bütün değerler atıf yapılan kayıtlarla uyuşuyor.", notlar)
