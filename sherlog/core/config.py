"""Yapılandırma: config.yaml + isteğe bağlı config.local.yaml.

config.yaml depoda durur ve ortak varsayılanları taşır.
config.local.yaml her bilgisayara özeldir (ör. veri yolları), Git'e girmez
ve config.yaml'daki değerlerin üzerine yazılır.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
from pathlib import Path
from typing import Any

import yaml

_YOK = object()


def _birlestir(taban: dict, ust: dict) -> dict:
    """ust'teki değerleri taban'ın üzerine iç içe yazar."""
    sonuc = copy.deepcopy(taban)
    for anahtar, deger in ust.items():
        if isinstance(deger, dict) and isinstance(sonuc.get(anahtar), dict):
            sonuc[anahtar] = _birlestir(sonuc[anahtar], deger)
        else:
            sonuc[anahtar] = copy.deepcopy(deger)
    return sonuc


class Config:
    """Yapılandırmayı okur; değerlere 'bolum.alt.anahtar' biçiminde erişilir."""

    def __init__(self, veriler: dict, kok: Path, dosyalar: list[Path]):
        self._v = veriler
        self.kok = kok
        self.dosyalar = dosyalar

    @classmethod
    def load(cls, yol: str | os.PathLike = "config.yaml") -> "Config":
        yol = Path(yol).resolve()
        if not yol.exists():
            raise FileNotFoundError(f"Yapılandırma dosyası bulunamadı: {yol}")
        veriler = yaml.safe_load(yol.read_text(encoding="utf-8")) or {}
        dosyalar = [yol]
        yerel = yol.with_name("config.local.yaml")
        if yerel.exists():
            veriler = _birlestir(veriler, yaml.safe_load(yerel.read_text(encoding="utf-8")) or {})
            dosyalar.append(yerel)
        return cls(veriler, yol.parent, dosyalar)

    def get(self, anahtar: str, varsayilan: Any = _YOK) -> Any:
        deger: Any = self._v
        for parca in anahtar.split("."):
            if isinstance(deger, dict) and parca in deger:
                deger = deger[parca]
            elif varsayilan is not _YOK:
                return varsayilan
            else:
                raise KeyError(f"Yapılandırmada '{anahtar}' yok")
        return deger

    def path(self, anahtar: str) -> Path:
        """Yol değerini döndürür; göreli yollar config.yaml'ın klasörüne göredir."""
        p = Path(str(self.get(anahtar))).expanduser()
        return p if p.is_absolute() else (self.kok / p)

    def as_dict(self) -> dict:
        return copy.deepcopy(self._v)

    def fingerprint(self) -> str:
        """Yapılandırmanın kısa özeti; aynı ayarla yapılan çalıştırmaları eşleştirmek için."""
        metin = json.dumps(self._v, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(metin.encode("utf-8")).hexdigest()[:12]

    def apply_seed(self) -> int:
        """random, NumPy ve (kuruluysa) PyTorch için tohumu atar (NFR-03)."""
        tohum = int(self.get("seed"))
        random.seed(tohum)
        os.environ["PYTHONHASHSEED"] = str(tohum)
        try:
            import numpy as np

            np.random.seed(tohum)
        except ImportError:
            pass
        try:
            import torch

            torch.manual_seed(tohum)
        except ImportError:
            pass
        return tohum
