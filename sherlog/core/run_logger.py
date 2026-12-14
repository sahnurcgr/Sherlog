"""Çalıştırma günlüğü: her çalıştırma logs/ altında ayrı bir dosyaya yazılır (NFR-05)."""
from __future__ import annotations

import logging
import platform
import sys
from datetime import datetime
from pathlib import Path

from sherlog.core.config import Config

_BICIM = "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"


class RunLogger:
    """Bir çalıştırmanın günlüğünü kurar ve başlangıç bilgilerini yazar."""

    def __init__(self, config: Config, ad: str = "sherlog"):
        self.config = config
        zaman = datetime.now().strftime("%Y%m%d_%H%M%S")
        klasor = config.path("paths.logs")
        klasor.mkdir(parents=True, exist_ok=True)
        self.dosya: Path = klasor / f"{ad}_{zaman}.log"

        self.logger = logging.getLogger("sherlog")
        self.logger.setLevel(config.get("logging.level", "INFO"))
        self.logger.handlers.clear()
        self.logger.propagate = False
        dosya_h = logging.FileHandler(self.dosya, encoding="utf-8")
        dosya_h.setFormatter(logging.Formatter(_BICIM))
        ekran_h = logging.StreamHandler(sys.stdout)
        ekran_h.setFormatter(logging.Formatter("%(levelname)-7s %(message)s"))
        self.logger.addHandler(dosya_h)
        self.logger.addHandler(ekran_h)

    def start(self) -> int:
        """Tohumu atar ve çalıştırmanın tekrarlanabilmesi için gereken bilgileri yazar."""
        tohum = self.config.apply_seed()
        log = self.logger
        log.info("Çalıştırma başladı")
        log.info("Tohum: %s", tohum)
        log.info("Yapılandırma özeti: %s", self.config.fingerprint())
        log.info("Yapılandırma dosyaları: %s", ", ".join(str(p) for p in self.config.dosyalar))
        log.info("Python %s, %s", platform.python_version(), platform.platform())
        return tohum

    @staticmethod
    def get(ad: str) -> logging.Logger:
        """Paketlerin kullanacağı alt günlükçü, ör. RunLogger.get('data.importer')."""
        return logging.getLogger(f"sherlog.{ad}")
