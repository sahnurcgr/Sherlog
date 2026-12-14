from pathlib import Path

import pytest

from sherlog.core import Config


def _yaz(klasor: Path, ad: str, metin: str) -> Path:
    yol = klasor / ad
    yol.write_text(metin, encoding="utf-8")
    return yol


def test_deger_okunur(tmp_path):
    yol = _yaz(tmp_path, "config.yaml", "seed: 7\nllm:\n  num_ctx: 4096\n")
    cfg = Config.load(yol)
    assert cfg.get("seed") == 7
    assert cfg.get("llm.num_ctx") == 4096


def test_eksik_anahtar(tmp_path):
    cfg = Config.load(_yaz(tmp_path, "config.yaml", "seed: 1\n"))
    assert cfg.get("yok.burada", None) is None
    with pytest.raises(KeyError):
        cfg.get("yok.burada")


def test_yerel_dosya_ustune_yazar(tmp_path):
    yol = _yaz(tmp_path, "config.yaml", "seed: 1\npaths:\n  logs: logs\n  models: models\n")
    _yaz(tmp_path, "config.local.yaml", "paths:\n  logs: /tmp/baska\n")
    cfg = Config.load(yol)
    assert cfg.get("paths.logs") == "/tmp/baska"
    assert cfg.get("paths.models") == "models"


def test_goreli_yol_config_klasorune_gore(tmp_path):
    cfg = Config.load(_yaz(tmp_path, "config.yaml", "seed: 1\npaths:\n  logs: logs\n"))
    assert cfg.path("paths.logs") == tmp_path / "logs"


def test_tohum_tekrarlanabilir(tmp_path):
    import random

    cfg = Config.load(_yaz(tmp_path, "config.yaml", "seed: 42\n"))
    cfg.apply_seed()
    a = [random.random() for _ in range(3)]
    cfg.apply_seed()
    b = [random.random() for _ in range(3)]
    assert a == b


def test_depodaki_config_okunur():
    kok = Path(__file__).resolve().parents[1]
    cfg = Config.load(kok / "config.yaml")
    assert cfg.get("llm.num_ctx") == 4096
    assert cfg.get("data.window_seconds") == 60
