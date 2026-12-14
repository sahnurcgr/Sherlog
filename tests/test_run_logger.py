from sherlog.core import Config, RunLogger


def test_gunluk_dosyasi_ve_tohum(tmp_path):
    yol = tmp_path / "config.yaml"
    yol.write_text("seed: 123\npaths:\n  logs: logs\n", encoding="utf-8")
    rl = RunLogger(Config.load(yol), ad="deneme")
    assert rl.start() == 123
    for h in rl.logger.handlers:
        h.flush()
    metin = rl.dosya.read_text(encoding="utf-8")
    assert rl.dosya.parent == tmp_path / "logs"
    assert "Tohum: 123" in metin
    assert "Yapılandırma özeti" in metin
