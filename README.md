# SherLog

SOC analistleri için hibrit anomali tespiti ve yerel dil modeliyle kayda dayalı Türkçe olay özeti.
Ankara Üniversitesi, BLM 4061 Bitirme Projesi.

- Tespit katmanı: Halime Şahnur Çöğür
- Dil modeli katmanı: Yağmur

## Klasör yapısı

```
sherlog/            kaynak kod (paketler: core, data, detect, explain, context, llm, verify, pipeline, evaluation, ui)
tests/              pytest testleri
docs/               veri kuralları ve diğer proje notları
notebooks/          veri inceleme betikleri ve deneme not defterleri
config.yaml         ortak yapılandırma
config.local.yaml   bilgisayara özel yapılandırma (Git'e girmez)
data/               ham veri, veritabanları, Parquet dosyaları (Git'e girmez)
models/, logs/      eğitilmiş modeller ve günlükler (Git'e girmez)
```

## Kurulum (Windows 11)

1. **Python 3.11** kur (python.org). Bilgisayarda başka sürüm olması sorun değil.
   ```powershell
   py --list            # listede 3.11 görünmeli
   ```
2. **Depoyu klonla ve ortamı kur:**
   ```powershell
   git clone <depo adresi>
   cd sherlog
   py -3.11 -m venv .venv
   .venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   ```
   "Betik çalıştırma devre dışı" hatası alırsan bir kez:
   `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
3. **PyTorch'u bilgisayarına göre kur:**
   - GPU yoksa:
     ```powershell
     pip install torch --index-url https://download.pytorch.org/whl/cpu
     ```
   - NVIDIA GPU varsa: pytorch.org → Get Started → Windows, Pip, CUDA 12.x komutunu kullan. Kontrol:
     `python -c "import torch; print(torch.cuda.is_available())"` → `True`
4. **Diğer paketler** (sabit sürümlerle):
   ```powershell
   pip install -r requirements.lock
   ```
   requirements.lock henüz yoksa `pip install -r requirements.txt`.
5. **Kontrol:**
   ```powershell
   pytest
   ruff check .
   ```
6. **Ollama** (dil modeli için, ayrı uygulama): ollama.com'dan kur, sonra
   `ollama pull qwen2.5:7b-instruct-q4_K_M`. Yalnızca 127.0.0.1 üzerinden kullanılır.

## Veri

- CIC-IDS2017: Engelen vd. (WTMC 2021) düzeltilmiş sürüm → `data/raw/cic_engelen/`
- UNSW-NB15: `UNSW-NB15_1.csv` … `_4.csv` ve `NUSW-NB15_features.csv` → `data/raw/unsw/`

Veri başka bir yerdeyse (ör. Google Drive) yolları `config.local.yaml` dosyasına yaz:
```yaml
paths:
  cic_raw: "G:/Drive'ım/datasets/cic_engelen"
  unsw_raw: "G:/Drive'ım/datasets/unsw"
```
Veritabanlarını ve Parquet dosyalarını eşitlenen bir klasöre (Drive) yazma.

Veri okuma ve temizleme kuralları: [docs/veri_kurallari.md](docs/veri_kurallari.md)

## Çalışma kuralları

- Yeni paket kurduğunda listeyi güncelle ve depoya gönder:
  `pip freeze > requirements.lock` (torch satırlarını sil; PyTorch bilgisayara göre ayrıca kurulur).
- Göndermeden önce `pytest` ve `ruff check .` temiz geçmeli (NFR-07, DC-06).
- Not defterinde işe yarayan kod `sherlog/` paketine taşınır; testler paketteki kodu sınar.
