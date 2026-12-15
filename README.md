# SherLog

SOC analistleri için hibrit anomali tespiti ve dil modeliyle kayda dayalı Türkçe olay özeti.
Ankara Üniversitesi, Bilgisayar Mühendisliği Bölümü, BLM 4061 Araştırma Projesi I.

- Tespit katmanı: Halime Şahnur Çöğür
- Dil modeli katmanı: Yağmur Kalyoncu
- Danışman: Dr. Öğr. Üyesi Merve Özkan

## Klasör yapısı

```
sherlog/            kaynak kod (paketler: core, data, detect, explain, context, llm, verify, pipeline, evaluation, ui)
tests/              pytest testleri
docs/               veri kuralları ve diğer proje notları
notebooks/          veri inceleme betikleri ve deneme not defterleri
prompts/            dil modeli istem şablonları (v1.txt …)
scripts/            komut satırından çalıştırılan betikler (içe aktarma, eğitim, oynatma)
config.yaml         ortak yapılandırma
config.local.yaml   bilgisayara özel yapılandırma (Git'e girmez)
.env                API anahtarları (Git'e girmez)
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
   cd Sherlog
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
5. **Projeyi paket olarak kur** (bir kez; `import sherlog` her klasörden çalışır):
   ```powershell
   pip install -e .
   ```
6. **Kontrol:**
   ```powershell
   pytest
   ruff check .
   ```
7. **Dil modeli:** yerel çalışma için Ollama'yı ollama.com'dan kur, sonra
   `ollama pull qwen2.5:7b-instruct-q4_K_M`. Ollama yalnızca 127.0.0.1 üzerinden kullanılır.
   Uzak bir LLM API'si kullanılacaksa anahtar `.env` dosyasına yazılır; ayrıntılar netleşince bu bölüm güncellenecek.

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

- `main` dalına doğrudan gönderilmez. Her görev için `ad/görev-no-kısa-ad` biçiminde bir dal açılır
  (ör. `yagmur/H01-04-entity-extractor`); iş bitince birleştirme isteği (PR) açılır, diğer kişi inceleyip onaylar.
- Yeni paket kurduğunda listeyi güncelle ve depoya gönder:
  ```powershell
  python -m pip freeze --exclude torch | Out-File -Encoding ascii requirements.lock
  ```
  (PyTorch bilgisayara göre ayrıca kurulduğu için listede yer almaz. `pip freeze > requirements.lock`
  kullanma: Windows PowerShell dosyayı UTF-16 kaydeder ve Git onu okuyamaz.)
- Ortak dosyalarda (requirements, config.yaml, sherlog/core) değişiklik yapmadan önce diğer kişiye haber ver;
  config.yaml'da herkes kendi paketinin bölümünü değiştirir.
- Göndermeden önce `pytest` ve `ruff check .` temiz geçmeli (NFR-07, DC-06).
- Not defterinde işe yarayan kod `sherlog/` paketine taşınır; testler paketteki kodu sınar.
- API anahtarı, veri ve veritabanı dosyaları Git'e girmez (.gitignore).
