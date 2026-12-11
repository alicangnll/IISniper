# CVE-2026-142748 Lab — Windows

Windows host üzerinde doğrudan **native Windows Containers** (`mcr.microsoft.com/windows/servercore/iis`) ile IIS + ASP.NET 4.x (`IIS-ASPNET45`) lab ortamı kurar.

## Gereksinimler
- Windows 10/11 Pro/Enterprise veya Windows Server 2019/2022/2025
- Docker Desktop for Windows (veya Docker Engine) **Windows containers** modunda:
  - Sistem tepsisindeki Docker ikonuna sağ tıklayın -> **Switch to Windows containers...**

## Kullanım (PowerShell — Önerilen)

```powershell
# 1) İmajı derle, IIS konteynerini başlat, handler & sürüm kontrolü yap
.\lab\windows\lab.ps1 up

# 2) Durum ve log takibi
.\lab\windows\lab.ps1 status
.\lab\windows\lab.ps1 logs

# 3) Durdur ve konteyneri kaldır (imajı da silmek için -Purge ekleyin)
.\lab\windows\lab.ps1 down
.\lab\windows\lab.ps1 down -Purge
```

## Alternatif: Doğrudan Docker Compose veya Git Bash

```powershell
# Docker Compose ile doğrudan
cd lab\windows
docker compose up -d --build
docker compose down
```

```bash
# Git Bash üzerinden
./lab/windows/lab.sh up
./lab/windows/lab.sh status
./lab/windows/lab.sh down --purge
```

## Ortam Değişkenleri
- `LAB_OS=ltsc2019` — Base image Windows Server sürümü (`ltsc2019`, `ltsc2022`, `ltsc2025`). Host Windows sürümünüzle uyumlu olanı seçebilirsiniz.
- `LAB_PATCHLINE=20261110` — Aralık 2026 yaması öncesi MCR image etiketi.
- `LAB_PORT=8080` — Host HTTP portu (`lab.ps1`, varsayılan port doluysa otomatik bir sonraki boş portu seçer).
- `LAB_BIND=0.0.0.0` (yalnızca yerelden erişim için `LAB_BIND=127.0.0.1`) — **Uyarı:** Bu makine yamasız IIS ortamı barındırır; yalnızca izole test/VPN ağlarında çalıştırın.
