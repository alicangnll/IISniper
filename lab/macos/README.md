# CVE-2026-142748 (NemesIIS) Lab — macOS

CVE-2026-142748 yalnızca Microsoft IIS + .NET Framework (Windows çekirdeği) üzerinde tetiklenebilir. macOS Docker Desktop `/dev/kvm` sunmadığı ve Apple Silicon'da çift katmanlı emülasyon (`QEMU TCG` + `Rosetta 2`) yaptığı için **`lab/macos/lab.sh up` artık varsayılan olarak yerel Homebrew QEMU (`LAB_BACKEND=qemu`) kullanır.**

---

## Seçenek 1: Yerel Homebrew QEMU Modu (Varsayılan — Önerilen)

Docker ve Rosetta 2 katmanlarını tamamen kaldırarak yerel Apple Silicon / Intel QEMU ikilisiyle çalışır:
- **Apple Silicon + Windows 11 ARM64 ISO** veya **Intel Mac + Windows Server x64 ISO**: Apple **Hypervisor.framework (`-accel hvf -cpu host`)** ile donanım hızlandırmalı (native hız).
- **Mevcut `storage/data.img` (Windows Server 2019 x64)**: Docker konteyneri olmadan doğrudan yerel `arm64` QEMU ile UEFI (OVMF) + VirtIO SCSI + VirtIO Net üzerinden çok çekirdekli olarak açılır.

```bash
# 1. Homebrew QEMU kurulumu (tek seferlik)
brew install qemu

# 2a. Mevcut storage/data.img varsa (veya daha önce oluşturulduysa) doğrudan başlat:
./lab/macos/lab.sh up

# 2b. Apple Silicon'da en hızlı HVF kurulumu için Windows 11 ARM64 ISO ile başlat:
LAB_ISO=~/Downloads/Win11_ARM64.iso ./lab/macos/lab.sh up

# 2c. Intel Mac'te HVF ile Windows Server 2019/2022 x64 ISO ile başlat:
LAB_ARCH=x86_64 LAB_ISO=~/Downloads/SERVER_EVAL_x64FRE_en-us.iso ./lab/macos/lab.sh up

# Durum, log ve durdurma:
./lab/macos/lab.sh status
./lab/macos/lab.sh logs
./lab/macos/lab.sh down        # --purge ile VM diski de silinir
```

### QEMU Ortam Değişkenleri
- `LAB_DISPLAY=cocoa` (varsayılan, yerel macOS penceresi) | `vnc` (arka planda VNC, `127.0.0.1:5900`) | `none`
- `LAB_CPUS=4`, `LAB_RAM=4G`, `LAB_PORT=8080` (doluysa otomatik sonraki boş portu seçer), `LAB_RDP_PORT=3389`
- `LAB_WAIT_SECONDS=600` (`0` verirseniz VM'i arka planda başlatıp hemen döner)

Windows açıldıktan sonra `setup.ps1` otomatik çalışmazsa VM içindeki `LABOEM` sürücüsünden Yönetici PowerShell ile `setup.ps1` dosyasını çalıştırın; IIS + `IIS-ASPNET45` kurulup `C:\lab-meta\winsxs-lab.txt` üretilir.

---

## Seçenek 2: Otomatik Docker Modu (`dockurr/windows`, `KVM=N`)
Elinde Windows ISO bulunmayanlar için Windows Server 2019 Evaluation ISO'sunu otomatik indirip katılımsız kurulum yapar (ilk kurulumdan sonra `./lab/macos/lab.sh down` yapıp aynı `storage/data.img` diskini `./lab/macos/lab.sh up` ile doğrudan native QEMU üzerinden çalıştırabilirsiniz):

```bash
LAB_BACKEND=docker ./lab/macos/lab.sh up
# veya:
./lab/macos/lab.sh docker-up
```

---

## Seçenek 3: UTM / VMware Fusion / Parallels
1. Aralık 2026 yaması öncesi bir Windows Server 2019/2022 veya Windows 11 (ARM64/x64) VM kurun.
2. `lab/macos/oem/setup.ps1` dosyasını VM içinde Yönetici PowerShell ile çalıştırın.
3. Oluşan `C:\lab-meta\winsxs-lab.txt` dosyasını `lab/macos/winsxs-lab.txt` konumuna kopyalayın.

## Güvenlik Uyarısı
`LAB_BIND` varsayılan olarak `127.0.0.1` değerindedir. Bu makine yamasız RCE barındırdığı için yalnızca kontrol ettiğiniz bir test ağında farklı bir arayüze bağlayın.
