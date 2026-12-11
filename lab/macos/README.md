# CVE-2026-142748 (NemesIIS) Lab — macOS

CVE-2026-142748 yalnızca Microsoft IIS + .NET Framework (Windows çekirdeği) üzerinde tetiklenebilir. macOS üzerinde Docker Desktop / OrbStack / Colima `/dev/kvm` sunmadığı için iki farklı çalışma modu sağlanır:

---

## Seçenek 1: Otomatik Docker Modu (`dockurr/windows`, `KVM=N`)
ISO aramanıza gerek olmadan Windows Server 2019 indirir ve `oem/setup.ps1` ile IIS + `IIS-ASPNET45` kurulumunu otomatik yapar.

> **Not:** macOS Docker'da `/dev/kvm` olmadığı için QEMU yazılım emülasyonu (TCG) ile çalışır; ilk kurulum yavaş sürer.

```bash
# Başlat (kurulumu izlemek için: http://127.0.0.1:8006)
./lab/macos/lab.sh up

# Testi çalıştır
./lab/macos/lab.sh test

# Durdur (--purge ile VM diskini de siler)
./lab/macos/lab.sh down
```

---

## Seçenek 2: Hızlı Native HVF Modu (Önerilen — QEMU / UTM / VMware Fusion)

Apple'ın donanım sanallaştırmasını (**Hypervisor.framework / HVF**) kullanır:

### A) Homebrew QEMU (`./lab/macos/lab.sh qemu`)
```bash
brew install qemu

# Intel Mac (x86_64, HVF donanım hızlandırmalı — Windows Server 2019/2022 Evaluation ISO):
LAB_ISO=~/Downloads/SERVER_EVAL_x64FRE_en-us.iso ./lab/macos/lab.sh qemu

# Apple Silicon Mac (arm64, HVF donanım hızlandırmalı — Aralık 2026 öncesi Windows 11 ARM64 ISO):
LAB_ARCH=arm64 LAB_ISO=~/Downloads/Win11_ARM64.iso ./lab/macos/lab.sh qemu
```
Windows açıldıktan sonra VM içindeki `LABOEM` diskinden `setup.ps1` (Yönetici PowerShell ile) çalıştırın; script IIS + `IIS-ASPNET45` kurulumunu yapıp `C:\lab-meta\winsxs-lab.txt` dosyasını oluşturur. Bu dosyayı `lab/macos/winsxs-lab.txt` olarak kopyalayıp testi çalıştırın:

```bash
./lab/macos/lab.sh test
```

### B) UTM / VMware Fusion / Parallels
1. Aralık 2026 yaması öncesi bir Windows Server 2019/2022 veya Windows 11 (ARM64/x64) VM kurun.
2. `lab/macos/oem/setup.ps1` dosyasını VM içinde Yönetici PowerShell ile çalıştırın.
3. Oluşan `C:\lab-meta\winsxs-lab.txt` dosyasını `lab/macos/winsxs-lab.txt` konumuna kopyalayın ve çalıştırın:

```bash
LAB_HOST=<VM_IP>:80 ./lab/macos/lab.sh test
```

## Güvenlik Uyarısı
`LAB_BIND` varsayılan olarak `127.0.0.1` değerindedir. Bu makine yamasız RCE barındırdığı için yalnızca kontrol ettiğiniz bir test ağında farklı bir arayüze bağlayın.
