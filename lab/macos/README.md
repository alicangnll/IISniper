# CVE-2026-142748 (NemesIIS) Lab — macOS

[LAB.md](../LAB.md) gereksinimlerine uyumlu macOS lab kurulumudur (Windows Server 2025 / 2022 / 2019 / 2016 Evaluation, 60 GB disk, 4 GB RAM, IIS + ASP.NET 4.x, `C:\inetpub\wwwroot\web.config` yok, Windows Update kapalı, QEMU user-net `10.0.2.2` geri dönüş ağı destekli).

---

## Seçenek 1: Yerel Homebrew QEMU — Katılımsız Kurulum (`lab/LAB.md` Bölüm 2 & 3)

`lab/Autounattend.xml` ile Windows Server 2025 (veya 2022/2019/2016) Evaluation ISO'sundan doğrudan BIOS/MBR + IDE + `e1000` düzeninde kurulum yapar. Kurulum sırasında `restrict=on` ile interneti keser, kurulum sonrası normal açılışta `restrict=off` ile QEMU gateway (`10.0.2.2`) erişimine izin verir.

```bash
# 1. Gereksinimler
brew install qemu
pip install pywinrm

# 2. Katılımsız kurulum (ISO: Windows Server 2025 Evaluation x64)
#    LAB_IMAGE_INDEX=2 (Standard Desktop Experience) veya 3 (Datacenter Core)
LAB_ISO=~/Downloads/26100.32230.260111-0550.lt_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso \
LAB_PASS='LabPass123!' \
./lab/macos/lab.sh up

# 3. WinRM HTTP 405 verdiğinde IIS + ASP.NET 4.x kurulumu, finish.ps1 ve Bölüm 4 doğrulaması
LAB_PASS='LabPass123!' ./lab/macos/lab.sh provision

# 4. Makineyi kapatıp CD'siz ve restrict=off (10.0.2.2 erişimli) olarak yeniden başlat
./lab/macos/lab.sh down
./lab/macos/lab.sh up

# 5. Durum ve Bölüm 4 kontrolü
./lab/macos/lab.sh status
LAB_PASS='LabPass123!' ./lab/macos/lab.sh check
```

> **Apple Silicon hız notu:** x86_64 Windows Server ISO'su Apple Silicon üzerinde TCG ile çalışır. Apple HVF donanım hızlandırması için Windows 11 ARM64 ISO ile `LAB_ISO=~/Downloads/Win11_ARM64.iso ./lab/macos/lab.sh up` kullanabilir ve açıldıktan sonra `LABOEM` sürücüsündeki `setup.ps1` dosyasını Yönetici PowerShell ile çalıştırabilirsiniz.

### QEMU Ortam Değişkenleri
- `LAB_DISPLAY=cocoa` (varsayılan) | `vnc` (`127.0.0.1:5900`) | `none`
- `LAB_CPUS=4`, `LAB_RAM=4G`, `LAB_DISK=60G`
- `LAB_PORT=8080`, `LAB_WINRM_PORT=15997`, `LAB_RDP_PORT=3389` (doluysa otomatik sonraki boş portu seçer)
- `LAB_RESTRICT=off` (kurulumda otomatik `on`, normal açılışta otomatik `off` — QEMU gateway `10.0.2.2` erişimi için)
- `LAB_WAIT_SECONDS=600` (`0` verirseniz arka planda başlatıp hemen döner)

---

## Seçenek 2: Otomatik Docker Modu (`dockurr/windows`, `KVM=N`)
Elinde Windows ISO bulunmayanlar için Windows Server 2025 (veya `LAB_OS=2019` / `2022`) Evaluation ISO'sunu otomatik indirip kurar:

```bash
LAB_BACKEND=docker ./lab/macos/lab.sh up
# veya:
./lab/macos/lab.sh docker-up
```

---

## Seçenek 3: VMware Fusion / UTM / Parallels
1. Aralık 2026 yaması öncesi bir Windows Server 2025/2022/2019 veya Windows 11 VM kurun (internet bağlantısı kapalı).
2. `lab/macos/oem/setup.ps1` dosyasını VM içinde Yönetici PowerShell ile çalıştırın.
3. Oluşan `C:\lab-meta\winsxs-lab.txt` dosyasını `lab/macos/winsxs-lab.txt` konumuna kopyalayın.

## Güvenlik Uyarısı
`LAB_BIND` varsayılan olarak `0.0.0.0` değerindedir (yalnızca yerelden erişim için `LAB_BIND=127.0.0.1` verebilirsiniz). Bu makine yamasızdır; yalnızca izole veya kontrol ettiğiniz test ağlarında çalıştırın.
