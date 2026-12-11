# CVE-2026-142748 (NemesIIS) Lab — Linux

[LAB.md](../LAB.md) gereksinimlerine uyumlu Linux lab kurulumudur (QEMU/KVM katılımsız kurulum veya `dockurr/windows` Docker).

## Seçenek 1: Yerel QEMU/KVM Katılımsız Kurulum (`lab/LAB.md` Bölüm 2 & 3)

```bash
# 1. Gereksinimler
sudo apt install qemu-kvm genisoimage
pip install pywinrm

# 2. Windows Server 2025 Evaluation ISO ile katılımsız kurulum
#    LAB_IMAGE_INDEX=2 (Standard Desktop Experience) veya 3 (Datacenter Core)
LAB_ISO=/path/to/26100.32230.260111-0550.lt_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso \
LAB_PASS='LabPass123!' \
./lab/linux/lab.sh qemu

# 3. WinRM (127.0.0.1:15997/wsman -> HTTP 405) hazır olunca IIS + ASP.NET 4.x ve doğrulama:
LAB_PASS='LabPass123!' ./lab/linux/lab.sh provision

# 4. Makineyi kapatıp CD'siz ve restrict=off (10.0.2.2 geri dönüş ağı açık) olarak yeniden başlat:
./lab/linux/lab.sh down
./lab/linux/lab.sh qemu
```

## Seçenek 2: Otomatik Docker Modu (`dockurr/windows` + KVM)

```bash
./lab/linux/lab.sh docker-up
./lab/linux/lab.sh status
./lab/linux/lab.sh down       # --purge ile VM diski de silinir
```

## Önemli Ayarlar
- `LAB_OS=2025` (varsayılan, `2022` / `2019` / `2016` verilebilir)
- `LAB_DISK=60G`, `LAB_RAM=4G`, `LAB_CPUS=4`
- `LAB_BIND=0.0.0.0` (yalnızca yerelden erişim için `LAB_BIND=127.0.0.1`) — **Uyarı:** Bu makine yamasızdır; yalnızca kontrol ettiğiniz izole test/VPN ağlarında çalıştırın.
