# CVE-2026-142748 (NemesIIS) Lab — Linux

CVE-2026-142748 yalnızca Microsoft IIS + .NET Framework (Windows çekirdeği) üzerinde tetiklenebildiği için Linux üzerinde native Windows container çalıştırılamaz. Bu klasör aynı zafiyetli ortamı **`dockurr/windows` (QEMU + KVM)** üzerinden tam otomatik kurar.

## Gereksinimler
- Linux host ve aktif **KVM** (`/dev/kvm` erişimi)
- Docker + `docker compose`
- En az 4 GB boş RAM ve ~40 GB disk alanı

## Kullanım

```bash
# 1) Windows Server 2019 VM'i başlatır, IIS + IIS-ASPNET45 kurar, Windows Update'i kapatır
#    ve WinSxS adaylarını lab/linux/winsxs-lab.txt dosyasına yazar.
#    İlk kurulum ISO indirme dahil ~10-15 dk sürer (izlemek için: http://127.0.0.1:8006).
./lab/linux/lab.sh up

# 2) Testi çalıştır
./lab/linux/lab.sh test

# 3) Durdur (VM diskini saklar, sonraki açılış ~30 sn sürer)
./lab/linux/lab.sh down

# VM diski dahil her şeyi silmek için:
./lab/linux/lab.sh down --purge
```

## Önemli Ayarlar
- `LAB_OS=2019` (varsayılan, `2022` veya `2016` verilebilir)
- `LAB_BIND=127.0.0.1` — **Uyarı:** Bu makine yamasız RCE barındırır; yalnızca kontrol ettiğiniz bir ağda farklı bir arayüze bağlayın.
- `LAB_PORT=8080`, `LAB_RAM=4G`, `LAB_CPUS=2`, `LAB_DISK=40G`
