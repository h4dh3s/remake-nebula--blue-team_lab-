# remake-nebula--blue-team_lab-

## SolarFlare (NebulaGrid Telemetry) — Cloud-Native CRIU Container Checkpoint Forensics Lab

**SolarFlare** adalah laboratorium pelatihan *Blue Team & Digital Forensics and Incident Response (DFIR)* yang berfokus pada investigasi **CRIU (Checkpoint/Restore In Userspace) Container Checkpoint** dan **JVM Memory Forensics** pada lingkungan Kubernetes.

---

## Skenario Insiden

**NebulaGrid Telemetry**, sebuah perusahaan pengelola buku besar telemetri internal, mendeteksi salah satu pod layanan mereka (`ledger-collector-7d9b4c82f1-9kxm2` di namespace `telemetry-ns`) membuka koneksi jaringan keluar yang mencurigakan. Alih-alih mematikan pod dan kehilangan artefak di memori volatil, tim Incident Response membekukan kontainer tersebut menggunakan **CRIU** saat masih berjalan dan mengekstraknya menjadi arsip `checkpoint-solarflare-pod.tar`.

---

## Struktur Repositori

* `checkpoint-solarflare-pod.tar` — Barang bukti utama berupa arsip CRIU container checkpoint (`checkpoint/files.img`, `checkpoint/ghost-file-1.img`, `checkpoint/pages-1.img`, `dump.log`, `container.log`).
* `src/main/java/io/nebulagrid/telemetry/` — Kode sumber layanan `solarflare-ledger-svc:2.4.0` (`LedgerApp.java` dan `TelemetryAuditSimulator.java`).
* `solarflare-ledger-svc.zip` — Paket artefak aplikasi terkompilasi.
* `generate_solarflare_checkpoint.py` — Generator deterministik untuk membangun ulang arsip barang bukti `checkpoint-solarflare-pod.tar`.
* `verify_solarflare.py` — Skrip verifikasi forensik mandiri (*standalone solver*) untuk mengekstrak dan memvalidasi seluruh 10 pertanyaan investigasi dari berkas biner Protobuf CRIU dan memori JVM.

---

## Daftar Pertanyaan Investigasi (Lab Tasks) & Kunci Jawaban

| Task | Pertanyaan Investigasi | Jawaban Terverifikasi |
| :--- | :--- | :--- |
| **Task 1** | Apa alamat IP dan port dari kanal jaringan tersembunyi (*covert channel*) yang aktif saat checkpoint diambil? (`checkpoint/files.img`) | `198.51.100.214:19444` |
| **Task 2** | Saat inspeksi sistem berkas disk, tidak ditemukan file mencurigakan. Apa path lengkap dari file terhapus (*unlinked ghost file*) yang masih ditahan di memori? (`dump.log` & `files.img`) | `/tmp/.diag.lock` |
| **Task 3** | Berapa nomor **inode** (`ino`) dari file pada Task 2? (`checkpoint/ghost-file-1.img` Protobuf Field 5) | `489123` |
| **Task 4** | Apa URL lengkap dari endpoint telemetri jarak jauh yang dikonfigurasi di dalam memori? | `telemetry-pool.nebulagrid.internal:45555` |
| **Task 5** | Apa kredensial (`user:pass`) yang digunakan untuk mengautentikasi ke endpoint tersebut? | `NGT9xLm2Qp8vKr4Wz7Yc1Bn5Md3Fs6Hj8Ga2Te4Yu9Io1Pa7Sd3Fg5Hj8Kl2Zx9Cv4Bn6Mq1We3Rt5Yu:s` |
| **Task 6** | Apa alamat IP eksternal yang mengirim request kompromi awal ke endpoint `/api/v2/ledger`? (`container.log`) | `203.0.113.89` |
| **Task 7** | Apa ID rekaman dan judul (*title*) yang dibuat oleh workflow `/api/v2/ledger` saat insiden terjadi? | `LDG-2074, Unassigned` |
| **Task 8** | Kapan waktu kedaluwarsa (*expiry time* dalam UTC) dari token JWT Service Account Kubernetes (`ledger-sa`) yang dipanen ke memori? | `2028-06-29 03:29:09` |
| **Task 9** | Apa nama thread JVM yang disamarkan (*masqueraded thread*) untuk menjalankan aktivitas latar belakang di dalam kontainer? | `G1 Conc#9` |
| **Task 10** | Apa path lengkap dari file arsip staging yang dibuat di dalam memori bersama (`/dev/shm`)? | `/dev/shm/.pulse-shm/.diag-bundle.tar.gz` |

---

## Cara Menjalankan Generator & Solver Verifikasi

```bash
# 1. Menghasilkan ulang arsip barang bukti CRIU checkpoint
python3 generate_solarflare_checkpoint.py

# 2. Menjalankan solver verifikasi forensik mandiri
python3 verify_solarflare.py
```
