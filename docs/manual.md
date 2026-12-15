# Sophos Info (`sophosinfo`) - Manual Penggunaan

> Versi didokumentasikan: **0.3.3** · Status plugin: **0.3.3 (final)** · Disusun: 2026-12-15

## 1. Ringkasan

Plugin **Sophos Info** menghubungkan endpoint **Sophos Central** dengan aset **Computer** di GLPI. Plugin membaca endpoint, alert terbuka, lisensi, dan event dari Sophos Central, menyimpan salinan **baca-saja** di GLPI, lalu menampilkannya di halaman plugin dan di tab aset Computer. Plugin **tidak pernah menulis atau mengubah apa pun di Sophos Central**.

Plugin dapat menjawab pertanyaan berikut:

- Computer mana yang sudah memiliki endpoint Sophos, dan mana yang belum.
- Endpoint Sophos mana yang belum cocok dengan Computer di GLPI.
- Endpoint mana yang sehat, mencurigakan, bermasalah, atau sudah lama tidak terlihat.
- Endpoint mana yang tidak punya protection package, atau paketnya perlu di-upgrade.
- Lisensi mana yang menutup server, workstation, atau keduanya, dan kapan berakhir.

Untuk setiap Computer yang tertaut, plugin memelihara **satu baris "Sophos Central"** pada tab inti **Antivirus**. Baris milik GLPI Agent tidak pernah disentuh.

## 2. Navigasi & lokasi menu

Buka **ICT Tools → Sophos Info**. Item menu yang tampil bergantung pada hak akses profil (lihat bagian 3).

| Halaman | Kegunaan |
|---|---|
| **Overview** | Ringkasan **Servers** dan **Workstations**, lisensi, dan catatan cakupan entity |
| **Endpoints** | Daftar endpoint Sophos dengan filter, urutan, paging, dan ekspor CSV |
| **Coverage** | Daftar yang perlu ditinjau, keputusan pencocokan (Accept / Reject / link / Unlock), dan lisensi paket |
| **Alerts** | Alert terbuka Sophos Central, hanya ditampilkan |
| **Manual** | Manual ini |
| **Settings and connections** | Koneksi, opsi, Licence coverage, dan sinkronisasi (perlu hak konfigurasi) |

Pada item **Computer**, bagian **Sophos** tampil di tab aset bersama **ICT Tools** (lihat bagian 7).

Pengaturan dibuka dari **Setup → ICT Tools → Sophos Info**, atau lewat ikon wrench pada **Setup → Plugins**. Pengguna yang punya hak plugin tetapi tidak punya hak Setup GLPI memakai item **Settings and connections** pada menu plugin.

## 3. Hak akses

Atur di **Administration → Profiles → (pilih profile) → tab Sophos Info**. Ada dua hak yang berdiri sendiri.

| Label hak | Pilihan | Isi |
|---|---|---|
| **Configuration and link decisions** | **Read**, **Update** | Bagian Setup, koneksi, opsi, Test connection, Sync now, Licence coverage, dan keputusan pencocokan |
| **Pages and Computer section** | **Read** | Halaman plugin, Manual, bagian Sophos pada Computer, dan search options Computer |

Rincian per halaman, sesuai pemeriksaan di kode:

| Tindakan | Hak yang diperlukan |
|---|---|
| Overview, Endpoints, Coverage, Alerts, Manual, bagian Sophos pada Computer | **Pages and Computer section** - **Read** |
| Melihat Setup, daftar koneksi, dan halaman koneksi | **Configuration and link decisions** - **Read** |
| Menyimpan opsi, menambah atau mengubah atau menghapus koneksi, **Test connection**, **Sync now**, menyimpan Licence coverage | **Configuration and link decisions** - **Update** |
| Accept, Reject, link ke Computer, No Computer, Unlock | **Configuration and link decisions** - **Update** |
| **Mark as exception** dan **Remove exception** (Coverage) | **Configuration and link decisions** - **Update** |
| **Create ticket** dari temuan Sophos | **Pages and Computer section** - **Read** dan hak GLPI **Ticket - Create**, serta akses baca ke Computer-nya |

Catatan:

- Tidak ada bit **Create** atau **Delete** terpisah. Membuat koneksi baru dan menghapusnya memerlukan **Update**. Dengan hanya **Read**, form Setup tampil tetapi tombol aksinya tidak.
- Tombol keputusan di **Coverage** hanya tampil bagi pengguna dengan **Update**.
- Super-Admin menerima kedua hak. Hak GLPI biasa (entity, Computer) tetap berlaku: pengguna hanya melihat data pada entity yang dapat diaksesnya.

## 4. Pengaturan

### Prasyarat

- Kredensial API Sophos Central tingkat **tenant** dengan peran **Service Principal Read-Only**, dibuat di Sophos Central pada **Global Settings > API Credentials Management**. Kredensial tingkat organisation atau partner **tidak didukung**.
- HTTPS keluar (port 443) dari server GLPI ke:
  - `id.sophos.com`
  - `api.central.sophos.com`
  - host **data region** tenant, `api-<region>.central.sophos.com`. Nama persisnya ditampilkan oleh **Test connection**.
- GLPI 11.0 sampai 11.99 dan PHP 8.2 atau lebih baru.

### Koneksi

Satu koneksi mewakili satu tenant Sophos Central. Tambahkan dari **Setup → ICT Tools → Sophos Info**, bagian **Add a connection** (isi **Name**, **Owner entity**, **Client ID**, **Client secret**), lalu buka halaman koneksi untuk mengatur entity lain.

| Field | Keterangan |
|---|---|
| **Name** | Nama pembeda koneksi |
| **Owner entity** | Entity pemilik koneksi; menentukan juga cakupan pencocokan (lihat peringatan di bawah) |
| **Child entities** | Bila dicentang, entity di bawah owner ikut dicakup |
| **Added entities** | Entity tambahan di luar owner; tiap baris dapat disertai "Child entities". Computer di entity ini ikut dicocokkan pada sinkronisasi berikutnya |
| **Active** | Koneksi nonaktif tidak disinkronkan |
| **Client ID** | ID kredensial API (huruf, angka, dan tanda hubung) |
| **Client secret** | Secret kredensial. Disimpan terenkripsi dan **tidak pernah ditampilkan lagi**; field menampilkan "Stored - leave blank to keep". **Kosongkan untuk mempertahankan secret yang tersimpan** |

Alamat tenant dan data region tidak diketik; keduanya dibaca dari Sophos (whoami) dan ditampilkan sebagai **Data region**.

> **PERINGATAN - cakupan entity.** Endpoint hanya dicocokkan dengan Computer **di dalam entity koneksi** (owner entity, child entities bila dicentang, dan Added entities). Jika koneksi dimiliki sub-entity, misalnya `Root > Unit A`, Computer di entity lain **tidak pernah ditautkan**, dan sebagian besar workstation tampak **tidak tertaut**.
>
> Rekomendasi: pilih **Owner entity = Root Entity** dengan **Child entities** dicentang, atau tambahkan entity yang diperlukan pada **Added entities**.

### Test connection

Tombol **Test connection** ada di tiap baris koneksi (perlu hak **Update**). Tes memperoleh token, membaca whoami, lalu membaca satu endpoint dari host data region. Hasil berhasil berbunyi "Connected: Sophos ..., data region ...".

Pesan **"Signed in, but the data region host ... could not be read"** berarti login berhasil (`id.sophos.com` dan `api.central.sophos.com` terjangkau), tetapi host data region yang disebut pada pesan tidak dapat dibaca. Sinkronisasi membutuhkan HTTPS keluar ke host itu: minta aturan firewall atau proxy diizinkan untuk host tersebut.

### Opsi

Bagian **Settings**:

| Opsi | Keterangan |
|---|---|
| **Days before an endpoint counts as not seen** | 1 sampai 365 hari. Endpoint yang lebih lama tidak terlihat masuk daftar Coverage dan baris Antivirus-nya ditandai tidak up to date |
| **Propose links found by IP address only** | Mengaktifkan proposal berdasarkan IP. IP tidak pernah menautkan otomatis |
| **More placeholder serial numbers to ignore** | Satu serial per baris (maksimal 50 baris, 64 karakter). Serial umum seperti "To be filled by O.E.M." selalu diabaikan |
| **Manufacturer of the Antivirus row** | Manufacturer pada baris Antivirus; pilihan kosong berarti "Automatic: a Manufacturer named "Sophos", if any" |
| **Ticket template for findings** | Opsional (sejak 0.3.0). Template tiket untuk tiket yang dibuat dari temuan Sophos. Predefined field-nya (kategori, teknisi, grup, urgensi, dan sebagainya) diterapkan ke tiket. Field **mandatory** yang tidak di-predefine membuat tiket ditolak dengan pesan yang menyebut field tersebut. Kosong berarti tanpa template (default entity berlaku) |

### Licence coverage

Tabel **Licence coverage** menampilkan tiap lisensi (**Product**, **Ends**, **Covers**). Pilihan **Covers**: **Default from the name**, **Workstations**, **Servers**, **Both**, **Neither**. Default diambil dari nama produk ("Server"). Pilihan manual dipertahankan oleh setiap sinkronisasi; pilih "Default from the name" untuk melepasnya. Tanggal akhir lisensi yang menutup jenis endpoint dipakai sebagai expiration pada baris Antivirus; hasilnya mengikuti sinkronisasi berikutnya.

Lisensi dimiliki **entity pemilik koneksinya**. Bila daftar kosong dan halaman berbunyi "No licence in the active entities...", itu belum tentu berarti lisensi belum dibaca: pindah ke entity pemilik koneksi (misalnya Root Entity, dengan sub-entities) lalu buka kembali halaman ini.

### Sync now

**Sync now** (bagian **Synchronisation**) **hanya mengantrekan** automatic action **Sync**. Sinkronisasi berjalan pada tick automatic actions berikutnya, bukan di halaman itu. Bila automatic action nonaktif, muncul peringatan agar mengaktifkannya di **Setup → Automatic actions**.

### Status sinkronisasi pada daftar koneksi

Kolom **Last synchronisation** menampilkan **OK**, **Failed** (disertai alasan), **Running**, atau **Never**, ditambah ringkasan jumlah. Dua baris tambahan berkaitan dengan event:

- **Events read ...**: waktu pembacaan event terakhir yang berhasil.
- **Events: ...**: alasan bila langkah event gagal atau dilewati. Kegagalan langkah event **tidak** menggagalkan sinkronisasi utama.

## 5. Panduan penggunaan

### Cakupan entity dan tempat data dihitung

Selain peringatan pada bagian 4, perhatikan bagaimana record dicatat ke entity:

- Endpoint yang **tertaut** mengikuti entity **Computer**-nya.
- Endpoint yang **tidak tertaut** dan **lisensi** mengikuti entity **pemilik koneksi**.

Karena itu angka pada Overview, Endpoints, dan Coverage mengikuti entity aktif pengguna. Untuk melihat seluruh tenant, bekerja dari entity pemilik koneksi dengan **sub-entities** disertakan. Angka yang tampak berkurang setelah berpindah entity bukan kehilangan data. Overview menuliskan catatan ini di halamannya.

### Urutan pencocokan

Plugin mencocokkan endpoint dengan Computer dalam urutan berikut:

1. **Hostname**: nama pendek, tidak peka huruf besar-kecil.
2. **Serial number**: serial placeholder diabaikan.
3. **MAC address**: MAC yang dipakai beberapa Computer diabaikan.
4. **IP address**: hanya **proposal**, bukan tautan otomatis.

Endpoint yang cocok dengan beberapa Computer **tidak** ditautkan diam-diam; endpoint ini ambigu dan perlu dipilih manual di **Coverage**.

### Keputusan di Coverage

Pada daftar **Proposals and ambiguous**, pengguna dengan hak **Update** melihat tombol:

- **Accept**: menerima proposal.
- **Reject**: menolak proposal.
- **Link to ...** (atau pilihan Computer lalu **Link**): memilih Computer untuk endpoint ambigu atau tanpa tautan.
- **No Computer**: melepas tautan (unmap).
- **Unlock**: melepas kunci keputusan; sinkronisasi berikutnya menautkan endpoint itu lagi.

Accept, Reject, pilih Computer, dan unmap **mengunci** keputusan: sinkronisasi berikutnya tidak menimpanya. Computer yang dipilih harus dapat dibaca pengguna dan berada di dalam cakupan entity koneksi. Daftar **Locked links to check** memuat tautan terkunci yang kini bertentangan dengan data terbaru (misalnya hostname berubah); tautan itu tetap seperti yang diputuskan sampai diubah. Baris Antivirus mengikuti keputusan pada sinkronisasi berikutnya.

### Overview

Dua blok, **Servers** dan **Workstations**, masing-masing berisi:

- **Endpoints in Sophos** (total) dan **Platform** (Windows, Linux, macOS; menaut ke daftar terfilter).
- **With protection installed** (protected), **Linked to a GLPI Computer**, dan **Not linked**.
- **Health**: good, suspicious, bad, unknown.
- **Protection package**: jumlah per paket dan status.
- **Open alerts** dan **Licence** (akhir lisensi, atau "none chosen - see Setup").

Di atasnya ada bagian **Licences** (kuota terpakai, tanggal akhir, sisa hari) dan catatan cakupan entity. Bila tidak ada lisensi pada entity aktif, halaman menyarankan berpindah ke entity pemilik koneksi.

### Endpoints

Saklar **Servers / Workstations / All**. Setiap kelompok filter berupa **button group** kecil: nilai yang dipilih disorot, dan **mengklik nilai yang sedang disorot sekali lagi menghapus filter itu**. Kelompok filter pada Endpoints:

| Filter | Pilihan |
|---|---|
| **Platform** | Windows, Linux, macOS |
| **Health** | good, suspicious, bad, unknown |
| **Link** | linked to a Computer, not linked |
| **Last seen** | **not seen for N days** (N dari opsi **Days before an endpoint counts as not seen**) |
| **Seen within** | 1, 7, 30, atau 90 hari |
| **Package** | none assigned, upgradable, no longer offered |

Filter dapat digabung, dan tombol **Clear filters** (tampil bila ada filter aktif) mengosongkan semuanya sekaligus. Kolom dapat diurutkan, daftar dibagi per halaman, dan **Export CSV (whole list)** mengekspor seluruh daftar dengan filter yang sedang aktif.

**Seen within N days** adalah kebalikan dari "not seen for N days": hanya endpoint yang terlihat Sophos dalam N hari terakhir yang ditampilkan. Endpoint yang **belum pernah terlihat** tidak ikut. Filter ini dapat digabung dengan filter lain, termasuk "not seen for N days" (hasilnya endpoint yang terakhir terlihat antara N hari lalu dan batas "not seen", misalnya Seen within 30 days + not seen for 7 days = terakhir terlihat 8 sampai 30 hari lalu; bila N tidak lebih besar dari batas "not seen", daftar kosong). Hanya empat nilai hari di atas yang diterima.

**Tidak ada kotak pencarian teks bebas**, dengan sengaja, karena aturan firewall (WAF) di lingkungan ini memblokir teks bebas pada permintaan.

### Coverage

Setiap daftar menampilkan "N of M", dan ekspor CSV. Daftar endpoint dapat difilter **Platform** dan **Seen within** (1, 7, 30, atau 90 hari), keduanya berupa button group seperti pada Endpoints (klik lagi untuk menghapus), dan saklar Servers / Workstations / All berlaku. Daftarnya:

| Daftar | Isi |
|---|---|
| **Computers without Sophos** | Computer (bukan deleted, bukan template) yang tidak tertaut ke endpoint dan **bukan pengecualian**. Proposal tidak dihitung sebagai tautan. Pengguna dengan hak Update melihat form **Mark as exception** pada tiap baris |
| **Endpoints without a Computer** | Endpoint Sophos tanpa Computer yang ditemukan lewat hostname, serial, MAC, atau IP |
| **Proposals and ambiguous** | Proposal IP dan endpoint ambigu; tempat keputusan dibuat |
| **Not seen for N days** | Endpoint yang lama tidak terlihat |
| **Locked links to check** | Tautan terkunci yang bertentangan dengan data terbaru |
| **No protection package** | Endpoint tanpa protection package; tetapkan paket di Sophos Central |
| **Package to upgrade** | Endpoint yang paketnya "upgradable" (misalnya paket sensor saja) atau sudah tidak ditawarkan tenant |
| **Findings and tickets** | Sejak 0.3.0. Satu baris per Computer per temuan, dengan tiket terbukanya atau tombol **Create ticket**. Filter **Finding** dan saklar Servers / Workstations / All berlaku |
| **Exceptions** | Sejak 0.3.0. Computer yang ditandai tidak dapat dipasangi Sophos, beserta alasan, keterangan, siapa, dan kapan; tombol **Remove exception** |

#### Tiket dari temuan Sophos

Sejak 0.3.0, tiket untuk temuan Sophos **dibuat manual** oleh orang dengan tombol. Tidak ada tiket otomatis. Lima temuan dinilai per Computer pada sinkronisasi terakhir, lewat endpoint tertaut yang paling baru terlihat (sama dengan baris Antivirus-nya):

| Temuan | Kapan berlaku |
|---|---|
| **Health bad** | Health keseluruhan endpoint "bad" |
| **Open high-severity alert** | Ada alert terbuka dengan severity high pada salah satu endpoint tertaut |
| **Tamper protection off** | Tamper protection mati |
| **No protection package** | Endpoint tanpa protection package |
| **Not seen recently** | Tidak terlihat lebih lama dari batas "Days before an endpoint counts as not seen", atau belum pernah terlihat |

Tombol **Create ticket** ada di **Coverage → Findings and tickets** dan di blok **Findings** pada bagian Sophos di Computer. Sebelum membuat tiket, server memeriksa:

- hak **Ticket - Create**;
- bahwa Computer dapat dibaca;
- bahwa temuan masih berlaku;
- bahwa belum ada tiket terbuka dari Sophos Info untuk Computer dan temuan yang sama. Bila sudah ada, halaman langsung membuka tiket itu dan tidak membuat tiket baru.

Tiket yang dibuat:

- bertipe **Incident**, di entity Computer, dengan Computer tertaut;
- judulnya "Sophos: <temuan> - <Computer>";
- isinya ringkasan nilai dari sinkronisasi terakhir, berupa teks sederhana tanpa tautan.

Selama tiket terbuka (status New, Assigned, Planned, atau Waiting), baris temuan menampilkan **Ticket #N**. Sophos Info tidak pernah mengubah, menyelesaikan, atau menutup tiket.

#### Pengecualian: Computer yang tidak dapat dipasangi Sophos

Sejak 0.3.0, Computer yang memang tidak dapat dipasangi agent (misalnya host **HCI**) dapat ditandai sebagai **pengecualian**:

1. Buka **Coverage → Computers without Sophos**.
2. Pada baris Computer, pilih **alasan**: HCI / hypervisor host, Appliance or embedded system, Operating system not supported by Sophos, Vendor support forbids an agent, atau Other.
3. Isi **keterangan**. Keterangan wajib, 3 sampai 200 karakter, dan hanya boleh berisi huruf, angka, spasi, dan `. , : ; ( ) / # & + ' _ -`. Tag, tanda kutip, dan URL ditolak karena aturan WAF.
4. Klik **Mark as exception**.

Computer itu pindah ke daftar **Exceptions**. Di sana alasan, keterangan, siapa yang menandai, dan kapan ditampilkan. Bagian Sophos pada Computer juga menampilkan alasannya. Pengecualian tidak dihitung sebagai "Computers without Sophos", baik di halaman maupun di API untuk KRI. **Remove exception** mengembalikan Computer ke daftar semula. Diperlukan hak **Configuration and link decisions - Update**.

#### Resep: Computer yang belum diinventarisasi GLPI

1. Buka **Coverage → Endpoints without a Computer**.
2. Pilih **Workstations** pada saklar, lalu **Seen within → 7 days**.
3. Klik **Export CSV**.

Hasilnya daftar mesin yang **aktif** (terlihat Sophos dalam 7 hari terakhir) tetapi belum punya Computer di GLPI, sehingga cocok sebagai daftar kerja untuk rollout **GLPI Agent**. Setelah agent melapor, sinkronisasi berikutnya menautkan endpoint itu.

Kebalikannya, daftar **Not seen for N days** (atau **Endpoints → Last seen**) memuat perangkat yang sudah lama tidak terlihat: dasar untuk membersihkan perangkat usang di Sophos Central (pembersihan dilakukan di Sophos Central, bukan di plugin ini).

### Alerts

Alert terbuka seperti yang dicatat Sophos Central: **Raised**, **Severity**, **Category**, **Description**, **Endpoint**, **GLPI Computer**. Ada saklar Servers / Workstations / All (**All** mencakup alert tingkat tenant tanpa endpoint), filter **Severity** (button group; klik nilai yang disorot untuk menghapusnya), dan ekspor CSV. Halaman ini **hanya menampilkan**; penanganan alert dilakukan di Sophos Central.

## 6. Automatic actions

Automatic action **Sync** ("Synchronise Sophos Central endpoints, alerts and licences") berjalan **tiap jam** pada mode external.

- Sinkronisasi bersifat **semua atau tidak sama sekali per koneksi**: endpoint, alert, dan lisensi dibaca lebih dulu, lalu diterapkan dalam satu transaksi. Bila pembacaan gagal atau tidak lengkap, salinan sebelumnya **dipertahankan**.
- Kegagalan satu koneksi tidak menghentikan koneksi lain.
- Setelah data utama berhasil, **event** dibaca dari posisi terakhir (cursor). Sophos menyimpan event hanya **24 jam**; jeda lebih dari itu membuat event yang terlewat hilang dan tidak dapat dipulihkan. Maksimal 30 halaman (30.000 event) per run; sisanya dibaca run berikutnya.
- Permintaan yang macet (kurang dari 1 KB/s selama 30 detik) dibatalkan. Permintaan GET yang tidak mendapat jawaban HTTP dicoba ulang dua kali. Error HTTP dan permintaan token tidak dicoba ulang. Koneksi dibatasi 15 detik dan total 120 detik.

## 7. Integrasi dan data

### Tab Antivirus

Pada setiap Computer yang tertaut, plugin memelihara satu baris **Sophos Central**:

| Kolom | Nilai |
|---|---|
| **Version** | Versi protection (produk) pada endpoint |
| **Active** | Terisi bila endpoint **protected** (protection terpasang) |
| **Up to date** | Terisi bila endpoint terlihat dalam N hari terakhir **dan** service-nya sehat |
| **Expiration** | Tanggal akhir lisensi yang menutup jenis endpoint itu (server atau workstation); kosong bila lisensi perpetual atau tidak ada |
| **Signature version** | **Selalu kosong**, karena API Sophos tidak menyediakan versi signature |

Sejak 0.3.1, kolom **Last update** (`date_mod`) baris ini diperbarui **pada setiap sinkronisasi yang berhasil**. Ini berlaku juga bila tidak ada nilai yang berubah, sehingga tanggal itu menunjukkan kapan data terakhir dikonfirmasi oleh Sophos. Hanya tanggal yang ditulis, tanpa baris baru di riwayat (history) Computer. Bila sinkronisasi koneksi itu gagal, tanggalnya **tidak** diperbarui, sehingga sinkronisasi yang macet terlihat dari tanggal yang menua. Perubahan nilai tetap ditulis seperti biasa dan tercatat di riwayat.

Baris dihapus bila Computer tidak lagi tertaut. Baris dari **GLPI Agent tidak pernah disentuh**. Bila beberapa endpoint tertaut ke satu Computer (mesin yang di-image ulang atau di-clone), baris mengikuti endpoint yang terakhir terlihat.

### Protection package

Protection package adalah paket lisensi Sophos yang ditetapkan pada endpoint, misalnya **XDR** atau **XDR Sensor**. Status: **assigned**, **upgradable**, **unassigned** (ditampilkan "none assigned"). Paket yang tidak lagi dapat ditetapkan tenant diberi tanda **no longer offered**. Paket tampil di Endpoints, Coverage, Overview, dan bagian Sophos pada Computer.

### Bagian Sophos pada Computer

Tab **ICT Tools** pada Computer, bagian **Sophos**, menampilkan untuk tiap endpoint tertaut (dengan cara tautnya: by hostname, by serial number, by MAC address, by IP address accepted by a person, atau by a person, serta tanda "locked"):

- **Health** (dengan threats dan services), **Services not running**
- **Protection** (installed / not installed) dan versinya
- **Protection package**, **Products**
- **Tamper protection**, **Isolation**, **Online**
- **Last seen**, **Operating system**
- **Sophos group** dan user login terakhir
- **Note** bila Sophos menandai endpoint sebagai cloned
- **Open alerts**: lima alert terbaru, dengan tautan **All alerts**
- **Recent events**: **maksimal 5 tipe event**, satu baris per tipe dengan kejadian terbaru, dan keterangan "N times since ..." bila tipe itu berulang

Sejak 0.3.0, sebelum **Open alerts** ada blok **Findings**: temuan Computer ini, masing-masing dengan tiket terbukanya (**Ticket #N**) atau tombol **Create ticket** (lihat "Tiket dari temuan Sophos").

Bila belum ada endpoint tertaut, bagian ini menyarankan membuka Sophos Info → Coverage. Bila Computer ditandai sebagai pengecualian, bagian ini menampilkan alasan dan keterangannya.

### Search options Computer

- **Sophos - Health**
- **Sophos - Last seen**
- **Sophos - Link method**

### API baca untuk plugin suite lain

Bagian ini untuk administrator. Sejak 0.2.0, plugin menyediakan API baca publik `GlpiPlugin\Sophosinfo\Api` (`Api::VERSION` = 1) bagi plugin lain dalam suite. Pemanggil pertamanya adalah **grcbridge**, yang menulis KRI di grcmanager: persentase coverage, persentase endpoint tidak sehat (unhealthy), dan persentase endpoint lama tidak terlihat (stale).

| Method | Isi |
|---|---|
| `coverageSummary(entityIds, kind)` | Angka untuk tepat entity yang diberikan; `kind` = server, workstation, atau all. Berisi: jumlah endpoint dan Computer tertaut, **Computers without Sophos**, health (good, suspicious, bad, unknown), stale (beserta jumlah hari batasnya), tanpa package, tamper protection mati, open alerts per severity (high, medium, low), waktu sinkronisasi (`synced_at`), dan `sync_ok` |
| `ticketSummary(entityIds)` | Sejak 0.3.0 (`Api::REVISION` 2). Tiket terbuka yang dibuat dari temuan Sophos pada entity tersebut: jumlah per temuan, total, daftar (nomor tiket, temuan, waktu dibuka, status) dari yang terbaru, `synced_at`, dan `sync_ok`. Dipakai grcbridge untuk KRI "Sophos open tickets" |
| `computerStatus(computersId)` | Status Sophos satu Computer: health, last seen, stale atau tidak, tamper protection, status package, open alerts per severity, `synced_at`, dan `sync_ok`; `null` bila Computer tidak punya endpoint tertaut |

Sifat API:

- **Hanya membaca salinan (cache) dari sinkronisasi terakhir**: tidak ada panggilan ke Sophos dan tidak ada penulisan.
- Hanya mengembalikan **jumlah dan flag**: tidak pernah nama, alamat, user, atau id Sophos.
- Cakupan adalah entity yang diberikan pemanggil, tanpa pembatasan sesi dan tanpa sub-entity otomatis.
- Setiap Computer dihitung **satu kali**, lewat endpoint tertaut yang paling baru terlihat (sama dengan baris Antivirus-nya).
- Tidak melempar error: bila gagal, hasilnya `null` atau nol dengan `sync_ok` bernilai false.
- `sync_ok` bernilai **false** bila sinkronisasi terakhir salah satu koneksi yang relevan gagal, atau tidak ada koneksi aktif. Dalam hal itu pemanggil (grcbridge) menandai nilai KRI sebagai **tidak mutakhir** dan tidak menulis angka.

Sejak 0.3.0 `Api::REVISION` bernilai **3** (`Api::VERSION` tetap 1): `coverageSummary` tidak menghitung Computer pengecualian sebagai `computers_without_sophos`, dan kunci baru `computers_excepted` memuat jumlahnya.

Tidak ada tindakan pengguna di Sophos Info untuk API ini. Pemetaan KRI diatur di grcbridge.

### Privasi dan data yang disimpan

Plugin menyimpan salinan data berikut: endpoint (hostname, OS, serial, IP/MAC untuk pencocokan, health, produk, group, **last logged-on user**, waktu terakhir terlihat), alert, lisensi, dan event. Untuk event yang disimpan: tipe, **pesan**, severity, waktu, dan jumlah. **Tidak disimpan** dari event: user id, IP, lokasi, dan file hash. Client secret disimpan terenkripsi dan tidak pernah ditampilkan. Sejak 0.3.0 plugin juga menyimpan tiket yang dibuat dari temuan (Computer, temuan, nomor tiket, pembuat) dan pengecualian coverage (Computer, alasan, keterangan, pembuat, waktu).

## 8. Instalasi & upgrade

Persyaratan: GLPI **11.0** sampai **11.99**, PHP **8.2** atau lebih baru.

**Instal dan upgrade hanya lewat console.** Jangan upgrade dari antarmuka web. Di server GLPI, sebagai user web, jalankan berurutan dan berturut-turut:

```bash
php bin/console glpi:plugin:install sophosinfo --force
php bin/console glpi:plugin:activate sophosinfo
php bin/console cache:clear
```

`install --force` adalah jalur upgrade: hanya menambah tabel dan kolom yang kurang, tidak menghapus data. Dari **0.1.x ke 0.2.0** langkahnya sama (`install --force`, `activate`, `cache:clear`, lalu selfcheck); **tidak ada perubahan skema** sejak penambahan pada 0.1.0-rc4. `cache:clear` diperlukan bila template berubah. Setelah itu, periksa instalasi:

```bash
php plugins/sophosinfo/tools/selfcheck.php
```

Selfcheck memeriksa hak, automatic action, tabel, file bersama suite, kepemilikan baris Antivirus, dan untuk tiap koneksi aktif: token, whoami, serta satu pembacaan endpoint dari host data region.

Setelah pemasangan: buat koneksi (bagian 4), jalankan **Test connection**, aktifkan automatic action **Sync** bila perlu, lalu tunggu atau gunakan **Sync now**. Uninstall menghapus tabel plugin dan baris Antivirus miliknya.

## 9. Troubleshooting

**Timeout, atau Test connection menyebut host data region tidak terbaca.** Login berhasil tetapi pembacaan tenant terhambat. Periksa bahwa `api-<region>.central.sophos.com:443` (host yang disebut pada pesan) diizinkan di firewall dan proxy, dan DNS-nya dapat di-resolve. Pesan kegagalan menyebut host dan path, bukan query.

**Hanya sedikit workstation yang tertaut.** Hampir pasti karena cakupan entity: koneksi dimiliki sub-entity sehingga Computer di entity lain tidak pernah dicocokkan. Ubah **Owner entity** menjadi **Root Entity** dengan **Child entities**, atau tambahkan entity pada **Added entities**; tautan baru muncul pada sinkronisasi berikutnya.

**Lisensi kosong ketika melihat dari sub-entity.** Lisensi milik entity pemilik koneksi. Pindah ke entity itu (dengan sub-entities) untuk melihatnya; Overview menyarankan hal yang sama.

**Signature version kosong.** Memang selalu kosong: API Sophos tidak menyediakannya.

**Endpoint ambigu.** Buka **Coverage → Proposals and ambiguous** dan pilih Computer yang benar; keputusan terkunci.

**Proposal IP tidak muncul.** Pastikan **Propose links found by IP address only** aktif dan endpoint belum tertaut atau ditolak.

**Paket atau tanggal lisensi tampak salah.** Tinjau **Licence coverage**; default berasal dari nama produk.

**Sinkronisasi tidak berjalan.** Periksa automatic action **Sync** (aktif, mode external) dan cron GLPI. **Sync now** hanya mengantrekan.

**Menu tidak muncul.** Logout lalu login lagi setelah aktivasi; periksa hak pada bagian 3.

## 10. Status verifikasi

Versi yang didokumentasikan adalah **0.3.3** (final). Hasil verifikasi yang tercatat:

- Pengujian offline lulus.
- Upgrade di staging dari 0.2.0 ke 0.3.0-rc1 dan ke 0.3.0-rc2 lulus, dengan penelusuran halaman (crawl) **PASS**.
- Uji end-to-end di staging: dua tiket dibuat lewat kode plugin, deduplikasi dan penolakan berjalan, dan `ticketSummary` serta KRI grcbridge memberi hasil yang benar. Data uji dihapus sesudahnya.
- Probe pengecualian di staging dengan data fiktif memberi hasil yang benar.
- 0.3.0-rc1 dan 0.3.0-rc2 terpasang di server produksi dengan selfcheck lulus.
- 0.3.1-rc1: upgrade di staging dari 0.3.0 lulus. Probe di staging memastikan `date_mod` hanya berubah bila koneksi berhasil sync, tanpa baris riwayat baru. Versi ini terpasang di server produksi dengan selfcheck lulus.
- 0.3.2-rc1 (kode bersama suite ConfigTab r7) dan 0.3.2-rc2 (pemuat kode bersama suite r8): upgrade di staging lulus, dengan crawl **PASS**. 0.3.2-rc1 terpasang di server produksi. 0.3.2 tidak mengubah kode, skema, atau Api plugin ini; perubahannya ada di kode bersama suite (kotak "Plugin version" di halaman pengaturan PGN Suite).
- 0.3.3-rc1 (kode bersama suite r9, penanda `nosemgrep` beserta alasannya pada panggilan keluar, dan tes yang mengunci pemeriksaan keamanan URL GLPI): upgrade di staging dari 0.3.2 lulus, dengan crawl **PASS**. 0.3.3 tidak mengubah perilaku, skema, atau Api plugin ini.

Belum tersedia pada versi ini: kredensial organisation atau partner, halaman detail endpoint, kartu dashboard, tiket otomatis (tiket selalu dibuat manual), dan tipe item selain Computer.
