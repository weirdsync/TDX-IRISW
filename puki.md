# IRISW: catatan lapangan untuk audit jalur pesan

Catatan ini merangkum hambatan yang benar-benar terasa saat memakai IRISW untuk mencari jalur crash dari pesan masuk. Fokusnya bukan menambah lebih banyak tombol inspeksi runtime, tetapi menghubungkan bukti statis DEX dengan bukti lokal dari pesan dan runtime secara aman dan bisa diulang.

## Yang sudah membantu

- `doctor` dan `compat --live` cepat memastikan target, versi WhatsApp, root, injector, dan keadaan perangkat. Ini langsung menghindari asumsi bahwa dump DEX lama cocok dengan build aktif.
- Indeks DEX dan `classes search` lintas 15 DEX berguna untuk orientasi awal tanpa harus mengekstrak ulang APK.
- Snapshot database read-only dengan refresh WAL memberi tempat untuk memeriksa apakah pesan tersimpan, setelah uji yang memang sudah dilakukan.
- JSON API dan output terstruktur memudahkan automasi; pemisahan `observe`/`skip`/`crash` juga jelas, walau mode `crash` tentu bukan alat pencarian awal.

## Hambatan dan perubahan yang paling bernilai

### 1. Tampilkan provenance build pada setiap hasil DEX

Pada sesi ini IRISW menunjukkan build aktif **2.26.49.97 / versionCode 264909700**, sementara dump audit terdahulu adalah **2.26.47.82**. `classes search` menunjukkan metadata indeks APK aktif, tetapi hasil pencarian tidak secara otomatis menegaskan bahwa temuan yang dibuka berasal dari APK yang sama, dan tidak menyediakan ekspor ringkas untuk menyamakan dump eksternal.

Tambahkan header metadata yang ikut pada semua hasil `classes search/inspect`: package, version name/code, SHA-256 APK, ukuran APK, waktu pembuatan indeks, dan daftar DEX. Sediakan juga ekspor indeks metode/instruksi yang stabil (JSON/JSONL), supaya skrip audit lokal bisa memakai satu sumber DEX dan tidak diam-diam membaca folder dump lama.

### 2. Pencarian DEX belum menyediakan alur audit lintas metode

Pencarian nama kelas berguna, tetapi audit ini perlu bergerak dari parser pesan → pemanggil → operasi JSON/crypto → catch di pemanggil atas. Saat ini alur tersebut tersebar antara `classes search`, `classes inspect`, dan skrip eksternal seperti `dump.py`/`xrefany.py`; outputnya perlu dirangkai manual dan rawan salah versi.

Tambahkan perintah analisis statis offline, misalnya `classes calls` dan `classes trace`, untuk:

- mencari call-site berdasarkan signature penuh (termasuk overload), bukan hanya teks nama;
- menampilkan caller/callee dan offset instruksi DEX;
- menampilkan register sumber untuk argumen call sejauh bisa dipulihkan;
- memperlihatkan try-range yang mencakup call-site beserta tipe catch;
- menandai batas analisis (virtual dispatch, reflection, native, callback/asynchronous) alih-alih mengarang rantai lengkap.

Hasilnya harus menyertakan nama DEX dan signature penuh agar bisa diverifikasi kembali dengan disassembler.

### 3. Perlu pencarian sink yang dapat dipadukan dengan reachability

Untuk jalur pesan, pencarian pola sink seperti `JSONObject.getString`, `Cipher.doFinal`, `Mac.doFinal`, decoder Base64, parser protobuf, dan alokasi berbasis panjang akan menghasilkan banyak false positive bila hanya melaporkan pemanggilan tanpa `try` lokal. `try: 0` bukan bukti crash; exception mungkin ditangkap di caller, atau kode mungkin tidak terjangkau dari pesan.

Sediakan laporan kandidat yang terpisah jelas menjadi **sink**, **asal data**, **reachability yang diketahui**, **cakupan catch lokal**, dan **catch/callback atas yang belum terlacak**. Jangan memberi label “crash” berdasarkan ketiadaan try-range saja. Filter dan skor hanya alat triase; bukti input-to-sink tetap harus terlihat.

### 4. Tambahkan pembanding pesan tersimpan tanpa mengekspor isi privat

Setelah pesan uji memang diterima, langkah berikutnya adalah memastikan tipe pesan, baris database terkait, dan apakah teks parameter tersimpan utuh. IRISW bisa membaca snapshot, tetapi penautan antara satu pesan, `message_ui_elements`, tipe pesan, dan identifier pesan belum menjadi satu laporan ringkas.

Tambahkan mode laporan berbasis `message._id`/key id yang memperlihatkan relasi tabel dan metadata relevan (tipe, arah, timestamp, tabel anak yang terkait), dengan nilai teks sensitif disamarkan secara default. Pengguna dapat meminta dump nilai mentah secara eksplisit untuk data miliknya sendiri. Jangan membuat fitur yang mengirim pesan atau membuat payload.

### 5. Bukti runtime harus aman secara default dan menyebut risikonya per operasi

README mencatat bahwa hooks `skip` dan `crash` tersedia, dan inspeksi field objek eksperimental dapat menjatuhkan ART pada build ini. Untuk audit crash, UI/API sebaiknya menonjolkan bahwa operasi tertentu mengubah perilaku proses. Tambahkan konfirmasi eksplisit pada mode `crash`, tampilkan ringkasan kelas/metode dan proses target sebelum memasang hook, serta catat event attach/detach dan hook aktif dalam laporan.

Prioritaskan hook `observe` yang sempit pada metode yang telah ditelusuri, dengan pembatas jumlah event dan redaksi argumen. Hindari menangkap isi pesan, token, key, atau objek besar tanpa opsi eksplisit; inspeksi field tetap opt-in.

### 6. Buat impor artefak offline eksplisit

Audit sering mengandalkan DEX hasil ekstraksi dan logcat yang sudah ada. Akan sangat membantu bila IRISW dapat membangun indeks dari APK/DEX lokal yang dipilih, bukan hanya APK pada perangkat, lalu menandai sumber indeks sebagai `device` atau `local` dan menyimpan hash-nya. Ini memungkinkan pemeriksaan build lama tanpa memasang atau menjalankan APK tersebut.

Untuk logcat, dukung impor file lokal dengan filter PID/package dan korelasi waktu, bukan pengambilan otomatis yang mengasumsikan log yang sedang tampil masih terkait dengan pengujian terakhir. Simpan sumber dan waktu log dalam laporan.

### 7. Perjelas perbedaan snapshot, live state, dan batas runtime

`db refresh` menyalin database/WAL pada waktu tertentu; hasil snapshot bukan keadaan real-time setelah pesan baru. `runtime attach` perintah CLI juga berumur satu proses, jadi attach lalu perintah CLI kedua bukan sesi persisten. Fakta ini ada di README, tetapi mudah terlewat saat investigasi.

Tampilkan timestamp snapshot dan umur snapshot di setiap hasil query/report. Jika runtime tidak terpasang persisten, berikan pesan CLI yang menyebut bahwa attach berakhir saat proses keluar dan arahkan ke alur `serve` yang sudah terdokumentasi. Tandai data sebagai `snapshot`, `live`, atau `stale` pada output JSON.

## Urutan implementasi yang disarankan

1. **Provenance DEX/APK** pada semua output pencarian dan inspeksi; ini mencegah kesimpulan lintas versi.
2. **Call-site + try/catch view** lintas DEX; ini mengurangi bolak-balik skrip dan false positive.
3. **Laporan korelasi pesan ↔ tabel anak** dengan redaksi default.
4. **Impor APK/DEX/log lokal** untuk audit build lama tanpa mengubah perangkat.
5. **Runtime observe yang dibatasi** dan pelindung UI untuk operasi yang dapat mengubah atau menjatuhkan target.

## Batas yang perlu dipertahankan

- Temuan statis tidak boleh disebut crash terkonfirmasi tanpa bukti alur input dan, bila klaim runtime dibuat, reproduksi runtime yang tercatat.
- Tidak adanya try-range lokal bukan berarti exception tidak tertangkap di lapisan atas.
- Analisis graph harus menampilkan ketidakpastian pada virtual dispatch, reflection, JNI, callback, dan worker queue.
- Mode runtime yang sengaja memodifikasi perilaku proses harus tetap terpisah dari inspeksi read-only dan tidak pernah menjadi default.
- Snapshot, report, event hook, dan log dapat berisi data pribadi; redaksi dan penyimpanan lokal harus menjadi default.

## Pengalaman sesi ini, singkatnya

Bagian terbaik IRISW adalah cepat menjawab “build apa yang sedang hidup, dan apa yang ada di DEX-nya?”. Bagian yang masih menghambat adalah jawaban untuk “apakah nilai dari pesan ini benar-benar mencapai sink ini, dan siapa yang menangkap exception-nya?”. Selama pertanyaan kedua masih perlu dirangkai dari banyak alat dan dump yang berbeda, hasil triase mudah tercampur versi dan terlalu mudah menganggap kandidat sebagai crash. Prioritas produk yang tepat adalah provenance dan navigasi bukti, bukan lebih banyak aksi destruktif di runtime.
