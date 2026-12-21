# Usulan Penyempurnaan TDX-IRISW

Catatan evaluasi setelah audit kode dan pemakaian nyata untuk pengujian anti-ban v2 di clone user 10. Ditulis sebagai backlog, bukan instruksi. Prioritas turun, nomor 1 paling berdampak.

## Yang sudah bagus — jangan dipecah

- Pemisahan lapisan rapi: `root.py` → `target.py` → `features/database.py` → `service.py` → `server.py`. Target sebagai `(package, user_id)` membuat clone jadi kasus biasa.
- Snapshot read-only: `PRAGMA query_only`, authorizer SQLite, timeout query, metadata freshness (`state`, `freshness`, `age_seconds`).
- Redaksi teks default: `include_text=False` di `messaging` dan `service`.
- Runtime defensif: SHA-256 `frida-inject` diverifikasi, versi dipatok, hook punya mode `observe`/`skip`/`crash` berkonfirmasi.
- Test suite tanpa device: fixture APK/DEX sintetis, SQLite palsu, fake root, fake runtime, HTTP harness; 103 test hijau.
- Keamanan API: token per-proses `X-IRISW-Token`, cek Origin, wajib `Content-Type: application/json`, CSP + `X-Frame-Options`, token di-inject via `<meta>` (tanpa inline script).
- Refresh snapshot atomik: salin ke `.tmp`, `PRAGMA quick_check`, `os.replace`; gagal tidak merusak snapshot lama.
- CLI setara dashboard: `--user 10`, output JSON, `doctor`, `compat`, `db`, `messaging`, `classes`.

## Yang kurang — urut dampak

### 1. Tidak ada konsep "sesi" untuk API

`runtime attach` di CLI hidup satu proses; `serve` hidup satu proses. Tidak ada cara menjalankan server di latar, attach sekali, lalu menjalankan perintah CLI/curl berurutan ke sesi yang sama. Investigasi nyata ("attach → pasang hook → kirim pesan → lihat event → detach") harus lewat dashboard atau script Python yang meng-import `IrisW`.

**Tambahkan:**
- `irisw serve --daemon` dengan pidfile + unix socket (atau TCP loopback).
- CLI auto-connect ke daemon yang hidup; fallback ke one-shot bila tidak ada.
- `irisw session status|attach|detach` untuk mengelola sesi dari CLI.

### 2. Ekspor/impor hook dan patch — belum ada konsep patch

FlexDroid punya 23 unit patch anti-ban; IRISW tidak mengenal konsep patch. Data `.json` bisa divalidasi tetapi tidak pernah dibaca.

**Tambahkan:**
- resource pertama kelas satu: `patches` (ID, nama, package, versi build, unit, enabled, checksum).
- `irisw patches list|show|diff|export|import`.
- validasi target terhadap DEX terindeks (`class`/`method`/`params`/`return` harus ada — mesin di `dex.py` sudah siap).
- halaman dashboard untuk toggle unit dan melihat log marker (`antiban body-var ...`).

### 3. Log hook (`tdx.log`) tidak bisa dibaca dari UI maupun diolah

Semua bukti runtime anti-ban ada di `tdx.log` (marker `body-var`, `gks-ay1`, `telemetry-drop`). IRISW tidak mem-parse, tidak menampilkan, tidak memfilter. `logcat` hanya untuk logcat standar.

**Tambahkan:**
- importer `tdx.log` (regex per baris: timestamp, marker, payload; dukung format lama & baru).
- timeline dashboard, filter per marker, ekspor CSV/JSON.
- deteksi marker build (`add=12` = v1, `add=8..20` = v2) untuk verifikasi versi patch.

### 4. Korelasi pesan ↔ tabel anak

`messaging.py` baca `message` dan chat, tetapi `message_addon`, `message_quoted`, `message_thumbnail`, `message_mentions`, `receipt` tidak pernah ditautkan.

**Tambahkan:**
- `messaging message --with-addons`.
- kolom `addon_type` / `quoted_id` di halaman pesan.
- report section "message anatomy".

### 5. Multi-database belum bisa

Snapshot hanya `msgstore` dan `wa`. `companion_devices.db`, `axolotl.db`, `stickers.db`, `emoji.db`, `business.db` tidak terinspeksi — padahal `companion_devices.db` penting untuk anti-ban (device tertaut).

**Tambahkan:**
- daftar database bisa dikonfigurasi di `config.py` / `target.py`.
- snapshot semua yang ada; tampilan per-database di dashboard.

### 6. Same-build gate belum jadi gerbang

Belum ada pemeriksaan otomatis yang menangkap:
- build DEX ≠ build APK terpasang (provenance SHA, versionCode),
- patch target tidak cocok dengan DEX build aktif (N/M unit resolvable),
- log hook menunjukkan marker build lama (`add=12` = v1 saat v2 aktif),
- patch belum termuat karena PID start < mtime patch.

**Tambahkan ke `doctor`:**
- `build_match`: SHA/versionCode DEX vs APK.
- `patch_resolvable`: unit patch yang target-nya ada di DEX aktif.
- `hook_markers`: marker versi patch yang terlihat di log.
- `patch_loaded`: PID start > mtime `patches.json`.

### 7. Provenance DEX belum tercetak di semua output

`knowledge.json` punya `reference_build`, `dex.py` punya `artifact_kind`, tetapi `classes search`/`classes inspect` tidak mencetak provenance tiap hasil. Dump lama di cache `~/.irisw` bisa terbaca seolah build aktif.

**Tambahkan:** provenance (versi, versionCode, SHA APK) di header setiap output DEX dan report.

### 8. Kualitas hidup CLI/dashboard

- Shell completion dan alias subcommand (`irisw db ls`, `messaging ls`).
- Paginasi di semua endpoint (logs, hooks, events belum).
- Retensi/rotasi: event log in-memory 4000 entri hilang saat restart; `reports/` menumpuk tanpa batas.
- Rate limit per endpoint berat.
- Ekspor laporan HTML self-contained / print.
- Dashboard: pencarian global lintas view, shortcut keyboard, diff antar snapshot.
- Script engine: `wait_for` (predikat + timeout) — sekarang hanya `sleep` buta mentok 15 detik.

### 9. Packaging dan rilis

- `pyproject.toml` + entry point `irisw` (sekarang harus `python3 -m irisw`).
- Tag rilis, CHANGELOG, commit bersih (working tree 29 file berubah, `VERSION = 0.2.0` belum dirilis).
- Wheel build.

## Dukungan reverse engineering (tambahan)

Kebutuhan yang diminta: **mengirim query/kriptografi** (bukan hanya pesan — update profil, respons, stanza, dll.) dan **mengirim pesan dengan atribut/data yang dimodifikasi sesuka hati**. IRISW sekarang hanya bisa meng-observe dan mengeksekusi `java.invoke` dengan argumen primitif; tidak ada cara menyusun/mengubah payload protobuf, tidak ada cara mengirim stanza selain pesan teks, dan tidak ada sandbox untuk mencoba kriptografi tanpa menyentuh state.

### 10. Message builder — kirim pesan dengan atribut/data sesuka hati

Ini yang paling langsung menjawab permintaan. Yang ada sekarang: `java.invoke` hanya menerima primitif + `$ref`/`$capture`; `X.1tF.A00` (factory pesan) butuh 6 argumen objek yang tidak bisa dibangun dari JSON; `SendE2EMessageJob` tidak bisa dipicu dari luar.

**Tambahkan:**
- **Model payload deklaratif** di agent: operasi `messages.compose` menerima spec JSON → membangun `FMessage`/`Message` (proto `LX/F4V`) via builder, lewat field number + nilai (string/bytes/int/bool/submessage/repeated). Dukung semua field `Message` di `WAProto.proto.txt` (field 1..~140), termasuk `eventInviteMessage`, `liveLocationMessage`, `messageHistoryBundle`, `callLogMessage`, `interactiveMessage`/`nativeFlowMessage`, `contextInfo`, dll.
- **Override per field** sebelum kirim: `messages.send({ to, spec, overrides: {...}, dryRun: true })` — `dryRun` mengembalikan proto hasil build (base64/hex) tanpa mengirim, untuk verifikasi.
- **Kontrol metadata stanza**: atribut level stanza (multicast/automated/url/flagged), `origination_flags`, node `cstoken`/`tctoken`/`cap`, priority/high-priority flag — supaya bisa diuji apa yang server lihat tanpa patch.
- **Kirim lewat jalur asli** (enqueue `SendE2EMessageJob`), bukan hanya tulis DB: pesan harus melewati `SendE2EMessageJob.A07` → Signal → stanza, supaya kriptografi ikut teruji.
- **Mode "raw stanza"**: kirim XMPP/bin-node stanza selain `<message>` (read receipt, presence, query, `w:stats`, `usync`), dengan spec node (tag, attrs, children) — untuk uji respons/query di luar pesan.
- **Validasi preflight** terhadap skema: daftar field yang tidak dikenal, ukuran protobuf, field wajib kosong — tampilkan warning sebelum kirim (bukan block; operator yang memutuskan).

### 11. Kriptografi playground — encrypt/decrypt/kunci tanpa kirim

Untuk menguji dugaan kriptografi (mis. error HMAC, GCM tag, SenderKey) tanpa mengirim pesan nyata.

**Tambahkan:**
- `crypto hkdf(ikm, salt, info, len)` / `crypto hmac(key, data)` / `crypto aes-gcm(key, iv, aad, pt)` — via kelas WA yang ada (`LX/1Wb.A00/A01`, `LX/1Wc.A00`, `LX/GKG.A00`, `LX/GGm`) atau `javax.crypto` di agent, dengan output hex/base64.
- `crypto signal.encrypt(session_ref, plaintext)` / `crypto signal.decrypt(session_ref, ciphertext_hex)` — pakai sesi yang ada tanpa enqueue job; hasilkan blob wire message (`H3k`/`H3j`/`H3i` hex).
- `crypto senderkey.inspect(group_jid)` — dump state `SenderKeyRecord` (`FsO`/`FwB`: `senderKeyId`, `iteration`, `chainKey`) tanpa mutate; `crypto senderkey.encrypt(group_jid, plaintext)`.
- **Proksi penuh**: `messages.build` mengembalikan blob terenkripsi final (setelah Signal) sehingga operator bisa memeriksa byte sebelum dikirim, dan `messages.send_raw(blob)` mengirim apa adanya (melewati builder) untuk uji replay/mutasi ciphertext.
- Semua operasi ini harus **read-only terhadap state WA**: tidak menulis ke DB, tidak mengubah sesi Signal, kecuali endpoint eksplisit `--commit`.

### 12. Codegen proto → model WA

`WAProto.proto.txt` sudah ada di workspace tapi IRISW tidak membacanya.

**Tambahkan:**
- Importer `.proto` → skema JSON internal (nama field, number, tipe, repeated/optional/oneof, enum).
- Mapping field → kelas builder WA (`Message` → `LX/F4V` builder field setter per number) dan ke `X.1tF` factory.
- `irisw proto list|show <message>` membaca `WAProto.proto.txt` (atau path lain) dan menampilkan field + kelas WA yang menanganinya (gabung dengan hasil scan `field_hits`).
- Dipakai oleh `messages.compose` dan validasi preflight.

### 13. Sandbox / clone-first untuk operasi tulis

Untuk semua fitur di atas yang mengirim atau memodifikasi state:

- **Target guard**: operasi `messages.send`/`raw`/`crypto.commit` hanya boleh di target yang ditandai `sandbox: true` di config (mis. `com.whatsapp@10`), menolak `@0` kecuali `--force` dengan alasan tercatat — mencegah uji nyasar ke akun utama.
- **Rencana + konfirmasi**: `messages.plan` menampilkan apa yang akan dikirim (proto JSON + ukuran + target), baru `messages.commit` dengan token rencana (mirip `confirmCrash`).

### 14. Bukti & replay

- Simpan setiap `messages.build`/`send_raw`/`crypto.*` sebagai artefak: input spec, blob hex, timestamp, hasil (ack/error), di `~/.irisw/artifacts/` — bisa di-replay (`irisw replay <id>`) dan dibandingkan antar build.
- Kaitkan dengan hasil `report`/`compat`: "blob ini dibangun untuk build 2.26.49.97, DEX SHA …".

### 15. Pembacaan payload pesan generik lintas tipe (bukan per-tipe)

Bukan view khusus `events`/`calls`/`location`/`history` — satu mekanisme generik yang berlaku untuk semua field `Message` (dan pesan lain di `msgstore`):

- **Proto-aware message inspector**: untuk setiap baris `message` (tipe apa pun, `message_type` 0..N), decode `message_type` → nama field di `WAProto.proto.txt` (mis. 122 = `eventInviteMessage`, 18 = `liveLocationMessage`, 70 = `messageHistoryBundle`, 69 = `callLogMesssage`, 2 = `imageMessage`, …) lalu tampilkan **field-field mentahnya** (nama, tipe, nilai terserialisasi) — tanpa view per tipe. Tipe yang belum dikenal tetap ditampilkan sebagai `type N` + byte mentah.
- **Raw field access**: `messaging raw <id>` — dump `text_data`/bytes yang tersimpan, hex + decoded proto, plus kolom `message_addon`/`message_thumbnail`/`message_quoted` yang tertaut. Untuk tipe non-teks, ambil dari kolom blob yang relevan.
- **Schema-driven**: daftar field, tipe, enum, dan repeated diambil dari importer `.proto` (item 12), bukan hardcode per tipe. Field baru di build mendatang otomatis muncul.
- **NUL / kontrol lint universal**: scan semua kolom teks/JID/blob di `message` dan tabel anak untuk byte `0x00`, karakter kontrol, dan surrogate tak valid; flag baris + kolom. Berlaku untuk semua tipe, bukan hanya string.
- **Rujukan handler**: setiap field yang ditampilkan menyertakan kelas handler DEX-nya (dari `field_hits`/scan) dan status `try`-nya (`try: 0` = tanpa catch), sehingga operator langsung melihat "field ini diparse tanpa pelindung" untuk tipe apa pun.
- **Generik di UI**: satu halaman "Message inspector" — pilih pesan → pilih field → lihat nilai + handler + try status. Tanpa tab terpisah per tipe.

### 16. Fuzz harness terarah (dari DEX)

- Generator payload generik untuk **semua field `Message`** yang `CYl`-nya `try: 0` (dari scan `field_hits`): nilai enum out-of-range, double/float NaN/Inf/out-of-range pada field numerik, bytes pendek/kosong pada field ciphertext/IV/tag, string `\u0000`/kontrol/sangat panjang, submessage bersarang dalam, repeated kosong/ribuan elemen, field number tidak dikenal. Contoh yang sudah teridentifikasi (`eventInviteMessage.status` out-of-range, `liveLocationMessage` NaN, `encEventResponseMessage` encPayload pendek, `contextInfo` nested) hanyalah subset — harness menurunkan sisanya dari skema + scan.
- Jalankan lewat `messages.compose` → `dryRun` → kirim ke target sandbox; catat `logcat` (`FATAL EXCEPTION`/`ANR`) dan hasil ack.
- Katalogkan hasil (lulus/error/crash) di `~/.irisw/fuzz/results.json` dengan rujukan field number + kelas handler; laporan per build.

### 17. Integritas kriptografi pengiriman (diagnostik)

- `crypto trace message <id>` — ikuti satu pesan dari `F72`/`H5j.A0U` → `SendE2EMessageJob.A07`: tampilkan tahap (validasi, content-binding token `GLE.A06/A04`, `Fwe`, `Gkn`, `0ep.A0a`, `GKG`, `GGm`) dan nilai yang dihitung (HMAC hex, token, hash) — tanpa menulis state.
- `crypto verify` — cek konsistensi kunci/sesi (`GKO`/`GCO`/`FsO`) terhadap state DB, laporkan sesi rusak.

### 18. Hook khusus jalur kirim

- Hook preset: `send-path` (pasang observe di `F72.A0y`, `H5j.A0h`, `SendE2EMessageJob.A07/A0Y`, `GLE.A06`, `GKG.A03/A04/A05`, `GGm.A00/A01`, `0ep.A0a/A0b/A0Y`) — satu perintah, satu tampilan timeline.
- `hooks.add` saat ini butuh class/method; tambahkan preset + filter "hanya event terkait target".

## Tambahan prioritas

| Prioritas | Item | Kenapa |
|---|---|---|
| 11 | `messages.compose` + `messages.send` dengan spec field bebas + dryRun | Inti permintaan: kirim pesan dengan atribut/data sesuka hati |
| 12 | `crypto` playground (hkdf/hmac/aes-gcm/signal/senderkey) tanpa kirim | Uji kriptografi tanpa menyentuh state |
| 13 | `raw stanza` send (selain `<message>`) | Query/respons/profil, bukan hanya pesan |
| 14 | Importer `.proto` → skema + mapping ke builder DEX | Dasar validasi & compose |
| 15 | Sandbox guard + plan/commit untuk semua operasi kirim | Mencegah uji nyasar ke user 0 |
| 16 | Artefak build/replay + timeline send-path | Bukti yang bisa diulang |
| 17 | Message inspector generik lintas tipe (proto-aware) + NUL lint universal | Riset crash semua tipe pesan, bukan hanya event/call/location/history |
| 18 | Fuzz harness terarah dari DEX (`CYl try:0`) | Menemukan crash baru secara sistematis |

## Daftar prioritas

| Prioritas | Item | Kenapa |
|---|---|---|
| 1 | Daemon mode + CLI attach ke server | Semua fitur lain jadi bisa dirangkai |
| 2 | Resource `patches` + validasi DEX + halaman dashboard | Inti pekerjaan anti-ban |
| 3 | Importer/parser `tdx.log` + timeline marker | Bukti runtime punya tempat |
| 4 | Korelasi message ↔ tabel anak | Investigasi pesan, relevan ke deteksi |
| 5 | Same-build gate di `doctor` | Mencegah kesimpulan basi |
| 6 | Multi-DB snapshot (`companion_devices`, `axolotl`, dll.) | Sinyal device tertaut |
| 7 | Provenance DEX di setiap output | Temuan `puki.md` item 1 |
| 8 | `wait_for` di script engine | Skrip investigasi deterministik |
| 9 | Retensi log, rate limit, paginasi sisa | Operasional jangka panjang |
| 10 | `pyproject.toml`, tag, CHANGELOG | Distribusi dan kepercayaan |

## Catatan implementasi

- Item 1–3 bisa dikerjakan di working tree yang sama; mesinnya sudah ada (DEX index, service, event log) tinggal disambung.
- Item 6 butuh data dari sisi FlexDroid (`patches.json`, prefs LSPosed) — akses root sudah ada di `root.py`, tinggal dibaca.
- Item 5 butuh daftar DB baru di `config.py`; `DatabaseManager` sudah generik untuk nama file.
- Semua item harus tetap menjaga batas keamanan yang sudah ada: token, Origin, JSON content-type, read-only DB, redaksi default.
