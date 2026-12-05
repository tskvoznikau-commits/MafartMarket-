// ============================================================================
// cpp_core_apk_validator_and_delta_patch.cpp
//
// ЯЗЫК: C++17.  РОЛЬ: «ядро данных» (data plane) маркета приложений.
//
// Что делает этот файл:
//   1. validate     — валидация недоверенного APK: структура ZIP, защита от
//                     zip-slip / дубликатов (Master Key) / prefix-данных (Janus) /
//                     zip-бомб, разбор бинарного AndroidManifest.xml, разбор
//                     APK Signing Block v2/v3, пересчёт content-digest и отпечаток
//                     сертификата подписанта.
//   2. chunks       — SHA-256 файла и список SHA-256 чанков (для докачки с Range).
//   3. build-patch  — дельта-патч MKP1 (base.apk -> target.apk): записи ZIP, не
//                     изменившиеся байт-в-байт, превращаются в COPY (0 байт данных),
//                     остальное — rsync-подобное блочное сопоставление.
//   4. apply-patch  — потоковое применение патча + проверка SHA-256 базы и результата.
//
// Как это используется:
//   * Go-бэкенд запускает CLI как ОТДЕЛЬНЫЙ процесс (песочница, таймаут) и читает JSON из stdout.
//   * Go может также слинковать часть как статическую библиотеку через cgo
//     (extern "C" API внизу файла; собирать с -DMK_NO_MAIN).
//   * Android-клиент собирает этот же файл под NDK с -DMK_NO_MAIN -DMK_JNI:
//     apply-patch вызывается из Java через JNI (класс market.client.NativeCore).
//
// Сборка:
//   g++ -std=c++17 -O2 -Wall -Wextra -o mkcore cpp_core_apk_validator_and_delta_patch.cpp -lz
//   (опционально проверка криптоподписи: -DMK_WITH_OPENSSL ... -lcrypto)
//
// Использование:
//   mkcore validate <apk>
//   mkcore chunks <file> <chunk_size> <out_chunks.bin>
//   mkcore build-patch <base.apk> <target.apk> <out.mkp>
//   mkcore apply-patch <base.apk> <patch.mkp> <out.apk>
//   Коды выхода: 0 = успех, 1 = файл невалиден/не применился (JSON всё равно на stdout), 2 = ошибка запуска.
//
// ВАЖНЫЕ ОГРАНИЧЕНИЯ (честно):
//   * Криптографическая проверка подписи включается только при -DMK_WITH_OPENSSL. Без неё
//     отчёт содержит signature_verified=false, а Go-политика в проде такой релиз не публикует.
//   * Дельта сравнивает «сохранённые» (сжатые) байты записей. Для максимальной
//     степени сжатия патча следующий шаг — inflate изменившихся .so/.dex, bsdiff
//     по распакованным данным и воспроизводимое re-deflate на клиенте.
//   * Валидация не распаковывает все записи (CRC проверяется только у манифеста).
// ============================================================================

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <set>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <zlib.h>

#ifdef MK_WITH_OPENSSL
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#endif

namespace mk {

using Bytes = std::vector<uint8_t>;

static inline uint16_t u16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t u64(const uint8_t* p) { return (uint64_t)u32(p) | ((uint64_t)u32(p + 4) << 32); }
static inline void put32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static inline void put64(uint8_t* p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

// ----------------------------------------------------------------------------
// Файл через mmap (read-only)
// ----------------------------------------------------------------------------
struct MappedFile {
    const uint8_t* data = nullptr;
    size_t size = 0;
    int fd = -1;
    void* map = MAP_FAILED;

    bool open_file(const char* path) {
        fd = ::open(path, O_RDONLY);
        if (fd < 0) return false;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
        size = (size_t)st.st_size;
        if (size) {
            map = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (map == MAP_FAILED) return false;
            data = (const uint8_t*)map;
        }
        return true;
    }
    ~MappedFile() {
        if (map != MAP_FAILED) munmap(map, size);
        if (fd >= 0) ::close(fd);
    }
};

// ----------------------------------------------------------------------------
// SHA-256 (самодостаточная реализация, без внешних зависимостей)
// ----------------------------------------------------------------------------
class Sha256 {
public:
    Sha256() { reset(); }
    void reset() {
        static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::memcpy(h_, iv, sizeof(h_));
        len_ = 0;
        blen_ = 0;
    }
    void update(const void* data, size_t n) {
        const uint8_t* p = (const uint8_t*)data;
        len_ += n;
        while (n > 0) {
            if (blen_ == 0 && n >= 64) { block(p); p += 64; n -= 64; continue; }
            size_t k = std::min(n, 64 - blen_);
            std::memcpy(buf_ + blen_, p, k);
            blen_ += k; p += k; n -= k;
            if (blen_ == 64) { block(buf_); blen_ = 0; }
        }
    }
    std::array<uint8_t, 32> final() {
        uint64_t bits = len_ * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t z = 0;
        while (blen_ != 56) update(&z, 1);
        uint8_t lb[8];
        for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
        update(lb, 8);
        std::array<uint8_t, 32> out;
        for (int i = 0; i < 8; i++) {
            out[i * 4] = h_[i] >> 24; out[i * 4 + 1] = h_[i] >> 16;
            out[i * 4 + 2] = h_[i] >> 8; out[i * 4 + 3] = h_[i];
        }
        return out;
    }

private:
    static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) | ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], hh = h_[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += hh;
    }
    uint32_t h_[8];
    uint8_t buf_[64];
    uint64_t len_;
    size_t blen_;
};

using Digest = std::array<uint8_t, 32>;

static std::string hex(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { s += H[p[i] >> 4]; s += H[p[i] & 15]; }
    return s;
}
static std::string hex(const Digest& d) { return hex(d.data(), d.size()); }

static Digest sha256_of(const uint8_t* p, size_t n) {
    Sha256 s;
    s.update(p, n);
    return s.final();
}

// ----------------------------------------------------------------------------
// Вспомогательное: JSON-экранирование, отчёт об ошибках
// ----------------------------------------------------------------------------
static std::string jesc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o += (char)c;
        }
    }
    return o;
}

struct Issue { std::string code, detail; };
struct Report {
    std::vector<Issue> errors, warnings;
    void err(const std::string& c, const std::string& d = "") { if (errors.size() < 64) errors.push_back({c, d}); }
    void warn(const std::string& c, const std::string& d = "") { if (warnings.size() < 64) warnings.push_back({c, d}); }
};

struct Limits {
    uint64_t max_file = 4ull << 30;
    uint32_t max_entries = 20000;
    uint64_t max_total_uncompressed = 4ull << 30;
    uint32_t max_ratio = 1000;          // usize / csize
    uint64_t max_manifest = 16u << 20;
};

// ----------------------------------------------------------------------------
// ZIP / APK: структурная валидация
// ----------------------------------------------------------------------------
struct Entry {
    std::string name;
    uint16_t flags = 0, method = 0;
    uint32_t crc = 0;
    uint64_t csize = 0, usize = 0;
    uint64_t lho = 0, data_off = 0;
};

struct ZipInfo {
    std::vector<Entry> entries;   // отсортированы по lho
    uint64_t cd_off = 0, cd_size = 0, eocd_off = 0;
    bool has_sb = false;
    uint64_t sb_start = 0;
};

static bool bad_path(const std::string& s) {
    if (s.empty() || s[0] == '/') return true;
    if (s.find('\0') != std::string::npos || s.find('\\') != std::string::npos) return true;
    size_t i = 0;
    while (i <= s.size()) {
        size_t j = s.find('/', i);
        if (j == std::string::npos) j = s.size();
        if (s.compare(i, j - i, "..") == 0) return true;
        i = j + 1;
    }
    return false;
}

static bool parse_zip(const uint8_t* d, uint64_t n, const Limits& L, Report& R, ZipInfo& Z) {
    if (n < 22) { R.err("ZIP_TOO_SMALL"); return false; }
    if (n > L.max_file) { R.err("FILE_TOO_LARGE"); return false; }

    // 1) EOCD. Ищем с конца; если подходящих кандидатов два — формат неоднозначен (атака).
    int64_t lo = n > 22 + 65535 ? (int64_t)(n - 22 - 65535) : 0;
    int64_t pos = -1;
    for (int64_t i = (int64_t)n - 22; i >= lo; --i) {
        if (u32(d + i) == 0x06054b50 && (uint64_t)i + 22 + u16(d + i + 20) == n) {
            if (pos >= 0) { R.err("ZIP_AMBIGUOUS_EOCD"); return false; }
            pos = i;
        }
    }
    if (pos < 0) { R.err("ZIP_NO_EOCD"); return false; }
    Z.eocd_off = (uint64_t)pos;
    const uint8_t* e = d + pos;
    uint16_t disk = u16(e + 4), cd_disk = u16(e + 6), n_disk = u16(e + 8), n_total = u16(e + 10);
    uint32_t cd_size = u32(e + 12), cd_off = u32(e + 16);
    if (disk != 0 || cd_disk != 0 || n_disk != n_total) { R.err("ZIP_MULTIDISK"); return false; }
    if (n_total == 0xFFFF || cd_size == 0xFFFFFFFFu || cd_off == 0xFFFFFFFFu) { R.err("ZIP64_UNSUPPORTED"); return false; }
    if (n_total == 0) { R.err("ZIP_EMPTY"); return false; }
    if (n_total > L.max_entries) { R.err("ZIP_TOO_MANY_ENTRIES"); return false; }
    if ((uint64_t)cd_off + cd_size != Z.eocd_off) { R.err("ZIP_CD_EOCD_GAP", "central directory must end exactly at EOCD"); return false; }
    Z.cd_off = cd_off;
    Z.cd_size = cd_size;

    // 2) Центральный каталог
    uint64_t p = cd_off, cd_end = cd_off + cd_size, total_u = 0;
    std::unordered_set<std::string> seen;
    for (uint32_t i = 0; i < n_total; i++) {
        if (p + 46 > cd_end || u32(d + p) != 0x02014b50) { R.err("ZIP_BAD_CD_ENTRY", std::to_string(i)); return false; }
        Entry en;
        en.flags = u16(d + p + 8);
        en.method = u16(d + p + 10);
        en.crc = u32(d + p + 16);
        uint32_t cs = u32(d + p + 20), us = u32(d + p + 24);
        uint16_t nl = u16(d + p + 28), el = u16(d + p + 30), cl = u16(d + p + 32);
        en.lho = u32(d + p + 42);
        if (p + 46 + (uint64_t)nl + el + cl > cd_end) { R.err("ZIP_BAD_CD_ENTRY", "name/extra overflow"); return false; }
        en.name.assign((const char*)d + p + 46, nl);
        en.csize = cs; en.usize = us;
        p += 46 + (uint64_t)nl + el + cl;

        if (cs == 0xFFFFFFFFu || us == 0xFFFFFFFFu || en.lho == 0xFFFFFFFFu) { R.err("ZIP64_UNSUPPORTED", en.name); return false; }
        if (bad_path(en.name)) { R.err("ZIP_PATH_TRAVERSAL", en.name); return false; }
        if (!seen.insert(en.name).second) { R.err("ZIP_DUP_ENTRY", en.name); return false; }
        if (en.flags & 1) { R.err("ZIP_ENCRYPTED", en.name); return false; }
        if (en.method != 0 && en.method != 8) { R.err("ZIP_METHOD_UNSUPPORTED", en.name); return false; }
        if (en.method == 0 && en.csize != en.usize) { R.err("ZIP_SIZE_MISMATCH", en.name); return false; }
        if (en.csize > 0 && en.usize / en.csize > L.max_ratio && en.usize > (1u << 20)) { R.err("ZIP_BOMB_RATIO", en.name); return false; }
        total_u += en.usize;
        if (total_u > L.max_total_uncompressed) { R.err("ZIP_BOMB_SIZE"); return false; }

        // локальный заголовок
        if (en.lho + 30 > cd_off || u32(d + en.lho) != 0x04034b50) { R.err("ZIP_BAD_LOCAL_HEADER", en.name); return false; }
        uint16_t lnl = u16(d + en.lho + 26), lel = u16(d + en.lho + 28);
        if (en.lho + 30 + (uint64_t)lnl + lel > cd_off) { R.err("ZIP_BAD_LOCAL_HEADER", en.name); return false; }
        if (lnl != nl || std::memcmp(d + en.lho + 30, en.name.data(), nl) != 0) { R.err("ZIP_LOCAL_NAME_MISMATCH", en.name); return false; }
        en.data_off = en.lho + 30 + lnl + lel;
        if (en.data_off + en.csize > cd_off) { R.err("ZIP_ENTRY_OUT_OF_BOUNDS", en.name); return false; }
        Z.entries.push_back(std::move(en));
    }
    if (p != cd_end) { R.err("ZIP_CD_TRAILING_DATA"); return false; }

    // 3) Раскладка записей: без наложений, без «скрытых» данных, первая запись с нулевого смещения (Janus)
    std::sort(Z.entries.begin(), Z.entries.end(), [](const Entry& a, const Entry& b) { return a.lho < b.lho; });
    if (Z.entries.front().lho != 0) { R.err("ZIP_PREFIX_DATA", "first local header must be at offset 0"); return false; }
    uint64_t last_end = 0;
    for (const Entry& en : Z.entries) {
        if (en.lho < last_end) { R.err("ZIP_ENTRY_OVERLAP", en.name); return false; }
        if (last_end && en.lho - last_end > 16) { R.err("ZIP_HIDDEN_DATA", "gap before " + en.name); return false; }
        last_end = en.data_off + en.csize;
    }

    // 4) Область между последней записью и центральным каталогом: пусто или APK Signing Block
    if (Z.cd_off >= 32 && std::memcmp(d + Z.cd_off - 16, "APK Sig Block 42", 16) == 0) {
        uint64_t sz = u64(d + Z.cd_off - 24);
        if (sz < 24 || sz > Z.cd_off - 8) { R.err("SIGBLOCK_BAD_SIZE"); return false; }
        uint64_t start = Z.cd_off - sz - 8;
        if (u64(d + start) != sz) { R.err("SIGBLOCK_SIZE_MISMATCH"); return false; }
        if (start < last_end) { R.err("SIGBLOCK_OVERLAP"); return false; }
        if (start - last_end > 16) { R.err("ZIP_HIDDEN_DATA", "gap before signing block"); return false; }
        Z.has_sb = true;
        Z.sb_start = start;
    } else if (Z.cd_off - last_end > 16) {
        R.err("ZIP_HIDDEN_DATA", "gap before central directory");
        return false;
    }
    return true;
}

// ----------------------------------------------------------------------------
// APK Signing Block v2 / v3 / v3.1
// ----------------------------------------------------------------------------
struct Rd {  // читатель с проверкой границ; формат: little-endian, поля с префиксом длины u32
    const uint8_t* p;
    size_t n;
    size_t i = 0;
    bool ok = true;
    uint32_t get32() {
        if (i + 4 > n) { ok = false; return 0; }
        uint32_t v = u32(p + i);
        i += 4;
        return v;
    }
    Rd sub() {
        uint32_t l = get32();
        if (!ok || l > n - i) { Rd r{nullptr, 0}; r.ok = false; ok = false; return r; }
        Rd r{p + i, l};
        i += l;
        return r;
    }
    bool eof() const { return i >= n; }
};

struct Signer {
    std::string cert_sha256;
    std::map<uint32_t, Bytes> digests;                  // algo -> digest содержимого
    std::vector<std::pair<uint32_t, Bytes>> sigs;       // algo -> подпись
    Bytes pubkey;                                       // SubjectPublicKeyInfo DER
    Bytes signed_data;
};

static bool parse_first_signer(const uint8_t* v, size_t n, bool v3, Signer& S) {
    Rd top{v, n};
    Rd signers = top.sub();
    if (!top.ok) return false;
    Rd signer = signers.sub();
    if (!signers.ok) return false;
    Rd sd = signer.sub();
    if (!signer.ok) return false;
    S.signed_data.assign(sd.p, sd.p + sd.n);
    if (v3) { signer.get32(); signer.get32(); }  // minSDK, maxSDK
    Rd sigs = signer.sub();
    Rd pk = signer.sub();
    if (!signer.ok) return false;
    S.pubkey.assign(pk.p, pk.p + pk.n);
    while (!sigs.eof()) {
        Rd s = sigs.sub();
        if (!sigs.ok) return false;
        uint32_t algo = s.get32();
        Rd sg = s.sub();
        if (!s.ok) return false;
        S.sigs.emplace_back(algo, Bytes(sg.p, sg.p + sg.n));
    }
    Rd digests = sd.sub();
    Rd certs = sd.sub();
    if (!sd.ok) return false;
    while (!digests.eof()) {
        Rd dg = digests.sub();
        if (!digests.ok) return false;
        uint32_t algo = dg.get32();
        Rd val = dg.sub();
        if (!dg.ok) return false;
        S.digests[algo] = Bytes(val.p, val.p + val.n);
    }
    if (certs.eof()) return false;
    Rd cert = certs.sub();
    if (!certs.ok) return false;
    S.cert_sha256 = hex(sha256_of(cert.p, cert.n));
    return true;
}

// Дайджест содержимого APK по схеме v2: 3 секции, чанки по 1 MiB, двухуровневый SHA-256.
static Digest apk_content_digest(const uint8_t* d, uint64_t n, const ZipInfo& Z) {
    const uint64_t CH = 1u << 20;
    Bytes eocd(d + Z.eocd_off, d + n);
    put32(eocd.data() + 16, (uint32_t)Z.sb_start);  // смещение CD подменяется на начало signing block
    struct Sec { const uint8_t* p; uint64_t len; };
    Sec secs[3] = {{d, Z.sb_start}, {d + Z.cd_off, Z.eocd_off - Z.cd_off}, {eocd.data(), eocd.size()}};
    uint64_t count = 0;
    for (auto& s : secs) count += (s.len + CH - 1) / CH;
    Sha256 top;
    uint8_t hdr[5];
    hdr[0] = 0x5a;
    put32(hdr + 1, (uint32_t)count);
    top.update(hdr, 5);
    for (auto& s : secs) {
        for (uint64_t off = 0; off < s.len; off += CH) {
            uint64_t l = std::min(CH, s.len - off);
            Sha256 c;
            hdr[0] = 0xa5;
            put32(hdr + 1, (uint32_t)l);
            c.update(hdr, 5);
            c.update(s.p + off, l);
            Digest cd = c.final();
            top.update(cd.data(), cd.size());
        }
    }
    return top.final();
}

#ifdef MK_WITH_OPENSSL
// Проверка подписи над signed_data. Поддержка: RSA-PSS/SHA256 (0x0101), RSA-PKCS1/SHA256 (0x0103), ECDSA/SHA256 (0x0201).
static bool verify_signature(const Signer& S) {
    for (auto& sg : S.sigs) {
        uint32_t algo = sg.first;
        if (algo != 0x0101 && algo != 0x0103 && algo != 0x0201) continue;
        const unsigned char* pp = S.pubkey.data();
        EVP_PKEY* pk = d2i_PUBKEY(nullptr, &pp, (long)S.pubkey.size());
        if (!pk) return false;
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        EVP_PKEY_CTX* pctx = nullptr;
        bool ok = EVP_DigestVerifyInit(ctx, &pctx, EVP_sha256(), nullptr, pk) == 1;
        if (ok && algo == 0x0101) {
            ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
                 EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, 32) > 0 &&
                 EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) > 0;
        }
        ok = ok && EVP_DigestVerify(ctx, sg.second.data(), sg.second.size(), S.signed_data.data(), S.signed_data.size()) == 1;
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pk);
        return ok;
    }
    return false;
}
#endif

// ----------------------------------------------------------------------------
// Бинарный AndroidManifest.xml (AXML)
// ----------------------------------------------------------------------------
struct ManifestInfo {
    std::string package, version_name;
    int64_t version_code = -1;
    int min_sdk = -1, target_sdk = -1;
    bool debuggable = false, cleartext = false;
    std::vector<std::string> permissions, exported;
};

static void append_utf8(std::string& s, uint32_t cp) {
    if (cp < 0x80) s += (char)cp;
    else if (cp < 0x800) { s += (char)(0xC0 | (cp >> 6)); s += (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { s += (char)(0xE0 | (cp >> 12)); s += (char)(0x80 | ((cp >> 6) & 0x3F)); s += (char)(0x80 | (cp & 0x3F)); }
    else { s += (char)(0xF0 | (cp >> 18)); s += (char)(0x80 | ((cp >> 12) & 0x3F)); s += (char)(0x80 | ((cp >> 6) & 0x3F)); s += (char)(0x80 | (cp & 0x3F)); }
}

static bool decode_string_pool(const uint8_t* d, size_t n, size_t pos, size_t csize, std::vector<std::string>& out) {
    if (csize < 28 || pos + 28 > n) return false;
    uint32_t count = u32(d + pos + 8), flags = u32(d + pos + 16), sstart = u32(d + pos + 20);
    uint16_t hsize = u16(d + pos + 2);
    bool utf8 = (flags & 0x100) != 0;
    size_t end = pos + csize;
    if (count > csize / 4 || pos + hsize + (size_t)count * 4 > end) return false;
    out.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        size_t sp = pos + sstart + u32(d + pos + hsize + (size_t)i * 4);
        std::string s;
        if (sp >= end) return false;
        if (utf8) {
            uint32_t chars = d[sp++];
            if (chars & 0x80) { if (sp >= end) return false; chars = ((chars & 0x7f) << 8) | d[sp++]; }
            if (sp >= end) return false;
            uint32_t blen = d[sp++];
            if (blen & 0x80) { if (sp >= end) return false; blen = ((blen & 0x7f) << 8) | d[sp++]; }
            if (sp + blen > end) return false;
            s.assign((const char*)d + sp, blen);
        } else {
            if (sp + 2 > end) return false;
            uint32_t len = u16(d + sp);
            sp += 2;
            if (len & 0x8000) { if (sp + 2 > end) return false; len = ((len & 0x7fff) << 16) | u16(d + sp); sp += 2; }
            if (sp + (size_t)len * 2 > end) return false;
            for (uint32_t k = 0; k < len; k++) {
                uint32_t cu = u16(d + sp + (size_t)k * 2);
                if (cu >= 0xD800 && cu < 0xDC00 && k + 1 < len) {
                    uint32_t lo2 = u16(d + sp + (size_t)(k + 1) * 2);
                    if (lo2 >= 0xDC00 && lo2 < 0xE000) { cu = 0x10000 + ((cu - 0xD800) << 10) + (lo2 - 0xDC00); k++; }
                }
                append_utf8(s, cu);
            }
        }
        out.push_back(std::move(s));
    }
    return true;
}

static bool parse_axml(const uint8_t* d, size_t n, ManifestInfo& M) {
    if (n < 8 || u16(d) != 0x0003) return false;
    size_t pos = u16(d + 2);
    std::vector<std::string> pool;
    bool have_pool = false;
    while (pos + 8 <= n) {
        uint16_t type = u16(d + pos);
        uint32_t size = u32(d + pos + 4);
        if (size < 8 || pos + size > n) return false;
        if (type == 0x0001 && !have_pool) {
            if (!decode_string_pool(d, n, pos, size, pool)) return false;
            have_pool = true;
        } else if (type == 0x0102) {
            if (!have_pool || size < 36) return false;
            auto str = [&](uint32_t i) -> std::string { return i < pool.size() ? pool[i] : std::string(); };
            std::string elem = str(u32(d + pos + 20));
            uint16_t astart = u16(d + pos + 24), asize = u16(d + pos + 26), acount = u16(d + pos + 28);
            size_t abase = pos + 16 + astart;
            if (asize < 20 || abase + (size_t)acount * asize > pos + size) return false;
            std::string name_attr;
            bool exported = false;
            for (uint16_t k = 0; k < acount; k++) {
                const uint8_t* a = d + abase + (size_t)k * asize;
                std::string an = str(u32(a + 4));
                uint32_t raw = u32(a + 8), data = u32(a + 16);
                uint8_t dtype = a[15];
                std::string sv = raw != 0xFFFFFFFFu ? str(raw) : (dtype == 0x03 ? str(data) : "");
                if (elem == "manifest") {
                    if (an == "package") M.package = sv;
                    else if (an == "versionCode") M.version_code = (int64_t)data;
                    else if (an == "versionName") M.version_name = sv;
                } else if (elem == "uses-sdk") {
                    if (an == "minSdkVersion") M.min_sdk = (int)data;
                    else if (an == "targetSdkVersion") M.target_sdk = (int)data;
                } else if (elem == "application") {
                    if (an == "debuggable") M.debuggable = data != 0;
                    else if (an == "usesCleartextTraffic") M.cleartext = data != 0;
                } else if (elem == "uses-permission" || elem == "uses-permission-sdk-23") {
                    if (an == "name") M.permissions.push_back(sv);
                } else if (elem == "activity" || elem == "activity-alias" || elem == "service" || elem == "receiver" || elem == "provider") {
                    if (an == "name") name_attr = sv;
                    else if (an == "exported") exported = data != 0;
                }
            }
            if (exported && M.exported.size() < 256) M.exported.push_back(elem + ":" + name_attr);
        }
        pos += size;
    }
    return have_pool && !M.package.empty();
}

static bool inflate_raw(const uint8_t* src, size_t n, size_t expected, Bytes& out) {
    z_stream zs;
    std::memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, -15) != Z_OK) return false;
    out.assign(expected, 0);
    zs.next_in = (Bytef*)src;
    zs.avail_in = (uInt)n;
    zs.next_out = out.data();
    zs.avail_out = (uInt)expected;
    int rc = inflate(&zs, Z_FINISH);
    bool ok = rc == Z_STREAM_END && zs.total_out == expected;
    inflateEnd(&zs);
    return ok;
}

// ----------------------------------------------------------------------------
// validate: общий результат
// ----------------------------------------------------------------------------
struct ApkResult {
    Report R;
    std::string sha256;
    uint64_t size = 0;
    size_t entries = 0;
    ManifestInfo mf;
    bool mf_ok = false;
    std::set<std::string> abis;
    bool v2 = false, v3 = false, v31 = false;
    std::string signer;
    bool digest_checked = false, digest_ok = false, sig_verified = false;
};

static void validate_apk(const uint8_t* d, uint64_t n, const Limits& L, ApkResult& A) {
    A.size = n;
    {
        Sha256 s;
        for (uint64_t off = 0; off < n; off += (1u << 20)) s.update(d + off, (size_t)std::min<uint64_t>(1u << 20, n - off));
        A.sha256 = hex(s.final());
    }
    ZipInfo Z;
    if (!parse_zip(d, n, L, A.R, Z)) return;
    A.entries = Z.entries.size();

    const Entry* mf = nullptr;
    bool has_v1 = false;
    for (const Entry& e : Z.entries) {
        if (e.name == "AndroidManifest.xml") mf = &e;
        if (e.name.rfind("lib/", 0) == 0) {
            size_t s2 = e.name.find('/', 4);
            if (s2 != std::string::npos) A.abis.insert(e.name.substr(4, s2 - 4));
        }
        if (e.name.rfind("META-INF/", 0) == 0) {
            size_t dot = e.name.rfind('.');
            if (dot != std::string::npos) {
                std::string ext = e.name.substr(dot);
                if (ext == ".RSA" || ext == ".DSA" || ext == ".EC") has_v1 = true;
            }
        }
    }

    // --- манифест ---
    if (!mf) {
        A.R.err("MANIFEST_MISSING");
    } else if (mf->usize == 0 || mf->usize > L.max_manifest) {
        A.R.err("MANIFEST_BAD_SIZE");
    } else {
        Bytes buf;
        bool ok;
        if (mf->method == 0) { buf.assign(d + mf->data_off, d + mf->data_off + mf->csize); ok = true; }
        else ok = inflate_raw(d + mf->data_off, (size_t)mf->csize, (size_t)mf->usize, buf);
        if (!ok) A.R.err("MANIFEST_INFLATE_FAILED");
        else if ((uint32_t)crc32(0, buf.data(), (uInt)buf.size()) != mf->crc) A.R.err("ZIP_CRC_MISMATCH", "AndroidManifest.xml");
        else if (!parse_axml(buf.data(), buf.size(), A.mf)) A.R.err("MANIFEST_PARSE_FAILED");
        else A.mf_ok = true;
    }

    // --- подпись ---
    if (!Z.has_sb) {
        A.R.err(has_v1 ? "SIG_V1_ONLY" : "SIG_MISSING", "APK Signature Scheme v2+ is required");
        return;
    }
    std::map<uint32_t, std::pair<const uint8_t*, size_t>> pairs;
    uint64_t from = Z.sb_start + 8, to = Z.cd_off - 24;
    while (from < to) {
        if (to - from < 12) { A.R.err("SIGBLOCK_BAD_PAIR"); return; }
        uint64_t len = u64(d + from);
        if (len < 4 || len > to - from - 8) { A.R.err("SIGBLOCK_BAD_PAIR"); return; }
        pairs[u32(d + from + 8)] = {d + from + 12, (size_t)(len - 4)};
        from += 8 + len;
    }
    A.v2 = pairs.count(0x7109871a) > 0;
    A.v3 = pairs.count(0xf05368c0) > 0;
    A.v31 = pairs.count(0x1b93ad61) > 0;
    if (!A.v2 && !A.v3 && !A.v31) { A.R.err("SIG_NO_SUPPORTED_SCHEME"); return; }

    Signer S;
    bool parsed = false;
    if (A.v3) parsed = parse_first_signer(pairs[0xf05368c0].first, pairs[0xf05368c0].second, true, S);
    else if (A.v2) parsed = parse_first_signer(pairs[0x7109871a].first, pairs[0x7109871a].second, false, S);
    else parsed = parse_first_signer(pairs[0x1b93ad61].first, pairs[0x1b93ad61].second, true, S);
    if (!parsed) { A.R.err("SIG_BAD_STRUCTURE"); return; }
    A.signer = S.cert_sha256;

    // content digest: должен совпасть с подписанным
    Digest actual = apk_content_digest(d, n, Z);
    for (uint32_t algo : {0x0103u, 0x0101u, 0x0201u, 0x0301u}) {  // схемы с SHA-256 и чанками по 1 MiB
        auto it = S.digests.find(algo);
        if (it == S.digests.end()) continue;
        A.digest_checked = true;
        A.digest_ok = it->second.size() == 32 && std::memcmp(it->second.data(), actual.data(), 32) == 0;
        break;
    }
    if (!A.digest_checked) A.R.warn("DIGEST_ALGO_UNSUPPORTED");
    else if (!A.digest_ok) A.R.err("SIG_DIGEST_MISMATCH", "file content differs from what was signed");

#ifdef MK_WITH_OPENSSL
    A.sig_verified = verify_signature(S);
    if (!A.sig_verified) A.R.err("SIG_INVALID");
#else
    A.R.warn("SIGNATURE_NOT_VERIFIED", "built without OpenSSL: signature_verified=false");
#endif
    if (S.cert_sha256.empty()) A.R.err("SIG_NO_CERT");
}

static void print_issues(const char* key, const std::vector<Issue>& v) {
    std::printf("\"%s\":[", key);
    for (size_t i = 0; i < v.size(); i++)
        std::printf("%s{\"code\":\"%s\",\"detail\":\"%s\"}", i ? "," : "", jesc(v[i].code).c_str(), jesc(v[i].detail).c_str());
    std::printf("]");
}

static int cmd_validate(const char* path) {
    MappedFile f;
    ApkResult A;
    if (!f.open_file(path)) { std::fprintf(stderr, "cannot open %s\n", path); return 2; }
    Limits L;
    validate_apk(f.data, f.size, L, A);
    bool ok = A.R.errors.empty();
    std::printf("{\"ok\":%s,", ok ? "true" : "false");
    print_issues("errors", A.R.errors);
    std::printf(",");
    print_issues("warnings", A.R.warnings);
    std::printf(",\"sha256\":\"%s\",\"size\":%llu,\"entries\":%zu,", A.sha256.c_str(), (unsigned long long)A.size, A.entries);
    std::printf("\"manifest\":{\"package\":\"%s\",\"version_code\":%lld,\"version_name\":\"%s\",\"min_sdk\":%d,\"target_sdk\":%d,"
                "\"debuggable\":%s,\"cleartext\":%s,\"permissions\":[",
                jesc(A.mf.package).c_str(), (long long)A.mf.version_code, jesc(A.mf.version_name).c_str(), A.mf.min_sdk,
                A.mf.target_sdk, A.mf.debuggable ? "true" : "false", A.mf.cleartext ? "true" : "false");
    for (size_t i = 0; i < A.mf.permissions.size(); i++) std::printf("%s\"%s\"", i ? "," : "", jesc(A.mf.permissions[i]).c_str());
    std::printf("],\"exported\":[");
    for (size_t i = 0; i < A.mf.exported.size(); i++) std::printf("%s\"%s\"", i ? "," : "", jesc(A.mf.exported[i]).c_str());
    std::printf("]},\"signature\":{\"v2\":%s,\"v3\":%s,\"v31\":%s,\"signer_sha256\":\"%s\",\"digest_checked\":%s,\"digest_ok\":%s,\"signature_verified\":%s},",
                A.v2 ? "true" : "false", A.v3 ? "true" : "false", A.v31 ? "true" : "false", A.signer.c_str(),
                A.digest_checked ? "true" : "false", A.digest_ok ? "true" : "false", A.sig_verified ? "true" : "false");
    std::printf("\"abis\":[");
    size_t i = 0;
    for (auto& a : A.abis) std::printf("%s\"%s\"", i++ ? "," : "", jesc(a).c_str());
    std::printf("]}\n");
    return ok ? 0 : 1;
}

// ----------------------------------------------------------------------------
// chunks: SHA-256 файла + список SHA-256 чанков
// ----------------------------------------------------------------------------
static int cmd_chunks(const char* path, uint64_t chunk, const char* out_path) {
    MappedFile f;
    if (!f.open_file(path) || chunk == 0) { std::fprintf(stderr, "bad input\n"); return 2; }
    FILE* out = std::fopen(out_path, "wb");
    if (!out) { std::fprintf(stderr, "cannot write %s\n", out_path); return 2; }
    Sha256 whole;
    uint64_t count = 0;
    for (uint64_t off = 0; off < f.size; off += chunk) {
        size_t l = (size_t)std::min<uint64_t>(chunk, f.size - off);
        whole.update(f.data + off, l);
        Digest dg = sha256_of(f.data + off, l);
        std::fwrite(dg.data(), 1, 32, out);
        count++;
    }
    bool ok = std::fclose(out) == 0;
    std::printf("{\"ok\":%s,\"sha256\":\"%s\",\"size\":%llu,\"chunk_size\":%llu,\"chunks\":%llu}\n", ok ? "true" : "false",
                hex(whole.final()).c_str(), (unsigned long long)f.size, (unsigned long long)chunk, (unsigned long long)count);
    return ok ? 0 : 2;
}

// ----------------------------------------------------------------------------
// Дельта-патч MKP1
//
// Файл:  "MKP1" | u32 version=1 | u64 base_size | base_sha256[32] | u64 target_size | target_sha256[32]
//        затем блоки: u32 raw_len | u32 comp_len | zlib(raw)   ... завершается парой (0,0)
// Внутри блока операции:  0x01 COPY varint(base_off) varint(len)
//                         0x02 ADD  varint(len) bytes
// Блоки независимы => применение потоковое, память O(1 блок).
// ----------------------------------------------------------------------------
enum PatchResult { PATCH_OK = 0, PATCH_IO = 1, PATCH_BAD = 2, PATCH_BASE_MISMATCH = 3, PATCH_TARGET_MISMATCH = 4 };
static const size_t HDR_SIZE = 88;
static const uint32_t MAX_RAW_BLOCK = 8u << 20;

static bool read_varint(const uint8_t* p, size_t n, size_t& i, uint64_t& v) {
    v = 0;
    for (int shift = 0; shift < 64; shift += 7) {
        if (i >= n) return false;
        uint8_t b = p[i++];
        v |= (uint64_t)(b & 0x7f) << shift;
        if (!(b & 0x80)) return true;
    }
    return false;
}

static int apply_patch(const char* base_path, const char* patch_path, const char* out_path) {
    MappedFile base, patch;
    if (!base.open_file(base_path) || !patch.open_file(patch_path)) return PATCH_IO;
    const uint8_t* p = patch.data;
    if (patch.size < HDR_SIZE || std::memcmp(p, "MKP1", 4) != 0 || u32(p + 4) != 1) return PATCH_BAD;
    uint64_t base_size = u64(p + 8), target_size = u64(p + 48);
    const uint8_t* base_sha = p + 16;
    const uint8_t* target_sha = p + 56;

    // база должна быть именно той, от которой строился патч
    if (base.size != base_size || std::memcmp(sha256_of(base.data, base.size).data(), base_sha, 32) != 0) return PATCH_BASE_MISMATCH;

    FILE* out = nullptr;
    if (out_path) {
        out = std::fopen(out_path, "wb");
        if (!out) return PATCH_IO;
    }
    Sha256 hs;
    uint64_t produced = 0;
    int rc = PATCH_OK;
    auto emit = [&](const uint8_t* q, uint64_t len) -> bool {
        if (len > target_size - produced) return false;
        hs.update(q, (size_t)len);
        if (out && len && std::fwrite(q, 1, (size_t)len, out) != len) return false;
        produced += len;
        return true;
    };

    size_t pos = HDR_SIZE;
    Bytes raw;
    while (rc == PATCH_OK) {
        if (pos + 8 > patch.size) { rc = PATCH_BAD; break; }
        uint32_t raw_len = u32(p + pos), comp_len = u32(p + pos + 4);
        pos += 8;
        if (raw_len == 0 && comp_len == 0) break;
        if (raw_len == 0 || raw_len > MAX_RAW_BLOCK || comp_len > patch.size - pos) { rc = PATCH_BAD; break; }
        raw.resize(raw_len);
        uLongf rl = raw_len;
        if (uncompress(raw.data(), &rl, p + pos, comp_len) != Z_OK || rl != raw_len) { rc = PATCH_BAD; break; }
        pos += comp_len;
        size_t i = 0;
        while (i < raw_len && rc == PATCH_OK) {
            uint8_t op = raw[i++];
            uint64_t a = 0, b = 0;
            if (op == 1) {
                if (!read_varint(raw.data(), raw_len, i, a) || !read_varint(raw.data(), raw_len, i, b) ||
                    a > base.size || b > base.size - a || !emit(base.data + a, b)) rc = PATCH_BAD;
            } else if (op == 2) {
                if (!read_varint(raw.data(), raw_len, i, a) || a > raw_len - i || !emit(raw.data() + i, a)) rc = PATCH_BAD;
                else i += (size_t)a;
            } else rc = PATCH_BAD;
        }
    }
    if (rc == PATCH_OK && pos != patch.size) rc = PATCH_BAD;
    if (rc == PATCH_OK && (produced != target_size || std::memcmp(hs.final().data(), target_sha, 32) != 0)) rc = PATCH_TARGET_MISMATCH;
    if (out) {
        if (std::fclose(out) != 0 && rc == PATCH_OK) rc = PATCH_IO;
        if (rc != PATCH_OK) ::unlink(out_path);  // не оставляем битый результат
    }
    return rc;
}

struct OpWriter {
    FILE* f;
    Bytes raw;
    uint64_t pc_off = 0, pc_len = 0, copied = 0, literal = 0;
    bool ok = true;

    explicit OpWriter(FILE* file) : f(file) {}
    static void varint(Bytes& b, uint64_t v) {
        while (v >= 0x80) { b.push_back((uint8_t)((v & 0x7f) | 0x80)); v >>= 7; }
        b.push_back((uint8_t)v);
    }
    void emit_block() {
        if (raw.empty()) return;
        uLongf cl = compressBound((uLong)raw.size());
        Bytes c(cl);
        if (compress2(c.data(), &cl, raw.data(), (uLong)raw.size(), 6) != Z_OK) { ok = false; return; }
        uint8_t h[8];
        put32(h, (uint32_t)raw.size());
        put32(h + 4, (uint32_t)cl);
        if (std::fwrite(h, 1, 8, f) != 8 || std::fwrite(c.data(), 1, cl, f) != cl) ok = false;
        raw.clear();
    }
    void flush_copy() {
        if (!pc_len) return;
        raw.push_back(1);
        varint(raw, pc_off);
        varint(raw, pc_len);
        copied += pc_len;
        pc_len = 0;
        if (raw.size() >= (512u << 10)) emit_block();
    }
    void copy(uint64_t off, uint64_t len) {
        if (!len) return;
        if (pc_len && pc_off + pc_len == off) pc_len += len;  // склеиваем соседние COPY
        else { flush_copy(); pc_off = off; pc_len = len; }
    }
    void add(const uint8_t* p, uint64_t len) {
        flush_copy();
        while (len) {
            uint64_t k = std::min<uint64_t>(len, 256u << 10);
            raw.push_back(2);
            varint(raw, k);
            raw.insert(raw.end(), p, p + k);
            p += k; len -= k; literal += k;
            if (raw.size() >= (512u << 10)) emit_block();
        }
    }
    void finish() {
        flush_copy();
        emit_block();
        uint8_t z[8] = {0};
        if (std::fwrite(z, 1, 8, f) != 8) ok = false;
    }
};

// Индекс блоков базы: слабый rolling-хеш (как в rsync) -> номер блока
static const size_t BLK = 64;
static inline uint32_t weak_init(const uint8_t* p, uint32_t& a, uint32_t& b) {
    a = 0; b = 0;
    for (size_t k = 0; k < BLK; k++) { a += p[k]; b += (uint32_t)(BLK - k) * p[k]; }
    a &= 0xffff; b &= 0xffff;
    return a | (b << 16);
}
static inline uint32_t weak_roll(uint32_t& a, uint32_t& b, uint8_t out, uint8_t in) {
    a = (a - out + in) & 0xffff;
    b = (b - (uint32_t)BLK * out + a) & 0xffff;
    return a | (b << 16);
}

struct BlockIndex {
    std::vector<std::pair<uint32_t, uint32_t>> v;  // (weak, block_no), отсортирован
    void build(const uint8_t* base, size_t n) {
        for (size_t blk = 0; (blk + 1) * BLK <= n; blk++) {
            uint32_t a, b;
            v.emplace_back(weak_init(base + blk * BLK, a, b), (uint32_t)blk);
        }
        std::sort(v.begin(), v.end());
    }
};

static void diff_region(const uint8_t* base, size_t base_n, const BlockIndex& idx, const uint8_t* t, uint64_t s, uint64_t e, OpWriter& w) {
    if (s >= e) return;
    if (e - s < BLK || idx.v.empty()) { w.add(t + s, e - s); return; }
    uint64_t i = s, pend = s;
    uint32_t a = 0, b = 0, weak = weak_init(t + i, a, b);
    while (i + BLK <= e) {
        bool matched = false;
        auto it = std::lower_bound(idx.v.begin(), idx.v.end(), std::make_pair(weak, (uint32_t)0));
        for (; it != idx.v.end() && it->first == weak; ++it) {
            uint64_t boff = (uint64_t)it->second * BLK;
            if (std::memcmp(base + boff, t + i, BLK) != 0) continue;
            uint64_t len = BLK, ti = i;
            while (ti + len < e && boff + len < base_n && t[ti + len] == base[boff + len]) len++;      // вперёд
            while (pend < ti && boff > 0 && t[ti - 1] == base[boff - 1]) { ti--; boff--; len++; }      // назад
            w.add(t + pend, ti - pend);
            w.copy(boff, len);
            i = ti + len;
            pend = i;
            matched = true;
            break;
        }
        if (matched) {
            if (i + BLK > e) break;
            weak = weak_init(t + i, a, b);
        } else {
            if (i + BLK < e) weak = weak_roll(a, b, t[i], t[i + BLK]);
            i++;
        }
    }
    w.add(t + pend, e - pend);
}

static int cmd_build_patch(const char* base_path, const char* target_path, const char* out_path) {
    MappedFile base, target;
    if (!base.open_file(base_path) || !target.open_file(target_path)) { std::fprintf(stderr, "cannot open input\n"); return 2; }
    Limits L;
    Report rb, rt;
    ZipInfo zb, zt;
    if (!parse_zip(base.data, base.size, L, rb, zb) || !parse_zip(target.data, target.size, L, rt, zt)) {
        std::printf("{\"ok\":false,\"error\":\"INPUT_NOT_VALID_ZIP\"}\n");
        return 1;
    }
    std::unordered_map<std::string, const Entry*> base_by_name;
    for (const Entry& e : zb.entries) base_by_name[e.name] = &e;
    BlockIndex idx;
    idx.build(base.data, base.size);

    FILE* f = std::fopen(out_path, "wb");
    if (!f) { std::fprintf(stderr, "cannot write %s\n", out_path); return 2; }
    Digest bsha = sha256_of(base.data, base.size), tsha = sha256_of(target.data, target.size);
    uint8_t hdr[HDR_SIZE];
    std::memcpy(hdr, "MKP1", 4);
    put32(hdr + 4, 1);
    put64(hdr + 8, base.size);
    std::memcpy(hdr + 16, bsha.data(), 32);
    put64(hdr + 48, target.size);
    std::memcpy(hdr + 56, tsha.data(), 32);
    std::fwrite(hdr, 1, HDR_SIZE, f);

    OpWriter w(f);
    uint64_t region = 0;
    for (const Entry& e : zt.entries) {
        auto it = base_by_name.find(e.name);
        if (it == base_by_name.end() || e.csize < 32) continue;
        const Entry* b = it->second;
        bool same = b->method == e.method && b->crc == e.crc && b->csize == e.csize && b->usize == e.usize &&
                    std::memcmp(base.data + b->data_off, target.data + e.data_off, (size_t)e.csize) == 0;
        if (!same) continue;
        diff_region(base.data, base.size, idx, target.data, region, e.data_off, w);   // заголовок + изменившиеся записи
        w.copy(b->data_off, e.csize);                                                  // неизменная запись: 0 байт данных
        region = e.data_off + e.csize;
    }
    diff_region(base.data, base.size, idx, target.data, region, target.size, w);      // хвост: signing block, CD, EOCD
    w.finish();
    bool wrote = std::fclose(f) == 0 && w.ok;
    if (!wrote) { std::printf("{\"ok\":false,\"error\":\"WRITE_FAILED\"}\n"); return 1; }

    // Обязательная сухая проверка: патч применяется к базе и даёт ровно target
    int rc = apply_patch(base_path, out_path, nullptr);
    if (rc != PATCH_OK) {
        ::unlink(out_path);
        std::printf("{\"ok\":false,\"error\":\"SELF_CHECK_FAILED\",\"code\":%d}\n", rc);
        return 1;
    }
    MappedFile pf;
    pf.open_file(out_path);
    std::printf("{\"ok\":true,\"patch_size\":%llu,\"target_size\":%llu,\"copied\":%llu,\"literal\":%llu,\"base_sha256\":\"%s\",\"target_sha256\":\"%s\"}\n",
                (unsigned long long)pf.size, (unsigned long long)target.size, (unsigned long long)w.copied,
                (unsigned long long)w.literal, hex(bsha).c_str(), hex(tsha).c_str());
    return 0;
}

}  // namespace mk

// ----------------------------------------------------------------------------
// Плоский C API: для cgo (Go) и JNI (Android)
// ----------------------------------------------------------------------------
extern "C" {

// 0 = OK, 1 = IO, 2 = плохой патч, 3 = не та база, 4 = результат не совпал с target
int mk_apply_patch(const char* base, const char* patch, const char* out) { return mk::apply_patch(base, patch, out); }

// Записывает 64 hex-символа + '\0' в out_hex. 0 = OK.
int mk_sha256_file(const char* path, char* out_hex) {
    mk::MappedFile f;
    if (!f.open_file(path)) return 1;
    mk::Sha256 s;
    for (size_t off = 0; off < f.size; off += (1u << 20)) s.update(f.data + off, std::min<size_t>(1u << 20, f.size - off));
    std::string h = mk::hex(s.final());
    std::memcpy(out_hex, h.c_str(), 65);
    return 0;
}

}  // extern "C"

#ifdef MK_JNI
#include <jni.h>
extern "C" JNIEXPORT jint JNICALL Java_market_client_NativeCore_applyPatch(JNIEnv* env, jclass, jstring jbase, jstring jpatch, jstring jout) {
    const char* b = env->GetStringUTFChars(jbase, nullptr);
    const char* p = env->GetStringUTFChars(jpatch, nullptr);
    const char* o = env->GetStringUTFChars(jout, nullptr);
    int rc = mk_apply_patch(b, p, o);
    env->ReleaseStringUTFChars(jbase, b);
    env->ReleaseStringUTFChars(jpatch, p);
    env->ReleaseStringUTFChars(jout, o);
    return rc;
}
#endif

#ifndef MK_NO_MAIN
int main(int argc, char** argv) {
    auto usage = []() {
        std::fprintf(stderr,
                     "usage:\n  mkcore validate <apk>\n  mkcore chunks <file> <chunk_size> <out.bin>\n"
                     "  mkcore build-patch <base.apk> <target.apk> <out.mkp>\n  mkcore apply-patch <base.apk> <patch.mkp> <out.apk>\n");
        return 2;
    };
    if (argc < 2) return usage();
    std::string cmd = argv[1];
    if (cmd == "validate" && argc == 3) return mk::cmd_validate(argv[2]);
    if (cmd == "chunks" && argc == 5) return mk::cmd_chunks(argv[2], std::strtoull(argv[3], nullptr, 10), argv[4]);
    if (cmd == "build-patch" && argc == 5) return mk::cmd_build_patch(argv[2], argv[3], argv[4]);
    if (cmd == "apply-patch" && argc == 5) {
        int rc = mk::apply_patch(argv[2], argv[3], argv[4]);
        std::printf("{\"ok\":%s,\"code\":%d}\n", rc == 0 ? "true" : "false", rc);
        return rc == 0 ? 0 : 1;
    }
    return usage();
}
#endif
