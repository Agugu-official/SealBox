#include "internal.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <random>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/xattr.h>
#endif
#endif

namespace sb7z::internal {

namespace {

#ifdef _WIN32
bool has_internet_or_restricted_zone_id(const std::string& content) {
    size_t pos = 0;
    if (content.size() >= 3
        && static_cast<uint8_t>(content[0]) == 0xEFu
        && static_cast<uint8_t>(content[1]) == 0xBBu
        && static_cast<uint8_t>(content[2]) == 0xBFu) {
        pos = 3;
    }
    while (pos < content.size()) {
        size_t end = content.find('\n', pos);
        if (end == std::string::npos) end = content.size();
        size_t line_end = end;
        if (line_end > pos && content[line_end - 1] == '\r') {
            --line_end;
        }
        size_t s = pos;
        while (s < line_end && (content[s] == ' ' || content[s] == '\t')) ++s;
        const size_t eq = content.find('=', s);
        if (eq != std::string::npos && eq < line_end) {
            size_t key_end = eq;
            while (key_end > s && (content[key_end - 1] == ' ' || content[key_end - 1] == '\t')) --key_end;
            if (to_lower_ascii(content.substr(s, key_end - s)) == "zoneid") {
                size_t val_s = eq + 1;
                while (val_s < line_end && (content[val_s] == ' ' || content[val_s] == '\t')) ++val_s;
                uint32_t zone_id = 0;
                bool has_digit = false;
                while (val_s < line_end && content[val_s] >= '0' && content[val_s] <= '9') {
                    has_digit = true;
                    if (zone_id < 1000u) {
                        zone_id = zone_id * 10u + static_cast<uint32_t>(content[val_s] - '0');
                    }
                    ++val_s;
                }
                if (has_digit && zone_id >= 3u) {
                    return true;
                }
            }
        }
        pos = (end < content.size()) ? (end + 1) : content.size();
    }
    return false;
}

std::string read_win32_motw_tag_from_wide_path(const std::wstring& base_wide) {
    constexpr size_t kMaxTagBytes = 4096;
    if (base_wide.empty()) return {};
    std::wstring ads_path = base_wide + L":Zone.Identifier";

    HANDLE h = ::CreateFileW(
        ads_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        return {};
    }

    std::string buf;
    buf.resize(kMaxTagBytes);
    size_t total = 0;
    while (total < kMaxTagBytes) {
        DWORD got = 0;
        const DWORD want = static_cast<DWORD>(kMaxTagBytes - total);
        if (!::ReadFile(h, buf.data() + total, want, &got, nullptr) || got == 0) {
            break;
        }
        total += got;
    }
    ::CloseHandle(h);

    buf.resize(total);
    if (buf.empty() || !has_internet_or_restricted_zone_id(buf)) {
        return {};
    }
    return buf;
}
#else
// Encodes UTF-8 into UTF-16 code units stored inside 32-bit wchar_t (using surrogate pairs for
// non-BMP code points) to match 7-Zip's POSIX UTFConvert.cpp / 7zEncode.cpp / 7zAes.cpp semantics
// and guarantee identical filename & password hashing across Windows, Linux, and macOS.
template <typename OutStr>
void decode_utf8_to_utf16_wide(const char* utf8, size_t len, OutStr& out) {
    if (!utf8 || len == 0) return;
    out.reserve(len);
    size_t i = 0;
    while (i < len) {
        uint32_t cp = 0xFFFDu;
        const uint8_t b0 = static_cast<uint8_t>(utf8[i]);
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (b0 >= 0xC2u && i + 1 < len) {
                const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
                if ((b1 & 0xC0u) == 0x80u) {
                    cp = (static_cast<uint32_t>(b0 & 0x1Fu) << 6)
                       | static_cast<uint32_t>(b1 & 0x3Fu);
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2 < len) {
                const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(utf8[i + 2]);
                if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                    const uint32_t candidate = (static_cast<uint32_t>(b0 & 0x0Fu) << 12)
                                             | (static_cast<uint32_t>(b1 & 0x3Fu) << 6)
                                             | static_cast<uint32_t>(b2 & 0x3Fu);
                    if (candidate >= 0x800u && !(candidate >= 0xD800u && candidate <= 0xDFFFu)) {
                        cp = candidate;
                        i += 3;
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3 < len) {
                const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
                const uint8_t b2 = static_cast<uint8_t>(utf8[i + 2]);
                const uint8_t b3 = static_cast<uint8_t>(utf8[i + 3]);
                if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                    const uint32_t candidate = (static_cast<uint32_t>(b0 & 0x07u) << 18)
                                             | (static_cast<uint32_t>(b1 & 0x3Fu) << 12)
                                             | (static_cast<uint32_t>(b2 & 0x3Fu) << 6)
                                             | static_cast<uint32_t>(b3 & 0x3Fu);
                    if (candidate >= 0x10000u && candidate <= 0x10FFFFu) {
                        cp = candidate;
                        i += 4;
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }

        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<wchar_t>(cp));
        } else {
            const uint32_t v = cp - 0x10000u;
            out.push_back(static_cast<wchar_t>(0xD800u + (v >> 10)));
            out.push_back(static_cast<wchar_t>(0xDC00u + (v & 0x3FFu)));
        }
    }
}
#endif

bool is_windows_reserved_device_name_ascii(const std::string& part) noexcept {
    const size_t dot = part.find('.');
    size_t end = (dot == std::string::npos) ? part.size() : dot;
    while (end > 0 && part[end - 1] == ' ') {
        --end;
    }
    if (end < 3 || end > 7) {
        return false;
    }
    char upper[8]{};
    for (size_t i = 0; i < end; ++i) {
        const unsigned char ch = static_cast<unsigned char>(part[i]);
        if (ch >= 'a' && ch <= 'z') {
            upper[i] = static_cast<char>(ch - ('a' - 'A'));
        } else {
            upper[i] = static_cast<char>(ch);
        }
    }
    if (end == 3) {
        return std::memcmp(upper, "CON", 3) == 0
            || std::memcmp(upper, "PRN", 3) == 0
            || std::memcmp(upper, "AUX", 3) == 0
            || std::memcmp(upper, "NUL", 3) == 0;
    }
    if (end == 4) {
        return (std::memcmp(upper, "COM", 3) == 0 || std::memcmp(upper, "LPT", 3) == 0)
            && upper[3] >= '1' && upper[3] <= '9';
    }
    if (end == 6) {
        return std::memcmp(upper, "CONIN$", 6) == 0;
    }
    if (end == 7) {
        return std::memcmp(upper, "CONOUT$", 7) == 0;
    }
    return false;
}

bool is_unicode_bidi_control(uint32_t cp) noexcept {
    return (cp >= 0x202Au && cp <= 0x202Eu)
        || (cp >= 0x2066u && cp <= 0x2069u)
        || cp == 0x200Eu
        || cp == 0x200Fu
        || cp == 0x061Cu;
}

bool is_trailing_unicode_whitespace(uint32_t cp) noexcept {
    return cp == 0x00A0u
        || (cp >= 0x2000u && cp <= 0x200Bu)
        || cp == 0x202Fu
        || cp == 0x205Fu
        || cp == 0x3000u
        || cp == 0xFEFFu;
}

bool has_windows_drive_prefix_str(const std::string& s) noexcept {
    return s.size() >= 2
        && std::isalpha(static_cast<unsigned char>(s[0])) != 0
        && s[1] == ':';
}

bool is_corrupt_op_result(int32_t op) {
    switch (op) {
        case op_result::kDataError:
        case op_result::kCRCError:
        case op_result::kUnavailable:
        case op_result::kUnexpectedEnd:
        case op_result::kDataAfterEnd:
        case op_result::kIsNotArc:
        case op_result::kHeadersError:
            return true;
        default:
            return false;
    }
}

void fill_csprng_bytes(uint8_t* out, size_t len) {
    if (!out || len == 0) return;
#ifndef _WIN32
    ScopedFd rng_fd(::open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    if (rng_fd.get() >= 0) {
        size_t filled = 0;
        while (filled < len) {
            ssize_t n = posix_read_retry(rng_fd.get(), out + filled, len - filled);
            if (n <= 0) break;
            filled += static_cast<size_t>(n);
        }
        if (filled == len) {
            return;
        }
    }
#endif
    std::random_device rd;
    size_t offset = 0;
    while (offset < len) {
        const uint32_t word = static_cast<uint32_t>(rd());
        const size_t chunk = (std::min)(sizeof(word), len - offset);
        std::memcpy(out + offset, &word, chunk);
        offset += chunk;
    }
}

std::string encode_hex_bytes(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

} // namespace

void secure_zero_bytes(void* ptr, size_t len) noexcept {
    if (!ptr || len == 0) return;
#ifdef _WIN32
    ::SecureZeroMemory(ptr, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
#endif
}

HRESULT alloc_bstr_checked(const wchar_t* s, size_t len, BSTR& out) noexcept {
    out = nullptr;
    constexpr size_t kMaxBstrChars =
        ((static_cast<size_t>((std::numeric_limits<uint32_t>::max)()) - sizeof(uint32_t)) / sizeof(wchar_t)) - 1;
    if (len > kMaxBstrChars) {
        return E_OUTOFMEMORY;
    }
    BSTR b = sb_sys_alloc_string_len(s, static_cast<uint32_t>(len));
    if (!b) {
        return E_OUTOFMEMORY;
    }
    out = b;
    return S_OK;
}

#ifdef _WIN32
// Converts an already-validated filesystem path to a Win32 extended-length path (`\\?\` or `\\?\UNC\`)
// when its normalized absolute length reaches >= 240 wchar_t units.
// SECURITY: Must ONLY be called strictly AFTER path/component validation rejects `..`, `.`, `:`,
// Windows reserved device names, and trailing spaces/dots.
std::wstring to_win32_long_path(const std::filesystem::path& p) {
    std::wstring w = p.wstring();
    if (w.empty()) return w;
    if (w.size() >= 4 && w[0] == L'\\' && w[1] == L'\\'
        && (w[2] == L'?' || w[2] == L'.') && w[3] == L'\\') {
        return w;
    }

    std::filesystem::path abs_p = p;
    if (!abs_p.is_absolute()) {
        std::error_code ec;
        std::filesystem::path resolved = std::filesystem::absolute(abs_p, ec);
        if (!ec && !resolved.empty()) {
            abs_p = std::move(resolved);
        }
    }

    std::wstring norm = abs_p.lexically_normal().wstring();
    std::replace(norm.begin(), norm.end(), L'/', L'\\');
    while (norm.size() > 3 && norm.back() == L'\\') {
        norm.pop_back();
    }

    if (norm.size() < 240) {
        return w;
    }
    if (norm.size() >= 4 && norm[0] == L'\\' && norm[1] == L'\\'
        && (norm[2] == L'?' || norm[2] == L'.') && norm[3] == L'\\') {
        return norm;
    }
    if (norm.size() >= 2 && norm[0] == L'\\' && norm[1] == L'\\') {
        return L"\\\\?\\UNC\\" + norm.substr(2);
    }
    if (norm.size() >= 3
        && ((norm[0] >= L'A' && norm[0] <= L'Z') || (norm[0] >= L'a' && norm[0] <= L'z'))
        && norm[1] == L':' && norm[2] == L'\\') {
        return L"\\\\?\\" + norm;
    }
    return w;
}

std::filesystem::path to_win32_fs_path(const std::filesystem::path& p) {
    return std::filesystem::path(to_win32_long_path(p));
}

bool get_final_path_by_handle(HANDLE h, std::wstring& out) {
    out.clear();
    DWORD needed = ::GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0) return false;
    std::wstring buf(needed, L'\0');
    DWORD written = ::GetFinalPathNameByHandleW(h, buf.data(), needed, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (written == 0 || written >= needed) return false;
    buf.resize(written);
    out = std::move(buf);
    return true;
}

bool resolve_canonical_dir_win(const std::filesystem::path& dir, std::wstring& out) {
    out.clear();
    const std::wstring wdir = to_win32_long_path(dir);
    HANDLE h = ::CreateFileW(
        wdir.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = false;
    if (::GetFileInformationByHandle(h, &info)
        && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        ok = get_final_path_by_handle(h, out);
    }
    ::CloseHandle(h);
    return ok;
}

bool is_strictly_inside_dir_win(const std::wstring& final_child, const std::wstring& canonical_root) {
    if (canonical_root.empty() || final_child.empty()) return false;
    std::wstring prefix = canonical_root;
    if (prefix.back() != L'\\') {
        prefix.push_back(L'\\');
    }
    if (final_child.size() <= prefix.size()) return false;
    if (prefix.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) return false;
    return ::CompareStringOrdinal(
        final_child.c_str(),
        static_cast<int>(prefix.size()),
        prefix.c_str(),
        static_cast<int>(prefix.size()),
        TRUE
    ) == CSTR_EQUAL;
}

std::string read_win32_motw_tag_by_handle(HANDLE h, const std::filesystem::path& fallback_path) {
    std::wstring final_path;
    if (h != INVALID_HANDLE_VALUE && get_final_path_by_handle(h, final_path) && !final_path.empty()) {
        return read_win32_motw_tag_from_wide_path(final_path);
    }
    return read_win32_motw_tag_from_wide_path(to_win32_long_path(fallback_path));
}

bool write_win32_motw_tag(const std::wstring& final_file_path, const std::string& tag) noexcept {
    if (final_file_path.empty() || tag.empty()) return false;
    try {
        std::wstring ads_path = final_file_path + L":Zone.Identifier";
        HANDLE h = ::CreateFileW(
            ads_path.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        );
        if (h == INVALID_HANDLE_VALUE) {
            return false;
        }
        size_t sent = 0;
        while (sent < tag.size()) {
            const DWORD chunk = static_cast<DWORD>(tag.size() - sent);
            DWORD written = 0;
            if (!::WriteFile(h, tag.data() + sent, chunk, &written, nullptr) || written == 0) {
                ::CloseHandle(h);
                return false;
            }
            sent += written;
        }
        ::CloseHandle(h);
        return true;
    } catch (...) {
        return false;
    }
}
#else
ssize_t posix_read_retry(int fd, void* buf, size_t len) noexcept {
    ssize_t n = 0;
    do {
        n = ::read(fd, buf, len);
    } while (n < 0 && errno == EINTR);
    return n;
}

ssize_t posix_write_retry(int fd, const void* buf, size_t len) noexcept {
    ssize_t n = 0;
    do {
        n = ::write(fd, buf, len);
    } while (n < 0 && errno == EINTR);
    return n;
}

bool posix_write_all(int fd, const void* buf, size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = posix_write_retry(fd, p + sent, len - sent);
        if (w <= 0) return false;
        sent += static_cast<size_t>(w);
    }
    return true;
}

int posix_ftruncate_retry(int fd, off_t len) noexcept {
    int rc = 0;
    do {
        rc = ::ftruncate(fd, len);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

int posix_fchmod_retry(int fd, mode_t mode) noexcept {
    int rc = 0;
    do {
        rc = ::fchmod(fd, mode);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

bool to_off_t_u64(uint64_t val, off_t& out) noexcept {
    constexpr uint64_t kMaxOff = static_cast<uint64_t>((std::numeric_limits<off_t>::max)());
    if (val > kMaxOff) {
        return false;
    }
    out = static_cast<off_t>(val);
    return true;
}

bool to_off_t_i64(int64_t val, off_t& out) noexcept {
    if constexpr (sizeof(off_t) < sizeof(int64_t)) {
        if (val < static_cast<int64_t>((std::numeric_limits<off_t>::min)())
            || val > static_cast<int64_t>((std::numeric_limits<off_t>::max)())) {
            return false;
        }
    }
    out = static_cast<off_t>(val);
    return true;
}

#ifdef __APPLE__
std::string read_macos_quarantine_tag_fd(int fd) {
    constexpr size_t kMaxTagBytes = 4096;
    if (fd < 0) return {};
    std::string buf(kMaxTagBytes, '\0');
    const ssize_t n = ::fgetxattr(fd, "com.apple.quarantine", buf.data(), buf.size(), 0, 0);
    if (n <= 0) {
        return {};
    }
    buf.resize(static_cast<size_t>(n));
    return buf;
}
#endif
#endif

// -----------------------------------------------------------------------------
// UTF-8 <-> Wide string helpers
// -----------------------------------------------------------------------------

#ifdef _WIN32
std::wstring utf8_to_wide(const char* utf8, size_t len) {
    if (!utf8 || len == 0) return {};
    int needed = ::MultiByteToWideChar(CP_UTF8, 0, utf8, static_cast<int>(len), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, utf8, static_cast<int>(len), out.data(), needed);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    return utf8_to_wide(s.data(), s.size());
}

SecureWString utf8_to_secure_wide(const char* utf8, size_t len) {
    SecureWString out;
    if (!utf8 || len == 0) return out;
    int needed = ::MultiByteToWideChar(CP_UTF8, 0, utf8, static_cast<int>(len), nullptr, 0);
    if (needed <= 0) return out;
    out.resize(static_cast<size_t>(needed));
    ::MultiByteToWideChar(CP_UTF8, 0, utf8, static_cast<int>(len), out.data(), needed);
    return out;
}

std::string wide_to_utf8(const wchar_t* wide, size_t len) {
    if (!wide || len == 0) return {};
    int needed = ::WideCharToMultiByte(CP_UTF8, 0, wide, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, wide, static_cast<int>(len), out.data(), needed, nullptr, nullptr);
    return out;
}
#else
std::wstring utf8_to_wide(const char* utf8, size_t len) {
    std::wstring out;
    decode_utf8_to_utf16_wide(utf8, len, out);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    return utf8_to_wide(s.data(), s.size());
}

SecureWString utf8_to_secure_wide(const char* utf8, size_t len) {
    SecureWString out;
    decode_utf8_to_utf16_wide(utf8, len, out);
    return out;
}

std::string wide_to_utf8(const wchar_t* wide, size_t len) {
    std::string out;
    if (!wide || len == 0) return out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        uint32_t cp = static_cast<uint32_t>(wide[i]);
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i + 1 < len) {
                const uint32_t low = static_cast<uint32_t>(wide[i + 1]);
                if (low >= 0xDC00u && low <= 0xDFFFu) {
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                    ++i;
                } else {
                    cp = 0xFFFDu;
                }
            } else {
                cp = 0xFFFDu;
            }
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            cp = 0xFFFDu;
        } else if (cp > 0x10FFFFu) {
            cp = 0xFFFDu;
        }

        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}
#endif

std::string bstr_to_utf8(BSTR bstr) {
    if (!bstr) return {};
    const uint32_t byte_len = sb_sys_string_byte_len(bstr);
    const size_t wchar_len = byte_len / sizeof(wchar_t);
    return wide_to_utf8(bstr, wchar_len);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

int64_t filetime_to_unix_secs(const FILETIME& ft) {
    const uint64_t ticks = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ULL; // 1601 -> 1970 in 100ns ticks
    if (ticks < kEpochDiff) return 0;
    return static_cast<int64_t>((ticks - kEpochDiff) / 10000000ULL);
}

FILETIME unix_secs_to_filetime(int64_t secs) {
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    const uint64_t ticks = (secs > 0 ? static_cast<uint64_t>(secs) : 0ULL) * 10000000ULL + kEpochDiff;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    return ft;
}

uint64_t prop_to_u64(const PROPVARIANT& p, uint64_t fallback) {
    switch (p.vt) {
        case VT_UI4: return p.ulVal;
        case VT_I4: return p.lVal >= 0 ? static_cast<uint64_t>(p.lVal) : fallback;
        case VT_UI8: return p.uhVal.QuadPart;
        case VT_I8: return p.hVal.QuadPart >= 0 ? static_cast<uint64_t>(p.hVal.QuadPart) : fallback;
        default: return fallback;
    }
}

bool prop_to_bool(const PROPVARIANT& p, bool fallback) {
    if (p.vt == VT_BOOL) return p.boolVal != VARIANT_FALSE;
    return fallback;
}

// Unified path component validator (mirrors Rust sealbox_core::security::is_safe_path_component).
// Rejects traversal, ADS/drive colons, C0/DEL, Win32 illegal chars, trailing spaces/dots (CVE-2023-38831),
// Windows reserved DOS device names, Unicode Bidi controls, and trailing Unicode whitespace.
bool is_safe_path_component(const std::string& part) noexcept {
    if (part.empty() || part == "." || part == "..") {
        return false;
    }
    const char last_ch = part.back();
    if (last_ch == ' ' || last_ch == '.') {
        return false;
    }

    uint32_t last_cp = 0;
    size_t i = 0;
    const size_t len = part.size();
    while (i < len) {
        const uint8_t b0 = static_cast<uint8_t>(part[i]);
        if (b0 < 0x80u) {
            if (b0 <= 0x1Fu || b0 == 0x7Fu
                || b0 == '/' || b0 == '\\' || b0 == ':'
                || b0 == '<' || b0 == '>' || b0 == '"'
                || b0 == '|' || b0 == '?' || b0 == '*') {
                return false;
            }
            last_cp = b0;
            ++i;
            continue;
        }

        uint32_t cp = 0xFFFDu;
        if ((b0 & 0xE0u) == 0xC0u && b0 >= 0xC2u && i + 1 < len) {
            const uint8_t b1 = static_cast<uint8_t>(part[i + 1]);
            if ((b1 & 0xC0u) == 0x80u) {
                cp = (static_cast<uint32_t>(b0 & 0x1Fu) << 6)
                   | static_cast<uint32_t>(b1 & 0x3Fu);
                i += 2;
            } else {
                i += 1;
            }
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < len) {
            const uint8_t b1 = static_cast<uint8_t>(part[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(part[i + 2]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                const uint32_t candidate = (static_cast<uint32_t>(b0 & 0x0Fu) << 12)
                                         | (static_cast<uint32_t>(b1 & 0x3Fu) << 6)
                                         | static_cast<uint32_t>(b2 & 0x3Fu);
                if (candidate >= 0x800u && !(candidate >= 0xD800u && candidate <= 0xDFFFu)) {
                    cp = candidate;
                    i += 3;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < len) {
            const uint8_t b1 = static_cast<uint8_t>(part[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(part[i + 2]);
            const uint8_t b3 = static_cast<uint8_t>(part[i + 3]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                const uint32_t candidate = (static_cast<uint32_t>(b0 & 0x07u) << 18)
                                         | (static_cast<uint32_t>(b1 & 0x3Fu) << 12)
                                         | (static_cast<uint32_t>(b2 & 0x3Fu) << 6)
                                         | static_cast<uint32_t>(b3 & 0x3Fu);
                if (candidate >= 0x10000u && candidate <= 0x10FFFFu) {
                    cp = candidate;
                    i += 4;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }

        if (is_unicode_bidi_control(cp)) {
            return false;
        }
        last_cp = cp;
    }

    if (is_trailing_unicode_whitespace(last_cp)) {
        return false;
    }
    if (is_windows_reserved_device_name_ascii(part)) {
        return false;
    }
    return true;
}

// Defense-in-depth Zip-Slip sanitizer (mirrors Rust sealbox_core::security::sanitize_archive_path).
bool split_sanitize_rel_path(const std::string& raw, std::vector<std::string>& out_parts) {
    out_parts.clear();
    if (raw.empty() || raw.find('\0') != std::string::npos) return false;
    std::string norm = raw;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    if (norm.front() == '/') return false;

    size_t start = 0;
    while (start <= norm.size()) {
        size_t slash = norm.find('/', start);
        std::string part = (slash == std::string::npos) ? norm.substr(start) : norm.substr(start, slash - start);
        if (!part.empty() && part != ".") {
            if (!is_safe_path_component(part)) return false;
            out_parts.push_back(std::move(part));
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return !out_parts.empty();
}

std::string join_rel_parts(const std::vector<std::string>& parts) {
    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back('/');
        out += parts[i];
    }
    return out;
}

void split_stem_and_ext(const std::string& filename, std::string& out_stem, std::string& out_ext) {
    const size_t dot = filename.rfind('.');
    if (dot == std::string::npos || dot == 0) {
        out_stem = filename;
        out_ext.clear();
    } else {
        out_stem = filename.substr(0, dot);
        out_ext = filename.substr(dot);
    }
}

// Validates archive symlink targets (relative to entry parent) and hardlink targets
// (relative to archive root, per TAR/7z kpid::kHardLink semantics).
bool validate_archive_link_target(
    const std::vector<std::string>& entry_parts,
    const std::string& raw_target,
    bool is_hardlink
) {
    if (raw_target.empty() || raw_target.find('\0') != std::string::npos) return false;
    if (raw_target.front() == '/' || raw_target.front() == '\\' || has_windows_drive_prefix_str(raw_target)) {
        return false;
    }

    std::vector<std::string> stack;
    if (!is_hardlink && entry_parts.size() > 1) {
        stack.assign(entry_parts.begin(), entry_parts.end() - 1);
    }

    std::string norm = raw_target;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    size_t start = 0;
    while (start <= norm.size()) {
        size_t slash = norm.find('/', start);
        std::string part = (slash == std::string::npos) ? norm.substr(start) : norm.substr(start, slash - start);
        if (!part.empty() && part != ".") {
            if (part == "..") {
                if (stack.empty()) return false;
                stack.pop_back();
            } else {
                if (!is_safe_path_component(part)) {
                    return false;
                }
                stack.push_back(std::move(part));
            }
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    return !stack.empty();
}

std::string derive_single_stream_name(const std::string& display_name) {
    auto p = std::filesystem::u8path(display_name);
    std::string stem = p.stem().u8string();
    return stem.empty() ? std::string("extracted_data") : stem;
}

bool is_safe_volume_name(const wchar_t* name) {
    if (!name || name[0] == L'\0') return false;
    const std::string utf8 = wide_to_utf8(name, std::wcslen(name));
    return is_safe_path_component(utf8);
}

bool is_junk_archive_path(const std::vector<std::string>& parts) noexcept {
    if (parts.empty()) return false;
    for (const auto& part : parts) {
        if (part.size() >= 2 && part[0] == '.' && part[1] == '_') {
            return true;
        }
        if (to_lower_ascii(part) == "__macosx") {
            return true;
        }
    }
    const std::string leaf = to_lower_ascii(parts.back());
    return leaf == ".ds_store"
        || leaf == "thumbs.db"
        || leaf == "ehthumbs.db"
        || leaf == "desktop.ini";
}

void write_missing_volume_buf(const SbOpenOptions* options, const std::string& vol_name) noexcept {
    if (!options || !options->missing_volume_buf || options->missing_volume_buf_len == 0) {
        return;
    }
    const size_t copy_len = (std::min)(vol_name.size(), options->missing_volume_buf_len - 1);
    if (copy_len > 0) {
        std::memcpy(options->missing_volume_buf, vol_name.data(), copy_len);
    }
    options->missing_volume_buf[copy_len] = '\0';
}

bool extract_missing_volume_from_archive(IInArchive* arc, std::string& out_vol) {
    out_vol.clear();
    if (!arc) return false;
    PropVariantGuard err_p;
    if (arc->GetArchiveProperty(kpid::kError, &err_p.prop) != S_OK
        || err_p.prop.vt != VT_BSTR || !err_p.prop.bstrVal) {
        return false;
    }
    const std::string err_utf8 = bstr_to_utf8(err_p.prop.bstrVal);
    const std::string lower = to_lower_ascii(err_utf8);
    size_t prefix_len = 0;
    if (lower.rfind("missing volume : ", 0) == 0) {
        prefix_len = 17;
    } else if (lower.rfind("missing volume:", 0) == 0) {
        prefix_len = 15;
    } else {
        return false;
    }
    size_t start = prefix_len;
    while (start < err_utf8.size() && (err_utf8[start] == ' ' || err_utf8[start] == '\t')) {
        ++start;
    }
    size_t end = err_utf8.size();
    while (end > start && (err_utf8[end - 1] == ' ' || err_utf8[end - 1] == '\t'
                           || err_utf8[end - 1] == '\r' || err_utf8[end - 1] == '\n')) {
        --end;
    }
    if (end <= start) return false;
    out_vol = err_utf8.substr(start, end - start);
    return true;
}

uint32_t get_archive_error_flags(IInArchive* arc) {
    if (!arc) return 0;
    PropVariantGuard flags_p;
    if (arc->GetArchiveProperty(kpid::kErrorFlags, &flags_p.prop) == S_OK) {
        return static_cast<uint32_t>(prop_to_u64(flags_p.prop, 0));
    }
    return 0;
}

std::wstring format_dict_size_wide(uint64_t bytes) {
    if (bytes == 0) return {};
    constexpr uint64_t kGiB = 1ULL << 30;
    constexpr uint64_t kMiB = 1ULL << 20;
    constexpr uint64_t kKiB = 1ULL << 10;
    if ((bytes % kGiB) == 0) return std::to_wstring(bytes / kGiB) + L"g";
    if ((bytes % kMiB) == 0) return std::to_wstring(bytes / kMiB) + L"m";
    if ((bytes % kKiB) == 0) return std::to_wstring(bytes / kKiB) + L"k";
    return std::to_wstring(bytes) + L"b";
}

bool is_split_numeric_ext(const std::string& ext) {
    if (ext == "aa") return true;
    if (ext.size() < 2) return false;
    for (char c : ext) {
        if (c < '0' || c > '9') return false;
    }
    const char last = ext.back();
    if (last != '0' && last != '1') return false;
    for (size_t i = 0; i + 1 < ext.size(); ++i) {
        if (ext[i] != '0') return false;
    }
    return true;
}

bool is_zip_split_ext(const std::string& ext) {
    if (ext.size() < 2 || ext[0] != 'z') return false;
    for (size_t i = 1; i < ext.size(); ++i) {
        if (ext[i] < '0' || ext[i] > '9') return false;
    }
    return true;
}

int map_extract_status(
    HRESULT hr,
    int32_t op,
    bool password_requested,
    bool has_password,
    bool had_io_error
) {
    if (op == op_result::kWrongPassword) {
        return has_password ? SB_INVALID_PASSWORD : SB_PASSWORD_REQUIRED;
    }
    if ((op == op_result::kCRCError || op == op_result::kDataError) && password_requested) {
        return has_password ? SB_INVALID_PASSWORD : SB_PASSWORD_REQUIRED;
    }
    if (is_corrupt_op_result(op)) {
        return SB_CORRUPT_ARCHIVE;
    }
    if (op == op_result::kUnsupportedMethod) {
        return SB_UNSUPPORTED_FORMAT;
    }
    if (had_io_error) {
        return SB_IO_ERROR;
    }
    if (hr != S_OK || op != op_result::kOK) {
        if (password_requested) {
            return has_password ? SB_INVALID_PASSWORD : SB_PASSWORD_REQUIRED;
        }
        return SB_CORRUPT_ARCHIVE;
    }
    return SB_OK;
}

bool is_symlink_or_reparse_path(const std::filesystem::path& path) {
#ifdef _WIN32
    const std::wstring w = to_win32_long_path(path);
    if (w.empty()) return false;
    const DWORD attrs = ::GetFileAttributesW(w.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    struct stat st{};
    return ::lstat(path.u8string().c_str(), &st) == 0 && S_ISLNK(st.st_mode);
#endif
}

std::filesystem::path make_sibling_temp_path(const std::filesystem::path& target_path) {
    uint8_t nonce[16]{};
    fill_csprng_bytes(nonce, sizeof(nonce));
    std::string tmp_name = target_path.filename().u8string()
        + ".sb_tmp." + encode_hex_bytes(nonce, sizeof(nonce));
    if (target_path.has_parent_path()) {
        return target_path.parent_path() / std::filesystem::u8path(tmp_name);
    }
    return std::filesystem::u8path(tmp_name);
}

bool atomic_replace_file(const std::filesystem::path& temp_path, const std::filesystem::path& target_path) {
#ifdef _WIN32
    const std::wstring wtemp = to_win32_long_path(temp_path);
    const std::wstring wtarget = to_win32_long_path(target_path);
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (::MoveFileExW(
                wtemp.c_str(),
                wtarget.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
            return true;
        }
        const DWORD err = ::GetLastError();
        if (attempt < 3 && (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED)) {
            ::Sleep(50);
            continue;
        }
        return false;
    }
    return false;
#else
    return std::rename(temp_path.u8string().c_str(), target_path.u8string().c_str()) == 0;
#endif
}

bool patch_zip_eocd_comment(const std::filesystem::path& zip_path, const std::string& comment_utf8) {
    if (comment_utf8.size() > 65535u) {
        return false;
    }
#ifdef _WIN32
    const std::wstring wzip = to_win32_long_path(zip_path);
    HANDLE h = ::CreateFileW(
        wzip.c_str(),
        GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) return false;
    struct HandleCloser {
        HANDLE h;
        ~HandleCloser() { if (h != INVALID_HANDLE_VALUE) ::CloseHandle(h); }
    } closer{h};

    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(h, &info)
        || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        || ::GetFileType(h) != FILE_TYPE_DISK) {
        return false;
    }

    LARGE_INTEGER file_size_li{};
    if (!::GetFileSizeEx(h, &file_size_li) || file_size_li.QuadPart < 22) return false;
    const uint64_t file_size = static_cast<uint64_t>(file_size_li.QuadPart);
    const uint64_t tail_len = std::min<uint64_t>(file_size, 22ULL + 65535ULL);
    const uint64_t tail_start = file_size - tail_len;

    LARGE_INTEGER seek_pos{};
    seek_pos.QuadPart = static_cast<LONGLONG>(tail_start);
    if (!::SetFilePointerEx(h, seek_pos, nullptr, FILE_BEGIN)) return false;

    std::vector<uint8_t> tail(static_cast<size_t>(tail_len));
    size_t read_total = 0;
    while (read_total < tail.size()) {
        DWORD got = 0;
        DWORD want = static_cast<DWORD>(tail.size() - read_total);
        if (!::ReadFile(h, tail.data() + read_total, want, &got, nullptr) || got == 0) return false;
        read_total += got;
    }

    size_t eocd_pos = std::string::npos;
    for (size_t pos = tail.size() - 22; ; --pos) {
        if (tail[pos] == 0x50u && tail[pos + 1] == 0x4Bu && tail[pos + 2] == 0x05u && tail[pos + 3] == 0x06u) {
            const uint16_t cur_len = static_cast<uint16_t>(
                static_cast<uint16_t>(tail[pos + 20]) | (static_cast<uint16_t>(tail[pos + 21]) << 8)
            );
            if (pos + 22u + cur_len == tail.size()) {
                eocd_pos = pos;
                break;
            }
        }
        if (pos == 0) break;
    }
    if (eocd_pos == std::string::npos) return false;

    const uint64_t comment_len_off = tail_start + eocd_pos + 20ULL;
    LARGE_INTEGER write_pos{};
    write_pos.QuadPart = static_cast<LONGLONG>(comment_len_off);
    if (!::SetFilePointerEx(h, write_pos, nullptr, FILE_BEGIN)) return false;

    const uint16_t new_len = static_cast<uint16_t>(comment_utf8.size());
    const uint8_t len_bytes[2] = {
        static_cast<uint8_t>(new_len & 0xFFu),
        static_cast<uint8_t>((new_len >> 8) & 0xFFu)
    };
    DWORD written = 0;
    if (!::WriteFile(h, len_bytes, 2, &written, nullptr) || written != 2) return false;

    size_t sent = 0;
    while (sent < comment_utf8.size()) {
        DWORD chunk = static_cast<DWORD>(comment_utf8.size() - sent);
        DWORD w = 0;
        if (!::WriteFile(h, comment_utf8.data() + sent, chunk, &w, nullptr) || w == 0) return false;
        sent += w;
    }
    return ::SetEndOfFile(h) != 0;
#else
    int fd = ::open(zip_path.u8string().c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    struct FdCloser {
        int fd;
        ~FdCloser() { if (fd >= 0) ::close(fd); }
    } closer{fd};

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 22) return false;
    const int fl = ::fcntl(fd, F_GETFL);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) return false;
    const uint64_t file_size = static_cast<uint64_t>(st.st_size);
    const uint64_t tail_len = std::min<uint64_t>(file_size, 22ULL + 65535ULL);
    const uint64_t tail_start = file_size - tail_len;

    off_t seek_off = 0;
    if (!to_off_t_u64(tail_start, seek_off) || ::lseek(fd, seek_off, SEEK_SET) < 0) return false;
    std::vector<uint8_t> tail(static_cast<size_t>(tail_len));
    size_t read_total = 0;
    while (read_total < tail.size()) {
        ssize_t got = posix_read_retry(fd, tail.data() + read_total, tail.size() - read_total);
        if (got <= 0) return false;
        read_total += static_cast<size_t>(got);
    }

    size_t eocd_pos = std::string::npos;
    for (size_t pos = tail.size() - 22; ; --pos) {
        if (tail[pos] == 0x50u && tail[pos + 1] == 0x4Bu && tail[pos + 2] == 0x05u && tail[pos + 3] == 0x06u) {
            const uint16_t cur_len = static_cast<uint16_t>(
                static_cast<uint16_t>(tail[pos + 20]) | (static_cast<uint16_t>(tail[pos + 21]) << 8)
            );
            if (pos + 22u + cur_len == tail.size()) {
                eocd_pos = pos;
                break;
            }
        }
        if (pos == 0) break;
    }
    if (eocd_pos == std::string::npos) return false;

    const uint64_t comment_len_off = tail_start + eocd_pos + 20ULL;
    off_t comment_off = 0;
    if (!to_off_t_u64(comment_len_off, comment_off) || ::lseek(fd, comment_off, SEEK_SET) < 0) return false;

    const uint16_t new_len = static_cast<uint16_t>(comment_utf8.size());
    const uint8_t len_bytes[2] = {
        static_cast<uint8_t>(new_len & 0xFFu),
        static_cast<uint8_t>((new_len >> 8) & 0xFFu)
    };
    if (!posix_write_all(fd, len_bytes, 2)) return false;
    if (!posix_write_all(fd, comment_utf8.data(), comment_utf8.size())) return false;
    off_t trunc_off = 0;
    if (!to_off_t_u64(comment_len_off + 2ULL + comment_utf8.size(), trunc_off)) return false;
    return posix_ftruncate_retry(fd, trunc_off) == 0;
#endif
}

bool is_valid_utf8(const std::string& s) noexcept {
    size_t i = 0;
    const size_t n = s.size();
    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        if (b0 < 0x80u) {
            ++i;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= n) return false;
            const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
            if ((b1 & 0xC0u) != 0x80u) return false;
            i += 2;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 >= n) return false;
            const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(s[i + 2]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
            if (b0 == 0xE0u && b1 < 0xA0u) return false;
            if (b0 == 0xEDu && b1 > 0x9Fu) return false;
            i += 3;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 >= n) return false;
            const uint8_t b1 = static_cast<uint8_t>(s[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(s[i + 2]);
            const uint8_t b3 = static_cast<uint8_t>(s[i + 3]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
            if (b0 == 0xF0u && b1 < 0x90u) return false;
            if (b0 == 0xF4u && b1 > 0x8Fu) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

bool read_zip_eocd_comment_raw(IInStream* stream, std::string& out_raw) {
    out_raw.clear();
    if (!stream) return false;

    uint64_t saved_pos = 0;
    if (stream->Seek(0, STREAM_SEEK_CUR, &saved_pos) != S_OK) {
        return false;
    }
    struct StreamPosRestorer {
        IInStream* s;
        uint64_t pos;
        ~StreamPosRestorer() {
            if (s && pos <= static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) {
                s->Seek(static_cast<int64_t>(pos), STREAM_SEEK_SET, nullptr);
            }
        }
    } restorer{stream, saved_pos};

    uint64_t file_size = 0;
    if (stream->Seek(0, STREAM_SEEK_END, &file_size) != S_OK || file_size < 22ULL) {
        return false;
    }
    const uint64_t tail_len = (std::min)(file_size, static_cast<uint64_t>(22ULL + 65535ULL));
    const uint64_t tail_start = file_size - tail_len;
    if (tail_start > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) {
        return false;
    }
    if (stream->Seek(static_cast<int64_t>(tail_start), STREAM_SEEK_SET, nullptr) != S_OK) {
        return false;
    }

    std::vector<uint8_t> tail(static_cast<size_t>(tail_len));
    size_t read_total = 0;
    while (read_total < tail.size()) {
        uint32_t got = 0;
        const uint32_t want = static_cast<uint32_t>(tail.size() - read_total);
        if (stream->Read(tail.data() + read_total, want, &got) != S_OK || got == 0) {
            return false;
        }
        read_total += got;
    }

    for (size_t pos = tail.size() - 22; ; --pos) {
        if (tail[pos] == 0x50u && tail[pos + 1] == 0x4Bu && tail[pos + 2] == 0x05u && tail[pos + 3] == 0x06u) {
            const uint16_t cur_len = static_cast<uint16_t>(
                static_cast<uint16_t>(tail[pos + 20]) | (static_cast<uint16_t>(tail[pos + 21]) << 8)
            );
            if (pos + 22u + cur_len == tail.size()) {
                if (cur_len > 0) {
                    out_raw.assign(reinterpret_cast<const char*>(tail.data() + pos + 22u), cur_len);
                }
                return true;
            }
        }
        if (pos == 0) break;
    }
    return false;
}

std::vector<std::string> split_extensions(const std::string& ext_str) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < ext_str.size()) {
        while (start < ext_str.size() && std::isspace(static_cast<unsigned char>(ext_str[start]))) ++start;
        size_t end = start;
        while (end < ext_str.size() && !std::isspace(static_cast<unsigned char>(ext_str[end]))) ++end;
        if (end > start) {
            out.push_back(to_lower_ascii(ext_str.substr(start, end - start)));
        }
        start = end;
    }
    return out;
}

} // namespace sb7z::internal
