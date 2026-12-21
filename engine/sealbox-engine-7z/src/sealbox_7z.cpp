#include "sealbox_7z.h"
#include "sevenzip_abi.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <random>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/xattr.h>
#endif
#endif

using namespace sb7z;

namespace {

// -----------------------------------------------------------------------------
// Security, COM exception-safety & POSIX EINTR helpers
// -----------------------------------------------------------------------------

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

class SecureWString {
public:
    SecureWString() = default;
    ~SecureWString() { wipe(); }

    SecureWString(const SecureWString& other) : data_(other.data_) {}
    SecureWString& operator=(const SecureWString& other) {
        if (this != &other) {
            wipe();
            data_ = other.data_;
        }
        return *this;
    }
    SecureWString(SecureWString&& other) noexcept : data_(std::move(other.data_)) {
        other.wipe();
    }
    SecureWString& operator=(SecureWString&& other) noexcept {
        if (this != &other) {
            wipe();
            data_ = std::move(other.data_);
            other.wipe();
        }
        return *this;
    }

    void reserve(size_t n) { data_.reserve(n); }
    void resize(size_t n) { data_.resize(n, L'\0'); }
    void push_back(wchar_t ch) { data_.push_back(ch); }
    wchar_t* data() noexcept { return data_.data(); }
    const wchar_t* c_str() const noexcept { return data_.c_str(); }
    size_t size() const noexcept { return data_.size(); }
    bool empty() const noexcept { return data_.empty(); }

    void wipe() noexcept {
        if (!data_.empty()) {
            secure_zero_bytes(data_.data(), data_.size() * sizeof(wchar_t));
            data_.clear();
        }
    }

private:
    std::wstring data_;
};

template <typename Fn>
HRESULT catch_com_exceptions(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (const std::bad_alloc&) {
        return E_OUTOFMEMORY;
    } catch (...) {
        return E_FAIL;
    }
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

constexpr uint64_t saturating_add_u64(uint64_t a, uint64_t b) noexcept {
    constexpr uint64_t kMax = (std::numeric_limits<uint64_t>::max)();
    return (b > kMax - a) ? kMax : (a + b);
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
#else
class ScopedFd {
public:
    ScopedFd() = default;
    explicit ScopedFd(int fd) noexcept : fd_(fd) {}
    ~ScopedFd() { reset(-1); }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    ScopedFd(ScopedFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    ScopedFd& operator=(ScopedFd&& other) noexcept {
        if (this != &other) {
            reset(other.fd_);
            other.fd_ = -1;
        }
        return *this;
    }

    int get() const noexcept { return fd_; }
    int release() noexcept {
        int out = fd_;
        fd_ = -1;
        return out;
    }
    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = new_fd;
    }

private:
    int fd_ = -1;
};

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
#elif defined(__APPLE__)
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

uint64_t prop_to_u64(const PROPVARIANT& p, uint64_t fallback = 0) {
    switch (p.vt) {
        case VT_UI4: return p.ulVal;
        case VT_I4: return p.lVal >= 0 ? static_cast<uint64_t>(p.lVal) : fallback;
        case VT_UI8: return p.uhVal.QuadPart;
        case VT_I8: return p.hVal.QuadPart >= 0 ? static_cast<uint64_t>(p.hVal.QuadPart) : fallback;
        default: return fallback;
    }
}

bool prop_to_bool(const PROPVARIANT& p, bool fallback = false) {
    if (p.vt == VT_BOOL) return p.boolVal != VARIANT_FALSE;
    return fallback;
}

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

bool has_windows_drive_prefix_str(const std::string& s) noexcept {
    return s.size() >= 2
        && std::isalpha(static_cast<unsigned char>(s[0])) != 0
        && s[1] == ':';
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

// -----------------------------------------------------------------------------
// Format metadata discovered dynamically from 7z.dll / 7z.so
// -----------------------------------------------------------------------------

struct FormatEntry {
    std::string name;
    GUID clsid{};
    std::vector<std::string> extensions;
    std::vector<std::vector<uint8_t>> signatures;
    uint32_t signature_offset = 0;
    bool can_update = false;
};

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

// -----------------------------------------------------------------------------
// Low-level native FileInStream & FileOutStream (Win32 HANDLE / POSIX fd)
// -----------------------------------------------------------------------------

class FileInStream final : public IInStream {
public:
#ifdef _WIN32
    explicit FileInStream(HANDLE h) : handle_(h) {}
    ~FileInStream() {
        if (handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(handle_);
    }

    HANDLE native_handle() const noexcept { return handle_; }

    static ComPtr<FileInStream> open_fs_path(const std::filesystem::path& fs_path, int& out_status) {
        std::wstring wpath = to_win32_long_path(fs_path);
        HANDLE h = ::CreateFileW(
            wpath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
        if (h == INVALID_HANDLE_VALUE) {
            DWORD err = ::GetLastError();
            out_status = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? SB_NOT_FOUND : SB_IO_ERROR;
            return {};
        }
        out_status = SB_OK;
        try {
            return ComPtr<FileInStream>(new FileInStream(h));
        } catch (...) {
            ::CloseHandle(h);
            throw;
        }
    }

    static ComPtr<FileInStream> open_path(const std::string& utf8_path, int& out_status) {
        return open_fs_path(std::filesystem::u8path(utf8_path), out_status);
    }
#else
    explicit FileInStream(int fd) : fd_(fd) {}
    ~FileInStream() {
        if (fd_ >= 0) ::close(fd_);
    }

    int native_fd() const noexcept { return fd_; }

    static ComPtr<FileInStream> open_fs_path(const std::filesystem::path& fs_path, int& out_status) {
        return open_path(fs_path.u8string(), out_status);
    }

    static ComPtr<FileInStream> open_path(const std::string& utf8_path, int& out_status) {
        int fd = ::open(utf8_path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            out_status = (errno == ENOENT) ? SB_NOT_FOUND : SB_IO_ERROR;
            return {};
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            ::close(fd);
            out_status = SB_IO_ERROR;
            return {};
        }
        const int fl = ::fcntl(fd, F_GETFL);
        if (fl < 0 || ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
            ::close(fd);
            out_status = SB_IO_ERROR;
            return {};
        }
        out_status = SB_OK;
        try {
            return ComPtr<FileInStream>(new FileInStream(fd));
        } catch (...) {
            ::close(fd);
            throw;
        }
    }

    static ComPtr<FileInStream> from_dup_fd(int raw_fd, int& out_status) {
        int dup_fd = ::fcntl(raw_fd, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) {
            out_status = SB_IO_ERROR;
            return {};
        }
        ::lseek(dup_fd, 0, SEEK_SET);
        out_status = SB_OK;
        try {
            return ComPtr<FileInStream>(new FileInStream(dup_fd));
        } catch (...) {
            ::close(dup_fd);
            throw;
        }
    }
#endif

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialInStream) || IsEqualGUID(iid, kIidIInStream)) {
            *outObject = static_cast<IInStream*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP Read(void* data, uint32_t size, uint32_t* processedSize) override {
        if (processedSize) *processedSize = 0;
        if (size == 0) return S_OK;
#ifdef _WIN32
        DWORD read_bytes = 0;
        if (!::ReadFile(handle_, data, size, &read_bytes, nullptr)) {
            return E_FAIL;
        }
        if (processedSize) *processedSize = read_bytes;
        return S_OK;
#else
        ssize_t n = posix_read_retry(fd_, data, size);
        if (n < 0) return E_FAIL;
        if (processedSize) *processedSize = static_cast<uint32_t>(n);
        return S_OK;
#endif
    }

    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override {
#ifdef _WIN32
        DWORD move_method = FILE_BEGIN;
        if (seekOrigin == STREAM_SEEK_CUR) move_method = FILE_CURRENT;
        else if (seekOrigin == STREAM_SEEK_END) move_method = FILE_END;
        else if (seekOrigin != STREAM_SEEK_SET) return STG_E_INVALIDFUNCTION;

        LARGE_INTEGER dist{};
        dist.QuadPart = offset;
        LARGE_INTEGER new_pos{};
        if (!::SetFilePointerEx(handle_, dist, &new_pos, move_method)) {
            return E_FAIL;
        }
        if (newPosition) *newPosition = static_cast<uint64_t>(new_pos.QuadPart);
        return S_OK;
#else
        int whence = SEEK_SET;
        if (seekOrigin == STREAM_SEEK_CUR) whence = SEEK_CUR;
        else if (seekOrigin == STREAM_SEEK_END) whence = SEEK_END;
        else if (seekOrigin != STREAM_SEEK_SET) return STG_E_INVALIDFUNCTION;

        off_t seek_off = 0;
        if (!to_off_t_i64(offset, seek_off)) return E_FAIL;
        off_t pos = ::lseek(fd_, seek_off, whence);
        if (pos < 0) return E_FAIL;
        if (newPosition) *newPosition = static_cast<uint64_t>(pos);
        return S_OK;
#endif
    }

private:
    std::atomic<ULONG> ref_count_{1};
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
};

struct ExtractWriteAccounting {
    std::atomic<uint64_t> bytes_written{0};
    uint64_t max_output_bytes = 0;
    std::atomic<bool> limit_exceeded{false};
    std::atomic<bool> cancelled{false};
    std::atomic<uint64_t> total_bytes{0};
    std::mutex entry_mu;
    std::string current_entry;
    SbProgressFn progress_cb = nullptr;
    void* user_data = nullptr;

    void rollback_bytes(uint64_t unused) noexcept {
        if (unused == 0) return;
        uint64_t cur = bytes_written.load(std::memory_order_acquire);
        for (;;) {
            const uint64_t next = (cur > unused) ? (cur - unused) : 0;
            if (bytes_written.compare_exchange_weak(
                    cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                break;
            }
        }
    }

    HRESULT reserve_and_report(uint64_t delta, bool& out_saturated) {
        out_saturated = false;
        if (limit_exceeded.load(std::memory_order_acquire) || cancelled.load(std::memory_order_acquire)) {
            return E_ABORT;
        }
        if (delta == 0) {
            return S_OK;
        }

        uint64_t cur = bytes_written.load(std::memory_order_acquire);
        uint64_t next = 0;
        bool saturated = false;
        constexpr uint64_t kMax = (std::numeric_limits<uint64_t>::max)();
        for (;;) {
            if (max_output_bytes > 0 && (delta > max_output_bytes || cur > max_output_bytes - delta)) {
                limit_exceeded.store(true, std::memory_order_release);
                return E_ABORT;
            }
            if (delta > kMax - cur) {
                next = kMax;
                saturated = true;
            } else {
                next = cur + delta;
                saturated = false;
            }
            if (bytes_written.compare_exchange_weak(
                    cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                break;
            }
        }
        out_saturated = saturated;

        if (progress_cb) {
            std::string entry_copy;
            {
                std::lock_guard<std::mutex> lock(entry_mu);
                entry_copy = current_entry;
            }
            const int cancel = progress_cb(
                user_data,
                next,
                total_bytes.load(std::memory_order_acquire),
                entry_copy.c_str()
            );
            if (cancel != 0) {
                cancelled.store(true, std::memory_order_release);
                if (!saturated) {
                    rollback_bytes(delta);
                }
                return E_ABORT;
            }
        }
        return S_OK;
    }
};

enum class SafePathResult {
    Ok,
    Skipped,
    UnsafeSymlink,
    IoError,
};

class FileOutStream final : public IOutStream {
public:
#ifdef _WIN32
    explicit FileOutStream(
        HANDLE h,
        std::shared_ptr<ExtractWriteAccounting> acct = {},
        std::wstring final_file_path = {},
        std::string origin_security_tag = {},
        bool security_tag_written = false
    )
        : handle_(h),
          final_file_path_(std::move(final_file_path)),
          origin_security_tag_(std::move(origin_security_tag)),
          security_tag_written_(security_tag_written),
          acct_(std::move(acct)) {}
    void Close() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
        // Unconditionally ensure Mark-of-the-Web is written after handle close regardless of
        // extraction result (kOK, kCRCError, kDataError, or mid-stream E_ABORT).
        if (!origin_security_tag_.empty() && !final_file_path_.empty() && !security_tag_written_) {
            (void)write_win32_motw_tag(final_file_path_, origin_security_tag_);
            security_tag_written_ = true;
        }
    }

    ~FileOutStream() {
        Close();
    }

    const std::wstring& final_file_path() const noexcept { return final_file_path_; }

    void apply_mtime(const FILETIME& ft) noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            (void)::SetFileTime(handle_, nullptr, nullptr, &ft);
        }
    }

    static SafePathResult create(const std::filesystem::path& path, ComPtr<FileOutStream>& out_stream) {
        out_stream.reset();
        const std::wstring wpath = to_win32_long_path(path);
        if (wpath.empty()) return SafePathResult::IoError;

        const DWORD pre_attrs = ::GetFileAttributesW(wpath.c_str());
        if (pre_attrs != INVALID_FILE_ATTRIBUTES) {
            if ((pre_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                return SafePathResult::UnsafeSymlink;
            }
            if ((pre_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                return SafePathResult::IoError;
            }
        }

        bool created_new = false;
        HANDLE h = ::CreateFileW(
            wpath.c_str(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        );
        if (h != INVALID_HANDLE_VALUE) {
            created_new = true;
        } else {
            const DWORD err = ::GetLastError();
            if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                if (err == ERROR_ACCESS_DENIED) {
                    const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                    if (post_attrs != INVALID_FILE_ATTRIBUTES
                        && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        return SafePathResult::UnsafeSymlink;
                    }
                }
                return SafePathResult::IoError;
            }
            // Open existing regular file WITHOUT truncating and WITHOUT following reparse points.
            h = ::CreateFileW(
                wpath.c_str(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr
            );
            if (h == INVALID_HANDLE_VALUE) {
                const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                if (post_attrs != INVALID_FILE_ATTRIBUTES
                    && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    return SafePathResult::UnsafeSymlink;
                }
                return SafePathResult::IoError;
            }
        }

        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h, &info)) {
            ::CloseHandle(h);
            return SafePathResult::IoError;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ::CloseHandle(h);
            return SafePathResult::UnsafeSymlink;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            ::CloseHandle(h);
            return SafePathResult::IoError;
        }
        if (::GetFileType(h) != FILE_TYPE_DISK) {
            ::CloseHandle(h);
            return SafePathResult::UnsafeSymlink;
        }

        if (!created_new) {
            LARGE_INTEGER zero{};
            if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN) || !::SetEndOfFile(h)) {
                ::CloseHandle(h);
                return SafePathResult::IoError;
            }
        }

        try {
            out_stream = ComPtr<FileOutStream>(new FileOutStream(h));
            return SafePathResult::Ok;
        } catch (...) {
            ::CloseHandle(h);
            throw;
        }
    }

    static ComPtr<FileOutStream> create_exclusive_sibling_temp(
        const std::filesystem::path& target_path,
        std::filesystem::path& out_temp_path
    ) {
        out_temp_path.clear();
        for (int attempt = 0; attempt < 64; ++attempt) {
            std::filesystem::path cand = make_sibling_temp_path(target_path);
            std::wstring wpath = to_win32_long_path(cand);
            HANDLE h = ::CreateFileW(
                wpath.c_str(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr
            );
            if (h == INVALID_HANDLE_VALUE) {
                const DWORD err = ::GetLastError();
                if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                    continue;
                }
                return {};
            }
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(h, &info)
                || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
                || ::GetFileType(h) != FILE_TYPE_DISK) {
                ::CloseHandle(h);
                std::error_code rm_ec;
                std::filesystem::remove(to_win32_fs_path(cand), rm_ec);
                return {};
            }
            try {
                out_temp_path = std::move(cand);
                return ComPtr<FileOutStream>(new FileOutStream(h));
            } catch (...) {
                ::CloseHandle(h);
                std::error_code rm_ec;
                std::filesystem::remove(to_win32_fs_path(out_temp_path), rm_ec);
                out_temp_path.clear();
                throw;
            }
        }
        return {};
    }

    static SafePathResult create_safe_extracted(
        const std::filesystem::path& output_dir,
        const std::wstring& canonical_output_dir,
        const std::vector<std::string>& parts,
        bool is_dir,
        uint32_t conflict_policy,
        bool entry_has_mtime,
        int64_t entry_mtime_unix_secs,
        bool /*entry_has_posix_mode*/,
        uint32_t /*entry_posix_mode*/,
        const std::string& origin_security_tag,
        std::shared_ptr<ExtractWriteAccounting> acct,
        ComPtr<FileOutStream>& out_stream
    ) {
        out_stream.reset();
        if (parts.empty()) return SafePathResult::UnsafeSymlink;

        std::filesystem::path cur = output_dir;
        const size_t dir_count = is_dir ? parts.size() : (parts.size() - 1);
        for (size_t i = 0; i < dir_count; ++i) {
            cur /= std::filesystem::u8path(parts[i]);
            const std::wstring wcur = to_win32_long_path(cur);
            DWORD attrs = ::GetFileAttributesW(wcur.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES) {
                if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    return SafePathResult::UnsafeSymlink;
                }
                if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    return SafePathResult::IoError;
                }
            } else {
                if (!::CreateDirectoryW(wcur.c_str(), nullptr)) {
                    const DWORD err = ::GetLastError();
                    if (err == ERROR_ALREADY_EXISTS) {
                        attrs = ::GetFileAttributesW(wcur.c_str());
                        if (attrs == INVALID_FILE_ATTRIBUTES) return SafePathResult::IoError;
                        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return SafePathResult::UnsafeSymlink;
                        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return SafePathResult::IoError;
                    } else {
                        return SafePathResult::IoError;
                    }
                }
            }
        }

        if (dir_count > 0) {
            if (canonical_output_dir.empty()) {
                return SafePathResult::UnsafeSymlink;
            }
            std::wstring final_dir;
            if (!resolve_canonical_dir_win(cur, final_dir)
                || !is_strictly_inside_dir_win(final_dir, canonical_output_dir)) {
                return SafePathResult::UnsafeSymlink;
            }
        }

        if (is_dir) {
            return SafePathResult::Ok;
        }

        HANDLE h = INVALID_HANDLE_VALUE;
        bool created_new = false;

        if (conflict_policy == SB_CONFLICT_SKIP) {
            std::filesystem::path full_dest = cur / std::filesystem::u8path(parts.back());
            std::wstring wpath = to_win32_long_path(full_dest);
            const DWORD pre_attrs = ::GetFileAttributesW(wpath.c_str());
            if (pre_attrs != INVALID_FILE_ATTRIBUTES) {
                if ((pre_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    return SafePathResult::UnsafeSymlink;
                }
                if ((pre_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    return SafePathResult::IoError;
                }
                return SafePathResult::Skipped;
            }

            h = ::CreateFileW(
                wpath.c_str(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr
            );
            if (h != INVALID_HANDLE_VALUE) {
                created_new = true;
            } else {
                const DWORD err = ::GetLastError();
                if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS || err == ERROR_ACCESS_DENIED) {
                    const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                    if (post_attrs != INVALID_FILE_ATTRIBUTES) {
                        if ((post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                            return SafePathResult::UnsafeSymlink;
                        }
                        if ((post_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                            return SafePathResult::IoError;
                        }
                        if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                            return SafePathResult::Skipped;
                        }
                    }
                }
                return SafePathResult::IoError;
            }
        } else if (conflict_policy == SB_CONFLICT_AUTO_RENAME) {
            std::string stem;
            std::string ext;
            split_stem_and_ext(parts.back(), stem, ext);
            for (uint32_t attempt = 0; attempt <= 9999u; ++attempt) {
                std::string candidate = (attempt == 0)
                    ? parts.back()
                    : (stem + " (" + std::to_string(attempt) + ")" + ext);
                if (attempt > 0 && !is_safe_path_component(candidate)) {
                    return SafePathResult::UnsafeSymlink;
                }
                std::filesystem::path cand_path = cur / std::filesystem::u8path(candidate);
                std::wstring wpath = to_win32_long_path(cand_path);
                h = ::CreateFileW(
                    wpath.c_str(),
                    GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ,
                    nullptr,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr
                );
                if (h != INVALID_HANDLE_VALUE) {
                    created_new = true;
                    break;
                }
                const DWORD err = ::GetLastError();
                if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS || err == ERROR_ACCESS_DENIED) {
                    const DWORD attrs = ::GetFileAttributesW(wpath.c_str());
                    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        return SafePathResult::UnsafeSymlink;
                    }
                    if (err == ERROR_ACCESS_DENIED
                        && (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)) {
                        return SafePathResult::IoError;
                    }
                    continue;
                }
                return SafePathResult::IoError;
            }
            if (h == INVALID_HANDLE_VALUE) {
                return SafePathResult::IoError;
            }
        } else {
            // SB_CONFLICT_OVERWRITE and SB_CONFLICT_OVERWRITE_OLDER
            std::filesystem::path full_dest = cur / std::filesystem::u8path(parts.back());
            std::wstring wpath = to_win32_long_path(full_dest);
            const DWORD pre_attrs = ::GetFileAttributesW(wpath.c_str());
            if (pre_attrs != INVALID_FILE_ATTRIBUTES) {
                if ((pre_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    return SafePathResult::UnsafeSymlink;
                }
                if ((pre_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    return SafePathResult::IoError;
                }
            }

            h = ::CreateFileW(
                wpath.c_str(),
                GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr
            );
            if (h != INVALID_HANDLE_VALUE) {
                created_new = true;
            } else {
                const DWORD err = ::GetLastError();
                if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                    if (err == ERROR_ACCESS_DENIED) {
                        const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                        if (post_attrs != INVALID_FILE_ATTRIBUTES
                            && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                            return SafePathResult::UnsafeSymlink;
                        }
                    }
                    return SafePathResult::IoError;
                }
                // Open existing entry WITHOUT truncating and WITHOUT following reparse points.
                h = ::CreateFileW(
                    wpath.c_str(),
                    GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr
                );
                if (h == INVALID_HANDLE_VALUE) {
                    const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                    if (post_attrs != INVALID_FILE_ATTRIBUTES && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        return SafePathResult::UnsafeSymlink;
                    }
                    return SafePathResult::IoError;
                }
            }
        }

        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h, &info)) {
            ::CloseHandle(h);
            return SafePathResult::IoError;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ::CloseHandle(h);
            return SafePathResult::UnsafeSymlink;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            ::CloseHandle(h);
            return SafePathResult::IoError;
        }
        if (::GetFileType(h) != FILE_TYPE_DISK) {
            ::CloseHandle(h);
            return SafePathResult::UnsafeSymlink;
        }

        std::wstring final_file;
        const bool got_final = get_final_path_by_handle(h, final_file);
        if (canonical_output_dir.empty()
            || !got_final
            || !is_strictly_inside_dir_win(final_file, canonical_output_dir)) {
            ::CloseHandle(h);
            return SafePathResult::UnsafeSymlink;
        }

        if (!created_new && conflict_policy == SB_CONFLICT_OVERWRITE_OLDER) {
            const int64_t existing_mtime = filetime_to_unix_secs(info.ftLastWriteTime);
            if (!entry_has_mtime || entry_mtime_unix_secs <= existing_mtime) {
                ::CloseHandle(h);
                return SafePathResult::Skipped;
            }
        }

        if (!created_new) {
            LARGE_INTEGER zero{};
            if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN) || !::SetEndOfFile(h)) {
                ::CloseHandle(h);
                return SafePathResult::IoError;
            }
        }

        // Write Mark-of-the-Web immediately upon file creation/truncation so no untagged payload
        // ever sits on disk even if extraction aborts mid-stream or fails CRC verification; if the
        // immediate ADS write fails while `h` is open, `~FileOutStream()` retries unconditionally
        // after `CloseHandle(h)`.
        bool motw_written = false;
        if (!origin_security_tag.empty() && !final_file.empty()) {
            motw_written = write_win32_motw_tag(final_file, origin_security_tag);
        }

        try {
            out_stream = ComPtr<FileOutStream>(new FileOutStream(
                h,
                std::move(acct),
                std::move(final_file),
                origin_security_tag,
                motw_written
            ));
            return SafePathResult::Ok;
        } catch (...) {
            ::CloseHandle(h);
            throw;
        }
    }
#else
    explicit FileOutStream(
        int fd,
        std::shared_ptr<ExtractWriteAccounting> acct = {},
        std::string origin_security_tag = {},
        bool security_tag_written = false,
        bool has_posix_mode = false,
        uint32_t posix_mode = 0
    )
        : fd_(fd),
#ifdef __APPLE__
          origin_security_tag_(std::move(origin_security_tag)),
          security_tag_written_(security_tag_written),
#endif
          has_posix_mode_(has_posix_mode),
          posix_mode_(posix_mode),
          acct_(std::move(acct)) {
#ifndef __APPLE__
        (void)origin_security_tag;
        (void)security_tag_written;
#endif
    }

    void commit_posix_mode() noexcept {
        posix_mode_committed_ = true;
    }

    void Close() noexcept {
        if (fd_ >= 0) {
            if (has_posix_mode_ && posix_mode_committed_) {
                const uint32_t sanitized_perm = posix_mode_ & 0777u;
                if ((sanitized_perm & 0111u) != 0u) {
                    struct stat st{};
                    if (::fstat(fd_, &st) == 0 && S_ISREG(st.st_mode)) {
                        // Preserve umask-filtered rw/r bits while stripping special bits
                        // (S_ISUID/S_ISGID/S_ISVTX) and world-write (S_IWOTH), ensuring
                        // owner read/write remain sane, and grant +x only where read is
                        // granted by the process umask. Apply via handle-level fchmod
                        // before closing fd_ to eliminate path-based TOCTOU symlink races.
                        const uint32_t cur_mode = static_cast<uint32_t>(st.st_mode);
                        const uint32_t base_mode = (cur_mode & 0664u) | 0600u;
                        uint32_t exec_bits = 0u;
                        if ((sanitized_perm & 0100u) != 0u) {
                            exec_bits |= 0100u;
                        }
                        if ((sanitized_perm & 0010u) != 0u && (base_mode & 0040u) != 0u) {
                            exec_bits |= 0010u;
                        }
                        if ((sanitized_perm & 0001u) != 0u && (base_mode & 0004u) != 0u) {
                            exec_bits |= 0001u;
                        }
                        if (exec_bits != 0u) {
                            const mode_t new_mode = static_cast<mode_t>((base_mode | exec_bits) & 0775u);
                            (void)posix_fchmod_retry(fd_, new_mode);
                        }
                    }
                }
            }
#ifdef __APPLE__
            if (!security_tag_written_ && !origin_security_tag_.empty()) {
                (void)::fsetxattr(
                    fd_,
                    "com.apple.quarantine",
                    origin_security_tag_.data(),
                    origin_security_tag_.size(),
                    0,
                    0
                );
                security_tag_written_ = true;
            }
#endif
            ::close(fd_);
            fd_ = -1;
        }
    }

    ~FileOutStream() {
        Close();
    }

    void apply_mtime(const FILETIME& ft) noexcept {
        if (fd_ < 0) return;
        const uint64_t ticks = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        constexpr uint64_t kEpochDiff = 116444736000000000ULL;
        if (ticks < kEpochDiff) return;
        const uint64_t unix_ticks = ticks - kEpochDiff;
        struct timespec ts[2]{};
        ts[0].tv_sec = 0;
        ts[0].tv_nsec = UTIME_OMIT;
        ts[1].tv_sec = static_cast<time_t>(unix_ticks / 10000000ULL);
        ts[1].tv_nsec = static_cast<long>((unix_ticks % 10000000ULL) * 100ULL);
        (void)::futimens(fd_, ts);
    }

    static SafePathResult create(const std::filesystem::path& path, ComPtr<FileOutStream>& out_stream) {
        out_stream.reset();
        const std::string utf8 = path.u8string();
        int fd = ::open(
            utf8.c_str(),
            O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            0644
        );
        if (fd < 0) {
            const int err = errno;
            if (err == ELOOP) {
                return SafePathResult::UnsafeSymlink;
            }
            struct stat st{};
            if (::lstat(utf8.c_str(), &st) == 0) {
                if (S_ISLNK(st.st_mode) || (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) {
                    return SafePathResult::UnsafeSymlink;
                }
            }
            return SafePathResult::IoError;
        }

        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            return SafePathResult::IoError;
        }
        if (!S_ISREG(st.st_mode)) {
            ::close(fd);
            return SafePathResult::UnsafeSymlink;
        }
        const int fl = ::fcntl(fd, F_GETFL);
        if (fl < 0 || ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
            ::close(fd);
            return SafePathResult::IoError;
        }
        if (st.st_size > 0 && posix_ftruncate_retry(fd, 0) != 0) {
            ::close(fd);
            return SafePathResult::IoError;
        }

        try {
            out_stream = ComPtr<FileOutStream>(new FileOutStream(fd));
            return SafePathResult::Ok;
        } catch (...) {
            ::close(fd);
            throw;
        }
    }

    static ComPtr<FileOutStream> create_exclusive_sibling_temp(
        const std::filesystem::path& target_path,
        std::filesystem::path& out_temp_path
    ) {
        out_temp_path.clear();
        for (int attempt = 0; attempt < 64; ++attempt) {
            std::filesystem::path cand = make_sibling_temp_path(target_path);
            const std::string cand_utf8 = cand.u8string();
            int fd = ::open(
                cand_utf8.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0644
            );
            if (fd < 0) {
                if (errno == EEXIST) {
                    continue;
                }
                return {};
            }
            struct stat st{};
            if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                ::close(fd);
                ::unlink(cand_utf8.c_str());
                return {};
            }
            try {
                out_temp_path = std::move(cand);
                return ComPtr<FileOutStream>(new FileOutStream(fd));
            } catch (...) {
                ::close(fd);
                ::unlink(cand_utf8.c_str());
                out_temp_path.clear();
                throw;
            }
        }
        return {};
    }

    static SafePathResult create_safe_extracted(
        const std::filesystem::path& output_dir,
        const std::wstring& /*canonical_output_dir*/,
        const std::vector<std::string>& parts,
        bool is_dir,
        uint32_t conflict_policy,
        bool entry_has_mtime,
        int64_t entry_mtime_unix_secs,
        bool entry_has_posix_mode,
        uint32_t entry_posix_mode,
        const std::string& origin_security_tag,
        std::shared_ptr<ExtractWriteAccounting> acct,
        ComPtr<FileOutStream>& out_stream
    ) {
        out_stream.reset();
        if (parts.empty()) return SafePathResult::UnsafeSymlink;

        ScopedFd cur_fd(::open(output_dir.u8string().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (cur_fd.get() < 0) {
            return SafePathResult::IoError;
        }

        const size_t dir_count = is_dir ? parts.size() : (parts.size() - 1);
        for (size_t i = 0; i < dir_count; ++i) {
            const std::string& comp = parts[i];
            if (::mkdirat(cur_fd.get(), comp.c_str(), 0755) != 0 && errno != EEXIST) {
                return SafePathResult::IoError;
            }
            const int next = ::openat(cur_fd.get(), comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) {
                const int err = errno;
                struct stat st{};
                if (err == ELOOP || (::fstatat(cur_fd.get(), comp.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode))) {
                    return SafePathResult::UnsafeSymlink;
                }
                return SafePathResult::IoError;
            }
            cur_fd.reset(next);
        }

        if (is_dir) {
            return SafePathResult::Ok;
        }

        int fd = -1;
        bool created_new = false;
        if (conflict_policy == SB_CONFLICT_SKIP) {
            const std::string& leaf = parts.back();
            fd = ::openat(
                cur_fd.get(),
                leaf.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                0644
            );
            if (fd >= 0) {
                created_new = true;
            } else {
                const int err = errno;
                if (err == EEXIST || err == ELOOP) {
                    struct stat st{};
                    if (::fstatat(cur_fd.get(), leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                        if (S_ISLNK(st.st_mode)) {
                            return SafePathResult::UnsafeSymlink;
                        }
                        if (S_ISDIR(st.st_mode)) {
                            return SafePathResult::IoError;
                        }
                        if (!S_ISREG(st.st_mode)) {
                            return SafePathResult::UnsafeSymlink;
                        }
                        return SafePathResult::Skipped;
                    }
                    if (err == ELOOP) {
                        return SafePathResult::UnsafeSymlink;
                    }
                }
                return SafePathResult::IoError;
            }
        } else if (conflict_policy == SB_CONFLICT_AUTO_RENAME) {
            std::string stem;
            std::string ext;
            split_stem_and_ext(parts.back(), stem, ext);
            for (uint32_t attempt = 0; attempt <= 9999u; ++attempt) {
                std::string candidate = (attempt == 0)
                    ? parts.back()
                    : (stem + " (" + std::to_string(attempt) + ")" + ext);
                if (attempt > 0 && !is_safe_path_component(candidate)) {
                    return SafePathResult::UnsafeSymlink;
                }
                fd = ::openat(
                    cur_fd.get(),
                    candidate.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                    0644
                );
                if (fd >= 0) {
                    created_new = true;
                    break;
                }
                const int err = errno;
                if (err == EEXIST || err == ELOOP) {
                    struct stat st{};
                    if (err == ELOOP
                        || (::fstatat(cur_fd.get(), candidate.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0
                            && S_ISLNK(st.st_mode))) {
                        return SafePathResult::UnsafeSymlink;
                    }
                    continue;
                }
                return SafePathResult::IoError;
            }
            if (fd < 0) {
                return SafePathResult::IoError;
            }
        } else if (conflict_policy == SB_CONFLICT_OVERWRITE_OLDER) {
            const std::string& leaf = parts.back();
            fd = ::openat(
                cur_fd.get(),
                leaf.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                0644
            );
            if (fd >= 0) {
                created_new = true;
            } else {
                const int err = errno;
                if (err == ELOOP) {
                    return SafePathResult::UnsafeSymlink;
                }
                if (err != EEXIST) {
                    return SafePathResult::IoError;
                }
                fd = ::openat(
                    cur_fd.get(),
                    leaf.c_str(),
                    O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                    0644
                );
                if (fd < 0) {
                    const int err2 = errno;
                    if (err2 == ELOOP) {
                        return SafePathResult::UnsafeSymlink;
                    }
                    struct stat st{};
                    if (::fstatat(cur_fd.get(), leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                        if (S_ISLNK(st.st_mode) || (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) {
                            return SafePathResult::UnsafeSymlink;
                        }
                    }
                    return SafePathResult::IoError;
                }
            }
        } else {
            // SB_CONFLICT_OVERWRITE: open with O_NONBLOCK and without O_TRUNC first to defeat FIFO hang DoS.
            const std::string& leaf = parts.back();
            fd = ::openat(
                cur_fd.get(),
                leaf.c_str(),
                O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                0644
            );
            if (fd < 0) {
                const int err = errno;
                if (err == ELOOP) {
                    return SafePathResult::UnsafeSymlink;
                }
                struct stat st{};
                if (::fstatat(cur_fd.get(), leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    if (S_ISLNK(st.st_mode) || (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) {
                        return SafePathResult::UnsafeSymlink;
                    }
                }
                return SafePathResult::IoError;
            }
        }

        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            return SafePathResult::IoError;
        }
        if (!S_ISREG(st.st_mode)) {
            ::close(fd);
            return SafePathResult::UnsafeSymlink;
        }
        if (!created_new && conflict_policy == SB_CONFLICT_OVERWRITE_OLDER) {
            const int64_t existing_mtime = static_cast<int64_t>(st.st_mtime);
            if (!entry_has_mtime || entry_mtime_unix_secs <= existing_mtime) {
                ::close(fd);
                return SafePathResult::Skipped;
            }
        }
        const int fl = ::fcntl(fd, F_GETFL);
        if (fl < 0 || ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
            ::close(fd);
            return SafePathResult::IoError;
        }
        if (!created_new
            && (conflict_policy == SB_CONFLICT_OVERWRITE || conflict_policy == SB_CONFLICT_OVERWRITE_OLDER)
            && st.st_size > 0) {
            if (posix_ftruncate_retry(fd, 0) != 0) {
                ::close(fd);
                return SafePathResult::IoError;
            }
        }

        // On macOS, apply com.apple.quarantine directly on the open file descriptor BEFORE any
        // payload bytes are written so even CRC-corrupted or mid-stream aborted extractions never
        // leave an unquarantined file on disk.
        bool quarantine_written = false;
#ifdef __APPLE__
        if (!origin_security_tag.empty()) {
            quarantine_written = (::fsetxattr(
                fd,
                "com.apple.quarantine",
                origin_security_tag.data(),
                origin_security_tag.size(),
                0,
                0
            ) == 0);
        }
#else
        (void)origin_security_tag;
#endif

        try {
            out_stream = ComPtr<FileOutStream>(new FileOutStream(
                fd,
                std::move(acct),
                origin_security_tag,
                quarantine_written,
                entry_has_posix_mode,
                entry_posix_mode
            ));
            return SafePathResult::Ok;
        } catch (...) {
            ::close(fd);
            throw;
        }
    }
#endif

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream) || IsEqualGUID(iid, kIidIOutStream)) {
            *outObject = static_cast<IOutStream*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override {
        if (processedSize) *processedSize = 0;
        if (size == 0) return S_OK;
        return catch_com_exceptions([&]() -> HRESULT {
            uint64_t charge = 0;
            uint64_t covered = 0;
            bool saturated = false;
            if (acct_) {
                const uint64_t sparse_gap = (current_pos_ > written_end_) ? (current_pos_ - written_end_) : 0;
                const uint64_t needed = saturating_add_u64(sparse_gap, static_cast<uint64_t>(size));
                covered = (std::min)(needed, prealloc_credit_);
                charge = needed - covered;
                const HRESULT hr = acct_->reserve_and_report(charge, saturated);
                if (hr != S_OK) return hr;
            }

            uint32_t written = 0;
#ifdef _WIN32
            DWORD dw_written = 0;
            if (!::WriteFile(handle_, data, size, &dw_written, nullptr)) {
                if (acct_ && !saturated) acct_->rollback_bytes(charge);
                return E_FAIL;
            }
            written = static_cast<uint32_t>(dw_written);
#else
            ssize_t n = posix_write_retry(fd_, data, size);
            if (n < 0) {
                if (acct_ && !saturated) acct_->rollback_bytes(charge);
                return E_FAIL;
            }
            written = static_cast<uint32_t>(n);
#endif
            if (acct_) {
                prealloc_credit_ -= covered;
                if (!saturated && written < size) {
                    const uint64_t unwritten = static_cast<uint64_t>(size - written);
                    acct_->rollback_bytes((std::min)(unwritten, charge));
                }
            }
            current_pos_ = saturating_add_u64(current_pos_, static_cast<uint64_t>(written));
            if (current_pos_ > written_end_) written_end_ = current_pos_;
            if (written_end_ > file_size_) file_size_ = written_end_;
            if (processedSize) *processedSize = written;
            return S_OK;
        });
    }

    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override {
#ifdef _WIN32
        DWORD move_method = FILE_BEGIN;
        if (seekOrigin == STREAM_SEEK_CUR) move_method = FILE_CURRENT;
        else if (seekOrigin == STREAM_SEEK_END) move_method = FILE_END;
        else if (seekOrigin != STREAM_SEEK_SET) return STG_E_INVALIDFUNCTION;

        LARGE_INTEGER dist{};
        dist.QuadPart = offset;
        LARGE_INTEGER new_pos{};
        if (!::SetFilePointerEx(handle_, dist, &new_pos, move_method)) {
            return E_FAIL;
        }
        current_pos_ = static_cast<uint64_t>(new_pos.QuadPart);
        if (newPosition) *newPosition = current_pos_;
        return S_OK;
#else
        int whence = SEEK_SET;
        if (seekOrigin == STREAM_SEEK_CUR) whence = SEEK_CUR;
        else if (seekOrigin == STREAM_SEEK_END) whence = SEEK_END;
        else if (seekOrigin != STREAM_SEEK_SET) return STG_E_INVALIDFUNCTION;

        off_t seek_off = 0;
        if (!to_off_t_i64(offset, seek_off)) return E_FAIL;
        off_t pos = ::lseek(fd_, seek_off, whence);
        if (pos < 0) return E_FAIL;
        current_pos_ = static_cast<uint64_t>(pos);
        if (newPosition) *newPosition = current_pos_;
        return S_OK;
#endif
    }

    STDMETHODIMP SetSize(uint64_t newSize) override {
        return catch_com_exceptions([&]() -> HRESULT {
            uint64_t extra = 0;
            bool saturated = false;
            if (acct_ && newSize > file_size_) {
                extra = newSize - file_size_;
                const HRESULT hr = acct_->reserve_and_report(extra, saturated);
                if (hr != S_OK) return hr;
            }

            bool ok = false;
#ifdef _WIN32
            if (newSize <= static_cast<uint64_t>((std::numeric_limits<LONGLONG>::max)())) {
                LARGE_INTEGER cur{};
                LARGE_INTEGER zero{};
                if (::SetFilePointerEx(handle_, zero, &cur, FILE_CURRENT)) {
                    LARGE_INTEGER target{};
                    target.QuadPart = static_cast<LONGLONG>(newSize);
                    if (::SetFilePointerEx(handle_, target, nullptr, FILE_BEGIN)) {
                        ok = (::SetEndOfFile(handle_) != 0);
                        ::SetFilePointerEx(handle_, cur, nullptr, FILE_BEGIN);
                    }
                }
            }
#else
            off_t trunc_off = 0;
            if (to_off_t_u64(newSize, trunc_off)) {
                ok = (posix_ftruncate_retry(fd_, trunc_off) == 0);
            }
#endif
            if (!ok) {
                if (acct_ && !saturated && extra > 0) acct_->rollback_bytes(extra);
                return E_FAIL;
            }
            if (extra > 0) {
                file_size_ = newSize;
                prealloc_credit_ = saturating_add_u64(prealloc_credit_, extra);
            }
            return S_OK;
        });
    }

private:
    std::atomic<ULONG> ref_count_{1};
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    std::wstring final_file_path_;
    std::string origin_security_tag_;
    bool security_tag_written_ = false;
#else
    int fd_ = -1;
#ifdef __APPLE__
    std::string origin_security_tag_;
    bool security_tag_written_ = false;
#endif
    bool has_posix_mode_ = false;
    uint32_t posix_mode_ = 0;
    bool posix_mode_committed_ = false;
#endif
    std::shared_ptr<ExtractWriteAccounting> acct_;
    uint64_t current_pos_ = 0;
    uint64_t written_end_ = 0;
    uint64_t file_size_ = 0;
    uint64_t prealloc_credit_ = 0;
};

// Bounded zero-disk-write stream for single-entry memory extraction.
class BoundedMemOutStream final : public ISequentialOutStream {
public:
    BoundedMemOutStream(uint64_t max_bytes, SbMemWriteFn write_cb, void* user_data)
        : max_bytes_(max_bytes), write_cb_(write_cb), user_data_(user_data) {}

    bool limit_exceeded() const { return limit_exceeded_.load(std::memory_order_acquire); }
    bool was_cancelled() const { return cancelled_.load(std::memory_order_acquire); }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream)) {
            *outObject = static_cast<ISequentialOutStream*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override {
        if (processedSize) *processedSize = 0;
        if (size == 0) return S_OK;
        if (!data || !write_cb_) return E_FAIL;

        if (max_bytes_ > 0 && (static_cast<uint64_t>(size) > max_bytes_ || total_written_ > max_bytes_ - static_cast<uint64_t>(size))) {
            limit_exceeded_.store(true, std::memory_order_release);
            // Must return E_ABORT (not S_FALSE) so both 7z and Zip handlers abort immediately.
            return E_ABORT;
        }

        const int cb_res = write_cb_(user_data_, static_cast<const uint8_t*>(data), static_cast<size_t>(size));
        if (cb_res != 0) {
            cancelled_.store(true, std::memory_order_release);
            return E_ABORT;
        }

        total_written_ = saturating_add_u64(total_written_, static_cast<uint64_t>(size));
        if (processedSize) *processedSize = size;
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    uint64_t max_bytes_ = 0;
    uint64_t total_written_ = 0;
    SbMemWriteFn write_cb_ = nullptr;
    void* user_data_ = nullptr;
    std::atomic<bool> limit_exceeded_{false};
    std::atomic<bool> cancelled_{false};
};

// Bounded zero-disk-write stream that captures a POSIX symlink payload (e.g. ZIP symlink target)
// strictly in memory so ExtractCallback can validate it against directory escape without touching disk.
class LinkTargetCaptureStream final : public ISequentialOutStream {
public:
    static constexpr uint64_t kMaxBytes = 8192;

    bool overflowed() const noexcept { return overflowed_; }
    const std::string& captured() const noexcept { return captured_; }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream)) {
            *outObject = static_cast<ISequentialOutStream*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override {
        if (processedSize) *processedSize = 0;
        if (size == 0) return S_OK;
        if (!data) return E_FAIL;
        return catch_com_exceptions([&]() -> HRESULT {
            if (static_cast<uint64_t>(size) > kMaxBytes
                || captured_.size() > static_cast<size_t>(kMaxBytes) - static_cast<size_t>(size)) {
                overflowed_ = true;
                return E_ABORT;
            }
            captured_.append(static_cast<const char*>(data), static_cast<size_t>(size));
            if (processedSize) *processedSize = size;
            return S_OK;
        });
    }

private:
    std::atomic<ULONG> ref_count_{1};
    std::string captured_;
    bool overflowed_ = false;
};

// Base-offset IOutStream wrapper for single-volume 7z SFX creation.
class OffsetOutStream final : public IOutStream {
public:
    OffsetOutStream(ComPtr<IOutStream> base, uint64_t base_offset)
        : base_(std::move(base)), base_offset_(base_offset) {}

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream) || IsEqualGUID(iid, kIidIOutStream)) {
            *outObject = static_cast<IOutStream*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override {
        return base_->Write(data, size, processedSize);
    }

    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override {
        uint64_t raw_pos = 0;
        if (seekOrigin == STREAM_SEEK_SET) {
            if (offset < 0) return E_FAIL;
            const uint64_t uoff = static_cast<uint64_t>(offset);
            if (uoff > (std::numeric_limits<uint64_t>::max)() - base_offset_) return E_FAIL;
            const uint64_t target = base_offset_ + uoff;
            if (target > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) return E_FAIL;
            HRESULT hr = base_->Seek(static_cast<int64_t>(target), STREAM_SEEK_SET, &raw_pos);
            if (hr != S_OK) return hr;
        } else if (seekOrigin == STREAM_SEEK_CUR) {
            uint64_t cur_raw = 0;
            HRESULT hr = base_->Seek(0, STREAM_SEEK_CUR, &cur_raw);
            if (hr != S_OK) return hr;
            if (cur_raw < base_offset_) return E_FAIL;
            const uint64_t cur_rel = cur_raw - base_offset_;
            if (offset < 0) {
                const uint64_t mag = static_cast<uint64_t>(-(offset + 1)) + 1ULL;
                if (mag > cur_rel) return E_FAIL;
            }
            hr = base_->Seek(offset, STREAM_SEEK_CUR, &raw_pos);
            if (hr != S_OK) return hr;
        } else if (seekOrigin == STREAM_SEEK_END) {
            uint64_t end_raw = 0;
            HRESULT hr = base_->Seek(0, STREAM_SEEK_END, &end_raw);
            if (hr != S_OK) return hr;
            if (end_raw < base_offset_) return E_FAIL;
            const uint64_t end_rel = end_raw - base_offset_;
            uint64_t target_rel = 0;
            if (offset < 0) {
                const uint64_t mag = static_cast<uint64_t>(-(offset + 1)) + 1ULL;
                if (mag > end_rel) return E_FAIL;
                target_rel = end_rel - mag;
            } else {
                const uint64_t uoff = static_cast<uint64_t>(offset);
                if (uoff > (std::numeric_limits<uint64_t>::max)() - end_rel) return E_FAIL;
                target_rel = end_rel + uoff;
            }
            if (target_rel > (std::numeric_limits<uint64_t>::max)() - base_offset_) return E_FAIL;
            const uint64_t target_raw = base_offset_ + target_rel;
            if (target_raw > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) return E_FAIL;
            hr = base_->Seek(static_cast<int64_t>(target_raw), STREAM_SEEK_SET, &raw_pos);
            if (hr != S_OK) return hr;
        } else {
            return STG_E_INVALIDFUNCTION;
        }

        if (raw_pos < base_offset_) return E_FAIL;
        if (newPosition) *newPosition = raw_pos - base_offset_;
        return S_OK;
    }

    STDMETHODIMP SetSize(uint64_t newSize) override {
        if (newSize > (std::numeric_limits<uint64_t>::max)() - base_offset_) {
            return E_FAIL;
        }
        return base_->SetSize(base_offset_ + newSize);
    }

private:
    std::atomic<ULONG> ref_count_{1};
    ComPtr<IOutStream> base_;
    uint64_t base_offset_ = 0;
};

// Multi-volume IOutStream writing linear output across `<base>.001`, `<base>.002`, ...
// Supports arbitrary backward Seek + Write (required for 7z StartHeader & ZIP LFH rewrites)
// with an LRU cap on simultaneously open native OS file handles.
class SplitOutStream final : public IOutStream {
public:
    SplitOutStream(std::filesystem::path base_path, uint64_t vol_size)
        : base_path_(std::move(base_path)), vol_size_(vol_size) {}

    ~SplitOutStream() {
        (void)close_all_handles();
    }

    bool had_unsafe_path() const noexcept {
        return unsafe_path_.load(std::memory_order_acquire);
    }

    bool finalize() {
        bool ok = close_all_handles();
        for (size_t i = 0; i < parts_.size(); ++i) {
            const uint64_t part_start = static_cast<uint64_t>(i) * vol_size_;
            if (parts_[i].created && part_start >= length_ && !(i == 0 && length_ == 0)) {
                std::error_code ec;
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(parts_[i].path), ec);
#else
                std::filesystem::remove(parts_[i].path, ec);
#endif
                if (ec) {
                    ok = false;
                }
            }
        }
        return ok;
    }

    void cleanup_all() {
        (void)close_all_handles();
        std::error_code ec;
        for (const auto& part : parts_) {
            if (part.created) {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(part.path), ec);
#else
                std::filesystem::remove(part.path, ec);
#endif
            }
        }
    }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream) || IsEqualGUID(iid, kIidIOutStream)) {
            *outObject = static_cast<IOutStream*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override {
        if (processedSize) *processedSize = 0;
        if (size == 0) return S_OK;
        if (!data || vol_size_ == 0) return E_FAIL;
        if (static_cast<uint64_t>(size) > (std::numeric_limits<uint64_t>::max)() - abs_pos_) {
            return E_FAIL;
        }

        return catch_com_exceptions([&]() -> HRESULT {
            if (abs_pos_ > length_) {
                HRESULT hr = SetSize(abs_pos_);
                if (hr != S_OK) return hr;
            }

            const auto* bytes = static_cast<const uint8_t*>(data);
            uint32_t remaining = size;
            uint32_t total_written = 0;

            while (remaining > 0) {
                size_t part_idx = 0;
                if (!checked_part_index(abs_pos_ / vol_size_, part_idx)) return E_FAIL;
                const uint64_t part_off = abs_pos_ % vol_size_;

                if (!ensure_parts_up_to(part_idx)) return E_FAIL;
                if (!open_part(part_idx)) return E_FAIL;

                Part& part = parts_[part_idx];
                if (part.handle_pos != part_off) {
                    if (!seek_part_handle(part, part_off)) return E_FAIL;
                }

                const uint64_t room = vol_size_ - part_off;
                const uint32_t to_write = static_cast<uint32_t>(std::min<uint64_t>(remaining, room));
                uint32_t written = 0;
                if (!write_part_handle(part, bytes, to_write, written)) {
                    return E_FAIL;
                }
                if (written == 0) return E_FAIL;

                bytes += written;
                remaining -= written;
                total_written += written;
                abs_pos_ += written;
                part.handle_pos += written;
                if (part.handle_pos > part.real_size) {
                    part.real_size = part.handle_pos;
                }
                if (abs_pos_ > length_) {
                    length_ = abs_pos_;
                }
            }

            if (processedSize) *processedSize = total_written;
            return S_OK;
        });
    }

    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override {
        uint64_t base = 0;
        if (seekOrigin == STREAM_SEEK_SET) {
            base = 0;
        } else if (seekOrigin == STREAM_SEEK_CUR) {
            base = abs_pos_;
        } else if (seekOrigin == STREAM_SEEK_END) {
            base = length_;
        } else {
            return STG_E_INVALIDFUNCTION;
        }

        uint64_t target = 0;
        if (offset < 0) {
            const uint64_t mag = static_cast<uint64_t>(-(offset + 1)) + 1ULL;
            if (mag > base) return E_FAIL;
            target = base - mag;
        } else {
            const uint64_t add = static_cast<uint64_t>(offset);
            if (add > (std::numeric_limits<uint64_t>::max)() - base) return E_FAIL;
            target = base + add;
        }

        abs_pos_ = target;
        if (newPosition) *newPosition = abs_pos_;
        return S_OK;
    }

    STDMETHODIMP SetSize(uint64_t newSize) override {
        return catch_com_exceptions([&]() -> HRESULT {
            if (vol_size_ == 0) return E_FAIL;

            if (newSize == 0) {
                for (size_t i = 0; i < parts_.size(); ++i) {
                    if (parts_[i].created && parts_[i].real_size > 0) {
                        if (!open_part(i)) return E_FAIL;
                        if (!set_part_file_size(parts_[i], 0)) return E_FAIL;
                    }
                }
                length_ = 0;
                return S_OK;
            }

            size_t last_idx = 0;
            if (!checked_part_index((newSize - 1) / vol_size_, last_idx)) return E_FAIL;
            const uint64_t last_size = newSize - static_cast<uint64_t>(last_idx) * vol_size_;

            if (!ensure_parts_up_to(last_idx)) return E_FAIL;
            if (!open_part(last_idx)) return E_FAIL;
            if (!set_part_file_size(parts_[last_idx], last_size)) return E_FAIL;

            for (size_t i = last_idx + 1; i < parts_.size(); ++i) {
                if (parts_[i].created && parts_[i].real_size > 0) {
                    if (!open_part(i)) return E_FAIL;
                    if (!set_part_file_size(parts_[i], 0)) return E_FAIL;
                }
            }
            length_ = newSize;
            return S_OK;
        });
    }

private:
    static constexpr size_t kMaxOpenHandles = 32;

    static bool checked_part_index(uint64_t raw_idx, size_t& out_idx) noexcept {
        constexpr uint64_t kMaxParts = 1000000ULL;
        const uint64_t limit = std::min<uint64_t>(
            static_cast<uint64_t>((std::numeric_limits<size_t>::max)() - 1),
            kMaxParts
        );
        if (raw_idx >= limit) {
            return false;
        }
        out_idx = static_cast<size_t>(raw_idx);
        return true;
    }

    struct Part {
        std::filesystem::path path;
        uint64_t real_size = 0;
        uint64_t handle_pos = 0;
        uint64_t last_used = 0;
        bool created = false;
#ifdef _WIN32
        HANDLE handle = INVALID_HANDLE_VALUE;
        bool is_open() const { return handle != INVALID_HANDLE_VALUE; }
#else
        int fd = -1;
        bool is_open() const { return fd >= 0; }
#endif
    };

    std::filesystem::path make_part_path(size_t index) const {
        const uint64_t num = static_cast<uint64_t>(index) + 1ULL;
        std::string digits = std::to_string(num);
        if (digits.size() < 3) {
            digits.insert(0, 3 - digits.size(), '0');
        }
        std::string full_utf8 = base_path_.u8string() + "." + digits;
        return std::filesystem::u8path(full_utf8);
    }

    bool close_part(Part& part) noexcept {
        bool ok = true;
#ifdef _WIN32
        if (part.handle != INVALID_HANDLE_VALUE) {
            ok = (::CloseHandle(part.handle) != 0);
            part.handle = INVALID_HANDLE_VALUE;
            if (open_count_ > 0) --open_count_;
        }
#else
        if (part.fd >= 0) {
            ok = (::close(part.fd) == 0);
            part.fd = -1;
            if (open_count_ > 0) --open_count_;
        }
#endif
        part.handle_pos = 0;
        return ok;
    }

    bool close_all_handles() noexcept {
        bool all_ok = true;
        for (auto& part : parts_) {
            if (!close_part(part)) {
                all_ok = false;
            }
        }
        return all_ok;
    }

    bool evict_lru_if_needed() noexcept {
        if (open_count_ < kMaxOpenHandles) return true;
        size_t victim = parts_.size();
        uint64_t oldest = (std::numeric_limits<uint64_t>::max)();
        for (size_t i = 0; i < parts_.size(); ++i) {
            if (parts_[i].is_open() && parts_[i].last_used < oldest) {
                oldest = parts_[i].last_used;
                victim = i;
            }
        }
        if (victim < parts_.size()) {
            return close_part(parts_[victim]);
        }
        return true;
    }

    bool open_part(size_t idx) {
        Part& part = parts_[idx];
        if (part.is_open()) {
            part.last_used = ++use_counter_;
            return true;
        }
        if (!evict_lru_if_needed()) return false;
#ifdef _WIN32
        const std::wstring wpath = to_win32_long_path(part.path);
        if (wpath.empty()) return false;

        const DWORD pre_attrs = ::GetFileAttributesW(wpath.c_str());
        if (pre_attrs != INVALID_FILE_ATTRIBUTES) {
            if ((pre_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                unsafe_path_.store(true, std::memory_order_release);
                return false;
            }
            if ((pre_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                return false;
            }
        }

        bool created_new = false;
        HANDLE h = INVALID_HANDLE_VALUE;
        if (!part.created) {
            h = ::CreateFileW(
                wpath.c_str(),
                GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr
            );
            if (h != INVALID_HANDLE_VALUE) {
                created_new = true;
            } else {
                const DWORD err = ::GetLastError();
                if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                    if (err == ERROR_ACCESS_DENIED) {
                        const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                        if (post_attrs != INVALID_FILE_ATTRIBUTES
                            && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                            unsafe_path_.store(true, std::memory_order_release);
                        }
                    }
                    return false;
                }
                h = ::CreateFileW(
                    wpath.c_str(),
                    GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ,
                    nullptr,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr
                );
                if (h == INVALID_HANDLE_VALUE) {
                    const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                    if (post_attrs != INVALID_FILE_ATTRIBUTES
                        && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        unsafe_path_.store(true, std::memory_order_release);
                    }
                    return false;
                }
            }
        } else {
            h = ::CreateFileW(
                wpath.c_str(),
                GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr
            );
            if (h == INVALID_HANDLE_VALUE) {
                const DWORD post_attrs = ::GetFileAttributesW(wpath.c_str());
                if (post_attrs != INVALID_FILE_ATTRIBUTES
                    && (post_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    unsafe_path_.store(true, std::memory_order_release);
                }
                return false;
            }
        }

        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(h, &info)) {
            ::CloseHandle(h);
            return false;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || ::GetFileType(h) != FILE_TYPE_DISK) {
            ::CloseHandle(h);
            unsafe_path_.store(true, std::memory_order_release);
            return false;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            ::CloseHandle(h);
            return false;
        }
        if (!part.created && !created_new) {
            LARGE_INTEGER zero{};
            if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN) || !::SetEndOfFile(h)) {
                ::CloseHandle(h);
                return false;
            }
        }
        part.handle = h;
#else
        const std::string utf8 = part.path.u8string();
        const int flags = (part.created ? O_RDWR : (O_RDWR | O_CREAT))
            | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
        int fd = ::open(utf8.c_str(), flags, 0644);
        if (fd < 0) {
            const int err = errno;
            if (err == ELOOP) {
                unsafe_path_.store(true, std::memory_order_release);
                return false;
            }
            struct stat st{};
            if (::lstat(utf8.c_str(), &st) == 0) {
                if (S_ISLNK(st.st_mode) || (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode))) {
                    unsafe_path_.store(true, std::memory_order_release);
                }
            }
            return false;
        }
        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            return false;
        }
        if (!S_ISREG(st.st_mode)) {
            ::close(fd);
            unsafe_path_.store(true, std::memory_order_release);
            return false;
        }
        const int fl = ::fcntl(fd, F_GETFL);
        if (fl < 0 || ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
            ::close(fd);
            return false;
        }
        if (!part.created && st.st_size > 0 && posix_ftruncate_retry(fd, 0) != 0) {
            ::close(fd);
            return false;
        }
        part.fd = fd;
#endif
        part.created = true;
        part.handle_pos = 0;
        part.last_used = ++use_counter_;
        ++open_count_;
        return true;
    }

    bool seek_part_handle(Part& part, uint64_t pos) {
#ifdef _WIN32
        if (pos > static_cast<uint64_t>((std::numeric_limits<LONGLONG>::max)())) return false;
        LARGE_INTEGER dist{};
        dist.QuadPart = static_cast<LONGLONG>(pos);
        if (!::SetFilePointerEx(part.handle, dist, nullptr, FILE_BEGIN)) return false;
#else
        off_t seek_off = 0;
        if (!to_off_t_u64(pos, seek_off)) return false;
        if (::lseek(part.fd, seek_off, SEEK_SET) < 0) return false;
#endif
        part.handle_pos = pos;
        return true;
    }

    bool write_part_handle(Part& part, const uint8_t* data, uint32_t size, uint32_t& out_written) {
        out_written = 0;
#ifdef _WIN32
        DWORD w = 0;
        if (!::WriteFile(part.handle, data, size, &w, nullptr)) return false;
        out_written = w;
        return true;
#else
        ssize_t n = posix_write_retry(part.fd, data, size);
        if (n < 0) return false;
        out_written = static_cast<uint32_t>(n);
        return true;
#endif
    }

    bool set_part_file_size(Part& part, uint64_t new_size) {
#ifdef _WIN32
        if (new_size > static_cast<uint64_t>((std::numeric_limits<LONGLONG>::max)())) return false;
        LARGE_INTEGER target{};
        target.QuadPart = static_cast<LONGLONG>(new_size);
        if (!::SetFilePointerEx(part.handle, target, nullptr, FILE_BEGIN)) return false;
        if (!::SetEndOfFile(part.handle)) return false;
        part.handle_pos = new_size;
        part.real_size = new_size;
        return true;
#else
        off_t trunc_off = 0;
        if (!to_off_t_u64(new_size, trunc_off)) return false;
        if (posix_ftruncate_retry(part.fd, trunc_off) != 0) return false;
        part.real_size = new_size;
        if (part.handle_pos > new_size) {
            if (!seek_part_handle(part, new_size)) return false;
        }
        return true;
#endif
    }

    bool ensure_parts_up_to(size_t target_idx) {
        while (parts_.size() <= target_idx) {
            Part p;
            p.path = make_part_path(parts_.size());
            parts_.push_back(std::move(p));
        }
        for (size_t i = 0; i < target_idx; ++i) {
            if (!parts_[i].created || parts_[i].real_size < vol_size_) {
                if (!open_part(i)) return false;
                if (!set_part_file_size(parts_[i], vol_size_)) return false;
            }
        }
        return true;
    }

    std::atomic<ULONG> ref_count_{1};
    std::filesystem::path base_path_;
    uint64_t vol_size_ = 0;
    uint64_t abs_pos_ = 0;
    uint64_t length_ = 0;
    uint64_t use_counter_ = 0;
    size_t open_count_ = 0;
    std::vector<Part> parts_;
    std::atomic<bool> unsafe_path_{false};
};

int copy_sfx_stub_to_stream(const std::string& stub_path_utf8, IOutStream* out_stream, uint64_t& out_stub_size) {
    out_stub_size = 0;
    int status = SB_OK;
    auto stub_in = FileInStream::open_path(stub_path_utf8, status);
    if (!stub_in) {
        return status;
    }

    constexpr uint64_t kMaxSfxStubBytes = 8ULL << 20; // 8 MiB upstream 7-Zip SFX scan limit
    std::vector<uint8_t> buf(65536u);
    uint64_t total = 0;
    while (true) {
        uint32_t read_bytes = 0;
        HRESULT rhr = stub_in->Read(buf.data(), static_cast<uint32_t>(buf.size()), &read_bytes);
        if (rhr != S_OK) return SB_IO_ERROR;
        if (read_bytes == 0) break;

        total += read_bytes;
        if (total > kMaxSfxStubBytes) {
            return SB_INVALID_ARG;
        }

        uint32_t offset = 0;
        while (offset < read_bytes) {
            uint32_t written = 0;
            HRESULT whr = out_stream->Write(buf.data() + offset, read_bytes - offset, &written);
            if (whr != S_OK || written == 0) return SB_IO_ERROR;
            offset += written;
        }
    }

    if (total == 0) {
        return SB_INVALID_ARG;
    }
    out_stub_size = total;
    return SB_OK;
}

// -----------------------------------------------------------------------------
// Open, Extract & Update COM Callbacks
// -----------------------------------------------------------------------------

class OpenCallback final
    : public IArchiveOpenCallback,
      public ICryptoGetTextPassword,
      public IArchiveOpenVolumeCallback {
public:
    OpenCallback(
        SecureWString password,
        bool has_password,
        std::filesystem::path archive_path = {}
    )
        : password_(std::move(password)),
          has_password_(has_password),
          archive_path_(std::move(archive_path)) {
        if (!archive_path_.empty()) {
            archive_name_wide_ = utf8_to_wide(archive_path_.filename().u8string());
            std::error_code ec;
#ifdef _WIN32
            auto sz = std::filesystem::file_size(to_win32_fs_path(archive_path_), ec);
#else
            auto sz = std::filesystem::file_size(archive_path_, ec);
#endif
            if (!ec) {
                archive_size_ = sz;
                has_archive_size_ = true;
            }
        }
    }

    bool password_was_requested() const {
        return password_requested_.load(std::memory_order_acquire);
    }

    std::string first_missing_volume() const {
        std::lock_guard<std::mutex> lock(missing_mu_);
        return first_missing_volume_;
    }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidIArchiveOpenCallback)) {
            *outObject = static_cast<IArchiveOpenCallback*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualGUID(iid, kIidICryptoGetTextPassword)) {
            *outObject = static_cast<ICryptoGetTextPassword*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualGUID(iid, kIidIArchiveOpenVolumeCallback) && !archive_path_.empty()) {
            *outObject = static_cast<IArchiveOpenVolumeCallback*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP SetTotal(const uint64_t*, const uint64_t*) override { return S_OK; }
    STDMETHODIMP SetCompleted(const uint64_t*, const uint64_t*) override { return S_OK; }

    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override {
        password_requested_.store(true, std::memory_order_release);
        if (!has_password_) {
            return E_ABORT;
        }
        if (password) {
            return alloc_bstr_checked(password_.c_str(), password_.size(), *password);
        }
        return S_OK;
    }

    // IArchiveOpenVolumeCallback
    STDMETHODIMP GetProperty(PROPID propID, PROPVARIANT* value) override {
        if (!value) return E_FAIL;
        std::memset(value, 0, sizeof(PROPVARIANT));
        if (archive_path_.empty()) {
            return S_OK;
        }
        switch (propID) {
            case kpid::kName: {
                BSTR b = nullptr;
                HRESULT hr = alloc_bstr_checked(
                    archive_name_wide_.c_str(),
                    archive_name_wide_.size(),
                    b
                );
                if (hr != S_OK) return hr;
                value->vt = VT_BSTR;
                value->bstrVal = b;
                return S_OK;
            }
            case kpid::kIsDir:
                value->vt = VT_BOOL;
                value->boolVal = VARIANT_FALSE;
                return S_OK;
            case kpid::kSize:
                if (has_archive_size_) {
                    value->vt = VT_UI8;
                    value->uhVal.QuadPart = archive_size_;
                }
                return S_OK;
            case kpid::kAttrib:
                value->vt = VT_UI4;
                value->ulVal = 0x80u;
                return S_OK;
            default:
                return S_OK;
        }
    }

    STDMETHODIMP GetStream(const wchar_t* name, IInStream** inStream) override {
        if (!inStream) return E_FAIL;
        *inStream = nullptr;
        return catch_com_exceptions([&]() -> HRESULT {
            if (archive_path_.empty() || !is_safe_volume_name(name)) {
                return S_FALSE;
            }

            const std::string name_utf8 = wide_to_utf8(name, std::wcslen(name));
            const std::filesystem::path name_fs = std::filesystem::u8path(name_utf8);
            std::filesystem::path sibling = archive_path_.has_parent_path()
                ? (archive_path_.parent_path() / name_fs)
                : name_fs;

            int status = SB_OK;
            auto vol_stream = FileInStream::open_fs_path(sibling, status);
            if (!vol_stream) {
                if (status == SB_NOT_FOUND) {
                    {
                        std::lock_guard<std::mutex> lock(missing_mu_);
                        if (first_missing_volume_.empty()) {
                            first_missing_volume_ = name_utf8;
                        }
                    }
                    // Returning S_FALSE cleanly signals missing/end-of-volume to 7-Zip.
                    return S_FALSE;
                }
                return E_FAIL;
            }
            *inStream = vol_stream.detach();
            return S_OK;
        });
    }

private:
    std::atomic<ULONG> ref_count_{1};
    SecureWString password_;
    bool has_password_ = false;
    std::filesystem::path archive_path_;
    std::wstring archive_name_wide_;
    uint64_t archive_size_ = 0;
    bool has_archive_size_ = false;
    std::atomic<bool> password_requested_{false};
    mutable std::mutex missing_mu_;
    std::string first_missing_volume_;
};

class ExtractCallback final : public IArchiveExtractCallback, public ICryptoGetTextPassword {
public:
    ExtractCallback(
        IInArchive* archive,
        std::string display_name,
        std::filesystem::path output_dir,
        std::wstring canonical_output_dir,
        SecureWString password,
        bool has_password,
        bool test_only,
        uint64_t max_output_bytes,
        uint32_t conflict_policy,
        uint32_t extract_flags,
        std::string origin_security_tag,
        SbProgressFn progress_cb,
        void* user_data
    )
        : archive_(archive),
          display_name_(std::move(display_name)),
          output_dir_(std::move(output_dir)),
          canonical_output_dir_(std::move(canonical_output_dir)),
          password_(std::move(password)),
          has_password_(has_password),
          test_only_(test_only),
          conflict_policy_(conflict_policy),
          preserve_paths_((extract_flags & SB_EXTRACT_PRESERVE_PATHS) != 0),
          filter_junk_((extract_flags & SB_EXTRACT_FILTER_JUNK) != 0),
          origin_security_tag_(std::move(origin_security_tag)),
          acct_(std::make_shared<ExtractWriteAccounting>()) {
        acct_->max_output_bytes = max_output_bytes;
        acct_->progress_cb = progress_cb;
        acct_->user_data = user_data;
    }

    int32_t last_op_result() const { return last_op_result_.load(std::memory_order_acquire); }
    bool password_was_requested() const { return password_requested_.load(std::memory_order_acquire); }
    bool was_cancelled() const { return acct_->cancelled.load(std::memory_order_acquire); }
    bool limit_exceeded() const { return acct_->limit_exceeded.load(std::memory_order_acquire); }
    bool had_unsafe_path() const { return unsafe_path_.load(std::memory_order_acquire); }
    bool had_io_error() const { return io_error_.load(std::memory_order_acquire); }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidIProgress) || IsEqualGUID(iid, kIidIArchiveExtractCallback)) {
            *outObject = static_cast<IArchiveExtractCallback*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualGUID(iid, kIidICryptoGetTextPassword)) {
            *outObject = static_cast<ICryptoGetTextPassword*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP SetTotal(uint64_t total) override {
        acct_->total_bytes.store(total, std::memory_order_release);
        return S_OK;
    }

    STDMETHODIMP SetCompleted(const uint64_t* completeValue) override {
        return catch_com_exceptions([&]() -> HRESULT {
            if (acct_->limit_exceeded.load(std::memory_order_acquire)
                || acct_->cancelled.load(std::memory_order_acquire)
                || unsafe_path_.load(std::memory_order_acquire)) {
                return E_ABORT;
            }
            uint64_t completed = 0;
            if (test_only_) {
                completed = test_completed_bytes_.load(std::memory_order_acquire);
                if (completeValue) {
                    completed = *completeValue;
                    test_completed_bytes_.store(completed, std::memory_order_release);
                }
            } else {
                // Report actual cumulative uncompressed bytes written to disk rather than
                // 7-Zip's IProgress value (which reports compressed packSize for single-stream
                // formats and resets between lying-header ZIP entries).
                completed = acct_->bytes_written.load(std::memory_order_acquire);
            }
            if (acct_->progress_cb) {
                std::string entry_copy;
                {
                    std::lock_guard<std::mutex> lock(acct_->entry_mu);
                    entry_copy = acct_->current_entry;
                }
                int cancel = acct_->progress_cb(
                    acct_->user_data,
                    completed,
                    acct_->total_bytes.load(std::memory_order_acquire),
                    entry_copy.c_str()
                );
                if (cancel != 0) {
                    acct_->cancelled.store(true, std::memory_order_release);
                    return E_ABORT;
                }
            }
            return S_OK;
        });
    }

    STDMETHODIMP GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) override {
        if (!outStream) return E_FAIL;
        *outStream = nullptr;
        return catch_com_exceptions([&]() -> HRESULT {
            current_out_.reset();
            current_entry_has_mtime_ = false;
            current_entry_mtime_ft_ = FILETIME{};
            validating_link_stream_.reset();
            validating_link_parts_.clear();

            if (acct_->limit_exceeded.load(std::memory_order_acquire)
                || acct_->cancelled.load(std::memory_order_acquire)
                || unsafe_path_.load(std::memory_order_acquire)) {
                return E_ABORT;
            }

            // Pure in-memory password / integrity verification: never touch disk.
            if (test_only_ || askExtractMode != ask_mode::kExtract) {
                if (test_only_ && askExtractMode == ask_mode::kTest && acct_->progress_cb) {
                    PropVariantGuard path_prop;
                    archive_->GetProperty(index, kpid::kPath, &path_prop.prop);
                    std::string rel_utf8 = (path_prop.prop.vt == VT_BSTR)
                        ? bstr_to_utf8(path_prop.prop.bstrVal)
                        : derive_single_stream_name(display_name_);
                    std::lock_guard<std::mutex> lock(acct_->entry_mu);
                    acct_->current_entry = std::move(rel_utf8);
                }
                return S_OK;
            }

            PropVariantGuard path_prop;
            archive_->GetProperty(index, kpid::kPath, &path_prop.prop);
            std::string rel_utf8 = (path_prop.prop.vt == VT_BSTR)
                ? bstr_to_utf8(path_prop.prop.bstrVal)
                : derive_single_stream_name(display_name_);
            {
                std::lock_guard<std::mutex> lock(acct_->entry_mu);
                acct_->current_entry = rel_utf8;
            }

            PropVariantGuard dir_prop;
            archive_->GetProperty(index, kpid::kIsDir, &dir_prop.prop);
            bool is_dir = prop_to_bool(dir_prop.prop, false);

            std::vector<std::string> rel_parts;
            if (!split_sanitize_rel_path(rel_utf8, rel_parts)) {
                unsafe_path_.store(true, std::memory_order_release);
                return E_ABORT;
            }

            // Validate archive symlink/hardlink entries and NEVER materialize untrusted links on disk.
            // Escaping link targets abort immediately via E_ABORT; in-bounds links are skipped cleanly.
            {
                PropVariantGuard sym_prop;
                if (archive_->GetProperty(index, kpid::kSymLink, &sym_prop.prop) == S_OK
                    && sym_prop.prop.vt == VT_BSTR && sb_sys_string_byte_len(sym_prop.prop.bstrVal) > 0) {
                    const std::string target = bstr_to_utf8(sym_prop.prop.bstrVal);
                    if (!validate_archive_link_target(rel_parts, target, /*is_hardlink=*/false)) {
                        unsafe_path_.store(true, std::memory_order_release);
                        return E_ABORT;
                    }
                    return S_OK;
                }
            }
            {
                PropVariantGuard hard_prop;
                if (archive_->GetProperty(index, kpid::kHardLink, &hard_prop.prop) == S_OK
                    && hard_prop.prop.vt == VT_BSTR && sb_sys_string_byte_len(hard_prop.prop.bstrVal) > 0) {
                    const std::string target = bstr_to_utf8(hard_prop.prop.bstrVal);
                    if (!validate_archive_link_target(rel_parts, target, /*is_hardlink=*/true)) {
                        unsafe_path_.store(true, std::memory_order_release);
                        return E_ABORT;
                    }
                    return S_OK;
                }
            }
            bool entry_has_posix_mode = false;
            uint32_t entry_posix_mode = 0;
            {
                bool is_posix_symlink = false;
                bool is_win32_reparse = false;
                bool posix_prop_present = false;
                {
                    PropVariantGuard posix_p;
                    if (archive_->GetProperty(index, kpid::kPosixAttrib, &posix_p.prop) == S_OK
                        && (posix_p.prop.vt == VT_UI4 || posix_p.prop.vt == VT_I4
                            || posix_p.prop.vt == VT_UI8 || posix_p.prop.vt == VT_I8)) {
                        posix_prop_present = true;
                        const uint32_t mode = static_cast<uint32_t>(prop_to_u64(posix_p.prop, 0));
                        const uint32_t file_type = mode & 0xF000u;
                        if (file_type == 0xA000u) {
                            is_posix_symlink = true;
                        } else if (!is_dir && mode != 0u && (file_type == 0u || file_type == 0x8000u)) {
                            entry_has_posix_mode = true;
                            entry_posix_mode = mode;
                        }
                    }
                }
                {
                    PropVariantGuard attr_p;
                    if (archive_->GetProperty(index, kpid::kAttrib, &attr_p.prop) == S_OK
                        && (attr_p.prop.vt == VT_UI4 || attr_p.prop.vt == VT_I4
                            || attr_p.prop.vt == VT_UI8 || attr_p.prop.vt == VT_I8)) {
                        const uint32_t attrib = static_cast<uint32_t>(prop_to_u64(attr_p.prop, 0));
                        const uint32_t hi = (attrib >> 16) & 0xFFFFu;
                        if (((attrib & 0x80000000u) != 0u) && ((hi & 0xF000u) == 0xA000u)) {
                            is_posix_symlink = true;
                        }
                        if ((attrib & 0x0400u) != 0u) {
                            is_win32_reparse = true;
                        }
                        // Fallback for formats (e.g. Unix-created 7z/RAR4 or ZIP with non-Unix HostOS)
                        // that leave kpidPosixAttrib empty and encode POSIX S_IFREG mode in upper 16 bits
                        // of kpidAttrib.
                        if (!posix_prop_present && !is_dir && !is_posix_symlink && !is_win32_reparse
                            && ((hi & 0xF000u) == 0x8000u)) {
                            entry_has_posix_mode = true;
                            entry_posix_mode = hi;
                        }
                    }
                }
                if (is_posix_symlink) {
                    if (is_dir) {
                        return S_OK;
                    }
                    // ZIP/cpio store POSIX symlink target text as the entry stream payload rather
                    // than in kpid::kSymLink. Capture in RAM (never touching disk) and validate on
                    // SetOperationResult so escaping targets still abort extraction immediately.
                    PropVariantGuard size_prop;
                    if (archive_->GetProperty(index, kpid::kSize, &size_prop.prop) == S_OK
                        && prop_to_u64(size_prop.prop, 0) > LinkTargetCaptureStream::kMaxBytes) {
                        unsafe_path_.store(true, std::memory_order_release);
                        return E_ABORT;
                    }
                    validating_link_parts_ = std::move(rel_parts);
                    validating_link_stream_.reset(new LinkTargetCaptureStream());
                    validating_link_stream_->AddRef();
                    *outStream = validating_link_stream_.get();
                    return S_OK;
                }
                if (is_win32_reparse) {
                    return S_OK;
                }
            }

            // OS junk filtering (__MACOSX, ._*, .DS_Store, Thumbs.db, ehthumbs.db, desktop.ini)
            // runs AFTER path & symlink security validation and BEFORE flatten mode.
            if (filter_junk_ && is_junk_archive_path(rel_parts)) {
                return S_OK;
            }

            // Flatten mode: skip directory entries and extract files directly to output_dir_ root.
            if (!preserve_paths_) {
                if (is_dir) {
                    return S_OK;
                }
                std::string leaf = std::move(rel_parts.back());
                rel_parts.clear();
                rel_parts.push_back(std::move(leaf));
            }

            bool entry_has_mtime = false;
            int64_t entry_mtime_unix_secs = 0;
            FILETIME entry_mtime_ft{};
            if (!is_dir) {
                PropVariantGuard mtime_p;
                if (archive_->GetProperty(index, kpid::kMTime, &mtime_p.prop) == S_OK
                    && mtime_p.prop.vt == VT_FILETIME) {
                    const int64_t unix_secs = filetime_to_unix_secs(mtime_p.prop.filetime);
                    if (unix_secs > 0) {
                        entry_has_mtime = true;
                        entry_mtime_unix_secs = unix_secs;
                        entry_mtime_ft = mtime_p.prop.filetime;
                    }
                }
            }

            // Fast-fail if declared entry size already exceeds remaining hard output budget.
            if (!is_dir && acct_->max_output_bytes > 0) {
                PropVariantGuard size_prop;
                if (archive_->GetProperty(index, kpid::kSize, &size_prop.prop) == S_OK) {
                    const uint64_t declared_size = prop_to_u64(size_prop.prop, 0);
                    const uint64_t cur_written = acct_->bytes_written.load(std::memory_order_acquire);
                    if (declared_size > acct_->max_output_bytes
                        || cur_written > acct_->max_output_bytes - declared_size) {
                        acct_->limit_exceeded.store(true, std::memory_order_release);
                        return E_ABORT;
                    }
                }
            }

            const SafePathResult open_res = FileOutStream::create_safe_extracted(
                output_dir_,
                canonical_output_dir_,
                rel_parts,
                is_dir,
                conflict_policy_,
                entry_has_mtime,
                entry_mtime_unix_secs,
                entry_has_posix_mode,
                entry_posix_mode,
                origin_security_tag_,
                acct_,
                current_out_
            );
            if (open_res == SafePathResult::UnsafeSymlink) {
                unsafe_path_.store(true, std::memory_order_release);
                return E_ABORT;
            }
            if (open_res == SafePathResult::Skipped) {
                return S_OK;
            }
            if (open_res != SafePathResult::Ok) {
                io_error_.store(true, std::memory_order_release);
                return E_FAIL;
            }
            if (is_dir) {
                return S_OK;
            }
            current_entry_has_mtime_ = entry_has_mtime;
            current_entry_mtime_ft_ = entry_mtime_ft;
            current_out_->AddRef();
            *outStream = current_out_.get();
            return S_OK;
        });
    }

    STDMETHODIMP PrepareOperation(int32_t /*askExtractMode*/) override {
        if (unsafe_path_.load(std::memory_order_acquire)) {
            return E_ABORT;
        }
        return S_OK;
    }

    STDMETHODIMP SetOperationResult(int32_t opRes) override {
        return catch_com_exceptions([&]() -> HRESULT {
            if (validating_link_stream_) {
                ComPtr<LinkTargetCaptureStream> link_cap = std::move(validating_link_stream_);
                std::vector<std::string> link_parts = std::move(validating_link_parts_);
                if (link_cap->overflowed()
                    || (opRes == op_result::kOK
                        && !validate_archive_link_target(link_parts, link_cap->captured(), /*is_hardlink=*/false))) {
                    unsafe_path_.store(true, std::memory_order_release);
                    return E_ABORT;
                }
                if (opRes != op_result::kOK) {
                    int32_t expected = op_result::kOK;
                    last_op_result_.compare_exchange_strong(expected, opRes, std::memory_order_acq_rel);
                }
                return S_OK;
            }
            // Restore archive mtime and (on POSIX) sanitized executable bits on the open
            // handle/fd before closing when extraction succeeded, avoiding path-based TOCTOU.
            if (current_out_) {
                if (opRes == op_result::kOK) {
                    if (current_entry_has_mtime_) {
                        current_out_->apply_mtime(current_entry_mtime_ft_);
                    }
#ifndef _WIN32
                    current_out_->commit_posix_mode();
#endif
                }
                current_out_->Close();
            }
            current_entry_has_mtime_ = false;
            current_entry_mtime_ft_ = FILETIME{};
            // `FileOutStream::Close()` / destructor propagates MotW / macOS quarantine
            // unconditionally regardless of `opRes` (even on `kCRCError` or mid-stream abort).
            current_out_.reset();
            if (opRes != op_result::kOK) {
                int32_t expected = op_result::kOK;
                last_op_result_.compare_exchange_strong(expected, opRes, std::memory_order_acq_rel);
            }
            return S_OK;
        });
    }

    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override {
        password_requested_.store(true, std::memory_order_release);
        if (!has_password_) {
            return E_ABORT;
        }
        if (password) {
            return alloc_bstr_checked(password_.c_str(), password_.size(), *password);
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    IInArchive* archive_ = nullptr;
    std::string display_name_;
    std::filesystem::path output_dir_;
    std::wstring canonical_output_dir_;
    SecureWString password_;
    bool has_password_ = false;
    bool test_only_ = false;
    uint32_t conflict_policy_ = SB_CONFLICT_OVERWRITE;
    bool preserve_paths_ = true;
    bool filter_junk_ = false;
    std::string origin_security_tag_;
    std::shared_ptr<ExtractWriteAccounting> acct_;

    std::atomic<uint64_t> test_completed_bytes_{0};
    ComPtr<FileOutStream> current_out_;
    bool current_entry_has_mtime_ = false;
    FILETIME current_entry_mtime_ft_{};
    ComPtr<LinkTargetCaptureStream> validating_link_stream_;
    std::vector<std::string> validating_link_parts_;
    std::atomic<int32_t> last_op_result_{op_result::kOK};
    std::atomic<bool> password_requested_{false};
    std::atomic<bool> unsafe_path_{false};
    std::atomic<bool> io_error_{false};
};

class MemExtractCallback final : public IArchiveExtractCallback, public ICryptoGetTextPassword {
public:
    MemExtractCallback(
        uint32_t target_index,
        ComPtr<BoundedMemOutStream> mem_stream,
        SecureWString password,
        bool has_password
    )
        : target_index_(target_index),
          mem_stream_(std::move(mem_stream)),
          password_(std::move(password)),
          has_password_(has_password) {}

    int32_t effective_op_result() const {
        int32_t t = target_op_result_.load(std::memory_order_acquire);
        return (t != op_result::kOK) ? t : any_error_op_result_.load(std::memory_order_acquire);
    }

    bool password_was_requested() const {
        return password_requested_.load(std::memory_order_acquire);
    }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidIProgress) || IsEqualGUID(iid, kIidIArchiveExtractCallback)) {
            *outObject = static_cast<IArchiveExtractCallback*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualGUID(iid, kIidICryptoGetTextPassword)) {
            *outObject = static_cast<ICryptoGetTextPassword*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP SetTotal(uint64_t) override { return S_OK; }

    STDMETHODIMP SetCompleted(const uint64_t*) override {
        if (mem_stream_->limit_exceeded() || mem_stream_->was_cancelled()) {
            return E_ABORT;
        }
        return S_OK;
    }

    STDMETHODIMP GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) override {
        if (!outStream) return E_FAIL;
        *outStream = nullptr;

        if (mem_stream_->limit_exceeded() || mem_stream_->was_cancelled()) {
            return E_ABORT;
        }

        // Solid 7z blocks invoke GetStream with kSkip for preceding entries in the same block.
        if (askExtractMode != ask_mode::kExtract || index != target_index_) {
            current_is_target_.store(false, std::memory_order_release);
            return S_OK;
        }

        current_is_target_.store(true, std::memory_order_release);
        mem_stream_->AddRef();
        *outStream = mem_stream_.get();
        return S_OK;
    }

    STDMETHODIMP PrepareOperation(int32_t) override { return S_OK; }

    STDMETHODIMP SetOperationResult(int32_t opRes) override {
        if (opRes != op_result::kOK) {
            int32_t expected = op_result::kOK;
            any_error_op_result_.compare_exchange_strong(expected, opRes, std::memory_order_acq_rel);
            if (current_is_target_.load(std::memory_order_acquire)) {
                int32_t t_expected = op_result::kOK;
                target_op_result_.compare_exchange_strong(t_expected, opRes, std::memory_order_acq_rel);
            }
        }
        current_is_target_.store(false, std::memory_order_release);
        return S_OK;
    }

    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override {
        password_requested_.store(true, std::memory_order_release);
        if (!has_password_) {
            return E_ABORT;
        }
        if (password) {
            return alloc_bstr_checked(password_.c_str(), password_.size(), *password);
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    uint32_t target_index_ = 0;
    ComPtr<BoundedMemOutStream> mem_stream_;
    SecureWString password_;
    bool has_password_ = false;
    std::atomic<bool> current_is_target_{false};
    std::atomic<int32_t> target_op_result_{op_result::kOK};
    std::atomic<int32_t> any_error_op_result_{op_result::kOK};
    std::atomic<bool> password_requested_{false};
};

struct UpdateItemOwned {
    uint32_t op_kind = SB_UPDATE_ADD;
    uint32_t old_index = 0;
    std::string source_path;
    std::string archive_path;
    std::wstring archive_path_wide;
    uint64_t size = 0;
    int64_t modified_unix_secs = 0;
    uint32_t attrib = 0;
    bool is_dir = false;
};

class UpdateCallback final
    : public IArchiveUpdateCallback,
      public ICryptoGetTextPassword,
      public ICryptoGetTextPassword2 {
public:
    UpdateCallback(
        IInArchive* existing_archive,
        std::vector<UpdateItemOwned> items,
        SecureWString existing_password,
        bool has_existing_password,
        SecureWString output_password,
        bool has_output_password,
        SbProgressFn progress_cb,
        void* user_data
    )
        : existing_archive_(existing_archive),
          items_(std::move(items)),
          existing_password_(std::move(existing_password)),
          has_existing_password_(has_existing_password),
          output_password_(std::move(output_password)),
          has_output_password_(has_output_password),
          progress_cb_(progress_cb),
          user_data_(user_data) {}

    bool was_cancelled() const { return cancelled_.load(std::memory_order_acquire); }
    bool had_io_error() const { return io_error_.load(std::memory_order_acquire); }
    bool decrypt_password_requested() const { return decrypt_password_requested_.load(std::memory_order_acquire); }
    int32_t last_op_result() const { return last_op_result_.load(std::memory_order_acquire); }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidIProgress) || IsEqualGUID(iid, kIidIArchiveUpdateCallback)) {
            *outObject = static_cast<IArchiveUpdateCallback*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualGUID(iid, kIidICryptoGetTextPassword)) {
            *outObject = static_cast<ICryptoGetTextPassword*>(this);
            AddRef();
            return S_OK;
        }
        if (IsEqualGUID(iid, kIidICryptoGetTextPassword2)) {
            *outObject = static_cast<ICryptoGetTextPassword2*>(this);
            AddRef();
            return S_OK;
        }
        *outObject = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() override {
        ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP SetTotal(uint64_t total) override {
        total_bytes_.store(total, std::memory_order_release);
        return S_OK;
    }

    STDMETHODIMP SetCompleted(const uint64_t* completeValue) override {
        return catch_com_exceptions([&]() -> HRESULT {
            uint64_t completed = completed_bytes_.load(std::memory_order_acquire);
            if (completeValue) {
                completed = *completeValue;
                completed_bytes_.store(completed, std::memory_order_release);
            }
            if (progress_cb_) {
                std::string entry_copy;
                {
                    std::lock_guard<std::mutex> lock(entry_mu_);
                    entry_copy = current_entry_;
                }
                int cancel = progress_cb_(
                    user_data_,
                    completed,
                    total_bytes_.load(std::memory_order_acquire),
                    entry_copy.c_str()
                );
                if (cancel != 0) {
                    cancelled_.store(true, std::memory_order_release);
                    return E_ABORT;
                }
            }
            return S_OK;
        });
    }

    STDMETHODIMP GetUpdateItemInfo(uint32_t index, int32_t* newData, int32_t* newProps, uint32_t* indexInArchive) override {
        if (index >= items_.size()) return E_FAIL;
        const auto& item = items_[index];
        switch (item.op_kind) {
            case SB_UPDATE_KEEP:
                if (newData) *newData = 0;
                if (newProps) *newProps = 0;
                if (indexInArchive) *indexInArchive = item.old_index;
                return S_OK;
            case SB_UPDATE_RENAME:
                if (newData) *newData = 0;
                if (newProps) *newProps = 1;
                if (indexInArchive) *indexInArchive = item.old_index;
                return S_OK;
            case SB_UPDATE_ADD:
            default:
                if (newData) *newData = 1;
                if (newProps) *newProps = 1;
                if (indexInArchive) *indexInArchive = 0xFFFFFFFFu;
                return S_OK;
        }
    }

    STDMETHODIMP GetProperty(uint32_t index, PROPID propID, PROPVARIANT* value) override {
        if (!value || index >= items_.size()) return E_FAIL;
        std::memset(value, 0, sizeof(PROPVARIANT));
        const auto& item = items_[index];

        if (item.op_kind == SB_UPDATE_RENAME) {
            if (propID == kpid::kPath) {
                BSTR b = nullptr;
                HRESULT hr = alloc_bstr_checked(
                    item.archive_path_wide.c_str(),
                    item.archive_path_wide.size(),
                    b
                );
                if (hr != S_OK) return hr;
                value->vt = VT_BSTR;
                value->bstrVal = b;
                return S_OK;
            }
            if (existing_archive_) {
                HRESULT hr = existing_archive_->GetProperty(item.old_index, propID, value);
                if (hr != S_OK) {
                    sb_propvariant_clear(value);
                }
            }
            if (propID == kpid::kIsAnti && value->vt == VT_EMPTY) {
                value->vt = VT_BOOL;
                value->boolVal = VARIANT_FALSE;
            }
            return S_OK;
        }

        switch (propID) {
            case kpid::kIsAnti:
                value->vt = VT_BOOL;
                value->boolVal = VARIANT_FALSE;
                return S_OK;
            case kpid::kPath: {
                BSTR b = nullptr;
                HRESULT hr = alloc_bstr_checked(
                    item.archive_path_wide.c_str(),
                    item.archive_path_wide.size(),
                    b
                );
                if (hr != S_OK) return hr;
                value->vt = VT_BSTR;
                value->bstrVal = b;
                return S_OK;
            }
            case kpid::kIsDir:
                value->vt = VT_BOOL;
                value->boolVal = item.is_dir ? VARIANT_TRUE : VARIANT_FALSE;
                return S_OK;
            case kpid::kSize:
                value->vt = VT_UI8;
                value->uhVal.QuadPart = item.is_dir ? 0ULL : item.size;
                return S_OK;
            case kpid::kAttrib:
                value->vt = VT_UI4;
                value->ulVal = item.attrib != 0 ? item.attrib : (item.is_dir ? 0x10u : 0x20u);
                return S_OK;
            case kpid::kMTime:
                if (item.modified_unix_secs > 0) {
                    value->vt = VT_FILETIME;
                    value->filetime = unix_secs_to_filetime(item.modified_unix_secs);
                }
                return S_OK;
            default:
                return S_OK;
        }
    }

    STDMETHODIMP GetStream(uint32_t index, ISequentialInStream** inStream) override {
        if (!inStream) return E_FAIL;
        *inStream = nullptr;
        return catch_com_exceptions([&]() -> HRESULT {
            if (index >= items_.size()) return E_FAIL;
            if (cancelled_.load(std::memory_order_acquire)) return E_ABORT;

            const auto& item = items_[index];
            if (item.op_kind != SB_UPDATE_ADD) {
                return S_OK;
            }

            {
                std::lock_guard<std::mutex> lock(entry_mu_);
                current_entry_ = item.archive_path;
            }
            if (item.is_dir) {
                return S_OK;
            }

            int status = SB_OK;
            auto stream = FileInStream::open_path(item.source_path, status);
            if (!stream) {
                io_error_.store(true, std::memory_order_release);
                return E_FAIL;
            }
            *inStream = stream.detach();
            return S_OK;
        });
    }

    STDMETHODIMP SetOperationResult(int32_t operationResult) override {
        if (operationResult != op_result::kOK) {
            int32_t expected = op_result::kOK;
            last_op_result_.compare_exchange_strong(expected, operationResult, std::memory_order_acq_rel);
        }
        return S_OK;
    }

    // Needed when 7-Zip repacks surviving entries from an encrypted solid block during UpdateItems.
    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override {
        decrypt_password_requested_.store(true, std::memory_order_release);
        const SecureWString* pwd = nullptr;
        if (has_existing_password_) {
            pwd = &existing_password_;
        } else if (has_output_password_) {
            pwd = &output_password_;
        } else {
            return E_ABORT;
        }
        if (password) {
            return alloc_bstr_checked(pwd->c_str(), pwd->size(), *password);
        }
        return S_OK;
    }

    STDMETHODIMP CryptoGetTextPassword2(int32_t* passwordIsDefined, BSTR* password) override {
        if (passwordIsDefined) {
            *passwordIsDefined = has_output_password_ ? 1 : 0;
        }
        if (password) {
            if (has_output_password_) {
                return alloc_bstr_checked(output_password_.c_str(), output_password_.size(), *password);
            } else {
                *password = nullptr;
            }
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    IInArchive* existing_archive_ = nullptr;
    std::vector<UpdateItemOwned> items_;
    SecureWString existing_password_;
    bool has_existing_password_ = false;
    SecureWString output_password_;
    bool has_output_password_ = false;
    SbProgressFn progress_cb_ = nullptr;
    void* user_data_ = nullptr;
    std::atomic<uint64_t> total_bytes_{0};
    std::atomic<uint64_t> completed_bytes_{0};
    std::mutex entry_mu_;
    std::string current_entry_;
    std::atomic<bool> cancelled_{false};
    std::atomic<bool> io_error_{false};
    std::atomic<bool> decrypt_password_requested_{false};
    std::atomic<int32_t> last_op_result_{op_result::kOK};
};

// -----------------------------------------------------------------------------
// Engine & Archive Concrete Structs
// -----------------------------------------------------------------------------

template <typename Fn>
int catch_ffi_exceptions(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return SB_INTERNAL_ERROR;
    }
}

} // namespace

struct SbEngine {
#ifdef _WIN32
    HMODULE module = nullptr;
#else
    void* module = nullptr;
#endif
    FuncCreateObject create_object = nullptr;
    std::vector<FormatEntry> formats;

    ~SbEngine() {
#ifdef _WIN32
        if (module) ::FreeLibrary(module);
#else
        if (module) ::dlclose(module);
#endif
    }
};

struct SbArchive {
    SbEngine* engine = nullptr;
    ComPtr<IInStream> outer_stream;
    ComPtr<IInArchive> outer_archive;
    ComPtr<IInStream> stream;
    ComPtr<IInArchive> archive;
    std::string format_name;
    std::string display_name;
    std::string origin_security_tag;
    SecureWString password_wide;
    bool has_password = false;
    bool has_encrypted_headers = false;

    ~SbArchive() {
        if (archive) {
            archive->Close();
            archive.reset();
        }
        stream.reset();
        if (outer_archive) {
            outer_archive->Close();
            outer_archive.reset();
        }
        outer_stream.reset();
    }
};

namespace {

int find_format_index_by_name(const SbEngine& engine, const char* lower_name) {
    for (size_t i = 0; i < engine.formats.size(); ++i) {
        if (to_lower_ascii(engine.formats[i].name) == lower_name) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

std::vector<size_t> build_candidate_formats(
    const SbEngine& engine,
    const std::vector<uint8_t>& header,
    const std::string& display_name,
    bool prefer_split_first = false
) {
    std::vector<size_t> candidates;
    auto push_unique = [&](size_t idx) {
        if (std::find(candidates.begin(), candidates.end(), idx) == candidates.end()) {
            candidates.push_back(idx);
        }
    };
    auto push_by_name = [&](const char* lower_name) {
        int idx = find_format_index_by_name(engine, lower_name);
        if (idx >= 0) {
            push_unique(static_cast<size_t>(idx));
        }
    };

    std::string ext;
    auto dot = display_name.find_last_of('.');
    if (dot != std::string::npos && dot + 1 < display_name.size()) {
        ext = to_lower_ascii(display_name.substr(dot + 1));
    }

    // 0a. Numeric split volumes (.001, .000, .aa): probe Split handler BEFORE magic-byte
    // handlers so `.zip.001`+`.zip.002` or `.7z.001`+`.7z.002` concatenate cleanly instead of
    // salvage-opening `.001` alone.
    if (prefer_split_first && is_split_numeric_ext(ext)) {
        push_by_name("split");
    }

    // 0b. Self-extracting executable (.exe with MZ header): probe embedded archive formats
    // before PE so 7z/zip SFX archives open directly as archives while plain EXEs fall back to PE.
    if (ext == "exe" && header.size() >= 2 && header[0] == 'M' && header[1] == 'Z') {
        push_by_name("7z");
        push_by_name("zip");
#ifdef SEALBOX_ENABLE_UNRAR
        push_by_name("rar5");
        push_by_name("rar");
#endif
    }

    // 1. Magic byte signature match (highest priority, detects renamed files too)
    for (size_t i = 0; i < engine.formats.size(); ++i) {
        const auto& fmt = engine.formats[i];
        for (const auto& sig : fmt.signatures) {
            if (!sig.empty()
                && static_cast<size_t>(fmt.signature_offset) + sig.size() <= header.size()
                && std::memcmp(header.data() + fmt.signature_offset, sig.data(), sig.size()) == 0) {
                push_unique(i);
                break;
            }
        }
    }

    // 2. File extension match
    if (!ext.empty()) {
        for (size_t i = 0; i < engine.formats.size(); ++i) {
            const auto& exts = engine.formats[i].extensions;
            if (std::find(exts.begin(), exts.end(), ext) != exts.end()) {
                push_unique(i);
            }
        }
        // Multi-volume split extensions not explicitly listed in 7z.dll kExtension
        if (is_split_numeric_ext(ext)) {
            push_by_name("split");
        }
        if (is_zip_split_ext(ext)) {
            push_by_name("zip");
        }
    }

    return candidates;
}

int open_archive_from_stream(
    SbEngine* engine,
    ComPtr<IInStream> stream,
    const std::string& display_name,
    const std::filesystem::path& archive_fs_path,
    const char* password_utf8,
    uint32_t code_page,
    SbArchive** out_archive,
    bool allow_split_unwrap = true,
    std::string* out_missing_volume = nullptr,
    bool* out_had_candidates = nullptr
) {
    if (out_missing_volume) out_missing_volume->clear();
    if (out_had_candidates) *out_had_candidates = false;

    // Peek first 4KB for magic signature detection
    stream->Seek(0, STREAM_SEEK_SET, nullptr);
    std::vector<uint8_t> header(4096, 0);
    uint32_t read_bytes = 0;
    stream->Read(header.data(), static_cast<uint32_t>(header.size()), &read_bytes);
    header.resize(read_bytes);

    auto candidates = build_candidate_formats(*engine, header, display_name, allow_split_unwrap);
    if (out_had_candidates) *out_had_candidates = !candidates.empty();
    if (candidates.empty()) {
        return SB_UNSUPPORTED_FORMAT;
    }

    const bool has_pwd = (password_utf8 != nullptr && password_utf8[0] != '\0');
    const SecureWString wide_pwd = has_pwd
        ? utf8_to_secure_wide(password_utf8, std::strlen(password_utf8))
        : SecureWString{};

    bool saw_password_required = false;
    bool saw_invalid_password = false;
    std::string saw_missing_volume;

    for (size_t fmt_idx : candidates) {
        const auto& fmt = engine->formats[fmt_idx];
        stream->Seek(0, STREAM_SEEK_SET, nullptr);

        ComPtr<IInArchive> arc;
        HRESULT hr = engine->create_object(&fmt.clsid, &kIidIInArchive, reinterpret_cast<void**>(arc.put()));
        if (hr != S_OK || !arc) {
            continue;
        }

        if (code_page != 0) {
            ComPtr<ISetProperties> set_props;
            if (arc->QueryInterface(kIidISetProperties, reinterpret_cast<void**>(set_props.put())) == S_OK && set_props) {
                const wchar_t* prop_name = L"cp";
                PROPVARIANT val{};
                val.vt = VT_UI4;
                val.ulVal = code_page;
                // Ignore errors cleanly for handlers that do not accept "cp" (e.g. 7z, tar, Split).
                (void)set_props->SetProperties(&prop_name, &val, 1);
            }
        }

        ComPtr<OpenCallback> open_cb(new OpenCallback(wide_pwd, has_pwd, archive_fs_path));
        const uint64_t max_check = 1ULL << 23; // 8 MiB SFX scan budget (matches upstream kMaxCheckStartPosition)
        hr = arc->Open(stream.get(), &max_check, open_cb.get());
        if (hr == S_OK) {
            // Unwrap two-layer Split archives (e.g. foo.7z.001 / foo.zip.001) transparently
            // via IInArchiveGetStream -> CMultiStream (IInStream).
            if (allow_split_unwrap && to_lower_ascii(fmt.name) == "split") {
                const std::string split_missing_vol = open_cb->first_missing_volume();
                ComPtr<IInArchiveGetStream> get_stream;
                if (arc->QueryInterface(kIidIInArchiveGetStream, reinterpret_cast<void**>(get_stream.put())) == S_OK
                    && get_stream) {
                    ComPtr<ISequentialInStream> seq_stream;
                    if (get_stream->GetStream(0, seq_stream.put()) == S_OK && seq_stream) {
                        ComPtr<IInStream> multi_in;
                        if (seq_stream->QueryInterface(kIidIInStream, reinterpret_cast<void**>(multi_in.put())) == S_OK
                            && multi_in) {
                            std::string inner_name = derive_single_stream_name(display_name);
                            PropVariantGuard inner_path_p;
                            if (arc->GetProperty(0, kpid::kPath, &inner_path_p.prop) == S_OK
                                && inner_path_p.prop.vt == VT_BSTR) {
                                std::string candidate_name = bstr_to_utf8(inner_path_p.prop.bstrVal);
                                if (!candidate_name.empty()) {
                                    inner_name = std::move(candidate_name);
                                }
                            }

                            SbArchive* inner_raw = nullptr;
                            std::string inner_missing_vol;
                            bool inner_had_candidates = false;
                            int inner_res = open_archive_from_stream(
                                engine,
                                std::move(multi_in),
                                inner_name,
                                {},
                                password_utf8,
                                code_page,
                                &inner_raw,
                                /*allow_split_unwrap=*/false,
                                &inner_missing_vol,
                                &inner_had_candidates
                            );
                            if (inner_res == SB_OK && inner_raw) {
                                constexpr uint32_t kTruncFlags =
                                    error_flags::kUnexpectedEnd
                                    | error_flags::kHeadersError
                                    | error_flags::kUnconfirmedStart
                                    | error_flags::kUnavailableStart;
                                const uint32_t inner_err_flags = get_archive_error_flags(inner_raw->archive.get());
                                if ((inner_err_flags & kTruncFlags) != 0 && !split_missing_vol.empty()) {
                                    delete inner_raw;
                                    arc->Close();
                                    if (out_missing_volume) *out_missing_volume = split_missing_vol;
                                    return SB_MISSING_VOLUME;
                                }
                                inner_raw->outer_archive = std::move(arc);
                                inner_raw->outer_stream = std::move(stream);
                                *out_archive = inner_raw;
                                return SB_OK;
                            }
                            if (inner_res == SB_PASSWORD_REQUIRED || inner_res == SB_INVALID_PASSWORD) {
                                arc->Close();
                                return inner_res;
                            }
                            if (inner_res == SB_MISSING_VOLUME) {
                                arc->Close();
                                if (out_missing_volume) {
                                    *out_missing_volume = !inner_missing_vol.empty()
                                        ? inner_missing_vol
                                        : split_missing_vol;
                                }
                                return SB_MISSING_VOLUME;
                            }
                            if (inner_had_candidates && !split_missing_vol.empty()) {
                                arc->Close();
                                if (out_missing_volume) *out_missing_volume = split_missing_vol;
                                return SB_MISSING_VOLUME;
                            }
                        }
                    }
                }
            }

            // Detect missing volumes reported by ZIP (.z01/.zip) and RAR/RAR5 (.part2.rar/.r00)
            // handlers via `kpid::kError = "Missing volume : <filename>"`.
            std::string detected_missing;
            if (extract_missing_volume_from_archive(arc.get(), detected_missing)) {
                arc->Close();
                if (out_missing_volume) *out_missing_volume = std::move(detected_missing);
                return SB_MISSING_VOLUME;
            }

            auto result = std::make_unique<SbArchive>();
            result->engine = engine;
            result->stream = std::move(stream);
            result->archive = std::move(arc);
            result->format_name = fmt.name;
            result->display_name = display_name;
            result->password_wide = wide_pwd;
            result->has_password = has_pwd;
            result->has_encrypted_headers = open_cb->password_was_requested();
            *out_archive = result.release();
            return SB_OK;
        }

        if (open_cb->password_was_requested()) {
            if (has_pwd) {
                saw_invalid_password = true;
            } else {
                saw_password_required = true;
            }
            // Don't misclassify an encrypted archive by trying unrelated fallback handlers
            break;
        }

        if (saw_missing_volume.empty()) {
            std::string cb_missing = open_cb->first_missing_volume();
            if (!cb_missing.empty()) {
                saw_missing_volume = std::move(cb_missing);
            }
        }
    }

    if (saw_invalid_password) return SB_INVALID_PASSWORD;
    if (saw_password_required) return SB_PASSWORD_REQUIRED;
    if (!saw_missing_volume.empty()) {
        if (out_missing_volume) *out_missing_volume = std::move(saw_missing_volume);
        return SB_MISSING_VOLUME;
    }
    return SB_UNSUPPORTED_FORMAT;
}

int apply_compress_properties(
    IOutArchive* out_arc,
    const std::string& fmt_lower,
    const SbCompressOptions* options,
    bool has_pwd,
    bool inherit_encrypt_headers
) {
    ComPtr<ISetProperties> set_props;
    if (out_arc->QueryInterface(kIidISetProperties, reinterpret_cast<void**>(set_props.put())) != S_OK || !set_props) {
        return SB_OK;
    }

    struct PropVariantListGuard {
        std::vector<PROPVARIANT> vals;
        PropVariantListGuard() = default;
        ~PropVariantListGuard() {
            for (auto& pv : vals) {
                sb_propvariant_clear(&pv);
            }
        }
        PropVariantListGuard(const PropVariantListGuard&) = delete;
        PropVariantListGuard& operator=(const PropVariantListGuard&) = delete;
    };

    std::vector<std::wstring> prop_names_owned;
    PropVariantListGuard prop_vals_guard;

    auto add_u32 = [&](const wchar_t* name, uint32_t v) {
        prop_names_owned.emplace_back(name);
        PROPVARIANT p{};
        p.vt = VT_UI4;
        p.ulVal = v;
        prop_vals_guard.vals.push_back(p);
    };
    auto add_bool = [&](const wchar_t* name, bool v) {
        prop_names_owned.emplace_back(name);
        PROPVARIANT p{};
        p.vt = VT_BOOL;
        p.boolVal = v ? VARIANT_TRUE : VARIANT_FALSE;
        prop_vals_guard.vals.push_back(p);
    };
    auto add_bstr = [&](const wchar_t* name, const std::wstring& s) {
        BSTR b = nullptr;
        if (alloc_bstr_checked(s.c_str(), s.size(), b) != S_OK) {
            throw std::bad_alloc();
        }
        try {
            prop_names_owned.emplace_back(name);
            PROPVARIANT p{};
            p.vt = VT_BSTR;
            p.bstrVal = b;
            prop_vals_guard.vals.push_back(p);
        } catch (...) {
            sb_sys_free_string(b);
            throw;
        }
    };

    const bool has_method = (options != nullptr && options->method_utf8 != nullptr && options->method_utf8[0] != '\0');
    const std::string method_lower = has_method ? to_lower_ascii(std::string(options->method_utf8)) : std::string{};
    const std::wstring method_wide = has_method
        ? utf8_to_wide(options->method_utf8, std::strlen(options->method_utf8))
        : std::wstring{};
    const bool is_copy_method = (method_lower == "copy" || method_lower == "store");

    if (options != nullptr) {
        if (fmt_lower != "tar" && options->level != UINT32_MAX) {
            add_u32(L"x", options->level);
        }
        if (fmt_lower != "tar") {
            if (options->threads > 0) {
                add_u32(L"mt", options->threads);
            } else if ((method_lower == "zstd" || (!has_method && fmt_lower == "zstd"))
                       && options->level != UINT32_MAX
                       && options->level >= 20u) {
                const unsigned int hw = std::thread::hardware_concurrency();
                const uint32_t hw_threads = (hw > 0u) ? static_cast<uint32_t>(hw) : 1u;
                add_u32(L"mt", (std::min)(hw_threads, 4u));
            }
        }
    }

    if (fmt_lower == "7z") {
        if (has_method) {
            add_bstr(L"0", method_wide);
        }
        if (options != nullptr) {
            add_bool(L"s", options->solid != 0);
        }
        if (has_pwd && ((options != nullptr && options->encrypt_headers != 0) || inherit_encrypt_headers)) {
            add_bool(L"he", true);
        }
        if (options != nullptr && !is_copy_method) {
            if (options->dict_size_bytes > 0) {
                add_bstr(L"d", format_dict_size_wide(options->dict_size_bytes));
            }
            if (options->word_size > 0) {
                add_u32(L"fb", options->word_size);
            }
        }
    } else if (fmt_lower == "zip") {
        // Always store UTF-8 filenames in ZIP archives to prevent cross-OS mojibake.
        add_bool(L"cu", true);
        if (has_method) {
            add_bstr(L"m", method_wide);
        }
        if (has_pwd) {
            std::wstring em_wide = L"AES256";
            if (options != nullptr && options->zip_encryption_utf8 != nullptr && options->zip_encryption_utf8[0] != '\0') {
                em_wide = utf8_to_wide(options->zip_encryption_utf8, std::strlen(options->zip_encryption_utf8));
            }
            add_bstr(L"em", em_wide);
        }
        if (options != nullptr && !is_copy_method) {
            if (options->dict_size_bytes > 0
                && (method_lower == "lzma" || method_lower == "bzip2" || method_lower == "ppmd")) {
                add_bstr(L"d", format_dict_size_wide(options->dict_size_bytes));
            }
            if (options->word_size > 0) {
                add_u32(L"fb", options->word_size);
            }
        }
    } else if (fmt_lower != "tar") {
        if (has_method) {
            add_bstr(L"m", method_wide);
        }
        if (options != nullptr && !is_copy_method) {
            if (options->dict_size_bytes > 0 && (fmt_lower == "xz" || fmt_lower == "bzip2")) {
                add_bstr(L"d", format_dict_size_wide(options->dict_size_bytes));
            }
            if (options->word_size > 0 && (fmt_lower == "xz" || fmt_lower == "gzip")) {
                add_u32(L"fb", options->word_size);
            }
        }
    }

    if (!prop_names_owned.empty()) {
        std::vector<const wchar_t*> name_ptrs;
        name_ptrs.reserve(prop_names_owned.size());
        for (const auto& s : prop_names_owned) name_ptrs.push_back(s.c_str());

        HRESULT prop_hr = set_props->SetProperties(
            name_ptrs.data(),
            prop_vals_guard.vals.data(),
            static_cast<uint32_t>(prop_vals_guard.vals.size())
        );
        if (prop_hr != S_OK) {
            return SB_UNSUPPORTED_FORMAT;
        }
    }
    return SB_OK;
}

// Pre-flight CVE-2023-38831 file-vs-directory sibling and ancestor collision check across the
// selected (or all) archive entries before any file is created on disk.
bool has_archive_file_dir_collision(
    IInArchive* archive,
    const std::string& display_name,
    const std::vector<uint32_t>* selected_sorted
) {
    if (!archive) return false;
    uint32_t total_items = 0;
    if (archive->GetNumberOfItems(&total_items) != S_OK || total_items == 0) {
        return false;
    }

    std::unordered_set<std::string> folded_files;
    std::unordered_set<std::string> folded_dirs;
    const size_t expected = selected_sorted ? selected_sorted->size() : static_cast<size_t>(total_items);
    folded_files.reserve(expected);
    folded_dirs.reserve(expected);

    auto inspect_index = [&](uint32_t idx) -> bool {
        if (idx >= total_items) return false;

        PropVariantGuard path_p;
        std::string raw_path;
        if (archive->GetProperty(idx, kpid::kPath, &path_p.prop) == S_OK && path_p.prop.vt == VT_BSTR) {
            raw_path = bstr_to_utf8(path_p.prop.bstrVal);
        } else {
            raw_path = derive_single_stream_name(display_name);
        }
        if (raw_path.empty()) return false;

        PropVariantGuard dir_p;
        bool is_dir = false;
        if (archive->GetProperty(idx, kpid::kIsDir, &dir_p.prop) == S_OK) {
            is_dir = prop_to_bool(dir_p.prop, false);
        }

        std::replace(raw_path.begin(), raw_path.end(), '\\', '/');
        std::vector<std::string> folded_parts;
        size_t start = 0;
        while (start <= raw_path.size()) {
            const size_t slash = raw_path.find('/', start);
            std::string part = (slash == std::string::npos)
                ? raw_path.substr(start)
                : raw_path.substr(start, slash - start);
            if (!part.empty() && part != ".") {
                folded_parts.push_back(to_lower_ascii(std::move(part)));
            }
            if (slash == std::string::npos) break;
            start = slash + 1;
        }
        if (folded_parts.empty()) return false;

        // Check every strict ancestor prefix against previously seen files and mark as implicit dir.
        std::string prefix;
        for (size_t k = 0; k + 1 < folded_parts.size(); ++k) {
            if (!prefix.empty()) prefix.push_back('/');
            prefix += folded_parts[k];
            if (folded_files.find(prefix) != folded_files.end()) {
                return true;
            }
            folded_dirs.insert(prefix);
        }

        if (!prefix.empty()) prefix.push_back('/');
        prefix += folded_parts.back();

        if (is_dir) {
            if (folded_files.find(prefix) != folded_files.end()) {
                return true;
            }
            folded_dirs.insert(std::move(prefix));
        } else {
            if (folded_dirs.find(prefix) != folded_dirs.end()) {
                return true;
            }
            folded_files.insert(std::move(prefix));
        }
        return false;
    };

    if (selected_sorted) {
        for (uint32_t idx : *selected_sorted) {
            if (inspect_index(idx)) return true;
        }
    } else {
        for (uint32_t idx = 0; idx < total_items; ++idx) {
            if (inspect_index(idx)) return true;
        }
    }
    return false;
}

} // namespace

extern "C" {

uint32_t sb_engine_abi_version(void) {
    return SEALBOX_7Z_ABI_VERSION;
}

int sb_engine_create(const char* sevenzip_lib_path_utf8, SbEngine** out_engine) {
    return catch_ffi_exceptions([&]() -> int {
        if (!sevenzip_lib_path_utf8 || !out_engine) {
            return SB_INVALID_ARG;
        }

        auto engine = std::make_unique<SbEngine>();
#ifdef _WIN32
        std::wstring wpath = utf8_to_wide(sevenzip_lib_path_utf8, std::strlen(sevenzip_lib_path_utf8));
        engine->module = ::LoadLibraryW(wpath.c_str());
        if (!engine->module) {
            return SB_NOT_FOUND;
        }
        auto get_num_formats = reinterpret_cast<FuncGetNumberOfFormats>(::GetProcAddress(engine->module, "GetNumberOfFormats"));
        auto get_handler_prop2 = reinterpret_cast<FuncGetHandlerProperty2>(::GetProcAddress(engine->module, "GetHandlerProperty2"));
        engine->create_object = reinterpret_cast<FuncCreateObject>(::GetProcAddress(engine->module, "CreateObject"));
#else
        engine->module = ::dlopen(sevenzip_lib_path_utf8, RTLD_NOW | RTLD_LOCAL);
        if (!engine->module) {
            return SB_NOT_FOUND;
        }
        auto get_num_formats = reinterpret_cast<FuncGetNumberOfFormats>(::dlsym(engine->module, "GetNumberOfFormats"));
        auto get_handler_prop2 = reinterpret_cast<FuncGetHandlerProperty2>(::dlsym(engine->module, "GetHandlerProperty2"));
        engine->create_object = reinterpret_cast<FuncCreateObject>(::dlsym(engine->module, "CreateObject"));
#endif
        if (!get_num_formats || !get_handler_prop2 || !engine->create_object) {
            return SB_ENGINE_NOT_LOADED;
        }

        uint32_t num_formats = 0;
        if (get_num_formats(&num_formats) != S_OK || num_formats == 0) {
            return SB_ENGINE_NOT_LOADED;
        }

        engine->formats.reserve(num_formats);
        for (uint32_t i = 0; i < num_formats; ++i) {
            FormatEntry entry;

            PropVariantGuard name_p;
            if (get_handler_prop2(i, handler_prop::kName, &name_p.prop) == S_OK && name_p.prop.vt == VT_BSTR) {
                entry.name = bstr_to_utf8(name_p.prop.bstrVal);
            }
#ifndef SEALBOX_ENABLE_UNRAR
            {
                const std::string lower_name = to_lower_ascii(entry.name);
                if (lower_name == "rar" || lower_name == "rar5") {
                    continue;
                }
            }
#endif

            PropVariantGuard clsid_p;
            if (get_handler_prop2(i, handler_prop::kClassID, &clsid_p.prop) == S_OK && clsid_p.prop.vt == VT_BSTR) {
                if (sb_sys_string_byte_len(clsid_p.prop.bstrVal) == sizeof(GUID)) {
                    std::memcpy(&entry.clsid, clsid_p.prop.bstrVal, sizeof(GUID));
                } else {
                    continue;
                }
            } else {
                continue;
            }

            PropVariantGuard ext_p;
            if (get_handler_prop2(i, handler_prop::kExtension, &ext_p.prop) == S_OK && ext_p.prop.vt == VT_BSTR) {
                entry.extensions = split_extensions(bstr_to_utf8(ext_p.prop.bstrVal));
            }

            PropVariantGuard upd_p;
            if (get_handler_prop2(i, handler_prop::kUpdate, &upd_p.prop) == S_OK) {
                entry.can_update = prop_to_bool(upd_p.prop, false);
            }

            PropVariantGuard sig_off_p;
            if (get_handler_prop2(i, handler_prop::kSignatureOffset, &sig_off_p.prop) == S_OK) {
                entry.signature_offset = static_cast<uint32_t>(prop_to_u64(sig_off_p.prop, 0));
            }

            PropVariantGuard sig_p;
            if (get_handler_prop2(i, handler_prop::kSignature, &sig_p.prop) == S_OK && sig_p.prop.vt == VT_BSTR) {
                uint32_t bytes = sb_sys_string_byte_len(sig_p.prop.bstrVal);
                if (bytes > 0) {
                    const auto* raw = reinterpret_cast<const uint8_t*>(sig_p.prop.bstrVal);
                    entry.signatures.emplace_back(raw, raw + bytes);
                }
            }

            PropVariantGuard msig_p;
            if (get_handler_prop2(i, handler_prop::kMultiSignature, &msig_p.prop) == S_OK && msig_p.prop.vt == VT_BSTR) {
                uint32_t bytes = sb_sys_string_byte_len(msig_p.prop.bstrVal);
                const auto* raw = reinterpret_cast<const uint8_t*>(msig_p.prop.bstrVal);
                size_t pos = 0;
                while (pos < bytes) {
                    uint8_t slen = raw[pos++];
                    if (slen > 0 && pos + slen <= bytes) {
                        entry.signatures.emplace_back(raw + pos, raw + pos + slen);
                    }
                    pos += slen;
                }
            }

            engine->formats.push_back(std::move(entry));
        }

        *out_engine = engine.release();
        return SB_OK;
    });
}

void sb_engine_destroy(SbEngine* engine) {
    try {
        delete engine;
    } catch (...) {
    }
}

uint32_t sb_engine_format_count(const SbEngine* engine) {
    return engine ? static_cast<uint32_t>(engine->formats.size()) : 0u;
}

int sb_archive_open_path_ex(
    SbEngine* engine,
    const char* archive_path_utf8,
    const SbOpenOptions* options,
    SbArchive** out_archive
) {
    return catch_ffi_exceptions([&]() -> int {
        if (options && options->missing_volume_buf && options->missing_volume_buf_len > 0) {
            options->missing_volume_buf[0] = '\0';
        }
        if (!engine || !archive_path_utf8 || archive_path_utf8[0] == '\0' || !out_archive) {
            return SB_INVALID_ARG;
        }
        const char* password_utf8 = options ? options->password_utf8 : nullptr;
        const uint32_t code_page = options ? options->code_page : 0u;

        int status = SB_OK;
        std::string path_str(archive_path_utf8);
        std::filesystem::path fs_path = std::filesystem::u8path(path_str);
        auto stream = FileInStream::open_fs_path(fs_path, status);
        if (!stream) {
            return status;
        }
#ifdef _WIN32
        std::string origin_tag = read_win32_motw_tag_by_handle(stream->native_handle(), fs_path);
#elif defined(__APPLE__)
        std::string origin_tag = read_macos_quarantine_tag_fd(stream->native_fd());
#endif
        ComPtr<IInStream> in_stream(stream.detach());
        std::string missing_vol;
        int res = open_archive_from_stream(
            engine,
            std::move(in_stream),
            path_str,
            fs_path,
            password_utf8,
            code_page,
            out_archive,
            /*allow_split_unwrap=*/true,
            &missing_vol
        );
        if (res == SB_MISSING_VOLUME && !missing_vol.empty()) {
            write_missing_volume_buf(options, missing_vol);
        }
#if defined(_WIN32) || defined(__APPLE__)
        if (res == SB_OK && *out_archive) {
            (*out_archive)->origin_security_tag = std::move(origin_tag);
        }
#endif
        return res;
    });
}

int sb_archive_open_path(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    SbArchive** out_archive
) {
    SbOpenOptions opts{};
    opts.password_utf8 = password_utf8;
    opts.code_page = 0u;
    opts.missing_volume_buf = nullptr;
    opts.missing_volume_buf_len = 0;
    return sb_archive_open_path_ex(engine, archive_path_utf8, &opts, out_archive);
}

int sb_archive_open_fd_ex(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const SbOpenOptions* options,
    SbArchive** out_archive
) {
    return catch_ffi_exceptions([&]() -> int {
        if (options && options->missing_volume_buf && options->missing_volume_buf_len > 0) {
            options->missing_volume_buf[0] = '\0';
        }
        if (!engine || fd < 0 || !display_name_utf8 || !out_archive) {
            return SB_INVALID_ARG;
        }
#ifdef _WIN32
        (void)options;
        return SB_UNSUPPORTED_FORMAT;
#else
        const char* password_utf8 = options ? options->password_utf8 : nullptr;
        const uint32_t code_page = options ? options->code_page : 0u;

        int status = SB_OK;
        auto stream = FileInStream::from_dup_fd(fd, status);
        if (!stream) {
            return status;
        }
#ifdef __APPLE__
        std::string origin_tag = read_macos_quarantine_tag_fd(stream->native_fd());
#endif
        ComPtr<IInStream> in_stream(stream.detach());
        std::string missing_vol;
        int res = open_archive_from_stream(
            engine,
            std::move(in_stream),
            std::string(display_name_utf8),
            {},
            password_utf8,
            code_page,
            out_archive,
            /*allow_split_unwrap=*/true,
            &missing_vol
        );
        if (res == SB_MISSING_VOLUME && !missing_vol.empty()) {
            write_missing_volume_buf(options, missing_vol);
        }
#ifdef __APPLE__
        if (res == SB_OK && *out_archive) {
            (*out_archive)->origin_security_tag = std::move(origin_tag);
        }
#endif
        return res;
#endif
    });
}

int sb_archive_open_fd(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const char* password_utf8,
    SbArchive** out_archive
) {
    SbOpenOptions opts{};
    opts.password_utf8 = password_utf8;
    opts.code_page = 0u;
    opts.missing_volume_buf = nullptr;
    opts.missing_volume_buf_len = 0;
    return sb_archive_open_fd_ex(engine, fd, display_name_utf8, &opts, out_archive);
}

void sb_archive_close(SbArchive* archive) {
    try {
        delete archive;
    } catch (...) {
    }
}

int sb_archive_get_summary(SbArchive* archive, SbArchiveSummary* out_summary) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive || !out_summary) {
            return SB_INVALID_ARG;
        }
        std::memset(out_summary, 0, sizeof(SbArchiveSummary));
        const size_t copy_len = std::min(archive->format_name.size(), sizeof(out_summary->format_name) - 1);
        std::memcpy(out_summary->format_name, archive->format_name.data(), copy_len);

        uint32_t num_items = 0;
        if (archive->archive->GetNumberOfItems(&num_items) != S_OK) {
            return SB_INTERNAL_ERROR;
        }
        out_summary->entry_count = num_items;
        out_summary->has_encrypted_headers = archive->has_encrypted_headers ? 1 : 0;

        PropVariantGuard solid_p;
        if (archive->archive->GetArchiveProperty(kpid::kSolid, &solid_p.prop) == S_OK) {
            out_summary->is_solid = prop_to_bool(solid_p.prop, false) ? 1 : 0;
        }

        uint64_t total_size = 0;
        uint64_t total_packed = 0;
        bool any_encrypted = archive->has_encrypted_headers;

        for (uint32_t i = 0; i < num_items; ++i) {
            PropVariantGuard size_p;
            if (archive->archive->GetProperty(i, kpid::kSize, &size_p.prop) == S_OK) {
                total_size = saturating_add_u64(total_size, prop_to_u64(size_p.prop, 0));
            }
            PropVariantGuard pack_p;
            if (archive->archive->GetProperty(i, kpid::kPackSize, &pack_p.prop) == S_OK) {
                total_packed = saturating_add_u64(total_packed, prop_to_u64(pack_p.prop, 0));
            }
            if (!any_encrypted) {
                PropVariantGuard enc_p;
                if (archive->archive->GetProperty(i, kpid::kEncrypted, &enc_p.prop) == S_OK) {
                    if (prop_to_bool(enc_p.prop, false)) any_encrypted = true;
                }
            }
        }

        out_summary->total_uncompressed_size = total_size;
        out_summary->total_packed_size = total_packed;
        out_summary->has_encrypted_entries = any_encrypted ? 1 : 0;
        return SB_OK;
    });
}

int sb_archive_list_entries(SbArchive* archive, SbEntryVisitorFn visitor, void* user_data) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive || !visitor) {
            return SB_INVALID_ARG;
        }
        uint32_t num_items = 0;
        if (archive->archive->GetNumberOfItems(&num_items) != S_OK) {
            return SB_INTERNAL_ERROR;
        }

        for (uint32_t i = 0; i < num_items; ++i) {
            SbEntryInfo info{};
            info.index = i;

            PropVariantGuard path_p;
            std::string path_utf8;
            if (archive->archive->GetProperty(i, kpid::kPath, &path_p.prop) == S_OK && path_p.prop.vt == VT_BSTR) {
                path_utf8 = bstr_to_utf8(path_p.prop.bstrVal);
            } else {
                path_utf8 = derive_single_stream_name(archive->display_name);
            }
            std::replace(path_utf8.begin(), path_utf8.end(), '\\', '/');
            info.path_utf8 = path_utf8.c_str();
            info.path_len = path_utf8.size();

            PropVariantGuard dir_p;
            if (archive->archive->GetProperty(i, kpid::kIsDir, &dir_p.prop) == S_OK) {
                info.is_dir = prop_to_bool(dir_p.prop, false) ? 1 : 0;
            }

            PropVariantGuard size_p;
            if (archive->archive->GetProperty(i, kpid::kSize, &size_p.prop) == S_OK) {
                info.size = prop_to_u64(size_p.prop, 0);
            }

            PropVariantGuard pack_p;
            if (archive->archive->GetProperty(i, kpid::kPackSize, &pack_p.prop) == S_OK) {
                info.packed_size = prop_to_u64(pack_p.prop, 0);
            }

            PropVariantGuard mtime_p;
            if (archive->archive->GetProperty(i, kpid::kMTime, &mtime_p.prop) == S_OK && mtime_p.prop.vt == VT_FILETIME) {
                info.modified_unix_secs = filetime_to_unix_secs(mtime_p.prop.filetime);
            }

            PropVariantGuard crc_p;
            if (archive->archive->GetProperty(i, kpid::kCRC, &crc_p.prop) == S_OK) {
                info.crc32 = static_cast<uint32_t>(prop_to_u64(crc_p.prop, 0));
            }

            PropVariantGuard enc_p;
            if (archive->archive->GetProperty(i, kpid::kEncrypted, &enc_p.prop) == S_OK) {
                info.is_encrypted = prop_to_bool(enc_p.prop, false) ? 1 : 0;
            } else if (archive->has_encrypted_headers) {
                info.is_encrypted = 1;
            }

            bool is_symlink = false;
            {
                PropVariantGuard sym_p;
                if (archive->archive->GetProperty(i, kpid::kSymLink, &sym_p.prop) == S_OK
                    && sym_p.prop.vt == VT_BSTR && sb_sys_string_byte_len(sym_p.prop.bstrVal) > 0) {
                    is_symlink = true;
                }
            }
            if (!is_symlink) {
                PropVariantGuard hard_p;
                if (archive->archive->GetProperty(i, kpid::kHardLink, &hard_p.prop) == S_OK
                    && hard_p.prop.vt == VT_BSTR && sb_sys_string_byte_len(hard_p.prop.bstrVal) > 0) {
                    is_symlink = true;
                }
            }
            if (!is_symlink) {
                PropVariantGuard posix_p;
                if (archive->archive->GetProperty(i, kpid::kPosixAttrib, &posix_p.prop) == S_OK) {
                    const uint32_t mode = static_cast<uint32_t>(prop_to_u64(posix_p.prop, 0));
                    if ((mode & 0xF000u) == 0xA000u) {
                        is_symlink = true;
                    }
                }
            }
            if (!is_symlink) {
                PropVariantGuard attr_p;
                if (archive->archive->GetProperty(i, kpid::kAttrib, &attr_p.prop) == S_OK) {
                    const uint32_t attrib = static_cast<uint32_t>(prop_to_u64(attr_p.prop, 0));
                    const bool posix_in_attrib = ((attrib & 0x80000000u) != 0) && (((attrib >> 16) & 0xF000u) == 0xA000u);
                    const bool win32_reparse = (attrib & 0x0400u) != 0;
                    if (posix_in_attrib || win32_reparse) {
                        is_symlink = true;
                    }
                }
            }
            info.is_symlink = is_symlink ? 1 : 0;

            if (visitor(user_data, &info) != 0) {
                break;
            }
        }
        return SB_OK;
    });
}

int sb_archive_get_comment(
    SbArchive* archive,
    char* buf_utf8,
    size_t buf_cap,
    size_t* out_len
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive || !out_len) {
            return SB_INVALID_ARG;
        }
        *out_len = 0;
        if (buf_utf8 && buf_cap > 0) {
            buf_utf8[0] = '\0';
        }

        std::string utf8;
        bool has_comment = false;

        // 7-Zip's ZipHandler decodes EOCD archive comments with CP_ACP, which corrupts valid
        // UTF-8 comments on non-UTF-8 locales (e.g. Windows CP936). Prefer raw valid UTF-8 from
        // the ZIP EOCD record and fall back to 7-Zip's kComment property for legacy codepages.
        if (to_lower_ascii(archive->format_name) == "zip" && archive->stream) {
            std::string raw_zip_comment;
            if (read_zip_eocd_comment_raw(archive->stream.get(), raw_zip_comment)) {
                if (raw_zip_comment.empty()) {
                    return SB_OK;
                }
                if (is_valid_utf8(raw_zip_comment)) {
                    utf8 = std::move(raw_zip_comment);
                    has_comment = true;
                }
            }
        }

        if (!has_comment) {
            PropVariantGuard comment_p;
            HRESULT hr = archive->archive->GetArchiveProperty(kpid::kComment, &comment_p.prop);
            if (hr != S_OK || comment_p.prop.vt != VT_BSTR || !comment_p.prop.bstrVal) {
                return SB_OK;
            }
            utf8 = bstr_to_utf8(comment_p.prop.bstrVal);
        }

        *out_len = utf8.size();
        if (buf_utf8 && buf_cap > 0) {
            const size_t copy_len = std::min(utf8.size(), buf_cap - 1);
            if (copy_len > 0) {
                std::memcpy(buf_utf8, utf8.data(), copy_len);
            }
            buf_utf8[copy_len] = '\0';
        }
        return SB_OK;
    });
}

int sb_archive_extract_entry_to_mem(
    SbArchive* archive,
    uint32_t entry_index,
    uint64_t max_bytes,
    SbMemWriteFn write_cb,
    void* user_data
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive || !write_cb) {
            return SB_INVALID_ARG;
        }

        uint32_t num_items = 0;
        if (archive->archive->GetNumberOfItems(&num_items) != S_OK || entry_index >= num_items) {
            return SB_INVALID_ARG;
        }

        PropVariantGuard dir_p;
        if (archive->archive->GetProperty(entry_index, kpid::kIsDir, &dir_p.prop) == S_OK
            && prop_to_bool(dir_p.prop, false)) {
            return SB_INVALID_ARG;
        }

        // Fast-fail on declared size exceeding max_bytes before decompressing.
        if (max_bytes > 0) {
            PropVariantGuard size_p;
            if (archive->archive->GetProperty(entry_index, kpid::kSize, &size_p.prop) == S_OK) {
                if (size_p.prop.vt == VT_UI4 || size_p.prop.vt == VT_UI8
                    || size_p.prop.vt == VT_I4 || size_p.prop.vt == VT_I8) {
                    if (prop_to_u64(size_p.prop, 0) > max_bytes) {
                        return SB_LIMIT_EXCEEDED;
                    }
                }
            }
        }

        ComPtr<BoundedMemOutStream> mem_stream(new BoundedMemOutStream(max_bytes, write_cb, user_data));
        mem_stream->AddRef();
        ComPtr<BoundedMemOutStream> cb_stream_ref(mem_stream.get());
        ComPtr<MemExtractCallback> cb(new MemExtractCallback(
            entry_index,
            std::move(cb_stream_ref),
            archive->password_wide,
            archive->has_password
        ));

        HRESULT hr = archive->archive->Extract(&entry_index, 1, /*testMode=*/0, cb.get());

        // Check limit_exceeded_ BEFORE cancellation/E_ABORT because BoundedMemOutStream returns E_ABORT on overflow.
        if (mem_stream->limit_exceeded()) {
            return SB_LIMIT_EXCEEDED;
        }
        if (mem_stream->was_cancelled()) {
            return SB_CANCELLED;
        }
        if (hr == E_ABORT && cb->password_was_requested() && !archive->has_password) {
            return SB_PASSWORD_REQUIRED;
        }
        if (hr == E_ABORT) {
            return SB_CANCELLED;
        }

        return map_extract_status(
            hr,
            cb->effective_op_result(),
            cb->password_was_requested(),
            archive->has_password,
            /*had_io_error=*/false
        );
    });
}

int sb_archive_test_archive(
    SbArchive* archive,
    uint32_t threads,
    SbProgressFn progress_cb,
    void* user_data
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive) {
            return SB_INVALID_ARG;
        }

        if (threads > 0) {
            ComPtr<ISetProperties> set_props;
            if (archive->archive->QueryInterface(kIidISetProperties, reinterpret_cast<void**>(set_props.put())) == S_OK && set_props) {
                const wchar_t* prop_name = L"mt";
                PROPVARIANT val{};
                val.vt = VT_UI4;
                val.ulVal = threads;
                set_props->SetProperties(&prop_name, &val, 1);
            }
        }

        ComPtr<ExtractCallback> cb(new ExtractCallback(
            archive->archive.get(),
            archive->display_name,
            {},
            {},
            archive->password_wide,
            archive->has_password,
            /*test_only=*/true,
            /*max_output_bytes=*/0,
            SB_CONFLICT_OVERWRITE,
            SB_EXTRACT_PRESERVE_PATHS,
            {},
            progress_cb,
            user_data
        ));

        HRESULT hr = archive->archive->Extract(nullptr, 0xFFFFFFFFu, /*testMode=*/1, cb.get());
        if (cb->was_cancelled()) {
            return SB_CANCELLED;
        }
        if (hr == E_ABORT) {
            return (cb->password_was_requested() && !archive->has_password)
                ? SB_PASSWORD_REQUIRED
                : SB_CANCELLED;
        }
        int extract_status = map_extract_status(
            hr,
            cb->last_op_result(),
            cb->password_was_requested(),
            archive->has_password,
            /*had_io_error=*/false
        );
        if (extract_status != SB_OK) {
            return extract_status;
        }

        // 7-Zip handlers (e.g. ZIP with missing Central Directory / EOCD) may open in
        // salvage mode and pass per-entry payload checks while recording structural errors
        // in kpid::kErrorFlags / kpid::kError. Surface those as SB_CORRUPT_ARCHIVE here.
        auto has_archive_error = [](IInArchive* arc) -> bool {
            if (!arc) return false;
            PropVariantGuard flags_p;
            if (arc->GetArchiveProperty(kpid::kErrorFlags, &flags_p.prop) == S_OK
                && prop_to_u64(flags_p.prop, 0) != 0) {
                return true;
            }
            PropVariantGuard err_p;
            if (arc->GetArchiveProperty(kpid::kError, &err_p.prop) == S_OK
                && err_p.prop.vt == VT_BSTR && err_p.prop.bstrVal != nullptr
                && err_p.prop.bstrVal[0] != L'\0') {
                return true;
            }
            return false;
        };

        if (has_archive_error(archive->archive.get()) || has_archive_error(archive->outer_archive.get())) {
            return SB_CORRUPT_ARCHIVE;
        }
        return SB_OK;
    });
}

int sb_archive_test_password_mem(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    int64_t target_entry_index
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || !archive_path_utf8 || !password_utf8) {
            return SB_INVALID_ARG;
        }

        SbArchive* raw_arc = nullptr;
        int open_res = sb_archive_open_path(engine, archive_path_utf8, password_utf8, &raw_arc);
        if (open_res != SB_OK) {
            return open_res;
        }
        std::unique_ptr<SbArchive> arc(raw_arc);

        uint32_t num_items = 0;
        if (arc->archive->GetNumberOfItems(&num_items) != S_OK || num_items == 0) {
            return SB_OK;
        }

        uint32_t test_idx = 0;
        bool has_target = false;
        if (target_entry_index >= 0 && static_cast<uint64_t>(target_entry_index) < num_items) {
            test_idx = static_cast<uint32_t>(target_entry_index);
            has_target = true;
        } else {
            uint64_t smallest_size = UINT64_MAX;
            for (uint32_t i = 0; i < num_items; ++i) {
                PropVariantGuard dir_p;
                if (arc->archive->GetProperty(i, kpid::kIsDir, &dir_p.prop) == S_OK && prop_to_bool(dir_p.prop, false)) {
                    continue;
                }
                PropVariantGuard enc_p;
                bool enc = arc->has_encrypted_headers
                    || (arc->archive->GetProperty(i, kpid::kEncrypted, &enc_p.prop) == S_OK && prop_to_bool(enc_p.prop, false));
                if (!enc) continue;

                PropVariantGuard size_p;
                uint64_t sz = (arc->archive->GetProperty(i, kpid::kSize, &size_p.prop) == S_OK) ? prop_to_u64(size_p.prop, 0) : 0;
                if (sz > 0 && sz < smallest_size) {
                    smallest_size = sz;
                    test_idx = i;
                    has_target = true;
                }
            }
        }

        if (!has_target) {
            // Encrypted-header-only verification already succeeded on Open()
            return SB_OK;
        }

        ComPtr<ExtractCallback> cb(new ExtractCallback(
            arc->archive.get(),
            arc->display_name,
            {},
            {},
            arc->password_wide,
            arc->has_password,
            /*test_only=*/true,
            /*max_output_bytes=*/0,
            SB_CONFLICT_OVERWRITE,
            SB_EXTRACT_PRESERVE_PATHS,
            {},
            nullptr,
            nullptr
        ));

        HRESULT hr = arc->archive->Extract(&test_idx, 1, /*testMode=*/1, cb.get());
        if (hr == S_OK && cb->last_op_result() == op_result::kOK) {
            return SB_OK;
        }
        int32_t op = cb->last_op_result();
        if (op == op_result::kWrongPassword || op == op_result::kCRCError || op == op_result::kDataError || cb->password_was_requested()) {
            return SB_INVALID_PASSWORD;
        }
        return SB_INTERNAL_ERROR;
    });
}

int sb_archive_extract_ex(
    SbArchive* archive,
    const char* output_dir_utf8,
    const SbExtractOptions* options,
    SbProgressFn progress_cb,
    void* user_data
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive || !output_dir_utf8 || output_dir_utf8[0] == '\0') {
            return SB_INVALID_ARG;
        }

        const uint32_t* selected_indices = options ? options->selected_indices : nullptr;
        const uint32_t selected_count = options ? options->selected_count : 0u;
        const uint32_t threads = options ? options->threads : 0u;
        const uint64_t max_output_bytes = options ? options->max_output_bytes : 0u;
        const uint32_t conflict_policy = options ? options->conflict_policy : static_cast<uint32_t>(SB_CONFLICT_OVERWRITE);
        const uint32_t extract_flags = options ? options->extract_flags : SB_EXTRACT_PRESERVE_PATHS;

        if (conflict_policy > SB_CONFLICT_OVERWRITE_OLDER) {
            return SB_INVALID_ARG;
        }
        if (selected_count > 0 && !selected_indices) {
            return SB_INVALID_ARG;
        }

        std::vector<uint32_t> sorted;
        const uint32_t* indices_ptr = nullptr;
        uint32_t num_items = 0xFFFFFFFFu;
        if (selected_count > 0) {
            sorted.assign(selected_indices, selected_indices + selected_count);
            std::sort(sorted.begin(), sorted.end());
            sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
            indices_ptr = sorted.data();
            num_items = static_cast<uint32_t>(sorted.size());
        }

        if ((extract_flags & SB_EXTRACT_PRESERVE_PATHS) != 0) {
            if (has_archive_file_dir_collision(
                    archive->archive.get(),
                    archive->display_name,
                    sorted.empty() ? nullptr : &sorted)) {
                return SB_UNSAFE_PATH;
            }
        }

        if (threads > 0) {
            ComPtr<ISetProperties> set_props;
            if (archive->archive->QueryInterface(kIidISetProperties, reinterpret_cast<void**>(set_props.put())) == S_OK && set_props) {
                const wchar_t* prop_name = L"mt";
                PROPVARIANT val{};
                val.vt = VT_UI4;
                val.ulVal = threads;
                set_props->SetProperties(&prop_name, &val, 1);
            }
        }

        std::filesystem::path out_dir = std::filesystem::u8path(output_dir_utf8);
        std::error_code ec;
#ifdef _WIN32
        std::filesystem::create_directories(to_win32_fs_path(out_dir), ec);
#else
        std::filesystem::create_directories(out_dir, ec);
#endif
        if (ec) {
            return SB_IO_ERROR;
        }

        std::wstring canonical_out_dir;
#ifdef _WIN32
        if (!resolve_canonical_dir_win(out_dir, canonical_out_dir) || canonical_out_dir.empty()) {
            return SB_IO_ERROR;
        }
#else
        if (!std::filesystem::is_directory(out_dir, ec) || ec) {
            return SB_IO_ERROR;
        }
#endif

        ComPtr<ExtractCallback> cb(new ExtractCallback(
            archive->archive.get(),
            archive->display_name,
            out_dir,
            std::move(canonical_out_dir),
            archive->password_wide,
            archive->has_password,
            /*test_only=*/false,
            max_output_bytes,
            conflict_policy,
            extract_flags,
            archive->origin_security_tag,
            progress_cb,
            user_data
        ));

        HRESULT hr = archive->archive->Extract(indices_ptr, num_items, /*testMode=*/0, cb.get());
        if (cb->limit_exceeded()) {
            return SB_LIMIT_EXCEEDED;
        }
        if (cb->had_unsafe_path()) {
            return SB_UNSAFE_PATH;
        }
        if (cb->was_cancelled()) {
            return SB_CANCELLED;
        }
        if (hr == E_ABORT) {
            return (cb->password_was_requested() && !archive->has_password)
                ? SB_PASSWORD_REQUIRED
                : SB_CANCELLED;
        }
        return map_extract_status(
            hr,
            cb->last_op_result(),
            cb->password_was_requested(),
            archive->has_password,
            cb->had_io_error()
        );
    });
}

int sb_archive_extract(
    SbArchive* archive,
    const char* output_dir_utf8,
    const uint32_t* selected_indices,
    uint32_t selected_count,
    uint32_t threads,
    uint64_t max_output_bytes,
    uint32_t conflict_policy,
    uint32_t extract_flags,
    SbProgressFn progress_cb,
    void* user_data
) {
    SbExtractOptions opts{};
    opts.selected_indices = selected_indices;
    opts.selected_count = selected_count;
    opts.threads = threads;
    opts.max_output_bytes = max_output_bytes;
    opts.conflict_policy = conflict_policy;
    opts.extract_flags = extract_flags;
    return sb_archive_extract_ex(archive, output_dir_utf8, &opts, progress_cb, user_data);
}

int sb_archive_compress(
    SbEngine* engine,
    const char* output_archive_path_utf8,
    const SbCompressItem* items,
    uint32_t item_count,
    const SbCompressOptions* options,
    SbProgressFn progress_cb,
    void* user_data
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || !output_archive_path_utf8 || output_archive_path_utf8[0] == '\0'
            || !options || !options->format_name_utf8) {
            return SB_INVALID_ARG;
        }
        if (item_count > 0 && !items) {
            return SB_INVALID_ARG;
        }

        const std::string req_fmt = to_lower_ascii(std::string(options->format_name_utf8));
        const FormatEntry* target_fmt = nullptr;
        for (const auto& fmt : engine->formats) {
            if (!fmt.can_update) continue;
            if (to_lower_ascii(fmt.name) == req_fmt) {
                target_fmt = &fmt;
                break;
            }
        }
        if (!target_fmt) {
            for (const auto& fmt : engine->formats) {
                if (!fmt.can_update) continue;
                if (std::find(fmt.extensions.begin(), fmt.extensions.end(), req_fmt) != fmt.extensions.end()) {
                    target_fmt = &fmt;
                    break;
                }
            }
        }
        if (!target_fmt) {
            return SB_UNSUPPORTED_FORMAT;
        }

        const std::string fmt_lower = to_lower_ascii(target_fmt->name);
        const bool is_split = (options->volume_size_bytes > 0);
        const bool has_sfx = (options->sfx_stub_path_utf8 != nullptr && options->sfx_stub_path_utf8[0] != '\0');
        if (has_sfx && (fmt_lower != "7z" || is_split)) {
            return SB_INVALID_ARG;
        }

        ComPtr<IOutArchive> out_arc;
        HRESULT hr = engine->create_object(&target_fmt->clsid, &kIidIOutArchive, reinterpret_cast<void**>(out_arc.put()));
        if (hr != S_OK || !out_arc) {
            return SB_UNSUPPORTED_FORMAT;
        }

        const bool has_pwd = (options->password_utf8 != nullptr && options->password_utf8[0] != '\0');
        const SecureWString wide_pwd = has_pwd
            ? utf8_to_secure_wide(options->password_utf8, std::strlen(options->password_utf8))
            : SecureWString{};

        int prop_status = apply_compress_properties(
            out_arc.get(),
            fmt_lower,
            options,
            has_pwd,
            /*inherit_encrypt_headers=*/false
        );
        if (prop_status != SB_OK) {
            return prop_status;
        }

        std::vector<UpdateItemOwned> owned_items;
        owned_items.reserve(item_count);
        for (uint32_t i = 0; i < item_count; ++i) {
            const auto& raw = items[i];
            if (!raw.archive_path_utf8 || raw.archive_path_utf8[0] == '\0'
                || (!raw.is_dir && !raw.source_path_utf8)) {
                return SB_INVALID_ARG;
            }
            std::vector<std::string> rel_parts;
            if (!split_sanitize_rel_path(raw.archive_path_utf8, rel_parts)) {
                return SB_UNSAFE_PATH;
            }
            UpdateItemOwned item;
            item.op_kind = SB_UPDATE_ADD;
            item.source_path = raw.source_path_utf8 ? raw.source_path_utf8 : "";
            item.archive_path = join_rel_parts(rel_parts);
            item.archive_path_wide = utf8_to_wide(item.archive_path);
            item.size = raw.size;
            item.modified_unix_secs = raw.modified_unix_secs;
            item.attrib = raw.attrib;
            item.is_dir = raw.is_dir != 0;
            owned_items.push_back(std::move(item));
        }

        std::filesystem::path out_path = std::filesystem::u8path(output_archive_path_utf8);
        std::error_code ec;
        if (out_path.has_parent_path()) {
#ifdef _WIN32
            std::filesystem::create_directories(to_win32_fs_path(out_path.parent_path()), ec);
#else
            std::filesystem::create_directories(out_path.parent_path(), ec);
#endif
            if (ec) return SB_IO_ERROR;
        }

        if (is_symlink_or_reparse_path(out_path)) {
            return SB_UNSAFE_PATH;
        }

        ComPtr<SplitOutStream> split_stream;
        ComPtr<IOutStream> out_stream;
        if (is_split) {
            split_stream.reset(new SplitOutStream(out_path, options->volume_size_bytes));
            split_stream->AddRef();
            out_stream.reset(split_stream.get());
        } else {
            ComPtr<FileOutStream> file_out;
            const SafePathResult create_res = FileOutStream::create(out_path, file_out);
            if (create_res == SafePathResult::UnsafeSymlink) {
                return SB_UNSAFE_PATH;
            }
            if (create_res != SafePathResult::Ok || !file_out) {
                return SB_IO_ERROR;
            }
            if (has_sfx) {
                uint64_t stub_size = 0;
                int sfx_status = copy_sfx_stub_to_stream(options->sfx_stub_path_utf8, file_out.get(), stub_size);
                if (sfx_status != SB_OK) {
                    file_out.reset();
#ifdef _WIN32
                    std::filesystem::remove(to_win32_fs_path(out_path), ec);
#else
                    std::filesystem::remove(out_path, ec);
#endif
                    return sfx_status;
                }
                ComPtr<IOutStream> base_stream(file_out.detach());
                out_stream.reset(new OffsetOutStream(std::move(base_stream), stub_size));
            } else {
                out_stream.reset(file_out.detach());
            }
        }

        ComPtr<UpdateCallback> cb(new UpdateCallback(
            nullptr,
            std::move(owned_items),
            {},
            false,
            wide_pwd,
            has_pwd,
            progress_cb,
            user_data
        ));

        hr = out_arc->UpdateItems(out_stream.get(), item_count, cb.get());
        out_stream.reset();
        out_arc.reset();

        auto cleanup_failed = [&]() {
            if (split_stream) {
                split_stream->cleanup_all();
                split_stream.reset();
            } else {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(out_path), ec);
#else
                std::filesystem::remove(out_path, ec);
#endif
            }
        };

        if (split_stream && split_stream->had_unsafe_path()) {
            cleanup_failed();
            return SB_UNSAFE_PATH;
        }
        if (cb->was_cancelled() || hr == E_ABORT) {
            cleanup_failed();
            return SB_CANCELLED;
        }
        if (cb->had_io_error()) {
            cleanup_failed();
            return SB_IO_ERROR;
        }
        if (hr != S_OK || cb->last_op_result() != op_result::kOK) {
            cleanup_failed();
            if (hr == E_INVALIDARG) {
                return SB_INVALID_ARG;
            }
            return SB_INTERNAL_ERROR;
        }

        if (split_stream) {
            if (!split_stream->finalize()) {
                split_stream->cleanup_all();
                split_stream.reset();
                return SB_IO_ERROR;
            }
            split_stream.reset();
        } else if (fmt_lower == "zip" && options->comment_utf8 != nullptr && options->comment_utf8[0] != '\0') {
            if (!patch_zip_eocd_comment(out_path, std::string(options->comment_utf8))) {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(out_path), ec);
#else
                std::filesystem::remove(out_path, ec);
#endif
                return SB_IO_ERROR;
            }
        }
        return SB_OK;
    });
}

int sb_archive_update(
    SbEngine* engine,
    const char* existing_archive_path_utf8,
    const char* output_archive_path_utf8,
    const char* existing_password_utf8,
    const SbUpdateItem* items,
    uint32_t item_count,
    const SbCompressOptions* options,
    SbProgressFn progress_cb,
    void* user_data
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || !existing_archive_path_utf8 || existing_archive_path_utf8[0] == '\0'
            || !output_archive_path_utf8 || output_archive_path_utf8[0] == '\0') {
            return SB_INVALID_ARG;
        }
        if (item_count > 0 && !items) {
            return SB_INVALID_ARG;
        }

        SbArchive* raw_arc = nullptr;
        int open_res = sb_archive_open_path(engine, existing_archive_path_utf8, existing_password_utf8, &raw_arc);
        if (open_res != SB_OK) {
            return open_res;
        }
        std::unique_ptr<SbArchive> arc(raw_arc);

        // Reject read-only or split-wrapped archives that cannot be incrementally updated.
        if (arc->outer_archive) {
            return SB_UNSUPPORTED_FORMAT;
        }
        {
            PropVariantGuard ro_p;
            if (arc->archive->GetArchiveProperty(kpid::kReadOnly, &ro_p.prop) == S_OK
                && prop_to_bool(ro_p.prop, false)) {
                return SB_UNSUPPORTED_FORMAT;
            }
        }

        ComPtr<IOutArchive> out_arc;
        HRESULT hr = arc->archive->QueryInterface(kIidIOutArchive, reinterpret_cast<void**>(out_arc.put()));
        if (hr != S_OK || !out_arc) {
            return SB_UNSUPPORTED_FORMAT;
        }

        uint32_t old_count = 0;
        if (arc->archive->GetNumberOfItems(&old_count) != S_OK) {
            return SB_INTERNAL_ERROR;
        }

        const std::string fmt_lower = to_lower_ascii(arc->format_name);
        const bool is_split = (options != nullptr && options->volume_size_bytes > 0);
        const bool has_sfx = (options != nullptr && options->sfx_stub_path_utf8 != nullptr && options->sfx_stub_path_utf8[0] != '\0');
        if (has_sfx && (fmt_lower != "7z" || is_split)) {
            return SB_INVALID_ARG;
        }

        // Capture existing ZIP EOCD comment before closing `arc` so updates with
        // `options == nullptr || options->comment_utf8 == nullptr` preserve it transparently.
        std::string effective_zip_comment;
        bool should_patch_zip_comment = false;
        if (!is_split && fmt_lower == "zip") {
            if (options != nullptr && options->comment_utf8 != nullptr) {
                if (options->comment_utf8[0] != '\0') {
                    effective_zip_comment = options->comment_utf8;
                    should_patch_zip_comment = true;
                }
            } else {
                // Capture raw EOCD bytes directly so UTF-8 and legacy codepage comments survive
                // incremental updates byte-for-byte without lossy CP_ACP round-tripping.
                if (arc->stream && read_zip_eocd_comment_raw(arc->stream.get(), effective_zip_comment)) {
                    if (!effective_zip_comment.empty() && effective_zip_comment.size() <= 65535u) {
                        should_patch_zip_comment = true;
                    }
                } else {
                    PropVariantGuard comment_p;
                    if (arc->archive->GetArchiveProperty(kpid::kComment, &comment_p.prop) == S_OK
                        && comment_p.prop.vt == VT_BSTR && comment_p.prop.bstrVal != nullptr) {
                        effective_zip_comment = bstr_to_utf8(comment_p.prop.bstrVal);
                        if (!effective_zip_comment.empty() && effective_zip_comment.size() <= 65535u) {
                            should_patch_zip_comment = true;
                        }
                    }
                }
            }
        }

        std::vector<UpdateItemOwned> owned_items;
        owned_items.reserve(item_count);
        for (uint32_t i = 0; i < item_count; ++i) {
            const auto& raw = items[i];
            UpdateItemOwned item;
            item.op_kind = raw.op_kind;
            item.old_index = raw.old_index;
            if (raw.op_kind == SB_UPDATE_KEEP) {
                if (raw.old_index >= old_count) return SB_INVALID_ARG;
            } else if (raw.op_kind == SB_UPDATE_RENAME) {
                if (raw.old_index >= old_count || !raw.archive_path_utf8 || raw.archive_path_utf8[0] == '\0') {
                    return SB_INVALID_ARG;
                }
                std::vector<std::string> rel_parts;
                if (!split_sanitize_rel_path(raw.archive_path_utf8, rel_parts)) {
                    return SB_UNSAFE_PATH;
                }
                item.archive_path = join_rel_parts(rel_parts);
                item.archive_path_wide = utf8_to_wide(item.archive_path);
            } else if (raw.op_kind == SB_UPDATE_ADD) {
                if (!raw.archive_path_utf8 || raw.archive_path_utf8[0] == '\0') {
                    return SB_INVALID_ARG;
                }
                if (!raw.is_dir && (!raw.source_path_utf8 || raw.source_path_utf8[0] == '\0')) {
                    return SB_INVALID_ARG;
                }
                std::vector<std::string> rel_parts;
                if (!split_sanitize_rel_path(raw.archive_path_utf8, rel_parts)) {
                    return SB_UNSAFE_PATH;
                }
                item.source_path = raw.source_path_utf8 ? raw.source_path_utf8 : "";
                item.archive_path = join_rel_parts(rel_parts);
                item.archive_path_wide = utf8_to_wide(item.archive_path);
                item.size = raw.size;
                item.modified_unix_secs = raw.modified_unix_secs;
                item.attrib = raw.attrib;
                item.is_dir = raw.is_dir != 0;
            } else {
                return SB_INVALID_ARG;
            }
            owned_items.push_back(std::move(item));
        }

        const bool has_existing_pwd = (existing_password_utf8 != nullptr && existing_password_utf8[0] != '\0');
        const SecureWString existing_pwd_wide = has_existing_pwd
            ? utf8_to_secure_wide(existing_password_utf8, std::strlen(existing_password_utf8))
            : SecureWString{};

        bool has_out_pwd = false;
        SecureWString out_pwd_wide;
        if (options != nullptr && options->password_utf8 != nullptr && options->password_utf8[0] != '\0') {
            has_out_pwd = true;
            out_pwd_wide = utf8_to_secure_wide(options->password_utf8, std::strlen(options->password_utf8));
        } else if (has_existing_pwd) {
            has_out_pwd = true;
            out_pwd_wide = existing_pwd_wide;
        }

        int prop_status = apply_compress_properties(
            out_arc.get(),
            fmt_lower,
            options,
            has_out_pwd,
            arc->has_encrypted_headers
        );
        if (prop_status != SB_OK) {
            return prop_status;
        }

        std::filesystem::path out_path = std::filesystem::u8path(output_archive_path_utf8);
        std::error_code ec;
        if (out_path.has_parent_path()) {
#ifdef _WIN32
            std::filesystem::create_directories(to_win32_fs_path(out_path.parent_path()), ec);
#else
            std::filesystem::create_directories(out_path.parent_path(), ec);
#endif
            if (ec) return SB_IO_ERROR;
        }

        if (is_symlink_or_reparse_path(out_path)) {
            return SB_UNSAFE_PATH;
        }

        const bool use_temp_file = !is_split;
        std::filesystem::path write_path = out_path;

        ComPtr<SplitOutStream> split_stream;
        ComPtr<IOutStream> out_stream;
        if (is_split) {
            split_stream.reset(new SplitOutStream(write_path, options->volume_size_bytes));
            split_stream->AddRef();
            out_stream.reset(split_stream.get());
        } else {
            auto file_out = FileOutStream::create_exclusive_sibling_temp(out_path, write_path);
            if (!file_out) {
                return SB_IO_ERROR;
            }
            if (has_sfx) {
                uint64_t stub_size = 0;
                int sfx_status = copy_sfx_stub_to_stream(options->sfx_stub_path_utf8, file_out.get(), stub_size);
                if (sfx_status != SB_OK) {
                    file_out.reset();
#ifdef _WIN32
                    std::filesystem::remove(to_win32_fs_path(write_path), ec);
#else
                    std::filesystem::remove(write_path, ec);
#endif
                    return sfx_status;
                }
                ComPtr<IOutStream> base_stream(file_out.detach());
                out_stream.reset(new OffsetOutStream(std::move(base_stream), stub_size));
            } else {
                out_stream.reset(file_out.detach());
            }
        }

        ComPtr<UpdateCallback> cb(new UpdateCallback(
            arc->archive.get(),
            std::move(owned_items),
            existing_pwd_wide,
            has_existing_pwd,
            out_pwd_wide,
            has_out_pwd,
            progress_cb,
            user_data
        ));

        hr = out_arc->UpdateItems(out_stream.get(), item_count, cb.get());

        // Release all COM streams and close existing input archive BEFORE atomic rename/cleanup.
        out_stream.reset();
        out_arc.reset();
        arc.reset();

        auto cleanup_failed = [&]() {
            if (split_stream) {
                split_stream->cleanup_all();
                split_stream.reset();
            } else {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(write_path), ec);
#else
                std::filesystem::remove(write_path, ec);
#endif
            }
        };

        if (split_stream && split_stream->had_unsafe_path()) {
            cleanup_failed();
            return SB_UNSAFE_PATH;
        }
        if (cb->was_cancelled()) {
            cleanup_failed();
            return SB_CANCELLED;
        }
        if (hr == E_ABORT) {
            cleanup_failed();
            return (cb->decrypt_password_requested() && !has_existing_pwd)
                ? SB_PASSWORD_REQUIRED
                : SB_CANCELLED;
        }
        if (cb->had_io_error()) {
            cleanup_failed();
            return SB_IO_ERROR;
        }
        if (hr != S_OK || cb->last_op_result() != op_result::kOK) {
            cleanup_failed();
            if (cb->decrypt_password_requested()) {
                return has_existing_pwd ? SB_INVALID_PASSWORD : SB_PASSWORD_REQUIRED;
            }
            if (hr == E_INVALIDARG) {
                return SB_INVALID_ARG;
            }
            return SB_INTERNAL_ERROR;
        }

        if (split_stream) {
            if (!split_stream->finalize()) {
                split_stream->cleanup_all();
                split_stream.reset();
                return SB_IO_ERROR;
            }
            split_stream.reset();
        } else if (should_patch_zip_comment) {
            if (!patch_zip_eocd_comment(write_path, effective_zip_comment)) {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(write_path), ec);
#else
                std::filesystem::remove(write_path, ec);
#endif
                return SB_IO_ERROR;
            }
        }

        if (use_temp_file) {
            if (is_symlink_or_reparse_path(out_path)) {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(write_path), ec);
#else
                std::filesystem::remove(write_path, ec);
#endif
                return SB_UNSAFE_PATH;
            }
            if (!atomic_replace_file(write_path, out_path)) {
#ifdef _WIN32
                std::filesystem::remove(to_win32_fs_path(write_path), ec);
#else
                std::filesystem::remove(write_path, ec);
#endif
                return SB_IO_ERROR;
            }
        }

        return SB_OK;
    });
}

} // extern "C"
