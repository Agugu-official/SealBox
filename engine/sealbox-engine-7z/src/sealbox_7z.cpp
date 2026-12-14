#include "sealbox_7z.h"
#include "sevenzip_abi.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace sb7z;

namespace {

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
    if (!utf8 || len == 0) return out;
    size_t i = 0;
    while (i < len) {
        uint32_t cp = 0;
        unsigned char c = static_cast<unsigned char>(utf8[i]);
        if (c < 0x80) {
            cp = c;
            i += 1;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < len) {
            cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(utf8[i + 1]) & 0x3F);
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < len) {
            cp = ((c & 0x0F) << 12)
               | ((static_cast<unsigned char>(utf8[i + 1]) & 0x3F) << 6)
               | (static_cast<unsigned char>(utf8[i + 2]) & 0x3F);
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < len) {
            cp = ((c & 0x07) << 18)
               | ((static_cast<unsigned char>(utf8[i + 1]) & 0x3F) << 12)
               | ((static_cast<unsigned char>(utf8[i + 2]) & 0x3F) << 6)
               | (static_cast<unsigned char>(utf8[i + 3]) & 0x3F);
            i += 4;
        } else {
            cp = 0xFFFD;
            i += 1;
        }
        out.push_back(static_cast<wchar_t>(cp));
    }
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    return utf8_to_wide(s.data(), s.size());
}

std::string wide_to_utf8(const wchar_t* wide, size_t len) {
    std::string out;
    if (!wide || len == 0) return out;
    for (size_t i = 0; i < len; ++i) {
        uint32_t cp = static_cast<uint32_t>(wide[i]);
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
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

// Defense-in-depth Zip-Slip sanitizer (mirrors Rust sealbox_core::security::sanitize_archive_path).
bool sanitize_rel_path(const std::string& raw, std::filesystem::path& out_rel) {
    if (raw.empty() || raw.find('\0') != std::string::npos) return false;
    std::string norm = raw;
    std::replace(norm.begin(), norm.end(), '\\', '/');
    if (norm.front() == '/') return false;

    std::filesystem::path clean;
    size_t start = 0;
    while (start <= norm.size()) {
        size_t slash = norm.find('/', start);
        std::string part = (slash == std::string::npos) ? norm.substr(start) : norm.substr(start, slash - start);
        if (!part.empty() && part != ".") {
            if (part == ".." || part.back() == ':') return false;
            clean /= std::filesystem::u8path(part);
        }
        if (slash == std::string::npos) break;
        start = slash + 1;
    }
    if (clean.empty()) return false;
    out_rel = std::move(clean);
    return true;
}

std::string derive_single_stream_name(const std::string& display_name) {
    auto p = std::filesystem::u8path(display_name);
    std::string stem = p.stem().u8string();
    return stem.empty() ? std::string("extracted_data") : stem;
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

    static ComPtr<FileInStream> open_path(const std::string& utf8_path, int& out_status) {
        std::wstring wpath = utf8_to_wide(utf8_path);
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
        return ComPtr<FileInStream>(new FileInStream(h));
    }
#else
    explicit FileInStream(int fd) : fd_(fd) {}
    ~FileInStream() {
        if (fd_ >= 0) ::close(fd_);
    }

    static ComPtr<FileInStream> open_path(const std::string& utf8_path, int& out_status) {
        int fd = ::open(utf8_path.c_str(), O_RDONLY);
        if (fd < 0) {
            out_status = (errno == ENOENT) ? SB_NOT_FOUND : SB_IO_ERROR;
            return {};
        }
        out_status = SB_OK;
        return ComPtr<FileInStream>(new FileInStream(fd));
    }

    static ComPtr<FileInStream> from_dup_fd(int raw_fd, int& out_status) {
        int dup_fd = ::dup(raw_fd);
        if (dup_fd < 0) {
            out_status = SB_IO_ERROR;
            return {};
        }
        ::lseek(dup_fd, 0, SEEK_SET);
        out_status = SB_OK;
        return ComPtr<FileInStream>(new FileInStream(dup_fd));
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
        ssize_t n = ::read(fd_, data, size);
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

        off_t pos = ::lseek(fd_, static_cast<off_t>(offset), whence);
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

class FileOutStream final : public IOutStream {
public:
#ifdef _WIN32
    explicit FileOutStream(HANDLE h) : handle_(h) {}
    ~FileOutStream() {
        if (handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(handle_);
    }

    static ComPtr<FileOutStream> create(const std::filesystem::path& path) {
        std::wstring wpath = path.wstring();
        HANDLE h = ::CreateFileW(
            wpath.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
        if (h == INVALID_HANDLE_VALUE) return {};
        return ComPtr<FileOutStream>(new FileOutStream(h));
    }
#else
    explicit FileOutStream(int fd) : fd_(fd) {}
    ~FileOutStream() {
        if (fd_ >= 0) ::close(fd_);
    }

    static ComPtr<FileOutStream> create(const std::filesystem::path& path) {
        int fd = ::open(path.u8string().c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return {};
        return ComPtr<FileOutStream>(new FileOutStream(fd));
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
#ifdef _WIN32
        DWORD written = 0;
        if (!::WriteFile(handle_, data, size, &written, nullptr)) {
            return E_FAIL;
        }
        if (processedSize) *processedSize = written;
        return S_OK;
#else
        ssize_t n = ::write(fd_, data, size);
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

        off_t pos = ::lseek(fd_, static_cast<off_t>(offset), whence);
        if (pos < 0) return E_FAIL;
        if (newPosition) *newPosition = static_cast<uint64_t>(pos);
        return S_OK;
#endif
    }

    STDMETHODIMP SetSize(uint64_t newSize) override {
#ifdef _WIN32
        LARGE_INTEGER cur{};
        LARGE_INTEGER zero{};
        if (!::SetFilePointerEx(handle_, zero, &cur, FILE_CURRENT)) return E_FAIL;
        LARGE_INTEGER target{};
        target.QuadPart = static_cast<LONGLONG>(newSize);
        if (!::SetFilePointerEx(handle_, target, nullptr, FILE_BEGIN)) return E_FAIL;
        BOOL ok = ::SetEndOfFile(handle_);
        ::SetFilePointerEx(handle_, cur, nullptr, FILE_BEGIN);
        return ok ? S_OK : E_FAIL;
#else
        return (::ftruncate(fd_, static_cast<off_t>(newSize)) == 0) ? S_OK : E_FAIL;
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

// -----------------------------------------------------------------------------
// Open & Extract COM Callbacks
// -----------------------------------------------------------------------------

class OpenCallback final : public IArchiveOpenCallback, public ICryptoGetTextPassword {
public:
    explicit OpenCallback(std::wstring password, bool has_password)
        : password_(std::move(password)), has_password_(has_password) {}

    bool password_was_requested() const { return password_requested_; }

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
        password_requested_ = true;
        if (!has_password_) {
            return E_ABORT;
        }
        if (password) {
            *password = sb_sys_alloc_string_len(password_.c_str(), static_cast<uint32_t>(password_.size()));
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    std::wstring password_;
    bool has_password_ = false;
    bool password_requested_ = false;
};

class ExtractCallback final : public IArchiveExtractCallback, public ICryptoGetTextPassword {
public:
    ExtractCallback(
        IInArchive* archive,
        std::string display_name,
        std::filesystem::path output_dir,
        std::wstring password,
        bool has_password,
        bool test_only,
        SbProgressFn progress_cb,
        void* user_data
    )
        : archive_(archive),
          display_name_(std::move(display_name)),
          output_dir_(std::move(output_dir)),
          password_(std::move(password)),
          has_password_(has_password),
          test_only_(test_only),
          progress_cb_(progress_cb),
          user_data_(user_data) {}

    int32_t last_op_result() const { return last_op_result_; }
    bool password_was_requested() const { return password_requested_; }
    bool was_cancelled() const { return cancelled_; }
    bool had_unsafe_path() const { return unsafe_path_; }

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
        total_bytes_ = total;
        return S_OK;
    }

    STDMETHODIMP SetCompleted(const uint64_t* completeValue) override {
        if (completeValue) {
            completed_bytes_ = *completeValue;
        }
        if (progress_cb_) {
            int cancel = progress_cb_(user_data_, completed_bytes_, total_bytes_, current_entry_.c_str());
            if (cancel != 0) {
                cancelled_ = true;
                return E_ABORT;
            }
        }
        return S_OK;
    }

    STDMETHODIMP GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) override {
        if (!outStream) return E_FAIL;
        *outStream = nullptr;
        current_out_.reset();

        if (cancelled_) return E_ABORT;

        // Pure in-memory password / integrity verification: never touch disk.
        if (test_only_ || askExtractMode != ask_mode::kExtract) {
            return S_OK;
        }

        PropVariantGuard path_prop;
        archive_->GetProperty(index, kpid::kPath, &path_prop.prop);
        std::string rel_utf8 = (path_prop.prop.vt == VT_BSTR) ? bstr_to_utf8(path_prop.prop.bstrVal) : derive_single_stream_name(display_name_);
        current_entry_ = rel_utf8;

        PropVariantGuard dir_prop;
        archive_->GetProperty(index, kpid::kIsDir, &dir_prop.prop);
        bool is_dir = prop_to_bool(dir_prop.prop, false);

        std::filesystem::path safe_rel;
        if (!sanitize_rel_path(rel_utf8, safe_rel)) {
            unsafe_path_ = true;
            return E_FAIL;
        }

        std::filesystem::path full_dest = output_dir_ / safe_rel;
        std::error_code ec;
        if (is_dir) {
            std::filesystem::create_directories(full_dest, ec);
            return ec ? E_FAIL : S_OK;
        }

        if (full_dest.has_parent_path()) {
            std::filesystem::create_directories(full_dest.parent_path(), ec);
            if (ec) return E_FAIL;
        }

        current_out_ = FileOutStream::create(full_dest);
        if (!current_out_) {
            return E_FAIL;
        }
        current_out_->AddRef();
        *outStream = current_out_.get();
        return S_OK;
    }

    STDMETHODIMP PrepareOperation(int32_t /*askExtractMode*/) override {
        return S_OK;
    }

    STDMETHODIMP SetOperationResult(int32_t opRes) override {
        current_out_.reset();
        if (opRes != op_result::kOK && last_op_result_ == op_result::kOK) {
            last_op_result_ = opRes;
        }
        return S_OK;
    }

    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override {
        password_requested_ = true;
        if (!has_password_) {
            return E_ABORT;
        }
        if (password) {
            *password = sb_sys_alloc_string_len(password_.c_str(), static_cast<uint32_t>(password_.size()));
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    IInArchive* archive_ = nullptr;
    std::string display_name_;
    std::filesystem::path output_dir_;
    std::wstring password_;
    bool has_password_ = false;
    bool test_only_ = false;
    SbProgressFn progress_cb_ = nullptr;
    void* user_data_ = nullptr;

    uint64_t total_bytes_ = 0;
    uint64_t completed_bytes_ = 0;
    std::string current_entry_;
    ComPtr<FileOutStream> current_out_;
    int32_t last_op_result_ = op_result::kOK;
    bool password_requested_ = false;
    bool cancelled_ = false;
    bool unsafe_path_ = false;
};

struct CompressItemOwned {
    std::string source_path;
    std::string archive_path;
    std::wstring archive_path_wide;
    uint64_t size = 0;
    int64_t modified_unix_secs = 0;
    uint32_t attrib = 0;
    bool is_dir = false;
};

class UpdateCallback final : public IArchiveUpdateCallback, public ICryptoGetTextPassword2 {
public:
    UpdateCallback(
        std::vector<CompressItemOwned> items,
        std::wstring password,
        bool has_password,
        SbProgressFn progress_cb,
        void* user_data
    )
        : items_(std::move(items)),
          password_(std::move(password)),
          has_password_(has_password),
          progress_cb_(progress_cb),
          user_data_(user_data) {}

    bool was_cancelled() const { return cancelled_; }
    bool had_io_error() const { return io_error_; }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override {
        if (!outObject) return E_FAIL;
        if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidIProgress) || IsEqualGUID(iid, kIidIArchiveUpdateCallback)) {
            *outObject = static_cast<IArchiveUpdateCallback*>(this);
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
        total_bytes_ = total;
        return S_OK;
    }

    STDMETHODIMP SetCompleted(const uint64_t* completeValue) override {
        if (completeValue) {
            completed_bytes_ = *completeValue;
        }
        if (progress_cb_) {
            int cancel = progress_cb_(user_data_, completed_bytes_, total_bytes_, current_entry_.c_str());
            if (cancel != 0) {
                cancelled_ = true;
                return E_ABORT;
            }
        }
        return S_OK;
    }

    STDMETHODIMP GetUpdateItemInfo(uint32_t /*index*/, int32_t* newData, int32_t* newProps, uint32_t* indexInArchive) override {
        if (newData) *newData = 1;
        if (newProps) *newProps = 1;
        if (indexInArchive) *indexInArchive = static_cast<uint32_t>(-1);
        return S_OK;
    }

    STDMETHODIMP GetProperty(uint32_t index, PROPID propID, PROPVARIANT* value) override {
        if (!value || index >= items_.size()) return E_FAIL;
        std::memset(value, 0, sizeof(PROPVARIANT));
        const auto& item = items_[index];

        switch (propID) {
            case kpid::kIsAnti:
                value->vt = VT_BOOL;
                value->boolVal = VARIANT_FALSE;
                return S_OK;
            case kpid::kPath:
                value->vt = VT_BSTR;
                value->bstrVal = sb_sys_alloc_string_len(
                    item.archive_path_wide.c_str(),
                    static_cast<uint32_t>(item.archive_path_wide.size())
                );
                return S_OK;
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
        if (!inStream || index >= items_.size()) return E_FAIL;
        *inStream = nullptr;
        if (cancelled_) return E_ABORT;

        const auto& item = items_[index];
        current_entry_ = item.archive_path;
        if (item.is_dir) {
            return S_OK;
        }

        int status = SB_OK;
        auto stream = FileInStream::open_path(item.source_path, status);
        if (!stream) {
            io_error_ = true;
            return E_FAIL;
        }
        *inStream = stream.detach();
        return S_OK;
    }

    STDMETHODIMP SetOperationResult(int32_t /*operationResult*/) override {
        return S_OK;
    }

    STDMETHODIMP CryptoGetTextPassword2(int32_t* passwordIsDefined, BSTR* password) override {
        if (passwordIsDefined) {
            *passwordIsDefined = has_password_ ? 1 : 0;
        }
        if (password) {
            if (has_password_) {
                *password = sb_sys_alloc_string_len(password_.c_str(), static_cast<uint32_t>(password_.size()));
            } else {
                *password = nullptr;
            }
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    std::vector<CompressItemOwned> items_;
    std::wstring password_;
    bool has_password_ = false;
    SbProgressFn progress_cb_ = nullptr;
    void* user_data_ = nullptr;
    uint64_t total_bytes_ = 0;
    uint64_t completed_bytes_ = 0;
    std::string current_entry_;
    bool cancelled_ = false;
    bool io_error_ = false;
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
    ComPtr<FileInStream> stream;
    ComPtr<IInArchive> archive;
    std::string format_name;
    std::string display_name;
    std::wstring password_wide;
    bool has_password = false;
    bool has_encrypted_headers = false;

    ~SbArchive() {
        if (archive) {
            archive->Close();
        }
    }
};

namespace {

std::vector<size_t> build_candidate_formats(
    const SbEngine& engine,
    const std::vector<uint8_t>& header,
    const std::string& display_name
) {
    std::vector<size_t> candidates;
    auto push_unique = [&](size_t idx) {
        if (std::find(candidates.begin(), candidates.end(), idx) == candidates.end()) {
            candidates.push_back(idx);
        }
    };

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
    auto dot = display_name.find_last_of('.');
    if (dot != std::string::npos && dot + 1 < display_name.size()) {
        std::string ext = to_lower_ascii(display_name.substr(dot + 1));
        for (size_t i = 0; i < engine.formats.size(); ++i) {
            const auto& exts = engine.formats[i].extensions;
            if (std::find(exts.begin(), exts.end(), ext) != exts.end()) {
                push_unique(i);
            }
        }
    }

    return candidates;
}

int open_archive_from_stream(
    SbEngine* engine,
    ComPtr<FileInStream> stream,
    const std::string& display_name,
    const char* password_utf8,
    SbArchive** out_archive
) {
    // Peek first 4KB for magic signature detection
    std::vector<uint8_t> header(4096, 0);
    uint32_t read_bytes = 0;
    stream->Read(header.data(), static_cast<uint32_t>(header.size()), &read_bytes);
    header.resize(read_bytes);

    auto candidates = build_candidate_formats(*engine, header, display_name);
    if (candidates.empty()) {
        return SB_UNSUPPORTED_FORMAT;
    }

    const bool has_pwd = (password_utf8 != nullptr && password_utf8[0] != '\0');
    const std::wstring wide_pwd = has_pwd ? utf8_to_wide(password_utf8, std::strlen(password_utf8)) : std::wstring{};

    bool saw_password_required = false;
    bool saw_invalid_password = false;

    for (size_t fmt_idx : candidates) {
        const auto& fmt = engine->formats[fmt_idx];
        stream->Seek(0, STREAM_SEEK_SET, nullptr);

        ComPtr<IInArchive> arc;
        HRESULT hr = engine->create_object(&fmt.clsid, &kIidIInArchive, reinterpret_cast<void**>(arc.put()));
        if (hr != S_OK || !arc) {
            continue;
        }

        ComPtr<OpenCallback> open_cb(new OpenCallback(wide_pwd, has_pwd));
        const uint64_t max_check = 1u << 20; // 1 MB SFX scan budget
        hr = arc->Open(stream.get(), &max_check, open_cb.get());
        if (hr == S_OK) {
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
    }

    if (saw_invalid_password) return SB_INVALID_PASSWORD;
    if (saw_password_required) return SB_PASSWORD_REQUIRED;
    return SB_UNSUPPORTED_FORMAT;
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
    delete engine;
}

uint32_t sb_engine_format_count(const SbEngine* engine) {
    return engine ? static_cast<uint32_t>(engine->formats.size()) : 0u;
}

int sb_archive_open_path(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    SbArchive** out_archive
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || !archive_path_utf8 || !out_archive) {
            return SB_INVALID_ARG;
        }
        int status = SB_OK;
        std::string path_str(archive_path_utf8);
        auto stream = FileInStream::open_path(path_str, status);
        if (!stream) {
            return status;
        }
        return open_archive_from_stream(engine, std::move(stream), path_str, password_utf8, out_archive);
    });
}

int sb_archive_open_fd(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const char* password_utf8,
    SbArchive** out_archive
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || fd < 0 || !display_name_utf8 || !out_archive) {
            return SB_INVALID_ARG;
        }
#ifdef _WIN32
        (void)password_utf8;
        return SB_UNSUPPORTED_FORMAT;
#else
        int status = SB_OK;
        auto stream = FileInStream::from_dup_fd(fd, status);
        if (!stream) {
            return status;
        }
        return open_archive_from_stream(engine, std::move(stream), std::string(display_name_utf8), password_utf8, out_archive);
#endif
    });
}

void sb_archive_close(SbArchive* archive) {
    delete archive;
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
                total_size += prop_to_u64(size_p.prop, 0);
            }
            PropVariantGuard pack_p;
            if (archive->archive->GetProperty(i, kpid::kPackSize, &pack_p.prop) == S_OK) {
                total_packed += prop_to_u64(pack_p.prop, 0);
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

            if (visitor(user_data, &info) != 0) {
                break;
            }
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
            arc->password_wide,
            arc->has_password,
            /*test_only=*/true,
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

int sb_archive_extract(
    SbArchive* archive,
    const char* output_dir_utf8,
    const uint32_t* selected_indices,
    uint32_t selected_count,
    uint32_t threads,
    SbProgressFn progress_cb,
    void* user_data
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !archive->archive || !output_dir_utf8) {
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

        std::filesystem::path out_dir = std::filesystem::u8path(output_dir_utf8);
        std::error_code ec;
        std::filesystem::create_directories(out_dir, ec);
        if (ec) {
            return SB_IO_ERROR;
        }

        ComPtr<ExtractCallback> cb(new ExtractCallback(
            archive->archive.get(),
            archive->display_name,
            out_dir,
            archive->password_wide,
            archive->has_password,
            /*test_only=*/false,
            progress_cb,
            user_data
        ));

        std::vector<uint32_t> sorted;
        const uint32_t* indices_ptr = nullptr;
        uint32_t num_items = 0xFFFFFFFFu;
        if (selected_indices && selected_count > 0) {
            sorted.assign(selected_indices, selected_indices + selected_count);
            std::sort(sorted.begin(), sorted.end());
            indices_ptr = sorted.data();
            num_items = static_cast<uint32_t>(sorted.size());
        }

        HRESULT hr = archive->archive->Extract(indices_ptr, num_items, /*testMode=*/0, cb.get());
        if (cb->was_cancelled() || hr == E_ABORT) {
            return SB_CANCELLED;
        }
        if (cb->had_unsafe_path()) {
            return SB_INVALID_ARG;
        }
        int32_t op = cb->last_op_result();
        if (op == op_result::kWrongPassword) {
            return SB_INVALID_PASSWORD;
        }
        if ((op == op_result::kCRCError || op == op_result::kDataError) && cb->password_was_requested()) {
            return archive->has_password ? SB_INVALID_PASSWORD : SB_PASSWORD_REQUIRED;
        }
        if (hr != S_OK || op != op_result::kOK) {
            return cb->password_was_requested()
                ? (archive->has_password ? SB_INVALID_PASSWORD : SB_PASSWORD_REQUIRED)
                : SB_INTERNAL_ERROR;
        }
        return SB_OK;
    });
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
        if (!engine || !output_archive_path_utf8 || !options || !options->format_name_utf8) {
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

        ComPtr<IOutArchive> out_arc;
        HRESULT hr = engine->create_object(&target_fmt->clsid, &kIidIOutArchive, reinterpret_cast<void**>(out_arc.put()));
        if (hr != S_OK || !out_arc) {
            return SB_UNSUPPORTED_FORMAT;
        }

        const bool has_pwd = (options->password_utf8 != nullptr && options->password_utf8[0] != '\0');
        const std::wstring wide_pwd = has_pwd
            ? utf8_to_wide(options->password_utf8, std::strlen(options->password_utf8))
            : std::wstring{};

        // Configure native 7-Zip / 7-Zip-zstd codec properties via ISetProperties
        {
            ComPtr<ISetProperties> set_props;
            if (out_arc->QueryInterface(kIidISetProperties, reinterpret_cast<void**>(set_props.put())) == S_OK && set_props) {
                std::vector<std::wstring> prop_names_owned;
                std::vector<PROPVARIANT> prop_vals;

                auto add_u32 = [&](const wchar_t* name, uint32_t v) {
                    prop_names_owned.emplace_back(name);
                    PROPVARIANT p{};
                    p.vt = VT_UI4;
                    p.ulVal = v;
                    prop_vals.push_back(p);
                };
                auto add_bool = [&](const wchar_t* name, bool v) {
                    prop_names_owned.emplace_back(name);
                    PROPVARIANT p{};
                    p.vt = VT_BOOL;
                    p.boolVal = v ? VARIANT_TRUE : VARIANT_FALSE;
                    prop_vals.push_back(p);
                };
                auto add_bstr = [&](const wchar_t* name, const std::wstring& s) {
                    prop_names_owned.emplace_back(name);
                    PROPVARIANT p{};
                    p.vt = VT_BSTR;
                    p.bstrVal = sb_sys_alloc_string_len(s.c_str(), static_cast<uint32_t>(s.size()));
                    prop_vals.push_back(p);
                };

                const std::string fmt_lower = to_lower_ascii(target_fmt->name);
                const bool has_method = (options->method_utf8 != nullptr && options->method_utf8[0] != '\0');
                const std::wstring method_wide = has_method
                    ? utf8_to_wide(options->method_utf8, std::strlen(options->method_utf8))
                    : std::wstring{};

                if (fmt_lower != "tar" && options->level != UINT32_MAX) {
                    add_u32(L"x", options->level);
                }
                if (options->threads > 0 && fmt_lower != "tar") {
                    add_u32(L"mt", options->threads);
                }

                if (fmt_lower == "7z") {
                    if (has_method) {
                        add_bstr(L"0", method_wide);
                    }
                    add_bool(L"s", options->solid != 0);
                    if (has_pwd && options->encrypt_headers != 0) {
                        add_bool(L"he", true);
                    }
                } else if (fmt_lower == "zip") {
                    // Always store UTF-8 filenames in ZIP archives to prevent cross-OS mojibake.
                    add_bool(L"cu", true);
                    if (has_method) {
                        add_bstr(L"m", method_wide);
                    }
                    if (has_pwd) {
                        add_bstr(L"em", L"AES256");
                    }
                } else if (has_method && fmt_lower != "tar") {
                    add_bstr(L"m", method_wide);
                }

                if (!prop_names_owned.empty()) {
                    std::vector<const wchar_t*> name_ptrs;
                    name_ptrs.reserve(prop_names_owned.size());
                    for (const auto& s : prop_names_owned) name_ptrs.push_back(s.c_str());

                    HRESULT prop_hr = set_props->SetProperties(
                        name_ptrs.data(),
                        prop_vals.data(),
                        static_cast<uint32_t>(prop_vals.size())
                    );
                    for (auto& pv : prop_vals) sb_propvariant_clear(&pv);
                    if (prop_hr != S_OK) {
                        return SB_UNSUPPORTED_FORMAT;
                    }
                }
            }
        }

        std::vector<CompressItemOwned> owned_items;
        owned_items.reserve(item_count);
        for (uint32_t i = 0; i < item_count; ++i) {
            const auto& raw = items[i];
            if (!raw.source_path_utf8 || !raw.archive_path_utf8) {
                return SB_INVALID_ARG;
            }
            CompressItemOwned item;
            item.source_path = raw.source_path_utf8;
            item.archive_path = raw.archive_path_utf8;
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
            std::filesystem::create_directories(out_path.parent_path(), ec);
            if (ec) return SB_IO_ERROR;
        }

        auto out_stream = FileOutStream::create(out_path);
        if (!out_stream) {
            return SB_IO_ERROR;
        }

        ComPtr<UpdateCallback> cb(new UpdateCallback(
            std::move(owned_items),
            wide_pwd,
            has_pwd,
            progress_cb,
            user_data
        ));

        hr = out_arc->UpdateItems(out_stream.get(), item_count, cb.get());
        out_stream.reset();

        if (cb->was_cancelled() || hr == E_ABORT) {
            std::filesystem::remove(out_path, ec);
            return SB_CANCELLED;
        }
        if (cb->had_io_error()) {
            std::filesystem::remove(out_path, ec);
            return SB_IO_ERROR;
        }
        if (hr != S_OK) {
            std::filesystem::remove(out_path, ec);
            return SB_INTERNAL_ERROR;
        }
        return SB_OK;
    });
}

} // extern "C"
