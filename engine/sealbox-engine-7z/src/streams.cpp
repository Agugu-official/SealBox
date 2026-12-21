#include "internal.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>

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

// -----------------------------------------------------------------------------
// ExtractWriteAccounting
// -----------------------------------------------------------------------------

void ExtractWriteAccounting::rollback_bytes(uint64_t unused) noexcept {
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

HRESULT ExtractWriteAccounting::reserve_and_report(uint64_t delta, bool& out_saturated) {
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

// -----------------------------------------------------------------------------
// FileInStream
// -----------------------------------------------------------------------------

#ifdef _WIN32
FileInStream::FileInStream(HANDLE h) : handle_(h) {}

FileInStream::~FileInStream() {
    if (handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(handle_);
}

ComPtr<FileInStream> FileInStream::open_fs_path(const std::filesystem::path& fs_path, int& out_status) {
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

ComPtr<FileInStream> FileInStream::open_path(const std::string& utf8_path, int& out_status) {
    return open_fs_path(std::filesystem::u8path(utf8_path), out_status);
}
#else
FileInStream::FileInStream(int fd) : fd_(fd) {}

FileInStream::~FileInStream() {
    if (fd_ >= 0) ::close(fd_);
}

ComPtr<FileInStream> FileInStream::open_fs_path(const std::filesystem::path& fs_path, int& out_status) {
    return open_path(fs_path.u8string(), out_status);
}

ComPtr<FileInStream> FileInStream::open_path(const std::string& utf8_path, int& out_status) {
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

ComPtr<FileInStream> FileInStream::from_dup_fd(int raw_fd, int& out_status) {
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

STDMETHODIMP FileInStream::QueryInterface(REFIID iid, void** outObject) {
    if (!outObject) return E_FAIL;
    if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialInStream) || IsEqualGUID(iid, kIidIInStream)) {
        *outObject = static_cast<IInStream*>(this);
        AddRef();
        return S_OK;
    }
    *outObject = nullptr;
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) FileInStream::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) FileInStream::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP FileInStream::Read(void* data, uint32_t size, uint32_t* processedSize) {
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

STDMETHODIMP FileInStream::Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) {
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

// -----------------------------------------------------------------------------
// FileOutStream
// -----------------------------------------------------------------------------

#ifdef _WIN32
FileOutStream::FileOutStream(
    HANDLE h,
    std::shared_ptr<ExtractWriteAccounting> acct,
    std::wstring final_file_path,
    std::string origin_security_tag,
    bool security_tag_written
)
    : handle_(h),
      final_file_path_(std::move(final_file_path)),
      origin_security_tag_(std::move(origin_security_tag)),
      security_tag_written_(security_tag_written),
      acct_(std::move(acct)) {}

void FileOutStream::Close() noexcept {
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

FileOutStream::~FileOutStream() {
    Close();
}

void FileOutStream::apply_mtime(const FILETIME& ft) noexcept {
    if (handle_ != INVALID_HANDLE_VALUE) {
        (void)::SetFileTime(handle_, nullptr, nullptr, &ft);
    }
}

SafePathResult FileOutStream::create(const std::filesystem::path& path, ComPtr<FileOutStream>& out_stream) {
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

ComPtr<FileOutStream> FileOutStream::create_exclusive_sibling_temp(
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

SafePathResult FileOutStream::create_safe_extracted(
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
FileOutStream::FileOutStream(
    int fd,
    std::shared_ptr<ExtractWriteAccounting> acct,
    std::string origin_security_tag,
    bool security_tag_written,
    bool has_posix_mode,
    uint32_t posix_mode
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

void FileOutStream::Close() noexcept {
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

FileOutStream::~FileOutStream() {
    Close();
}

void FileOutStream::apply_mtime(const FILETIME& ft) noexcept {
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

SafePathResult FileOutStream::create(const std::filesystem::path& path, ComPtr<FileOutStream>& out_stream) {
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

ComPtr<FileOutStream> FileOutStream::create_exclusive_sibling_temp(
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

SafePathResult FileOutStream::create_safe_extracted(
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

STDMETHODIMP FileOutStream::QueryInterface(REFIID iid, void** outObject) {
    if (!outObject) return E_FAIL;
    if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream) || IsEqualGUID(iid, kIidIOutStream)) {
        *outObject = static_cast<IOutStream*>(this);
        AddRef();
        return S_OK;
    }
    *outObject = nullptr;
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) FileOutStream::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) FileOutStream::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP FileOutStream::Write(const void* data, uint32_t size, uint32_t* processedSize) {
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

STDMETHODIMP FileOutStream::Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) {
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

STDMETHODIMP FileOutStream::SetSize(uint64_t newSize) {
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

// -----------------------------------------------------------------------------
// BoundedMemOutStream
// -----------------------------------------------------------------------------

BoundedMemOutStream::BoundedMemOutStream(uint64_t max_bytes, SbMemWriteFn write_cb, void* user_data)
    : max_bytes_(max_bytes), write_cb_(write_cb), user_data_(user_data) {}

STDMETHODIMP BoundedMemOutStream::QueryInterface(REFIID iid, void** outObject) {
    if (!outObject) return E_FAIL;
    if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream)) {
        *outObject = static_cast<ISequentialOutStream*>(this);
        AddRef();
        return S_OK;
    }
    *outObject = nullptr;
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) BoundedMemOutStream::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) BoundedMemOutStream::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP BoundedMemOutStream::Write(const void* data, uint32_t size, uint32_t* processedSize) {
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

// -----------------------------------------------------------------------------
// LinkTargetCaptureStream
// -----------------------------------------------------------------------------

STDMETHODIMP LinkTargetCaptureStream::QueryInterface(REFIID iid, void** outObject) {
    if (!outObject) return E_FAIL;
    if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream)) {
        *outObject = static_cast<ISequentialOutStream*>(this);
        AddRef();
        return S_OK;
    }
    *outObject = nullptr;
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) LinkTargetCaptureStream::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) LinkTargetCaptureStream::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP LinkTargetCaptureStream::Write(const void* data, uint32_t size, uint32_t* processedSize) {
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

// -----------------------------------------------------------------------------
// OffsetOutStream
// -----------------------------------------------------------------------------

OffsetOutStream::OffsetOutStream(ComPtr<IOutStream> base, uint64_t base_offset)
    : base_(std::move(base)), base_offset_(base_offset) {}

STDMETHODIMP OffsetOutStream::QueryInterface(REFIID iid, void** outObject) {
    if (!outObject) return E_FAIL;
    if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream) || IsEqualGUID(iid, kIidIOutStream)) {
        *outObject = static_cast<IOutStream*>(this);
        AddRef();
        return S_OK;
    }
    *outObject = nullptr;
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) OffsetOutStream::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) OffsetOutStream::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP OffsetOutStream::Write(const void* data, uint32_t size, uint32_t* processedSize) {
    return base_->Write(data, size, processedSize);
}

STDMETHODIMP OffsetOutStream::Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) {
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

STDMETHODIMP OffsetOutStream::SetSize(uint64_t newSize) {
    if (newSize > (std::numeric_limits<uint64_t>::max)() - base_offset_) {
        return E_FAIL;
    }
    return base_->SetSize(base_offset_ + newSize);
}

// -----------------------------------------------------------------------------
// SplitOutStream
// -----------------------------------------------------------------------------

SplitOutStream::SplitOutStream(std::filesystem::path base_path, uint64_t vol_size)
    : base_path_(std::move(base_path)), vol_size_(vol_size) {}

SplitOutStream::~SplitOutStream() {
    (void)close_all_handles();
}

bool SplitOutStream::finalize() {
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

void SplitOutStream::cleanup_all() {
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

STDMETHODIMP SplitOutStream::QueryInterface(REFIID iid, void** outObject) {
    if (!outObject) return E_FAIL;
    if (IsEqualGUID(iid, kIidIUnknown) || IsEqualGUID(iid, kIidISequentialOutStream) || IsEqualGUID(iid, kIidIOutStream)) {
        *outObject = static_cast<IOutStream*>(this);
        AddRef();
        return S_OK;
    }
    *outObject = nullptr;
    return E_NOINTERFACE;
}

STDMETHODIMP_(ULONG) SplitOutStream::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) SplitOutStream::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP SplitOutStream::Write(const void* data, uint32_t size, uint32_t* processedSize) {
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

STDMETHODIMP SplitOutStream::Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) {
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

STDMETHODIMP SplitOutStream::SetSize(uint64_t newSize) {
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

bool SplitOutStream::checked_part_index(uint64_t raw_idx, size_t& out_idx) noexcept {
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

std::filesystem::path SplitOutStream::make_part_path(size_t index) const {
    const uint64_t num = static_cast<uint64_t>(index) + 1ULL;
    std::string digits = std::to_string(num);
    if (digits.size() < 3) {
        digits.insert(0, 3 - digits.size(), '0');
    }
    std::string full_utf8 = base_path_.u8string() + "." + digits;
    return std::filesystem::u8path(full_utf8);
}

bool SplitOutStream::close_part(Part& part) noexcept {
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

bool SplitOutStream::close_all_handles() noexcept {
    bool all_ok = true;
    for (auto& part : parts_) {
        if (!close_part(part)) {
            all_ok = false;
        }
    }
    return all_ok;
}

bool SplitOutStream::evict_lru_if_needed() noexcept {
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

bool SplitOutStream::open_part(size_t idx) {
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

bool SplitOutStream::seek_part_handle(Part& part, uint64_t pos) {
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

bool SplitOutStream::write_part_handle(Part& part, const uint8_t* data, uint32_t size, uint32_t& out_written) {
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

bool SplitOutStream::set_part_file_size(Part& part, uint64_t new_size) {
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

bool SplitOutStream::ensure_parts_up_to(size_t target_idx) {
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

} // namespace sb7z::internal
