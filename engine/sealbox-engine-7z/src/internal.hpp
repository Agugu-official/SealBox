#pragma once

#include "sealbox_7z.h"
#include "sevenzip_abi.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/types.h>
#include <unistd.h>
#endif

namespace sb7z::internal {

// -----------------------------------------------------------------------------
// Security, COM/FFI exception-safety & arithmetic helpers
// -----------------------------------------------------------------------------

void secure_zero_bytes(void* ptr, size_t len) noexcept;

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

template <typename Fn>
int catch_ffi_exceptions(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return SB_INTERNAL_ERROR;
    }
}

HRESULT alloc_bstr_checked(const wchar_t* s, size_t len, BSTR& out) noexcept;

constexpr uint64_t saturating_add_u64(uint64_t a, uint64_t b) noexcept {
    constexpr uint64_t kMax = (std::numeric_limits<uint64_t>::max)();
    return (b > kMax - a) ? kMax : (a + b);
}

// -----------------------------------------------------------------------------
// Platform filesystem, encoding, security & archive metadata helpers
// -----------------------------------------------------------------------------

#ifdef _WIN32
std::wstring to_win32_long_path(const std::filesystem::path& p);
std::filesystem::path to_win32_fs_path(const std::filesystem::path& p);
bool get_final_path_by_handle(HANDLE h, std::wstring& out);
bool resolve_canonical_dir_win(const std::filesystem::path& dir, std::wstring& out);
bool is_strictly_inside_dir_win(const std::wstring& final_child, const std::wstring& canonical_root);
std::string read_win32_motw_tag_by_handle(HANDLE h, const std::filesystem::path& fallback_path);
bool write_win32_motw_tag(const std::wstring& final_file_path, const std::string& tag) noexcept;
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

ssize_t posix_read_retry(int fd, void* buf, size_t len) noexcept;
ssize_t posix_write_retry(int fd, const void* buf, size_t len) noexcept;
bool posix_write_all(int fd, const void* buf, size_t len) noexcept;
int posix_ftruncate_retry(int fd, off_t len) noexcept;
int posix_fchmod_retry(int fd, mode_t mode) noexcept;
bool to_off_t_u64(uint64_t val, off_t& out) noexcept;
bool to_off_t_i64(int64_t val, off_t& out) noexcept;
#ifdef __APPLE__
std::string read_macos_quarantine_tag_fd(int fd);
#endif
#endif

std::wstring utf8_to_wide(const char* utf8, size_t len);
std::wstring utf8_to_wide(const std::string& s);
SecureWString utf8_to_secure_wide(const char* utf8, size_t len);
std::string wide_to_utf8(const wchar_t* wide, size_t len);
std::string bstr_to_utf8(BSTR bstr);
std::string to_lower_ascii(std::string s);

int64_t filetime_to_unix_secs(const FILETIME& ft);
FILETIME unix_secs_to_filetime(int64_t secs);
uint64_t prop_to_u64(const PROPVARIANT& p, uint64_t fallback = 0);
bool prop_to_bool(const PROPVARIANT& p, bool fallback = false);

bool is_safe_path_component(const std::string& part) noexcept;
bool split_sanitize_rel_path(const std::string& raw, std::vector<std::string>& out_parts);
std::string join_rel_parts(const std::vector<std::string>& parts);
void split_stem_and_ext(const std::string& filename, std::string& out_stem, std::string& out_ext);
bool validate_archive_link_target(
    const std::vector<std::string>& entry_parts,
    const std::string& raw_target,
    bool is_hardlink
);
std::string derive_single_stream_name(const std::string& display_name);
bool is_safe_volume_name(const wchar_t* name);
bool is_junk_archive_path(const std::vector<std::string>& parts) noexcept;
void write_missing_volume_buf(const SbOpenOptions* options, const std::string& vol_name) noexcept;
bool extract_missing_volume_from_archive(IInArchive* arc, std::string& out_vol);
uint32_t get_archive_error_flags(IInArchive* arc);
std::wstring format_dict_size_wide(uint64_t bytes);
bool is_split_numeric_ext(const std::string& ext);
bool is_zip_split_ext(const std::string& ext);
int map_extract_status(
    HRESULT hr,
    int32_t op,
    bool password_requested,
    bool has_password,
    bool had_io_error
);
bool is_symlink_or_reparse_path(const std::filesystem::path& path);
std::filesystem::path make_sibling_temp_path(const std::filesystem::path& target_path);
bool atomic_replace_file(const std::filesystem::path& temp_path, const std::filesystem::path& target_path);
bool patch_zip_eocd_comment(const std::filesystem::path& zip_path, const std::string& comment_utf8);
bool is_valid_utf8(const std::string& s) noexcept;
bool read_zip_eocd_comment_raw(IInStream* stream, std::string& out_raw);
std::vector<std::string> split_extensions(const std::string& ext_str);

// -----------------------------------------------------------------------------
// Shared internal structs
// -----------------------------------------------------------------------------

struct FormatEntry {
    std::string name;
    GUID clsid{};
    std::vector<std::string> extensions;
    std::vector<std::vector<uint8_t>> signatures;
    uint32_t signature_offset = 0;
    bool can_update = false;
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

    void rollback_bytes(uint64_t unused) noexcept;
    HRESULT reserve_and_report(uint64_t delta, bool& out_saturated);
};

enum class SafePathResult {
    Ok,
    Skipped,
    UnsafeSymlink,
    IoError,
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

// -----------------------------------------------------------------------------
// Low-level native COM streams (streams.cpp)
// -----------------------------------------------------------------------------

class FileInStream final : public IInStream {
public:
#ifdef _WIN32
    explicit FileInStream(HANDLE h);
    ~FileInStream();

    HANDLE native_handle() const noexcept { return handle_; }
    static ComPtr<FileInStream> open_fs_path(const std::filesystem::path& fs_path, int& out_status);
    static ComPtr<FileInStream> open_path(const std::string& utf8_path, int& out_status);
#else
    explicit FileInStream(int fd);
    ~FileInStream();

    int native_fd() const noexcept { return fd_; }
    static ComPtr<FileInStream> open_fs_path(const std::filesystem::path& fs_path, int& out_status);
    static ComPtr<FileInStream> open_path(const std::string& utf8_path, int& out_status);
    static ComPtr<FileInStream> from_dup_fd(int raw_fd, int& out_status);
#endif

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP Read(void* data, uint32_t size, uint32_t* processedSize) override;
    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override;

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
    explicit FileOutStream(
        HANDLE h,
        std::shared_ptr<ExtractWriteAccounting> acct = {},
        std::wstring final_file_path = {},
        std::string origin_security_tag = {},
        bool security_tag_written = false
    );
    const std::wstring& final_file_path() const noexcept { return final_file_path_; }
#else
    explicit FileOutStream(
        int fd,
        std::shared_ptr<ExtractWriteAccounting> acct = {},
        std::string origin_security_tag = {},
        bool security_tag_written = false,
        bool has_posix_mode = false,
        uint32_t posix_mode = 0
    );
    void commit_posix_mode() noexcept { posix_mode_committed_ = true; }
#endif

    void Close() noexcept;
    ~FileOutStream();
    void apply_mtime(const FILETIME& ft) noexcept;

    static SafePathResult create(const std::filesystem::path& path, ComPtr<FileOutStream>& out_stream);
    static ComPtr<FileOutStream> create_exclusive_sibling_temp(
        const std::filesystem::path& target_path,
        std::filesystem::path& out_temp_path
    );
    static SafePathResult create_safe_extracted(
        const std::filesystem::path& output_dir,
        const std::wstring& canonical_output_dir,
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
    );

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override;
    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override;
    STDMETHODIMP SetSize(uint64_t newSize) override;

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

class BoundedMemOutStream final : public ISequentialOutStream {
public:
    BoundedMemOutStream(uint64_t max_bytes, SbMemWriteFn write_cb, void* user_data);

    bool limit_exceeded() const { return limit_exceeded_.load(std::memory_order_acquire); }
    bool was_cancelled() const { return cancelled_.load(std::memory_order_acquire); }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override;

private:
    std::atomic<ULONG> ref_count_{1};
    uint64_t max_bytes_ = 0;
    uint64_t total_written_ = 0;
    SbMemWriteFn write_cb_ = nullptr;
    void* user_data_ = nullptr;
    std::atomic<bool> limit_exceeded_{false};
    std::atomic<bool> cancelled_{false};
};

class LinkTargetCaptureStream final : public ISequentialOutStream {
public:
    static constexpr uint64_t kMaxBytes = 8192;

    bool overflowed() const noexcept { return overflowed_; }
    const std::string& captured() const noexcept { return captured_; }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override;

private:
    std::atomic<ULONG> ref_count_{1};
    std::string captured_;
    bool overflowed_ = false;
};

class OffsetOutStream final : public IOutStream {
public:
    OffsetOutStream(ComPtr<IOutStream> base, uint64_t base_offset);

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override;
    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override;
    STDMETHODIMP SetSize(uint64_t newSize) override;

private:
    std::atomic<ULONG> ref_count_{1};
    ComPtr<IOutStream> base_;
    uint64_t base_offset_ = 0;
};

class SplitOutStream final : public IOutStream {
public:
    SplitOutStream(std::filesystem::path base_path, uint64_t vol_size);
    ~SplitOutStream();

    bool had_unsafe_path() const noexcept {
        return unsafe_path_.load(std::memory_order_acquire);
    }
    bool finalize();
    void cleanup_all();

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP Write(const void* data, uint32_t size, uint32_t* processedSize) override;
    STDMETHODIMP Seek(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) override;
    STDMETHODIMP SetSize(uint64_t newSize) override;

private:
    static constexpr size_t kMaxOpenHandles = 32;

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

    static bool checked_part_index(uint64_t raw_idx, size_t& out_idx) noexcept;
    std::filesystem::path make_part_path(size_t index) const;
    bool close_part(Part& part) noexcept;
    bool close_all_handles() noexcept;
    bool evict_lru_if_needed() noexcept;
    bool open_part(size_t idx);
    bool seek_part_handle(Part& part, uint64_t pos);
    bool write_part_handle(Part& part, const uint8_t* data, uint32_t size, uint32_t& out_written);
    bool set_part_file_size(Part& part, uint64_t new_size);
    bool ensure_parts_up_to(size_t target_idx);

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

int copy_sfx_stub_to_stream(const std::string& stub_path_utf8, IOutStream* out_stream, uint64_t& out_stub_size);

// -----------------------------------------------------------------------------
// Open, Extract & Update COM Callbacks (callbacks.cpp)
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
    );

    bool password_was_requested() const {
        return password_requested_.load(std::memory_order_acquire);
    }
    std::string first_missing_volume() const;

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP SetTotal(const uint64_t*, const uint64_t*) override { return S_OK; }
    STDMETHODIMP SetCompleted(const uint64_t*, const uint64_t*) override { return S_OK; }
    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override;
    STDMETHODIMP GetProperty(PROPID propID, PROPVARIANT* value) override;
    STDMETHODIMP GetStream(const wchar_t* name, IInStream** inStream) override;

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
    );

    int32_t last_op_result() const { return last_op_result_.load(std::memory_order_acquire); }
    bool password_was_requested() const { return password_requested_.load(std::memory_order_acquire); }
    bool was_cancelled() const { return acct_->cancelled.load(std::memory_order_acquire); }
    bool limit_exceeded() const { return acct_->limit_exceeded.load(std::memory_order_acquire); }
    bool had_unsafe_path() const { return unsafe_path_.load(std::memory_order_acquire); }
    bool had_io_error() const { return io_error_.load(std::memory_order_acquire); }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP SetTotal(uint64_t total) override;
    STDMETHODIMP SetCompleted(const uint64_t* completeValue) override;
    STDMETHODIMP GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) override;
    STDMETHODIMP PrepareOperation(int32_t askExtractMode) override;
    STDMETHODIMP SetOperationResult(int32_t opRes) override;
    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override;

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
    );

    int32_t effective_op_result() const;
    bool password_was_requested() const {
        return password_requested_.load(std::memory_order_acquire);
    }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP SetTotal(uint64_t) override { return S_OK; }
    STDMETHODIMP SetCompleted(const uint64_t*) override;
    STDMETHODIMP GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) override;
    STDMETHODIMP PrepareOperation(int32_t) override { return S_OK; }
    STDMETHODIMP SetOperationResult(int32_t opRes) override;
    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override;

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
    );

    bool was_cancelled() const { return cancelled_.load(std::memory_order_acquire); }
    bool had_io_error() const { return io_error_.load(std::memory_order_acquire); }
    bool decrypt_password_requested() const { return decrypt_password_requested_.load(std::memory_order_acquire); }
    int32_t last_op_result() const { return last_op_result_.load(std::memory_order_acquire); }

    STDMETHODIMP QueryInterface(REFIID iid, void** outObject) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP SetTotal(uint64_t total) override;
    STDMETHODIMP SetCompleted(const uint64_t* completeValue) override;
    STDMETHODIMP GetUpdateItemInfo(uint32_t index, int32_t* newData, int32_t* newProps, uint32_t* indexInArchive) override;
    STDMETHODIMP GetProperty(uint32_t index, PROPID propID, PROPVARIANT* value) override;
    STDMETHODIMP GetStream(uint32_t index, ISequentialInStream** inStream) override;
    STDMETHODIMP SetOperationResult(int32_t operationResult) override;
    STDMETHODIMP CryptoGetTextPassword(BSTR* password) override;
    STDMETHODIMP CryptoGetTextPassword2(int32_t* passwordIsDefined, BSTR* password) override;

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

} // namespace sb7z::internal

// -----------------------------------------------------------------------------
// Engine & Archive Concrete Structs (C ABI opaque handles)
// -----------------------------------------------------------------------------

struct SbEngine {
#ifdef _WIN32
    HMODULE module = nullptr;
#else
    void* module = nullptr;
#endif
    sb7z::FuncCreateObject create_object = nullptr;
    std::vector<sb7z::internal::FormatEntry> formats;

    ~SbEngine();
};

struct SbArchive {
    SbEngine* engine = nullptr;
    sb7z::ComPtr<sb7z::IInStream> outer_stream;
    sb7z::ComPtr<sb7z::IInArchive> outer_archive;
    sb7z::ComPtr<sb7z::IInStream> stream;
    sb7z::ComPtr<sb7z::IInArchive> archive;
    std::string format_name;
    std::string display_name;
    std::string origin_security_tag;
    sb7z::internal::SecureWString password_wide;
    bool has_password = false;
    bool has_encrypted_headers = false;

    ~SbArchive();
};
