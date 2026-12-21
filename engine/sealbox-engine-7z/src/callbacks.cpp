#include "internal.hpp"

#include <cstring>
#include <cwchar>

namespace sb7z::internal {

// -----------------------------------------------------------------------------
// OpenCallback
// -----------------------------------------------------------------------------

OpenCallback::OpenCallback(
    SecureWString password,
    bool has_password,
    std::filesystem::path archive_path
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

std::string OpenCallback::first_missing_volume() const {
    std::lock_guard<std::mutex> lock(missing_mu_);
    return first_missing_volume_;
}

STDMETHODIMP OpenCallback::QueryInterface(REFIID iid, void** outObject) {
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

STDMETHODIMP_(ULONG) OpenCallback::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) OpenCallback::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP OpenCallback::CryptoGetTextPassword(BSTR* password) {
    password_requested_.store(true, std::memory_order_release);
    if (!has_password_) {
        return E_ABORT;
    }
    if (password) {
        return alloc_bstr_checked(password_.c_str(), password_.size(), *password);
    }
    return S_OK;
}

STDMETHODIMP OpenCallback::GetProperty(PROPID propID, PROPVARIANT* value) {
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

STDMETHODIMP OpenCallback::GetStream(const wchar_t* name, IInStream** inStream) {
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

// -----------------------------------------------------------------------------
// ExtractCallback
// -----------------------------------------------------------------------------

ExtractCallback::ExtractCallback(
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

STDMETHODIMP ExtractCallback::QueryInterface(REFIID iid, void** outObject) {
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

STDMETHODIMP_(ULONG) ExtractCallback::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) ExtractCallback::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP ExtractCallback::SetTotal(uint64_t total) {
    acct_->total_bytes.store(total, std::memory_order_release);
    return S_OK;
}

STDMETHODIMP ExtractCallback::SetCompleted(const uint64_t* completeValue) {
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

STDMETHODIMP ExtractCallback::GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) {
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

STDMETHODIMP ExtractCallback::PrepareOperation(int32_t /*askExtractMode*/) {
    if (unsafe_path_.load(std::memory_order_acquire)) {
        return E_ABORT;
    }
    return S_OK;
}

STDMETHODIMP ExtractCallback::SetOperationResult(int32_t opRes) {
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

STDMETHODIMP ExtractCallback::CryptoGetTextPassword(BSTR* password) {
    password_requested_.store(true, std::memory_order_release);
    if (!has_password_) {
        return E_ABORT;
    }
    if (password) {
        return alloc_bstr_checked(password_.c_str(), password_.size(), *password);
    }
    return S_OK;
}

// -----------------------------------------------------------------------------
// MemExtractCallback
// -----------------------------------------------------------------------------

MemExtractCallback::MemExtractCallback(
    uint32_t target_index,
    ComPtr<BoundedMemOutStream> mem_stream,
    SecureWString password,
    bool has_password
)
    : target_index_(target_index),
      mem_stream_(std::move(mem_stream)),
      password_(std::move(password)),
      has_password_(has_password) {}

int32_t MemExtractCallback::effective_op_result() const {
    int32_t t = target_op_result_.load(std::memory_order_acquire);
    return (t != op_result::kOK) ? t : any_error_op_result_.load(std::memory_order_acquire);
}

STDMETHODIMP MemExtractCallback::QueryInterface(REFIID iid, void** outObject) {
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

STDMETHODIMP_(ULONG) MemExtractCallback::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) MemExtractCallback::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP MemExtractCallback::SetCompleted(const uint64_t*) {
    if (mem_stream_->limit_exceeded() || mem_stream_->was_cancelled()) {
        return E_ABORT;
    }
    return S_OK;
}

STDMETHODIMP MemExtractCallback::GetStream(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) {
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

STDMETHODIMP MemExtractCallback::SetOperationResult(int32_t opRes) {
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

STDMETHODIMP MemExtractCallback::CryptoGetTextPassword(BSTR* password) {
    password_requested_.store(true, std::memory_order_release);
    if (!has_password_) {
        return E_ABORT;
    }
    if (password) {
        return alloc_bstr_checked(password_.c_str(), password_.size(), *password);
    }
    return S_OK;
}

// -----------------------------------------------------------------------------
// UpdateCallback
// -----------------------------------------------------------------------------

UpdateCallback::UpdateCallback(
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

STDMETHODIMP UpdateCallback::QueryInterface(REFIID iid, void** outObject) {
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

STDMETHODIMP_(ULONG) UpdateCallback::AddRef() {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

STDMETHODIMP_(ULONG) UpdateCallback::Release() {
    ULONG r = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete this;
    return r;
}

STDMETHODIMP UpdateCallback::SetTotal(uint64_t total) {
    total_bytes_.store(total, std::memory_order_release);
    return S_OK;
}

STDMETHODIMP UpdateCallback::SetCompleted(const uint64_t* completeValue) {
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

STDMETHODIMP UpdateCallback::GetUpdateItemInfo(uint32_t index, int32_t* newData, int32_t* newProps, uint32_t* indexInArchive) {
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

STDMETHODIMP UpdateCallback::GetProperty(uint32_t index, PROPID propID, PROPVARIANT* value) {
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

STDMETHODIMP UpdateCallback::GetStream(uint32_t index, ISequentialInStream** inStream) {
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

STDMETHODIMP UpdateCallback::SetOperationResult(int32_t operationResult) {
    if (operationResult != op_result::kOK) {
        int32_t expected = op_result::kOK;
        last_op_result_.compare_exchange_strong(expected, operationResult, std::memory_order_acq_rel);
    }
    return S_OK;
}

// Needed when 7-Zip repacks surviving entries from an encrypted solid block during UpdateItems.
STDMETHODIMP UpdateCallback::CryptoGetTextPassword(BSTR* password) {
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

STDMETHODIMP UpdateCallback::CryptoGetTextPassword2(int32_t* passwordIsDefined, BSTR* password) {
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

} // namespace sb7z::internal
