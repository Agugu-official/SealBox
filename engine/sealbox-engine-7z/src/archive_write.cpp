#include "internal.hpp"

#include <algorithm>
#include <cstring>
#include <thread>

using namespace sb7z;
using namespace sb7z::internal;

namespace {

int apply_compress_properties(
    IOutArchive* out_arc,
    const std::string& fmt_lower,
    const SbCompressOptions* options,
    bool has_pwd,
    bool inherit_encrypt_headers
) {
    // Only these writers configure encryption. Other handlers can silently ignore
    // a supplied password. Reject them before either create or update opens output.
    if (has_pwd && fmt_lower != "7z" && fmt_lower != "zip") {
        return SB_UNSUPPORTED_FORMAT;
    }
    ComPtr<ISetProperties> set_props;
    if (out_arc->QueryInterface(kIidISetProperties, reinterpret_cast<void**>(set_props.put())) != S_OK || !set_props) {
        return has_pwd ? SB_UNSUPPORTED_FORMAT : SB_OK;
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

} // namespace

extern "C" {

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
