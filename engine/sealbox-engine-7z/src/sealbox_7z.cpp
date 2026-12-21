#include "internal.hpp"

#include <algorithm>
#include <cstring>
#include <unordered_set>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

using namespace sb7z;
using namespace sb7z::internal;

SbEngine::~SbEngine() {
#ifdef _WIN32
    if (module) ::FreeLibrary(module);
#else
    if (module) ::dlclose(module);
#endif
}

SbArchive::~SbArchive() {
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

} // extern "C"
