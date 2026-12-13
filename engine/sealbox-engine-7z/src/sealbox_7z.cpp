#include "sealbox_7z.h"

#include <memory>
#include <string>

struct SbEngine {
    std::string lib_path;
};

struct SbArchive {
    SbEngine* engine = nullptr;
    std::string display_name;
};

namespace {

template <typename Fn>
int catch_ffi_exceptions(Fn&& fn) noexcept {
    try {
        return fn();
    } catch (...) {
        return SB_INTERNAL_ERROR;
    }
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
        engine->lib_path = sevenzip_lib_path_utf8;
        // Stage 1: initialize bit7z::Bit7zLibrary(engine->lib_path)
        *out_engine = engine.release();
        return SB_OK;
    });
}

void sb_engine_destroy(SbEngine* engine) {
    delete engine;
}

int sb_archive_open_path(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* /*password_utf8*/,
    SbArchive** out_archive
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || !archive_path_utf8 || !out_archive) {
            return SB_INVALID_ARG;
        }
        // Stage 1: open via bit7z native Win32/POSIX stream
        return SB_ENGINE_NOT_LOADED;
    });
}

int sb_archive_open_fd(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const char* /*password_utf8*/,
    SbArchive** out_archive
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || fd < 0 || !display_name_utf8 || !out_archive) {
            return SB_INVALID_ARG;
        }
        // Stage 1: wrap POSIX fd into custom seekable bit7z/7-Zip IInStream (Android SAF zero-copy)
        return SB_ENGINE_NOT_LOADED;
    });
}

void sb_archive_close(SbArchive* archive) {
    delete archive;
}

int sb_archive_list_entries(
    SbArchive* archive,
    SbEntryVisitorFn visitor,
    void* /*user_data*/
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !visitor) {
            return SB_INVALID_ARG;
        }
        return SB_ENGINE_NOT_LOADED;
    });
}

int sb_archive_test_password_mem(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    int64_t /*target_entry_index*/
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!engine || !archive_path_utf8 || !password_utf8) {
            return SB_INVALID_ARG;
        }
        return SB_ENGINE_NOT_LOADED;
    });
}

int sb_archive_extract_all(
    SbArchive* archive,
    const char* output_dir_utf8,
    uint32_t /*threads*/,
    SbProgressFn /*progress_cb*/,
    void* /*user_data*/
) {
    return catch_ffi_exceptions([&]() -> int {
        if (!archive || !output_dir_utf8) {
            return SB_INVALID_ARG;
        }
        return SB_ENGINE_NOT_LOADED;
    });
}

} // extern "C"
