#ifndef SEALBOX_7Z_H
#define SEALBOX_7Z_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEALBOX_7Z_ABI_VERSION 1u

typedef struct SbEngine SbEngine;
typedef struct SbArchive SbArchive;

typedef enum SbStatus {
    SB_OK = 0,
    SB_INVALID_ARG = 1,
    SB_NOT_FOUND = 2,
    SB_UNSUPPORTED_FORMAT = 3,
    SB_PASSWORD_REQUIRED = 4,
    SB_INVALID_PASSWORD = 5,
    SB_CANCELLED = 6,
    SB_IO_ERROR = 7,
    SB_ENGINE_NOT_LOADED = 8,
    SB_INTERNAL_ERROR = 99
} SbStatus;

typedef struct SbEntryInfo {
    uint32_t index;
    const char* path_utf8;
    size_t path_len;
    uint64_t size;
    uint64_t packed_size;
    int64_t modified_unix_secs;
    uint32_t crc32;
    uint8_t is_dir;
    uint8_t is_encrypted;
} SbEntryInfo;

/**
 * Progress callback invoked by native engine during extraction/compression.
 * Return 0 to continue, non-zero to cancel immediately.
 */
typedef int (*SbProgressFn)(
    void* user_data,
    uint64_t completed_bytes,
    uint64_t total_bytes,
    const char* current_entry_utf8
);

/**
 * Visitor callback invoked once per archive entry during listing.
 * Return 0 to continue, non-zero to stop early.
 */
typedef int (*SbEntryVisitorFn)(
    void* user_data,
    const SbEntryInfo* entry
);

uint32_t sb_engine_abi_version(void);

/**
 * Loads the platform native 7-Zip shared library (`7z.dll` / `7z.so` / `7z.dylib`).
 */
int sb_engine_create(const char* sevenzip_lib_path_utf8, SbEngine** out_engine);
void sb_engine_destroy(SbEngine* engine);

/**
 * Opens an archive by UTF-8 filesystem path (desktop & direct POSIX paths).
 */
int sb_archive_open_path(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    SbArchive** out_archive
);

/**
 * Opens an archive directly from a POSIX file descriptor (Android SAF ParcelFileDescriptor zero-copy path).
 */
int sb_archive_open_fd(
    SbEngine* engine,
    int fd,
    const char* display_name_utf8,
    const char* password_utf8,
    SbArchive** out_archive
);

void sb_archive_close(SbArchive* archive);

int sb_archive_list_entries(
    SbArchive* archive,
    SbEntryVisitorFn visitor,
    void* user_data
);

/**
 * In-memory password verification (zero disk writes).
 * - target_entry_index < 0: verify encrypted archive header only.
 * - target_entry_index >= 0: decompress target entry into memory sink to verify password.
 */
int sb_archive_test_password_mem(
    SbEngine* engine,
    const char* archive_path_utf8,
    const char* password_utf8,
    int64_t target_entry_index
);

int sb_archive_extract_all(
    SbArchive* archive,
    const char* output_dir_utf8,
    uint32_t threads,
    SbProgressFn progress_cb,
    void* user_data
);

#ifdef __cplusplus
}
#endif

#endif /* SEALBOX_7Z_H */
