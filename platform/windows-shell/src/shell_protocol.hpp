#pragma once

#include <cstddef>
#include <cstdint>

#ifdef _WIN32
#include <guiddef.h>
#endif

namespace sealbox::shell {

// Canonical fixed CLSID shared with Rust `shell_registry.rs`.
// {A7B4E820-6C91-4D53-9F1E-5345414C424F}
// Note: last 6 bytes spell ASCII "SEALBO" (53 45 41 4C 42 4F).
inline constexpr wchar_t kClsidString[] = L"{A7B4E820-6C91-4D53-9F1E-5345414C424F}";

// Canonical fixed CLSID for opt-in archive cover thumbnail provider (`sealbox_thumb.dll`).
// {A7B4E820-6C91-4D53-9F1E-5345414C5448}
// Note: last 6 bytes spell ASCII "SEALTH" (53 45 41 4C 54 48).
inline constexpr wchar_t kThumbClsidString[] = L"{A7B4E820-6C91-4D53-9F1E-5345414C5448}";

#ifdef _WIN32
inline constexpr GUID CLSID_SealBoxShell = {
    0xA7B4E820,
    0x6C91,
    0x4D53,
    { 0x9F, 0x1E, 0x53, 0x45, 0x41, 0x4C, 0x42, 0x4F }
};

inline constexpr GUID CLSID_SealBoxThumbnail = {
    0xA7B4E820,
    0x6C91,
    0x4D53,
    { 0x9F, 0x1E, 0x53, 0x45, 0x41, 0x4C, 0x54, 0x48 }
};
#endif

// Single-pointer HKCU registry key (READ ONLY in DLL, written by Rust shell_registry.rs).
inline constexpr wchar_t kShellPointerKey[] = L"Software\\SealBox\\Shell";
inline constexpr wchar_t kValueTargetExe[] = L"TargetExe";
inline constexpr wchar_t kValueBuildFlavor[] = L"BuildFlavor";
inline constexpr wchar_t kValueMenuStyle[] = L"MenuStyle";

// HKCU registration subkeys cleaned up only if the user confirms orphaned cleanup.
inline constexpr wchar_t kClsidRegKey[] =
    L"Software\\Classes\\CLSID\\{A7B4E820-6C91-4D53-9F1E-5345414C424F}";
inline constexpr wchar_t kThumbClsidRegKey[] =
    L"Software\\Classes\\CLSID\\{A7B4E820-6C91-4D53-9F1E-5345414C5448}";
inline constexpr wchar_t kHandlerFilesRegKey[] =
    L"Software\\Classes\\*\\shellex\\ContextMenuHandlers\\SealBox";
inline constexpr wchar_t kHandlerDirectoryRegKey[] =
    L"Software\\Classes\\Directory\\shellex\\ContextMenuHandlers\\SealBox";
inline constexpr wchar_t kHandlerFolderRegKey[] =
    L"Software\\Classes\\Folder\\shellex\\ContextMenuHandlers\\SealBox";
inline constexpr wchar_t kHandlerAllFsRegKey[] =
    L"Software\\Classes\\AllFileSystemObjects\\shellex\\ContextMenuHandlers\\SealBox";
inline constexpr wchar_t kHandlerFolderDragDropRegKey[] =
    L"Software\\Classes\\Folder\\shellex\\DragDropHandlers\\SealBox";

// Canonical registry string values.
inline constexpr wchar_t kFlavorDebug[] = L"debug";
inline constexpr wchar_t kFlavorRelease[] = L"release";
inline constexpr wchar_t kFlavorPortable[] = L"portable";

inline constexpr wchar_t kStyleCascaded[] = L"cascaded";
inline constexpr wchar_t kStyleFlat[] = L"flat";

// Root menu titles.
inline constexpr wchar_t kRootTitleRelease[] = L"SealBox";
inline constexpr wchar_t kRootTitleDebug[] = L"SealBox [DEV]";

// Direct argv vs --list-file thresholds.
inline constexpr std::size_t kMaxDirectPaths = 4;
inline constexpr std::size_t kMaxDirectCmdLineLen = 2048;

// Shared CLI protocol flags understood by `sealbox-desktop.exe`.
inline constexpr wchar_t kFlagOutputDir[] = L"--output-dir";
inline constexpr wchar_t kFlagListFile[] = L"--list-file";
inline constexpr wchar_t kFlagDeleteListFile[] = L"--delete-list-file";
inline constexpr wchar_t kFlagEndOfOptions[] = L"--";

enum class Verb : std::uint8_t {
    Open = 0,
    SmartExtract,
    ExtractHere,
    ExtractToFolder,
    ExtractDialog,
    TestArchive,
    CompressDialog,
    QuickCompress7z,
    QuickCompressZip,
    Hash,
};

} // namespace sealbox::shell
