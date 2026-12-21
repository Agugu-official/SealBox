#pragma once

#include "menu_logic.hpp"

#include <windows.h>
#include <shobjidl.h>

#include <atomic>
#include <string>
#include <vector>

namespace sealbox::shell {

void DllAddRef() noexcept;
void DllRelease() noexcept;

struct ShellConfig {
    std::wstring target_exe;
    std::wstring build_flavor;
    std::wstring menu_style;
};

class SealBoxContextMenu final : public IShellExtInit, public IContextMenu {
public:
    SealBoxContextMenu() noexcept;
    ~SealBoxContextMenu() noexcept;

    SealBoxContextMenu(const SealBoxContextMenu&) = delete;
    SealBoxContextMenu& operator=(const SealBoxContextMenu&) = delete;

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override;
    IFACEMETHODIMP_(ULONG) AddRef() noexcept override;
    IFACEMETHODIMP_(ULONG) Release() noexcept override;

    // IShellExtInit
    IFACEMETHODIMP Initialize(
        PCIDLIST_ABSOLUTE pidl_folder,
        IDataObject* data_object,
        HKEY prog_id_key) noexcept override;

    // IContextMenu
    IFACEMETHODIMP QueryContextMenu(
        HMENU hmenu,
        UINT index_menu,
        UINT id_cmd_first,
        UINT id_cmd_last,
        UINT flags) noexcept override;

    IFACEMETHODIMP InvokeCommand(LPCMINVOKECOMMANDINFO pici) noexcept override;

    IFACEMETHODIMP GetCommandString(
        UINT_PTR id_cmd,
        UINT type,
        UINT* reserved,
        CHAR* name,
        UINT cch_max) noexcept override;

private:
    static ShellConfig ReadShellConfig();
    static std::wstring ResolveFolderFromPidl(PCIDLIST_ABSOLUTE pidl_folder);
    static bool FileExistsNonDir(const std::wstring& path) noexcept;
    static void CleanupOrphanedRegistration() noexcept;
    static HBITMAP LoadMenuIconBitmap(const std::wstring& exe_path) noexcept;
    static bool WriteTempListFile(const std::string& utf8_content, std::wstring& out_path);

    std::atomic<ULONG> ref_count_{1};
    std::vector<std::wstring> selected_paths_;
    std::wstring drop_target_dir_;
    bool single_is_directory_ = false;
    std::vector<MenuItem> command_items_;
    HBITMAP menu_bitmap_ = nullptr;
};

} // namespace sealbox::shell
