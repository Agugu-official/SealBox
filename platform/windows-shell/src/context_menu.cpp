#include "context_menu.hpp"
#include "shell_protocol.hpp"

#include <shellapi.h>
#include <shlobj.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace sealbox::shell {
namespace {

struct StgMediumGuard {
    STGMEDIUM* stg = nullptr;
    ~StgMediumGuard() noexcept {
        if (stg) {
            ReleaseStgMedium(stg);
        }
    }
};

struct MenuGuard {
    HMENU menu = nullptr;
    ~MenuGuard() noexcept {
        if (menu) {
            DestroyMenu(menu);
        }
    }
    HMENU release() noexcept {
        HMENU tmp = menu;
        menu = nullptr;
        return tmp;
    }
};

struct TempFileGuard {
    std::wstring path;
    ~TempFileGuard() noexcept {
        if (!path.empty()) {
            DeleteFileW(path.c_str());
        }
    }
    void release() noexcept {
        path.clear();
    }
};

struct RegKeyGuard {
    HKEY key = nullptr;
    ~RegKeyGuard() noexcept {
        if (key) {
            RegCloseKey(key);
        }
    }
};

struct IconGuard {
    HICON icon = nullptr;
    ~IconGuard() noexcept {
        if (icon) {
            DestroyIcon(icon);
        }
    }
};

struct DcGuard {
    HDC dc = nullptr;
    ~DcGuard() noexcept {
        if (dc) {
            DeleteDC(dc);
        }
    }
};

struct BitmapGuard {
    HBITMAP bmp = nullptr;
    ~BitmapGuard() noexcept {
        if (bmp) {
            DeleteObject(bmp);
        }
    }
    HBITMAP release() noexcept {
        HBITMAP tmp = bmp;
        bmp = nullptr;
        return tmp;
    }
};

struct HandleGuard {
    HANDLE handle = INVALID_HANDLE_VALUE;
    void close() noexcept {
        if (handle != INVALID_HANDLE_VALUE && handle != nullptr) {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
    }
    ~HandleGuard() noexcept {
        close();
    }
};

std::wstring ReadRegStringValue(HKEY key, const wchar_t* value_name) {
    DWORD bytes = 0;
    LSTATUS status = RegGetValueW(
        key,
        nullptr,
        value_name,
        RRF_RT_REG_SZ,
        nullptr,
        nullptr,
        &bytes);
    if (status != ERROR_SUCCESS || bytes < sizeof(wchar_t)) {
        return {};
    }

    const std::size_t char_count =
        (static_cast<std::size_t>(bytes) + sizeof(wchar_t) - 1) / sizeof(wchar_t);
    std::wstring value(char_count, L'\0');
    DWORD buf_bytes = static_cast<DWORD>(value.size() * sizeof(wchar_t));
    status = RegGetValueW(
        key,
        nullptr,
        value_name,
        RRF_RT_REG_SZ,
        nullptr,
        value.data(),
        &buf_bytes);
    if (status != ERROR_SUCCESS) {
        return {};
    }

    value.resize(static_cast<std::size_t>(buf_bytes) / sizeof(wchar_t));
    while (!value.empty() && value.back() == L'\0') {
        value.pop_back();
    }
    return value;
}

bool CopyWideBounded(wchar_t* dst, UINT cch_max, std::wstring_view src) noexcept {
    if (!dst || cch_max == 0) {
        return false;
    }
    const std::size_t max_chars = static_cast<std::size_t>(cch_max) - 1;
    const std::size_t copy_len = (src.size() < max_chars) ? src.size() : max_chars;
    if (copy_len > 0) {
        std::wmemcpy(dst, src.data(), copy_len);
    }
    dst[copy_len] = L'\0';
    return true;
}

bool CopyNarrowBounded(char* dst, UINT cch_max, std::string_view src) noexcept {
    if (!dst || cch_max == 0) {
        return false;
    }
    const std::size_t max_chars = static_cast<std::size_t>(cch_max) - 1;
    const std::size_t copy_len = (src.size() < max_chars) ? src.size() : max_chars;
    if (copy_len > 0) {
        std::memcpy(dst, src.data(), copy_len);
    }
    dst[copy_len] = '\0';
    return true;
}

std::wstring AnsiToWide(const char* text) {
    if (!text || *text == '\0') {
        return {};
    }
    const int needed = MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
    if (needed <= 1) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    const int written = MultiByteToWideChar(CP_ACP, 0, text, -1, out.data(), needed);
    if (written <= 1) {
        return {};
    }
    out.resize(static_cast<std::size_t>(written - 1));
    return out;
}

void AppendU64(std::wstring& out, std::uint64_t val) {
    wchar_t buf[24];
    std::size_t idx = 0;
    do {
        buf[idx++] = static_cast<wchar_t>(L'0' + (val % 10));
        val /= 10;
    } while (val != 0);
    while (idx > 0) {
        out.push_back(buf[--idx]);
    }
}

std::atomic<std::uint32_t> g_list_file_seq{0};

} // namespace

SealBoxContextMenu::SealBoxContextMenu() noexcept {
    DllAddRef();
}

SealBoxContextMenu::~SealBoxContextMenu() noexcept {
    if (menu_bitmap_) {
        DeleteObject(menu_bitmap_);
        menu_bitmap_ = nullptr;
    }
    DllRelease();
}

IFACEMETHODIMP SealBoxContextMenu::QueryInterface(REFIID riid, void** ppv) noexcept {
    if (!ppv) {
        return E_POINTER;
    }
    *ppv = nullptr;

    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IContextMenu)) {
        *ppv = static_cast<IContextMenu*>(this);
    } else if (IsEqualIID(riid, IID_IShellExtInit)) {
        *ppv = static_cast<IShellExtInit*>(this);
    } else {
        return E_NOINTERFACE;
    }

    AddRef();
    return S_OK;
}

IFACEMETHODIMP_(ULONG) SealBoxContextMenu::AddRef() noexcept {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

IFACEMETHODIMP_(ULONG) SealBoxContextMenu::Release() noexcept {
    const ULONG count = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (count == 0) {
        delete this;
    }
    return count;
}

std::wstring SealBoxContextMenu::ResolveFolderFromPidl(PCIDLIST_ABSOLUTE pidl_folder) {
    if (!pidl_folder) {
        return {};
    }

    // Prefer SHGetNameFromIDList(SIGDN_FILESYSPATH): allocates exact length for paths > MAX_PATH.
    PWSTR raw_path = nullptr;
    if (SUCCEEDED(SHGetNameFromIDList(pidl_folder, SIGDN_FILESYSPATH, &raw_path)) && raw_path) {
        std::wstring result(raw_path);
        CoTaskMemFree(raw_path);
        if (!result.empty()) {
            return result;
        }
    }

    // Fallback: SHGetPathFromIDListEx with a dynamically grown buffer for long paths.
    static constexpr DWORD kBufferCaps[] = { MAX_PATH, 4096, 32768 };
    for (DWORD cap : kBufferCaps) {
        std::wstring buf(cap, L'\0');
        if (SHGetPathFromIDListEx(pidl_folder, buf.data(), cap, GPFIDL_DEFAULT)) {
            buf.resize(std::wcslen(buf.c_str()));
            if (!buf.empty()) {
                return buf;
            }
        }
    }

    return {};
}

IFACEMETHODIMP SealBoxContextMenu::Initialize(
    PCIDLIST_ABSOLUTE pidl_folder,
    IDataObject* data_object,
    HKEY /*prog_id_key*/) noexcept {
    try {
        selected_paths_.clear();
        drop_target_dir_.clear();
        single_is_directory_ = false;

        if (!data_object) {
            return E_INVALIDARG;
        }

        if (pidl_folder != nullptr) {
            drop_target_dir_ = ResolveFolderFromPidl(pidl_folder);
            if (drop_target_dir_.empty()) {
                // Virtual non-filesystem drop target (e.g. Recycle Bin / Control Panel).
                return E_INVALIDARG;
            }
        }

        FORMATETC fmt{};
        fmt.cfFormat = CF_HDROP;
        fmt.ptd = nullptr;
        fmt.dwAspect = DVASPECT_CONTENT;
        fmt.lindex = -1;
        fmt.tymed = TYMED_HGLOBAL;

        STGMEDIUM stg{};
        const HRESULT hr = data_object->GetData(&fmt, &stg);
        if (FAILED(hr)) {
            return hr;
        }
        StgMediumGuard stg_guard{&stg};

        if (stg.tymed != TYMED_HGLOBAL || !stg.hGlobal) {
            return E_INVALIDARG;
        }

        auto hdrop = reinterpret_cast<HDROP>(stg.hGlobal);
        const UINT count = DragQueryFileW(hdrop, 0xFFFFFFFFu, nullptr, 0);
        if (count == 0) {
            return E_INVALIDARG;
        }

        selected_paths_.reserve(count);
        for (UINT i = 0; i < count; ++i) {
            const UINT len = DragQueryFileW(hdrop, i, nullptr, 0);
            if (len == 0) {
                continue;
            }
            std::wstring path(static_cast<std::size_t>(len) + 1, L'\0');
            const UINT copied = DragQueryFileW(hdrop, i, path.data(), len + 1);
            if (copied > 0 && copied <= len) {
                path.resize(copied);
                selected_paths_.push_back(std::move(path));
            }
        }

        if (selected_paths_.empty()) {
            return E_INVALIDARG;
        }

        if (selected_paths_.size() == 1) {
            const DWORD attrs = GetFileAttributesW(selected_paths_[0].c_str());
            single_is_directory_ =
                (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
        }

        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

ShellConfig SealBoxContextMenu::ReadShellConfig() {
    ShellConfig cfg;
    cfg.build_flavor = kFlavorRelease;
    cfg.menu_style = kStyleCascaded;

    RegKeyGuard key_guard;
    const LSTATUS status = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        kShellPointerKey,
        0,
        KEY_QUERY_VALUE,
        &key_guard.key);
    if (status != ERROR_SUCCESS) {
        return cfg;
    }

    cfg.target_exe = ReadRegStringValue(key_guard.key, kValueTargetExe);

    std::wstring flavor = ReadRegStringValue(key_guard.key, kValueBuildFlavor);
    if (!flavor.empty()) {
        cfg.build_flavor = std::move(flavor);
    }

    std::wstring style = ReadRegStringValue(key_guard.key, kValueMenuStyle);
    if (!style.empty()) {
        cfg.menu_style = std::move(style);
    }

    return cfg;
}

bool SealBoxContextMenu::FileExistsNonDir(const std::wstring& path) noexcept {
    if (path.empty()) {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0);
}

void SealBoxContextMenu::CleanupOrphanedRegistration() noexcept {
    RegDeleteTreeW(HKEY_CURRENT_USER, kHandlerFilesRegKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, kHandlerDirectoryRegKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, kHandlerFolderRegKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, kHandlerAllFsRegKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, kHandlerFolderDragDropRegKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, kClsidRegKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, kShellPointerKey);
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
}

HBITMAP SealBoxContextMenu::LoadMenuIconBitmap(const std::wstring& exe_path) noexcept {
    if (exe_path.empty()) {
        return nullptr;
    }

    IconGuard icon_guard;
    HICON small_icon = nullptr;
    HICON large_icon = nullptr;
    const UINT extracted = ExtractIconExW(exe_path.c_str(), 0, &large_icon, &small_icon, 1);
    if (extracted == 0 || extracted == static_cast<UINT>(-1)) {
        return nullptr;
    }

    if (small_icon) {
        icon_guard.icon = small_icon;
        if (large_icon) {
            DestroyIcon(large_icon);
        }
    } else if (large_icon) {
        icon_guard.icon = large_icon;
    } else {
        return nullptr;
    }

    int cx = GetSystemMetrics(SM_CXSMICON);
    int cy = GetSystemMetrics(SM_CYSMICON);
    if (cx <= 0 || cy <= 0) {
        cx = 16;
        cy = 16;
    }

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = cx;
    bmi.bmiHeader.biHeight = -cy; // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    BitmapGuard dib_guard;
    dib_guard.bmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!dib_guard.bmp || !bits) {
        return nullptr;
    }

    const std::size_t pixel_count = static_cast<std::size_t>(cx) * static_cast<std::size_t>(cy);
    std::memset(bits, 0, pixel_count * sizeof(std::uint32_t));

    DcGuard mem_dc;
    mem_dc.dc = CreateCompatibleDC(nullptr);
    if (!mem_dc.dc) {
        return nullptr;
    }

    HGDIOBJ prev_bmp = SelectObject(mem_dc.dc, dib_guard.bmp);
    const BOOL drawn = DrawIconEx(
        mem_dc.dc,
        0,
        0,
        icon_guard.icon,
        cx,
        cy,
        0,
        nullptr,
        DI_NORMAL);
    SelectObject(mem_dc.dc, prev_bmp);

    if (!drawn) {
        return nullptr;
    }

    // Legacy 1-bit masked icons without an alpha channel leave alpha == 0.
    // Recover alpha from the icon mask so Explorer renders them crisply.
    auto* pixels = static_cast<std::uint32_t*>(bits);
    bool has_alpha = false;
    for (std::size_t i = 0; i < pixel_count; ++i) {
        if ((pixels[i] & 0xFF000000u) != 0) {
            has_alpha = true;
            break;
        }
    }

    if (!has_alpha) {
        void* mask_bits = nullptr;
        BitmapGuard mask_dib;
        mask_dib.bmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &mask_bits, nullptr, 0);
        if (mask_dib.bmp && mask_bits) {
            std::memset(mask_bits, 0xFF, pixel_count * sizeof(std::uint32_t));
            HGDIOBJ prev_mask = SelectObject(mem_dc.dc, mask_dib.bmp);
            if (DrawIconEx(mem_dc.dc, 0, 0, icon_guard.icon, cx, cy, 0, nullptr, DI_MASK)) {
                const auto* mask_pixels = static_cast<const std::uint32_t*>(mask_bits);
                for (std::size_t i = 0; i < pixel_count; ++i) {
                    if ((mask_pixels[i] & 0x00FFFFFFu) == 0) {
                        pixels[i] |= 0xFF000000u;
                    } else {
                        pixels[i] = 0;
                    }
                }
            }
            SelectObject(mem_dc.dc, prev_mask);
        }
    }

    return dib_guard.release();
}

IFACEMETHODIMP SealBoxContextMenu::QueryContextMenu(
    HMENU hmenu,
    UINT index_menu,
    UINT id_cmd_first,
    UINT id_cmd_last,
    UINT flags) noexcept {
    try {
        if ((flags & CMF_DEFAULTONLY) != 0) {
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0);
        }
        if (!hmenu || selected_paths_.empty() || id_cmd_first > id_cmd_last) {
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0);
        }

        const ShellConfig cfg = ReadShellConfig();
        const bool is_drag_drop = !drop_target_dir_.empty();
        const MenuPlan plan = is_drag_drop
            ? BuildDragDropMenuPlan(
                selected_paths_,
                drop_target_dir_,
                cfg.build_flavor,
                single_is_directory_)
            : BuildMenuPlan(selected_paths_, cfg.build_flavor, single_is_directory_);
        if (plan.items.empty()) {
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0);
        }

        command_items_.clear();
        command_items_.reserve(plan.items.size());

        if (menu_bitmap_) {
            DeleteObject(menu_bitmap_);
            menu_bitmap_ = nullptr;
        }
        if (!cfg.target_exe.empty()) {
            menu_bitmap_ = LoadMenuIconBitmap(cfg.target_exe);
        }

        const UINT max_offset_inclusive = id_cmd_last - id_cmd_first;
        UINT next_offset = 0;

        auto insert_items = [&](HMENU target_menu, UINT start_pos, bool attach_icon) -> bool {
            UINT pos = start_pos;
            bool pending_separator = false;
            for (const MenuItem& item : plan.items) {
                if (item.is_separator) {
                    if (next_offset > 0) {
                        pending_separator = true;
                    }
                    continue;
                }

                if (next_offset > max_offset_inclusive) {
                    break;
                }

                if (pending_separator) {
                    MENUITEMINFOW sep_mii{};
                    sep_mii.cbSize = sizeof(MENUITEMINFOW);
                    sep_mii.fMask = MIIM_FTYPE;
                    sep_mii.fType = MFT_SEPARATOR;
                    if (!InsertMenuItemW(target_menu, pos, TRUE, &sep_mii)) {
                        return false;
                    }
                    ++pos;
                    pending_separator = false;
                }

                MENUITEMINFOW mii{};
                mii.cbSize = sizeof(MENUITEMINFOW);
                std::wstring label = EscapeMenuMnemonic(item.label);
                mii.fMask = MIIM_ID | MIIM_STRING;
                mii.wID = id_cmd_first + next_offset;
                mii.dwTypeData = label.data();
                if (attach_icon && menu_bitmap_) {
                    mii.fMask |= MIIM_BITMAP;
                    mii.hbmpItem = menu_bitmap_;
                }

                if (!InsertMenuItemW(target_menu, pos, TRUE, &mii)) {
                    return false;
                }

                command_items_.push_back(item);
                ++next_offset;
                ++pos;
            }
            return true;
        };

        if (is_drag_drop || IsFlatMenuStyle(cfg.menu_style)) {
            if (!insert_items(hmenu, index_menu, true)) {
                command_items_.clear();
                return E_FAIL;
            }
            return MAKE_HRESULT(SEVERITY_SUCCESS, 0, next_offset);
        }

        MenuGuard popup_guard;
        popup_guard.menu = CreatePopupMenu();
        if (!popup_guard.menu) {
            return E_OUTOFMEMORY;
        }

        const bool inserted = insert_items(popup_guard.menu, 0, false);
        if (!inserted || next_offset == 0) {
            command_items_.clear();
            return inserted ? MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0) : E_FAIL;
        }

        std::wstring root_title = EscapeMenuMnemonic(plan.root_title);
        MENUITEMINFOW root_mii{};
        root_mii.cbSize = sizeof(MENUITEMINFOW);
        root_mii.fMask = MIIM_SUBMENU | MIIM_STRING;
        root_mii.hSubMenu = popup_guard.menu;
        root_mii.dwTypeData = root_title.data();
        if (menu_bitmap_) {
            root_mii.fMask |= MIIM_BITMAP;
            root_mii.hbmpItem = menu_bitmap_;
        }

        if (!InsertMenuItemW(hmenu, index_menu, TRUE, &root_mii)) {
            command_items_.clear();
            return E_FAIL;
        }

        popup_guard.release();
        return MAKE_HRESULT(SEVERITY_SUCCESS, 0, next_offset);
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP SealBoxContextMenu::GetCommandString(
    UINT_PTR id_cmd,
    UINT type,
    UINT* /*reserved*/,
    CHAR* name,
    UINT cch_max) noexcept {
    try {
        if (id_cmd >= command_items_.size()) {
            if (type == GCS_VALIDATEA || type == GCS_VALIDATEW) {
                return S_FALSE;
            }
            return E_INVALIDARG;
        }

        const MenuItem& item = command_items_[static_cast<std::size_t>(id_cmd)];

        switch (type) {
            case GCS_VALIDATEA:
            case GCS_VALIDATEW:
                return S_OK;

            case GCS_VERBW:
                return CopyWideBounded(
                    reinterpret_cast<wchar_t*>(name),
                    cch_max,
                    VerbToCanonicalName(item.verb))
                    ? S_OK
                    : E_INVALIDARG;

            case GCS_HELPTEXTW:
                return CopyWideBounded(
                    reinterpret_cast<wchar_t*>(name),
                    cch_max,
                    item.help_text)
                    ? S_OK
                    : E_INVALIDARG;

            case GCS_VERBA: {
                const std::string utf8 = WideToUtf8(VerbToCanonicalName(item.verb));
                return CopyNarrowBounded(name, cch_max, utf8) ? S_OK : E_INVALIDARG;
            }

            case GCS_HELPTEXTA: {
                const std::string utf8 = WideToUtf8(item.help_text);
                return CopyNarrowBounded(name, cch_max, utf8) ? S_OK : E_INVALIDARG;
            }

            default:
                return E_NOTIMPL;
        }
    } catch (...) {
        return E_FAIL;
    }
}

bool SealBoxContextMenu::WriteTempListFile(
    const std::string& utf8_content,
    std::wstring& out_path) {
    out_path.clear();

    const DWORD temp_len = GetTempPathW(0, nullptr);
    if (temp_len == 0) {
        return false;
    }

    std::wstring temp_dir(temp_len, L'\0');
    const DWORD written_len = GetTempPathW(temp_len, temp_dir.data());
    if (written_len == 0 || written_len >= temp_len) {
        return false;
    }
    temp_dir.resize(written_len);
    if (!temp_dir.empty() && temp_dir.back() != L'\\' && temp_dir.back() != L'/') {
        temp_dir.push_back(L'\\');
    }

    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();

    for (int attempt = 0; attempt < 32; ++attempt) {
        const std::uint32_t seq = g_list_file_seq.fetch_add(1, std::memory_order_relaxed);
        std::wstring candidate = temp_dir;
        candidate += L"sealbox_sel_";
        AppendU64(candidate, pid);
        candidate += L"_";
        AppendU64(candidate, tick);
        candidate += L"_";
        AppendU64(candidate, seq);
        candidate += L".txt";

        HandleGuard file;
        file.handle = CreateFileW(
            candidate.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (file.handle == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_EXISTS) {
                continue;
            }
            return false;
        }

        std::size_t total_written = 0;
        while (total_written < utf8_content.size()) {
            const std::size_t remaining = utf8_content.size() - total_written;
            const DWORD chunk = (remaining > 0x7FFFFFFFu)
                ? 0x7FFFFFFFu
                : static_cast<DWORD>(remaining);
            DWORD bytes_written = 0;
            if (!WriteFile(
                    file.handle,
                    utf8_content.data() + total_written,
                    chunk,
                    &bytes_written,
                    nullptr) ||
                bytes_written == 0) {
                file.close();
                DeleteFileW(candidate.c_str());
                return false;
            }
            total_written += bytes_written;
        }

        out_path = std::move(candidate);
        return true;
    }

    return false;
}

IFACEMETHODIMP SealBoxContextMenu::InvokeCommand(LPCMINVOKECOMMANDINFO pici) noexcept {
    try {
        if (!pici || pici->cbSize < sizeof(CMINVOKECOMMANDINFO)) {
            return E_INVALIDARG;
        }

        std::optional<Verb> resolved_verb;
        const bool is_unicode_ex =
            (pici->cbSize >= sizeof(CMINVOKECOMMANDINFOEX)) &&
            ((pici->fMask & CMIC_MASK_UNICODE) != 0);
        const auto* ex = is_unicode_ex
            ? reinterpret_cast<const CMINVOKECOMMANDINFOEX*>(pici)
            : nullptr;

        if (is_unicode_ex && !IS_INTRESOURCE(ex->lpVerbW)) {
            resolved_verb = ParseCanonicalVerb(ex->lpVerbW);
        } else if (!IS_INTRESOURCE(pici->lpVerb)) {
            resolved_verb = ParseCanonicalVerb(AnsiToWide(pici->lpVerb));
        } else {
            const UINT offset = (is_unicode_ex && ex->lpVerbW != nullptr)
                ? LOWORD(ex->lpVerbW)
                : LOWORD(pici->lpVerb);
            if (offset >= command_items_.size()) {
                return E_INVALIDARG;
            }
            resolved_verb = command_items_[offset].verb;
        }

        if (!resolved_verb.has_value()) {
            return E_INVALIDARG;
        }

        if (selected_paths_.empty()) {
            return E_UNEXPECTED;
        }

        const ShellConfig cfg = ReadShellConfig();
        if (!FileExistsNonDir(cfg.target_exe)) {
            if ((pici->fMask & CMIC_MASK_FLAG_NO_UI) != 0) {
                return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
            }

            std::wstring msg = L"未找到 SealBox 主程序：\n";
            msg += cfg.target_exe.empty() ? L"（未配置 TargetExe）" : cfg.target_exe;
            msg += L"\n\n可能是 SealBox 已被移动或卸载。是否立即清理当前用户的 SealBox 右键菜单注册项？";

            const int choice = MessageBoxW(
                pici->hwnd,
                msg.c_str(),
                L"SealBox",
                MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND);
            if (choice == IDYES) {
                CleanupOrphanedRegistration();
            }
            return S_OK;
        }

        LaunchSpec spec = BuildLaunchSpec(
            cfg.target_exe,
            *resolved_verb,
            selected_paths_,
            L"",
            drop_target_dir_);
        TempFileGuard temp_list_guard;
        std::wstring command_line;

        if (spec.use_list_file) {
            if (!WriteTempListFile(spec.list_file_utf8, temp_list_guard.path)) {
                return E_FAIL;
            }
            command_line = BuildListFileCommandLine(
                cfg.target_exe,
                *resolved_verb,
                temp_list_guard.path,
                drop_target_dir_);
        } else {
            command_line = std::move(spec.command_line);
        }

        std::vector<wchar_t> cmd_buf(command_line.begin(), command_line.end());
        cmd_buf.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = static_cast<WORD>(pici->nShow);
        PROCESS_INFORMATION pi{};

        const BOOL ok = CreateProcessW(
            cfg.target_exe.c_str(),
            cmd_buf.data(),
            nullptr,
            nullptr,
            FALSE,
            0,
            nullptr,
            nullptr,
            &si,
            &pi);

        if (!ok) {
            const DWORD create_err = GetLastError();
            return HRESULT_FROM_WIN32(create_err);
        }

        temp_list_guard.release();
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

} // namespace sealbox::shell
