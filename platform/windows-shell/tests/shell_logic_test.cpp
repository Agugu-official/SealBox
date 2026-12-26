#include "menu_logic.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <cstring>
#endif

namespace {

using namespace sealbox::shell;

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define EXPECT_TRUE(x) Check((x), #x, __LINE__)
#define EXPECT_FALSE(x) Check(!(x), "!(" #x ")", __LINE__)
#define EXPECT_EQ(a, b) Check(((a) == (b)), #a " == " #b, __LINE__)

void TestArchiveExtensionClassifier() {
    const std::vector<std::wstring> archives = {
        L"a.7z", L"A.7Z", L"b.zip", L"c.RAR", L"d.tar", L"e.gz", L"f.tgz",
        L"g.bz2", L"h.tbz2", L"i.xz", L"j.txz", L"k.zst", L"l.tzst",
        L"m.lz4", L"n.lz5", L"o.liz", L"p.br", L"q.cab", L"r.iso",
        L"s.wim", L"t.7z.001", L"u.r00", L"C:\\dir\\sub\\demo.TaR.Gz",
        L"/unix/style/pkg.tar.zst", L"comic.cbz", L"manga.CBR", L"book.cb7",
    };
    for (const auto& p : archives) {
        EXPECT_TRUE(IsArchivePath(p));
    }

    const std::vector<std::wstring> non_archives = {
        L"", L"readme.txt", L"app.exe", L"noext", L"C:\\folder\\",
        L".zip", L"C:\\dir\\.7z", L"photo.jpg", L"archive.002", L"file.zip.",
    };
    for (const auto& p : non_archives) {
        EXPECT_FALSE(IsArchivePath(p));
    }
}

void TestExtractFolderNameDerivation() {
    EXPECT_EQ(DeriveExtractFolderName(L"C:\\downloads\\demo.tar.gz"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"C:\\downloads\\demo.TAR.ZST"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"demo.tar.xz"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"demo.tar.bz2"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"demo.tar.lz4"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"demo.tar.lz5"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"demo.tar.br"), L"demo");
    EXPECT_EQ(DeriveExtractFolderName(L"backup.part1.rar"), L"backup");
    EXPECT_EQ(DeriveExtractFolderName(L"backup.part01.rar"), L"backup");
    EXPECT_EQ(DeriveExtractFolderName(L"backup.PART009.RAR"), L"backup");
    EXPECT_EQ(DeriveExtractFolderName(L"split.7z.001"), L"split");
    EXPECT_EQ(DeriveExtractFolderName(L"split.zip.001"), L"split");
    EXPECT_EQ(DeriveExtractFolderName(L"split.rar.001"), L"split");
    EXPECT_EQ(DeriveExtractFolderName(L"simple.7z"), L"simple");
    EXPECT_EQ(DeriveExtractFolderName(L"my.v1.2.zip"), L"my.v1.2");

    // Truncation <= 40 code units with "..."
    const std::wstring long_name =
        L"C:\\dir\\abcdefghijklmnopqrstuvwxyz0123456789_extra_long_archive_name.tar.gz";
    const std::wstring derived = DeriveExtractFolderName(long_name);
    EXPECT_TRUE(derived.size() <= 40);
    EXPECT_TRUE(derived.size() >= 4);
    EXPECT_EQ(derived.substr(derived.size() - 3), L"...");

    // Surrogate pair safety on UTF-16 platforms (Windows wchar_t == 2 bytes)
    if constexpr (sizeof(wchar_t) == 2) {
        // 36 ASCII chars + surrogate pair (2 code units = 38) -> ok if <= 40.
        // 36 ASCII chars + 2 surrogate pairs (40 code units) + more -> keep=37 lands on high surrogate!
        std::wstring emoji_name(36, L'a');
        emoji_name.push_back(static_cast<wchar_t>(0xD83Du)); // 📦 high surrogate at index 36
        emoji_name.push_back(static_cast<wchar_t>(0xDCE6u)); // 📦 low surrogate at index 37
        emoji_name.append(L"bcdefgh.zip");

        const std::wstring truncated = DeriveExtractFolderName(emoji_name, 40);
        EXPECT_TRUE(truncated.size() <= 40);
        EXPECT_EQ(truncated.substr(truncated.size() - 3), L"...");
        // Must not leave an unpaired high surrogate before "..."
        const wchar_t before_dots = truncated[truncated.size() - 4];
        EXPECT_FALSE(static_cast<std::uint16_t>(before_dots) >= 0xD800u &&
                     static_cast<std::uint16_t>(before_dots) <= 0xDBFFu);
    }
}

void TestQuickArchiveStemDerivation() {
    EXPECT_EQ(DeriveQuickArchiveStem({L"C:\\work\\report.pdf"}), L"report");
    EXPECT_EQ(DeriveQuickArchiveStem({L"C:\\work\\project.v1"}, true), L"project.v1");
    EXPECT_EQ(DeriveQuickArchiveStem({L"C:\\work\\MyFolder"}), L"MyFolder");
    EXPECT_EQ(
        DeriveQuickArchiveStem({L"C:\\work\\Docs\\a.txt", L"C:\\work\\Docs\\b.txt"}),
        L"Docs");
    EXPECT_EQ(
        DeriveQuickArchiveStem({L"C:\\a.txt", L"C:\\b.txt"}),
        L"archive");
    EXPECT_EQ(DeriveQuickArchiveStem({}), L"archive");

    const std::wstring long_stem = DeriveQuickArchiveStem({
        L"C:\\dir\\very_long_folder_name_that_exceeds_thirty_six_characters_easily\\a.txt",
        L"C:\\dir\\very_long_folder_name_that_exceeds_thirty_six_characters_easily\\b.txt",
    });
    EXPECT_TRUE(long_stem.size() <= 36);
    EXPECT_EQ(long_stem.substr(long_stem.size() - 3), L"...");
}

void TestMenuPlansAndFlavors() {
    // Debug vs Release vs Portable root titles
    EXPECT_EQ(ResolveRootTitle(L"debug"), L"SealBox [DEV]");
    EXPECT_EQ(ResolveRootTitle(L"DEBUG"), L"SealBox [DEV]");
    EXPECT_EQ(ResolveRootTitle(L"release"), L"SealBox");
    EXPECT_EQ(ResolveRootTitle(L"portable"), L"SealBox");
    EXPECT_EQ(ResolveRootTitle(L""), L"SealBox");

    EXPECT_TRUE(IsFlatMenuStyle(L"flat"));
    EXPECT_TRUE(IsFlatMenuStyle(L"FLAT"));
    EXPECT_FALSE(IsFlatMenuStyle(L"cascaded"));
    EXPECT_FALSE(IsFlatMenuStyle(L""));

    // Single archive
    {
        const MenuPlan plan = BuildMenuPlan({L"D:\\pkg\\demo.tar.gz"}, L"debug", false);
        EXPECT_EQ(plan.root_title, L"SealBox [DEV]");
        EXPECT_EQ(plan.kind, SelectionKind::SingleArchive);
        EXPECT_EQ(plan.items.size(), 9u);

        EXPECT_EQ(plan.items[0].verb, Verb::Open);
        EXPECT_EQ(plan.items[0].label, L"用 SealBox 打开");
        EXPECT_EQ(plan.items[1].verb, Verb::SmartExtract);
        EXPECT_EQ(plan.items[1].label, L"智能解压（推荐）");
        EXPECT_EQ(plan.items[2].verb, Verb::ExtractHere);
        EXPECT_EQ(plan.items[2].label, L"解压到当前文件夹");
        EXPECT_EQ(plan.items[3].verb, Verb::ExtractToFolder);
        EXPECT_EQ(plan.items[3].label, L"解压到 \"demo\\\"");
        EXPECT_EQ(plan.items[4].verb, Verb::ExtractDialog);
        EXPECT_EQ(plan.items[4].label, L"解压到...");
        EXPECT_EQ(plan.items[5].verb, Verb::TestArchive);
        EXPECT_EQ(plan.items[5].label, L"校验完整性");
        EXPECT_TRUE(plan.items[6].is_separator);
        EXPECT_EQ(plan.items[7].verb, Verb::CompressDialog);
        EXPECT_EQ(plan.items[7].label, L"添加到压缩包...");
        EXPECT_EQ(plan.items[8].verb, Verb::QuickCompress7z);
        EXPECT_EQ(plan.items[8].label, L"压缩为 \"demo.tar.7z\"");
    }

    // Single directory named like an archive must NOT be classified as SingleArchive
    {
        const MenuPlan plan = BuildMenuPlan({L"D:\\pkg\\backup.7z"}, L"release", true);
        EXPECT_EQ(plan.kind, SelectionKind::NonArchiveOrMixed);
        EXPECT_EQ(plan.items.size(), 3u);
        EXPECT_EQ(plan.items[1].label, L"压缩为 \"backup.7z.7z\"");
    }

    // Multiple archives
    {
        const MenuPlan plan = BuildMenuPlan(
            {L"D:\\Archives\\a.7z", L"D:\\Archives\\b.zip"},
            L"release",
            false);
        EXPECT_EQ(plan.root_title, L"SealBox");
        EXPECT_EQ(plan.kind, SelectionKind::MultipleArchives);
        EXPECT_EQ(plan.items.size(), 8u);

        EXPECT_EQ(plan.items[0].verb, Verb::SmartExtract);
        EXPECT_EQ(plan.items[0].label, L"智能解压所选归档");
        EXPECT_EQ(plan.items[1].verb, Verb::ExtractToFolder);
        EXPECT_EQ(plan.items[1].label, L"解压到各自文件夹");
        EXPECT_EQ(plan.items[2].verb, Verb::ExtractHere);
        EXPECT_EQ(plan.items[2].label, L"解压到当前文件夹");
        EXPECT_EQ(plan.items[3].verb, Verb::TestArchive);
        EXPECT_EQ(plan.items[3].label, L"校验所选归档");
        EXPECT_TRUE(plan.items[4].is_separator);
        EXPECT_EQ(plan.items[5].verb, Verb::CompressDialog);
        EXPECT_EQ(plan.items[6].verb, Verb::QuickCompress7z);
        EXPECT_EQ(plan.items[6].label, L"压缩为 \"Archives.7z\"");
        EXPECT_EQ(plan.items[7].verb, Verb::QuickCompressZip);
        EXPECT_EQ(plan.items[7].label, L"压缩为 \"Archives.zip\"");
    }

    // Non-archive / mixed selection
    {
        const MenuPlan plan = BuildMenuPlan(
            {L"D:\\Project\\a.zip", L"D:\\Project\\notes.md"},
            L"portable",
            false);
        EXPECT_EQ(plan.root_title, L"SealBox");
        EXPECT_EQ(plan.kind, SelectionKind::NonArchiveOrMixed);
        EXPECT_EQ(plan.items.size(), 3u);

        EXPECT_EQ(plan.items[0].verb, Verb::CompressDialog);
        EXPECT_EQ(plan.items[1].verb, Verb::QuickCompress7z);
        EXPECT_EQ(plan.items[1].label, L"压缩为 \"Project.7z\"");
        EXPECT_EQ(plan.items[2].verb, Verb::QuickCompressZip);
        EXPECT_EQ(plan.items[2].label, L"压缩为 \"Project.zip\"");
    }

    {
        const MenuPlan plan = BuildMenuPlan({L"D:\\Project\\notes.md"}, L"portable", false);
        EXPECT_EQ(plan.items.size(), 4u);
        EXPECT_EQ(plan.items[3].verb, Verb::Hash);
        EXPECT_EQ(plan.items[3].label, L"计算文件哈希...");
    }
}

void TestDragDropMenuPlansAndOutputDir() {
    // Empty selection or empty drop target -> empty plan
    {
        const MenuPlan p1 = BuildDragDropMenuPlan({}, L"D:\\Target", L"release");
        EXPECT_EQ(p1.kind, SelectionKind::Empty);
        EXPECT_TRUE(p1.items.empty());

        const MenuPlan p2 = BuildDragDropMenuPlan({L"C:\\src\\a.zip"}, L"", L"release");
        EXPECT_EQ(p2.kind, SelectionKind::Empty);
        EXPECT_TRUE(p2.items.empty());
    }

    // Single archive dragged onto folder (Release)
    {
        const MenuPlan plan = BuildDragDropMenuPlan(
            {L"C:\\Downloads\\demo.7z"},
            L"D:\\Target Folder",
            L"release");
        EXPECT_EQ(plan.root_title, L"SealBox");
        EXPECT_EQ(plan.kind, SelectionKind::SingleArchive);
        EXPECT_EQ(plan.items.size(), 6u); // 3 extract + separator + 2 compress

        EXPECT_EQ(plan.items[0].verb, Verb::SmartExtract);
        EXPECT_EQ(plan.items[0].label, L"SealBox: 智能解压到此文件夹");
        EXPECT_EQ(plan.items[1].verb, Verb::ExtractHere);
        EXPECT_EQ(plan.items[1].label, L"SealBox: 解压到此文件夹");
        EXPECT_EQ(plan.items[2].verb, Verb::ExtractToFolder);
        EXPECT_EQ(plan.items[2].label, L"SealBox: 解压到各自文件夹");
        EXPECT_TRUE(plan.items[3].is_separator);
        EXPECT_EQ(plan.items[4].verb, Verb::QuickCompress7z);
        EXPECT_EQ(plan.items[4].label, L"SealBox: 压缩到此文件夹 (demo.7z)");
        EXPECT_EQ(plan.items[5].verb, Verb::CompressDialog);
        EXPECT_EQ(plan.items[5].label, L"SealBox: 添加到此文件夹的压缩包...");
    }

    // Multiple archives dragged onto folder (Debug)
    {
        const MenuPlan plan = BuildDragDropMenuPlan(
            {L"C:\\Downloads\\Batch\\a.zip", L"C:\\Downloads\\Batch\\b.cbz"},
            L"D:\\Out",
            L"debug");
        EXPECT_EQ(plan.root_title, L"SealBox [DEV]");
        EXPECT_EQ(plan.kind, SelectionKind::MultipleArchives);
        EXPECT_EQ(plan.items.size(), 6u);
        EXPECT_EQ(plan.items[0].label, L"SealBox [DEV]: 智能解压到此文件夹");
        EXPECT_EQ(plan.items[4].label, L"SealBox [DEV]: 压缩到此文件夹 (Batch.7z)");
    }

    // Non-archive / mixed files dragged onto folder -> compress options only
    {
        const MenuPlan plan = BuildDragDropMenuPlan(
            {L"C:\\Work\\report.pdf"},
            L"D:\\Out",
            L"release");
        EXPECT_EQ(plan.kind, SelectionKind::NonArchiveOrMixed);
        EXPECT_EQ(plan.items.size(), 2u);
        EXPECT_EQ(plan.items[0].verb, Verb::QuickCompress7z);
        EXPECT_EQ(plan.items[0].label, L"SealBox: 压缩到此文件夹 (report.7z)");
        EXPECT_EQ(plan.items[1].verb, Verb::CompressDialog);
        EXPECT_EQ(plan.items[1].label, L"SealBox: 添加到此文件夹的压缩包...");
    }

    // Single directory named like an archive dragged -> compress only
    {
        const MenuPlan plan = BuildDragDropMenuPlan(
            {L"C:\\Work\\folder.zip"},
            L"D:\\Out",
            L"release",
            true);
        EXPECT_EQ(plan.kind, SelectionKind::NonArchiveOrMixed);
        EXPECT_EQ(plan.items.size(), 2u);
        EXPECT_EQ(plan.items[0].label, L"SealBox: 压缩到此文件夹 (folder.zip.7z)");
    }

    // Direct launch spec with --output-dir (including drive root trailing backslash escaping!)
    {
        const LaunchSpec spec = BuildLaunchSpec(
            L"C:\\SealBox\\sealbox-desktop.exe",
            Verb::SmartExtract,
            {L"C:\\src\\-dash.7z"},
            L"",
            L"D:\\Drop Folder");
        EXPECT_FALSE(spec.use_list_file);
        EXPECT_EQ(
            spec.command_line,
            L"\"C:\\SealBox\\sealbox-desktop.exe\" --smart-extract --output-dir \"D:\\Drop Folder\" "
            L"-- \"C:\\src\\-dash.7z\"");

        const LaunchSpec root_spec = BuildLaunchSpec(
            L"C:\\SealBox\\sealbox-desktop.exe",
            Verb::ExtractHere,
            {L"C:\\src\\a.zip"},
            L"",
            L"D:\\");
        EXPECT_EQ(
            root_spec.command_line,
            L"\"C:\\SealBox\\sealbox-desktop.exe\" --extract-here --output-dir \"D:\\\\\" "
            L"-- \"C:\\src\\a.zip\"");
    }

    // List-file launch spec with --output-dir (> 4 paths)
    {
        const std::vector<std::wstring> many = {
            L"C:\\a\\1.7z", L"C:\\a\\2.7z", L"C:\\a\\3.7z", L"C:\\a\\4.7z", L"C:\\a\\5.7z",
        };
        const LaunchSpec spec = BuildLaunchSpec(
            L"C:\\SealBox\\sealbox-desktop.exe",
            Verb::ExtractToFolder,
            many,
            L"C:\\Temp\\sealbox_sel_9_8_7.txt",
            L"E:\\Dest Dir");
        EXPECT_TRUE(spec.use_list_file);
        EXPECT_EQ(
            spec.command_line,
            L"\"C:\\SealBox\\sealbox-desktop.exe\" --extract-to-folder --output-dir \"E:\\Dest Dir\" "
            L"--delete-list-file --list-file \"C:\\Temp\\sealbox_sel_9_8_7.txt\"");
    }
}

void TestQuotingAndLaunchSpec() {
    EXPECT_EQ(QuoteWindowsArg(L"C:\\Program Files\\SealBox\\sealbox-desktop.exe"),
              L"\"C:\\Program Files\\SealBox\\sealbox-desktop.exe\"");
    EXPECT_EQ(QuoteWindowsArg(L"C:\\"), L"\"C:\\\\\"");
    EXPECT_EQ(QuoteWindowsArg(L"foo\"bar"), L"\"foo\\\"bar\"");
    EXPECT_EQ(QuoteWindowsArg(L"foo\\\"bar"), L"\"foo\\\\\\\"bar\"");
    EXPECT_EQ(QuoteWindowsArg(L"trailing\\\\"), L"\"trailing\\\\\\\\\"");
    EXPECT_EQ(QuoteWindowsArg(L"-leading-dash.7z"), L"\"-leading-dash.7z\"");

    EXPECT_EQ(EscapeMenuMnemonic(L"R&D & QA"), L"R&&D && QA");

    // Direct launch (<= 4 paths, <= 2048 chars)
    {
        const std::vector<std::wstring> paths = {
            L"C:\\My Docs\\-dash.7z",
            L"C:\\My Docs\\file 2.zip",
        };
        const LaunchSpec spec = BuildLaunchSpec(
            L"C:\\Program Files\\SealBox\\sealbox-desktop.exe",
            Verb::SmartExtract,
            paths);
        EXPECT_FALSE(spec.use_list_file);
        EXPECT_TRUE(spec.list_file_utf8.empty());
        EXPECT_EQ(
            spec.command_line,
            L"\"C:\\Program Files\\SealBox\\sealbox-desktop.exe\" --smart-extract -- "
            L"\"C:\\My Docs\\-dash.7z\" \"C:\\My Docs\\file 2.zip\"");
    }

    // List-file launch (> 4 paths)
    {
        const std::vector<std::wstring> paths = {
            L"C:\\测试\\1.txt",
            L"C:\\测试\\2.txt",
            L"C:\\测试\\3.txt",
            L"C:\\测试\\4.txt",
            L"C:\\测试\\5.txt",
        };
        const LaunchSpec spec = BuildLaunchSpec(
            L"C:\\SealBox\\sealbox-desktop.exe",
            Verb::QuickCompress7z,
            paths,
            L"C:\\Temp\\sealbox_sel_1_2_0.txt");
        EXPECT_TRUE(spec.use_list_file);
        EXPECT_EQ(
            spec.command_line,
            L"\"C:\\SealBox\\sealbox-desktop.exe\" --quick-compress-7z --delete-list-file "
            L"--list-file \"C:\\Temp\\sealbox_sel_1_2_0.txt\"");

        // Verify UTF-8 without BOM and exact LF line endings.
        EXPECT_FALSE(spec.list_file_utf8.size() >= 3 &&
                     static_cast<unsigned char>(spec.list_file_utf8[0]) == 0xEF &&
                     static_cast<unsigned char>(spec.list_file_utf8[1]) == 0xBB &&
                     static_cast<unsigned char>(spec.list_file_utf8[2]) == 0xBF);
        const std::string expected_utf8 =
            "C:\\\xE6\xB5\x8B\xE8\xAF\x95\\1.txt\n"
            "C:\\\xE6\xB5\x8B\xE8\xAF\x95\\2.txt\n"
            "C:\\\xE6\xB5\x8B\xE8\xAF\x95\\3.txt\n"
            "C:\\\xE6\xB5\x8B\xE8\xAF\x95\\4.txt\n"
            "C:\\\xE6\xB5\x8B\xE8\xAF\x95\\5.txt\n";
        EXPECT_EQ(spec.list_file_utf8, expected_utf8);
    }

    // List-file launch triggered by long command line (> 2048 chars even with 2 paths)
    {
        const std::wstring long_path = L"C:\\" + std::wstring(1100, L'x') + L".7z";
        const LaunchSpec spec = BuildLaunchSpec(
            L"C:\\SealBox\\sealbox-desktop.exe",
            Verb::TestArchive,
            {long_path, long_path},
            L"C:\\Temp\\sel.txt");
        EXPECT_TRUE(spec.use_list_file);
        EXPECT_TRUE(spec.command_line.find(L"--test --delete-list-file --list-file") !=
                    std::wstring::npos);
    }
}

void TestVerbRoundTrip() {
    const std::vector<Verb> verbs = {
        Verb::Open,
        Verb::SmartExtract,
        Verb::ExtractHere,
        Verb::ExtractToFolder,
        Verb::ExtractDialog,
        Verb::TestArchive,
        Verb::CompressDialog,
        Verb::QuickCompress7z,
        Verb::QuickCompressZip,
        Verb::Hash,
    };

    for (Verb v : verbs) {
        EXPECT_FALSE(VerbToCliFlag(v).empty());
        const auto canonical = VerbToCanonicalName(v);
        const auto parsed = ParseCanonicalVerb(canonical);
        EXPECT_TRUE(parsed.has_value());
        if (parsed.has_value()) {
            EXPECT_EQ(*parsed, v);
        }
    }
    EXPECT_FALSE(ParseCanonicalVerb(L"sealbox.unknown").has_value());
}

#ifdef _WIN32
class MockDropDataObject final : public IDataObject {
public:
    explicit MockDropDataObject(const std::vector<std::wstring>& files) : files_(files) {}

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IDataObject)) {
            *ppv = static_cast<IDataObject*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++ref_; }
    IFACEMETHODIMP_(ULONG) Release() override {
        const ULONG c = --ref_;
        if (c == 0) delete this;
        return c;
    }

    IFACEMETHODIMP GetData(FORMATETC* fmt, STGMEDIUM* stg) override {
        if (!fmt || !stg || fmt->cfFormat != CF_HDROP || (fmt->tymed & TYMED_HGLOBAL) == 0) {
            return DV_E_FORMATETC;
        }
        std::size_t chars = 1; // final double-null
        for (const auto& f : files_) {
            chars += f.size() + 1;
        }
        const std::size_t total_bytes = sizeof(DROPFILES) + chars * sizeof(wchar_t);
        HGLOBAL hmem = GlobalAlloc(GHND, total_bytes);
        if (!hmem) return E_OUTOFMEMORY;

        auto* df = static_cast<DROPFILES*>(GlobalLock(hmem));
        df->pFiles = sizeof(DROPFILES);
        df->fWide = TRUE;
        wchar_t* dst = reinterpret_cast<wchar_t*>(reinterpret_cast<char*>(df) + sizeof(DROPFILES));
        for (const auto& f : files_) {
            std::wmemcpy(dst, f.c_str(), f.size() + 1);
            dst += f.size() + 1;
        }
        *dst = L'\0';
        GlobalUnlock(hmem);

        stg->tymed = TYMED_HGLOBAL;
        stg->hGlobal = hmem;
        stg->pUnkForRelease = nullptr;
        return S_OK;
    }

    IFACEMETHODIMP GetDataHere(FORMATETC*, STGMEDIUM*) override { return E_NOTIMPL; }
    IFACEMETHODIMP QueryGetData(FORMATETC*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetCanonicalFormatEtc(FORMATETC*, FORMATETC*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetData(FORMATETC*, STGMEDIUM*, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP EnumFormatEtc(DWORD, IEnumFORMATETC**) override { return E_NOTIMPL; }
    IFACEMETHODIMP DAdvise(FORMATETC*, DWORD, IAdviseSink*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP DUnadvise(DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP EnumDAdvise(IEnumSTATDATA**) override { return E_NOTIMPL; }

private:
    ULONG ref_ = 1;
    std::vector<std::wstring> files_;
};

void TestComDllSmoke() {
    wchar_t exe_path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }
    std::wstring dll_path(exe_path, len);
    const std::size_t slash = dll_path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return;
    }
    dll_path.resize(slash + 1);
    dll_path += L"sealbox_shell.dll";

    HMODULE mod = LoadLibraryW(dll_path.c_str());
    EXPECT_TRUE(mod != nullptr);
    if (!mod) {
        return;
    }

    using FnGetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
    using FnCanUnloadNow = HRESULT(STDAPICALLTYPE*)();
    auto fn_get = reinterpret_cast<FnGetClassObject>(GetProcAddress(mod, "DllGetClassObject"));
    auto fn_unload = reinterpret_cast<FnCanUnloadNow>(GetProcAddress(mod, "DllCanUnloadNow"));
    EXPECT_TRUE(fn_get != nullptr);
    EXPECT_TRUE(fn_unload != nullptr);

    if (fn_get && fn_unload) {
        EXPECT_EQ(fn_unload(), S_OK);

        IClassFactory* factory = nullptr;
        EXPECT_EQ(fn_get(CLSID_SealBoxShell, IID_IClassFactory, reinterpret_cast<void**>(&factory)),
                  S_OK);
        EXPECT_TRUE(factory != nullptr);
        EXPECT_EQ(fn_unload(), S_FALSE);

        if (factory) {
            IShellExtInit* ext_init = nullptr;
            EXPECT_EQ(
                factory->CreateInstance(
                    nullptr, IID_IShellExtInit, reinterpret_cast<void**>(&ext_init)),
                S_OK);
            EXPECT_TRUE(ext_init != nullptr);

            if (ext_init) {
                // Empty drop object must return E_INVALIDARG
                auto* empty_data = new MockDropDataObject({});
                EXPECT_EQ(ext_init->Initialize(nullptr, empty_data, nullptr), E_INVALIDARG);
                empty_data->Release();

                // Single archive drop object
                auto* archive_data = new MockDropDataObject({L"C:\\demo\\pkg.tar.gz"});
                EXPECT_EQ(ext_init->Initialize(nullptr, archive_data, nullptr), S_OK);
                archive_data->Release();

                IContextMenu* ctx_menu = nullptr;
                EXPECT_EQ(
                    ext_init->QueryInterface(
                        IID_IContextMenu, reinterpret_cast<void**>(&ctx_menu)),
                    S_OK);
                EXPECT_TRUE(ctx_menu != nullptr);

                if (ctx_menu) {
                    HMENU menu = CreatePopupMenu();
                    EXPECT_TRUE(menu != nullptr);

                    // CMF_DEFAULTONLY must insert 0 items
                    const HRESULT hr_default =
                        ctx_menu->QueryContextMenu(menu, 0, 100, 200, CMF_DEFAULTONLY);
                    EXPECT_EQ(hr_default, MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0));
                    EXPECT_EQ(GetMenuItemCount(menu), 0);

                    // Normal query must insert commands cleanly
                    const HRESULT hr_normal =
                        ctx_menu->QueryContextMenu(menu, 0, 100, 200, CMF_NORMAL);
                    EXPECT_TRUE(SUCCEEDED(hr_normal));
                    const UINT cmd_count = HRESULT_CODE(hr_normal);
                    EXPECT_EQ(cmd_count, 8u); // 8 verbs + 1 separator for single archive
                    EXPECT_TRUE(GetMenuItemCount(menu) >= 1);

                    // GetCommandString GCS_VERBW and GCS_HELPTEXTW
                    wchar_t verb_buf[64]{};
                    EXPECT_EQ(
                        ctx_menu->GetCommandString(
                            0, GCS_VERBW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                        S_OK);
                    EXPECT_EQ(std::wstring(verb_buf), L"sealbox.open");

                    wchar_t help_buf[128]{};
                    EXPECT_EQ(
                        ctx_menu->GetCommandString(
                            1, GCS_HELPTEXTW, nullptr, reinterpret_cast<CHAR*>(help_buf), 128),
                        S_OK);
                    EXPECT_FALSE(std::wstring(help_buf).empty());

                    // Out-of-range idCmd must return E_INVALIDARG for verb/help, S_FALSE for validate
                    EXPECT_EQ(
                        ctx_menu->GetCommandString(
                            99, GCS_VERBW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                        E_INVALIDARG);
                    EXPECT_EQ(
                        ctx_menu->GetCommandString(
                            99, GCS_VALIDATEW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                        S_FALSE);
                    EXPECT_EQ(
                        ctx_menu->GetCommandString(
                            99, GCS_VALIDATEA, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                        S_FALSE);
                    EXPECT_EQ(
                        ctx_menu->GetCommandString(
                            0, GCS_VALIDATEW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                        S_OK);

                    // Regression test (P0 #2): CMINVOKECOMMANDINFOEX with CMIC_MASK_UNICODE,
                    // lpVerb == nullptr, and lpVerbW set to an unknown verb MUST return
                    // E_INVALIDARG instead of treating lpVerb == nullptr as offset 0.
                    {
                        CMINVOKECOMMANDINFOEX ici{};
                        ici.cbSize = sizeof(ici);
                        ici.fMask = CMIC_MASK_UNICODE | CMIC_MASK_FLAG_NO_UI;
                        ici.lpVerb = nullptr;
                        ici.lpVerbW = L"sealbox.invalid_verb";
                        EXPECT_EQ(
                            ctx_menu->InvokeCommand(reinterpret_cast<LPCMINVOKECOMMANDINFO>(&ici)),
                            E_INVALIDARG);
                    }

                    // Truncating id_cmd_last right at the separator boundary (6 items: offsets 0..5)
                    // must NOT leave a dangling trailing separator in the menu.
                    {
                        HMENU trunc_menu = CreatePopupMenu();
                        EXPECT_TRUE(trunc_menu != nullptr);
                        const HRESULT hr_trunc =
                            ctx_menu->QueryContextMenu(trunc_menu, 0, 100, 105, CMF_NORMAL);
                        EXPECT_TRUE(SUCCEEDED(hr_trunc));
                        EXPECT_EQ(HRESULT_CODE(hr_trunc), 6u);

                        HMENU inspect_menu = trunc_menu;
                        if (GetMenuItemCount(trunc_menu) == 1) {
                            HMENU sub = GetSubMenu(trunc_menu, 0);
                            if (sub) {
                                inspect_menu = sub;
                            }
                        }
                        const int item_count = GetMenuItemCount(inspect_menu);
                        EXPECT_EQ(item_count, 6);
                        if (item_count > 0) {
                            MENUITEMINFOW last_mii{};
                            last_mii.cbSize = sizeof(last_mii);
                            last_mii.fMask = MIIM_FTYPE;
                            EXPECT_TRUE(GetMenuItemInfoW(
                                inspect_menu, static_cast<UINT>(item_count - 1), TRUE, &last_mii) != 0);
                            EXPECT_EQ(last_mii.fType & MFT_SEPARATOR, 0u);
                        }
                        DestroyMenu(trunc_menu);
                    }

                    DestroyMenu(menu);
                    ctx_menu->Release();
                }

                ext_init->Release();
            }

            // Regression test (P0 #2 + P1 #7): on an uninitialized IContextMenu (no selection),
            // Unicode lpVerbW == L"sealbox.open" with lpVerb == nullptr must resolve the canonical
            // verb (not offset 0) and return E_UNEXPECTED because selected_paths_ is empty,
            // while an invalid lpVerbW returns E_INVALIDARG.
            {
                IContextMenu* uninit_menu = nullptr;
                EXPECT_EQ(
                    factory->CreateInstance(
                        nullptr, IID_IContextMenu, reinterpret_cast<void**>(&uninit_menu)),
                    S_OK);
                EXPECT_TRUE(uninit_menu != nullptr);
                if (uninit_menu) {
                    CMINVOKECOMMANDINFOEX ici_valid{};
                    ici_valid.cbSize = sizeof(ici_valid);
                    ici_valid.fMask = CMIC_MASK_UNICODE | CMIC_MASK_FLAG_NO_UI;
                    ici_valid.lpVerb = nullptr;
                    ici_valid.lpVerbW = L"sealbox.open";
                    EXPECT_EQ(
                        uninit_menu->InvokeCommand(
                            reinterpret_cast<LPCMINVOKECOMMANDINFO>(&ici_valid)),
                        E_UNEXPECTED);

                    CMINVOKECOMMANDINFOEX ici_smart{};
                    ici_smart.cbSize = sizeof(ici_smart);
                    ici_smart.fMask = CMIC_MASK_UNICODE | CMIC_MASK_FLAG_NO_UI;
                    ici_smart.lpVerb = nullptr;
                    ici_smart.lpVerbW = L"sealbox.smart_extract";
                    EXPECT_EQ(
                        uninit_menu->InvokeCommand(
                            reinterpret_cast<LPCMINVOKECOMMANDINFO>(&ici_smart)),
                        E_UNEXPECTED);

                    CMINVOKECOMMANDINFOEX ici_invalid{};
                    ici_invalid.cbSize = sizeof(ici_invalid);
                    ici_invalid.fMask = CMIC_MASK_UNICODE | CMIC_MASK_FLAG_NO_UI;
                    ici_invalid.lpVerb = nullptr;
                    ici_invalid.lpVerbW = L"sealbox.not_a_real_verb";
                    EXPECT_EQ(
                        uninit_menu->InvokeCommand(
                            reinterpret_cast<LPCMINVOKECOMMANDINFO>(&ici_invalid)),
                        E_INVALIDARG);

                    uninit_menu->Release();
                }
            }

            factory->Release();
        }

        // Right-Drag (DragDropHandlers) live COM smoke test: IShellExtInit::Initialize with real pidl_folder
        {
            IClassFactory* dd_factory = nullptr;
            EXPECT_EQ(
                fn_get(CLSID_SealBoxShell, IID_IClassFactory, reinterpret_cast<void**>(&dd_factory)),
                S_OK);
            if (dd_factory) {
                IShellExtInit* dd_init = nullptr;
                EXPECT_EQ(
                    dd_factory->CreateInstance(
                        nullptr, IID_IShellExtInit, reinterpret_cast<void**>(&dd_init)),
                    S_OK);
                if (dd_init) {
                    wchar_t temp_dir[MAX_PATH]{};
                    const DWORD tlen = GetTempPathW(MAX_PATH, temp_dir);
                    EXPECT_TRUE(tlen > 0 && tlen < MAX_PATH);
                    PIDLIST_ABSOLUTE folder_pidl = ILCreateFromPathW(temp_dir);
                    EXPECT_TRUE(folder_pidl != nullptr);

                    if (folder_pidl) {
                        // 1. Archive right-drag onto folder -> 5 verbs (+ 1 separator), flat top-level
                        auto* arc_drag = new MockDropDataObject({L"C:\\demo\\bundle.7z"});
                        EXPECT_EQ(dd_init->Initialize(folder_pidl, arc_drag, nullptr), S_OK);
                        arc_drag->Release();

                        IContextMenu* dd_menu = nullptr;
                        EXPECT_EQ(
                            dd_init->QueryInterface(
                                IID_IContextMenu, reinterpret_cast<void**>(&dd_menu)),
                            S_OK);
                        if (dd_menu) {
                            HMENU hmenu = CreatePopupMenu();
                            EXPECT_TRUE(hmenu != nullptr);
                            const HRESULT hr_dd =
                                dd_menu->QueryContextMenu(hmenu, 0, 200, 300, CMF_NORMAL);
                            EXPECT_TRUE(SUCCEEDED(hr_dd));
                            EXPECT_EQ(HRESULT_CODE(hr_dd), 5u); // 3 extract + 2 compress verbs
                            EXPECT_EQ(GetMenuItemCount(hmenu), 6); // 5 items + 1 separator (flat)

                            wchar_t verb_buf[64]{};
                            EXPECT_EQ(
                                dd_menu->GetCommandString(
                                    0, GCS_VERBW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                                S_OK);
                            EXPECT_EQ(std::wstring(verb_buf), L"sealbox.smart_extract");
                            EXPECT_EQ(
                                dd_menu->GetCommandString(
                                    3, GCS_VERBW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                                S_OK);
                            EXPECT_EQ(std::wstring(verb_buf), L"sealbox.quick_compress_7z");
                            EXPECT_EQ(
                                dd_menu->GetCommandString(
                                    4, GCS_VERBW, nullptr, reinterpret_cast<CHAR*>(verb_buf), 64),
                                S_OK);
                            EXPECT_EQ(std::wstring(verb_buf), L"sealbox.compress_dialog");

                            // 2. Non-archive right-drag onto folder -> 2 compress verbs
                            auto* txt_drag = new MockDropDataObject({L"C:\\demo\\notes.txt"});
                            EXPECT_EQ(dd_init->Initialize(folder_pidl, txt_drag, nullptr), S_OK);
                            txt_drag->Release();

                            HMENU hmenu2 = CreatePopupMenu();
                            const HRESULT hr_dd2 =
                                dd_menu->QueryContextMenu(hmenu2, 0, 200, 300, CMF_NORMAL);
                            EXPECT_TRUE(SUCCEEDED(hr_dd2));
                            EXPECT_EQ(HRESULT_CODE(hr_dd2), 2u);
                            EXPECT_EQ(GetMenuItemCount(hmenu2), 2);

                            // 3. Re-initializing with pidl_folder == nullptr resets to normal right-click!
                            auto* normal_click = new MockDropDataObject({L"C:\\demo\\notes.txt"});
                            EXPECT_EQ(dd_init->Initialize(nullptr, normal_click, nullptr), S_OK);
                            normal_click->Release();

                            HMENU hmenu3 = CreatePopupMenu();
                            const HRESULT hr_norm =
                                dd_menu->QueryContextMenu(hmenu3, 0, 200, 300, CMF_NORMAL);
                            EXPECT_TRUE(SUCCEEDED(hr_norm));
                            EXPECT_EQ(HRESULT_CODE(hr_norm), 4u); // 4 normal non-archive verbs

                            DestroyMenu(hmenu3);
                            DestroyMenu(hmenu2);
                            DestroyMenu(hmenu);
                            dd_menu->Release();
                        }

                        ILFree(folder_pidl);
                    }
                    dd_init->Release();
                }
                dd_factory->Release();
            }
        }

        // All COM references released -> DllCanUnloadNow must return S_OK
        EXPECT_EQ(fn_unload(), S_OK);
    }

    FreeLibrary(mod);
}
#endif

} // namespace

int main() {
    TestArchiveExtensionClassifier();
    TestExtractFolderNameDerivation();
    TestQuickArchiveStemDerivation();
    TestMenuPlansAndFlavors();
    TestDragDropMenuPlansAndOutputDir();
    TestQuotingAndLaunchSpec();
    TestVerbRoundTrip();
#ifdef _WIN32
    TestComDllSmoke();
#endif

    if (g_failures == 0) {
        std::cout << "All sealbox_shell_tests passed!\n";
        return EXIT_SUCCESS;
    }
    std::cerr << g_failures << " test assertion(s) failed.\n";
    return EXIT_FAILURE;
}
