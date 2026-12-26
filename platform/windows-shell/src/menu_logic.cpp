#include "menu_logic.hpp"

#include <algorithm>
#include <array>

namespace sealbox::shell {
namespace {

constexpr wchar_t AsciiLower(wchar_t ch) noexcept {
    return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch - L'A' + L'a') : ch;
}

bool AsciiEqualsIgnoreCase(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (AsciiLower(a[i]) != AsciiLower(b[i])) {
            return false;
        }
    }
    return true;
}

bool AsciiEndsWithIgnoreCase(std::wstring_view text, std::wstring_view suffix) noexcept {
    if (text.size() < suffix.size()) {
        return false;
    }
    return AsciiEqualsIgnoreCase(text.substr(text.size() - suffix.size()), suffix);
}

bool IsPathSep(wchar_t ch) noexcept {
    return ch == L'\\' || ch == L'/';
}

bool IsAsciiDigit(wchar_t ch) noexcept {
    return ch >= L'0' && ch <= L'9';
}

std::wstring_view StripTrailingSeparators(std::wstring_view path) noexcept {
    while (!path.empty() && IsPathSep(path.back())) {
        path.remove_suffix(1);
    }
    return path;
}

std::wstring_view ExtractBaseName(std::wstring_view path) noexcept {
    path = StripTrailingSeparators(path);
    if (path.empty()) {
        return {};
    }
    const std::size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring_view::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

std::wstring_view ExtractParentName(std::wstring_view path) noexcept {
    path = StripTrailingSeparators(path);
    if (path.empty()) {
        return {};
    }
    const std::size_t sep = path.find_last_of(L"\\/");
    if (sep == std::wstring_view::npos) {
        return {};
    }
    const std::wstring_view parent = StripTrailingSeparators(path.substr(0, sep));
    if (parent.empty()) {
        return {};
    }
    const std::wstring_view parent_base = ExtractBaseName(parent);
    // Reject drive roots like "C:" or extended prefix markers.
    if (parent_base.empty() || parent_base.back() == L':') {
        return {};
    }
    // Reject UNC server root (e.g. \\server\file -> parent is \\server).
    if (parent.size() >= 2 && IsPathSep(parent[0]) && IsPathSep(parent[1])) {
        const std::wstring_view after_unc = parent.substr(2);
        if (after_unc.find_first_of(L"\\/") == std::wstring_view::npos) {
            return {};
        }
    }
    return parent_base;
}

bool IsDriveRootToken(std::wstring_view name) noexcept {
    return name.size() == 2 && name[1] == L':';
}

std::wstring_view StripLastExtension(std::wstring_view filename) noexcept {
    const std::size_t dot = filename.find_last_of(L'.');
    if (dot == std::wstring_view::npos || dot == 0) {
        return filename;
    }
    return filename.substr(0, dot);
}

std::wstring_view StripCompoundArchiveSuffix(std::wstring_view filename) noexcept {
    static constexpr std::array<std::wstring_view, 10> kCompoundSuffixes = {
        L".tar.gz",
        L".tar.zst",
        L".tar.xz",
        L".tar.bz2",
        L".tar.lz4",
        L".tar.lz5",
        L".tar.br",
        L".7z.001",
        L".zip.001",
        L".rar.001",
    };

    for (std::wstring_view suffix : kCompoundSuffixes) {
        if (filename.size() > suffix.size() && AsciiEndsWithIgnoreCase(filename, suffix)) {
            return filename.substr(0, filename.size() - suffix.size());
        }
    }

    // Match ".part<digits>.rar" (e.g., ".part1.rar", ".part01.rar", ".part001.rar").
    constexpr std::wstring_view kRar = L".rar";
    constexpr std::wstring_view kPart = L".part";
    if (filename.size() > kPart.size() + kRar.size() + 1 &&
        AsciiEndsWithIgnoreCase(filename, kRar)) {
        const std::wstring_view before_rar = filename.substr(0, filename.size() - kRar.size());
        std::size_t idx = before_rar.size();
        while (idx > 0 && IsAsciiDigit(before_rar[idx - 1])) {
            --idx;
        }
        if (idx < before_rar.size() && idx > kPart.size()) {
            const std::wstring_view part_slice = before_rar.substr(idx - kPart.size(), kPart.size());
            if (AsciiEqualsIgnoreCase(part_slice, kPart)) {
                return before_rar.substr(0, idx - kPart.size());
            }
        }
    }

    return StripLastExtension(filename);
}

void AppendUtf8CodePoint(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        // Replacement character U+FFFD for invalid code points.
        out.append("\xEF\xBF\xBD");
    }
}

void AddAction(
    std::vector<MenuItem>& items,
    Verb verb,
    std::wstring_view label,
    std::wstring_view help_text) {
    MenuItem item;
    item.is_separator = false;
    item.verb = verb;
    item.label.assign(label);
    item.help_text.assign(help_text);
    items.push_back(std::move(item));
}

void AddSeparator(std::vector<MenuItem>& items) {
    MenuItem item;
    item.is_separator = true;
    items.push_back(std::move(item));
}

std::wstring JoinLabel(
    std::wstring_view a,
    std::wstring_view b,
    std::wstring_view c = {},
    std::wstring_view d = {}) {
    std::wstring out;
    out.reserve(a.size() + b.size() + c.size() + d.size());
    out.append(a);
    out.append(b);
    out.append(c);
    out.append(d);
    return out;
}

bool IsAllArchivesSelection(
    const std::vector<std::wstring>& selection,
    bool single_is_directory) {
    if (selection.size() == 1) {
        return !single_is_directory && IsArchivePath(selection[0]);
    }
    return std::all_of(selection.begin(), selection.end(), [](const std::wstring& p) {
        return IsArchivePath(p);
    });
}

} // namespace

bool IsArchivePath(std::wstring_view path) {
    if (path.empty() || IsPathSep(path.back())) {
        return false;
    }

    const std::wstring_view name = ExtractBaseName(path);
    const std::size_t dot = name.find_last_of(L'.');
    if (dot == std::wstring_view::npos || dot == 0) {
        return false;
    }

    const std::wstring_view ext = name.substr(dot);
    static constexpr std::array<std::wstring_view, 24> kArchiveExts = {
        L".7z",
        L".zip",
        L".rar",
        L".tar",
        L".gz",
        L".tgz",
        L".bz2",
        L".tbz2",
        L".xz",
        L".txz",
        L".zst",
        L".tzst",
        L".lz4",
        L".lz5",
        L".liz",
        L".br",
        L".cab",
        L".iso",
        L".wim",
        L".001",
        L".r00",
        L".cbz",
        L".cbr",
        L".cb7",
    };

    for (std::wstring_view candidate : kArchiveExts) {
        if (AsciiEqualsIgnoreCase(ext, candidate)) {
            return true;
        }
    }
    return false;
}

bool IsFlatMenuStyle(std::wstring_view menu_style) {
    return AsciiEqualsIgnoreCase(menu_style, kStyleFlat);
}

std::wstring ResolveRootTitle(std::wstring_view build_flavor) {
    if (AsciiEqualsIgnoreCase(build_flavor, kFlavorDebug)) {
        return std::wstring(kRootTitleDebug);
    }
    return std::wstring(kRootTitleRelease);
}

std::wstring TruncateDisplayLabel(std::wstring_view text, std::size_t max_units) {
    if (text.size() <= max_units) {
        return std::wstring(text);
    }
    if (max_units <= 3) {
        return std::wstring(max_units, L'.');
    }

    std::size_t keep = max_units - 3;
    if constexpr (sizeof(wchar_t) == 2) {
        // Avoid splitting a UTF-16 surrogate pair at the truncation boundary.
        const auto last_unit = static_cast<std::uint16_t>(text[keep - 1]);
        if (last_unit >= 0xD800u && last_unit <= 0xDBFFu) {
            --keep;
        }
    }

    std::wstring result;
    result.reserve(keep + 3);
    result.append(text.substr(0, keep));
    result.append(L"...");
    return result;
}

std::wstring EscapeMenuMnemonic(std::wstring_view text) {
    std::wstring out;
    out.reserve(text.size());
    for (wchar_t ch : text) {
        if (ch == L'&') {
            out.push_back(L'&');
        }
        out.push_back(ch);
    }
    return out;
}

std::wstring DeriveExtractFolderName(std::wstring_view path, std::size_t max_len) {
    const std::wstring_view base = ExtractBaseName(path);
    if (base.empty() || IsDriveRootToken(base)) {
        return L"archive";
    }

    std::wstring_view stem = StripCompoundArchiveSuffix(base);
    // Trim trailing dots/spaces which Windows forbids at the end of folder names.
    while (!stem.empty() && (stem.back() == L'.' || stem.back() == L' ')) {
        stem.remove_suffix(1);
    }
    if (stem.empty()) {
        return L"archive";
    }
    return TruncateDisplayLabel(stem, max_len);
}

std::wstring DeriveQuickArchiveStem(
    const std::vector<std::wstring>& selection,
    bool single_is_directory,
    std::size_t max_len) {
    if (selection.empty()) {
        return L"archive";
    }

    std::wstring_view stem;
    if (selection.size() == 1) {
        const std::wstring_view base = ExtractBaseName(selection[0]);
        if (!base.empty() && !IsDriveRootToken(base)) {
            stem = single_is_directory ? base : StripLastExtension(base);
        }
    } else {
        stem = ExtractParentName(selection[0]);
    }

    while (!stem.empty() && (stem.back() == L'.' || stem.back() == L' ')) {
        stem.remove_suffix(1);
    }
    if (stem.empty()) {
        return L"archive";
    }
    return TruncateDisplayLabel(stem, max_len);
}

MenuPlan BuildMenuPlan(
    const std::vector<std::wstring>& selection,
    std::wstring_view build_flavor,
    bool single_is_directory) {
    MenuPlan plan;
    plan.root_title = ResolveRootTitle(build_flavor);

    if (selection.empty()) {
        plan.kind = SelectionKind::Empty;
        return plan;
    }

    const bool all_archives = IsAllArchivesSelection(selection, single_is_directory);
    const std::wstring stem = DeriveQuickArchiveStem(selection, single_is_directory, 36);

    if (all_archives && selection.size() == 1) {
        plan.kind = SelectionKind::SingleArchive;
        const std::wstring folder = DeriveExtractFolderName(selection[0], 40);

        plan.items.reserve(9);
        AddAction(plan.items, Verb::Open, L"用 SealBox 打开", L"Open archive in SealBox");
        AddAction(plan.items, Verb::SmartExtract, L"智能解压（推荐）", L"Smart extract archive with SealBox");
        AddAction(plan.items, Verb::ExtractHere, L"解压到当前文件夹", L"Extract files to the current folder");
        AddAction(plan.items, Verb::ExtractToFolder, JoinLabel(L"解压到 \"", folder, L"\\\""), L"Extract files into a dedicated subfolder");
        AddAction(plan.items, Verb::ExtractDialog, L"解压到...", L"Choose destination folder and extraction options");
        AddAction(plan.items, Verb::TestArchive, L"校验完整性", L"Test archive integrity");
        AddSeparator(plan.items);
        AddAction(plan.items, Verb::CompressDialog, L"添加到压缩包...", L"Configure archive format and compression options");
        AddAction(plan.items, Verb::QuickCompress7z, JoinLabel(L"压缩为 \"", stem, L".7z\""), L"Quickly compress selection into a .7z archive");
    } else if (all_archives) {
        plan.kind = SelectionKind::MultipleArchives;

        plan.items.reserve(8);
        AddAction(plan.items, Verb::SmartExtract, L"智能解压所选归档", L"Smart extract all selected archives");
        AddAction(plan.items, Verb::ExtractToFolder, L"解压到各自文件夹", L"Extract each archive into its own folder");
        AddAction(plan.items, Verb::ExtractHere, L"解压到当前文件夹", L"Extract all selected archives here");
        AddAction(plan.items, Verb::TestArchive, L"校验所选归档", L"Test integrity of selected archives");
        AddSeparator(plan.items);
        AddAction(plan.items, Verb::CompressDialog, L"添加到压缩包...", L"Configure archive format and compression options");
        AddAction(plan.items, Verb::QuickCompress7z, JoinLabel(L"压缩为 \"", stem, L".7z\""), L"Quickly compress selection into a .7z archive");
        AddAction(plan.items, Verb::QuickCompressZip, JoinLabel(L"压缩为 \"", stem, L".zip\""), L"Quickly compress selection into a .zip archive");
    } else {
        plan.kind = SelectionKind::NonArchiveOrMixed;

        plan.items.reserve(4);
        AddAction(plan.items, Verb::CompressDialog, L"添加到压缩包...", L"Configure archive format and compression options");
        AddAction(plan.items, Verb::QuickCompress7z, JoinLabel(L"压缩为 \"", stem, L".7z\""), L"Quickly compress selection into a .7z archive");
        AddAction(plan.items, Verb::QuickCompressZip, JoinLabel(L"压缩为 \"", stem, L".zip\""), L"Quickly compress selection into a .zip archive");
        if (selection.size() == 1 && !single_is_directory) {
            AddAction(plan.items, Verb::Hash, L"计算文件哈希...", L"Compute hashes for the selected file");
        }
    }

    return plan;
}

MenuPlan BuildDragDropMenuPlan(
    const std::vector<std::wstring>& selection,
    std::wstring_view drop_target_dir,
    std::wstring_view build_flavor,
    bool single_is_directory) {
    MenuPlan plan;
    plan.root_title = ResolveRootTitle(build_flavor);

    if (selection.empty() || drop_target_dir.empty()) {
        plan.kind = SelectionKind::Empty;
        return plan;
    }

    const bool all_archives = IsAllArchivesSelection(selection, single_is_directory);
    const std::wstring prefix = JoinLabel(plan.root_title, L": ");
    const std::wstring stem = DeriveQuickArchiveStem(selection, single_is_directory, 36);

    if (all_archives) {
        plan.kind = (selection.size() == 1)
            ? SelectionKind::SingleArchive
            : SelectionKind::MultipleArchives;

        plan.items.reserve(6);
        AddAction(plan.items, Verb::SmartExtract, JoinLabel(prefix, L"智能解压到此文件夹"), L"Smart extract archive(s) to target folder");
        AddAction(plan.items, Verb::ExtractHere, JoinLabel(prefix, L"解压到此文件夹"), L"Extract files directly to target folder");
        AddAction(plan.items, Verb::ExtractToFolder, JoinLabel(prefix, L"解压到各自文件夹"), L"Extract each archive into its own folder inside target folder");
        AddSeparator(plan.items);
    } else {
        plan.kind = SelectionKind::NonArchiveOrMixed;
        plan.items.reserve(2);
    }

    AddAction(plan.items, Verb::QuickCompress7z, JoinLabel(prefix, L"压缩到此文件夹 (", stem, L".7z)"), L"Quickly compress selection into a .7z archive in target folder");
    AddAction(plan.items, Verb::CompressDialog, JoinLabel(prefix, L"添加到此文件夹的压缩包..."), L"Configure archive format and compression options in target folder");

    return plan;
}

std::wstring_view VerbToCliFlag(Verb verb) noexcept {
    switch (verb) {
        case Verb::Open: return L"--open";
        case Verb::SmartExtract: return L"--smart-extract";
        case Verb::ExtractHere: return L"--extract-here";
        case Verb::ExtractToFolder: return L"--extract-to-folder";
        case Verb::ExtractDialog: return L"--extract-dialog";
        case Verb::TestArchive: return L"--test";
        case Verb::CompressDialog: return L"--compress-dialog";
        case Verb::QuickCompress7z: return L"--quick-compress-7z";
        case Verb::QuickCompressZip: return L"--quick-compress-zip";
        case Verb::Hash: return L"--hash";
    }
    return L"--open";
}

std::wstring_view VerbToCanonicalName(Verb verb) noexcept {
    switch (verb) {
        case Verb::Open: return L"sealbox.open";
        case Verb::SmartExtract: return L"sealbox.smart_extract";
        case Verb::ExtractHere: return L"sealbox.extract_here";
        case Verb::ExtractToFolder: return L"sealbox.extract_to_folder";
        case Verb::ExtractDialog: return L"sealbox.extract_dialog";
        case Verb::TestArchive: return L"sealbox.test";
        case Verb::CompressDialog: return L"sealbox.compress_dialog";
        case Verb::QuickCompress7z: return L"sealbox.quick_compress_7z";
        case Verb::QuickCompressZip: return L"sealbox.quick_compress_zip";
        case Verb::Hash: return L"sealbox.hash";
    }
    return L"sealbox.open";
}

std::optional<Verb> ParseCanonicalVerb(std::wstring_view name) noexcept {
    static constexpr std::array<Verb, 10> kAllVerbs = {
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

    for (Verb v : kAllVerbs) {
        if (AsciiEqualsIgnoreCase(name, VerbToCanonicalName(v))) {
            return v;
        }
    }
    return std::nullopt;
}

std::wstring QuoteWindowsArg(std::wstring_view arg) {
    // Follows Win32 CommandLineToArgvW / MSVC CRT argv parsing rules.
    std::wstring out;
    out.reserve(arg.size() + 2);
    out.push_back(L'"');

    std::size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(ch);
        }
    }

    if (backslashes > 0) {
        out.append(backslashes * 2, L'\\');
    }
    out.push_back(L'"');
    return out;
}

std::string WideToUtf8(std::wstring_view text) {
    std::string out;
    out.reserve(text.size());

    if constexpr (sizeof(wchar_t) == 2) {
        for (std::size_t i = 0; i < text.size(); ++i) {
            const std::uint32_t unit = static_cast<std::uint16_t>(text[i]);
            if (unit >= 0xD800u && unit <= 0xDBFFu) {
                if (i + 1 < text.size()) {
                    const std::uint32_t low = static_cast<std::uint16_t>(text[i + 1]);
                    if (low >= 0xDC00u && low <= 0xDFFFu) {
                        const std::uint32_t cp =
                            0x10000u + (((unit - 0xD800u) << 10) | (low - 0xDC00u));
                        AppendUtf8CodePoint(out, cp);
                        ++i;
                        continue;
                    }
                }
                AppendUtf8CodePoint(out, 0xFFFDu);
            } else if (unit >= 0xDC00u && unit <= 0xDFFFu) {
                AppendUtf8CodePoint(out, 0xFFFDu);
            } else {
                AppendUtf8CodePoint(out, unit);
            }
        }
    } else {
        for (wchar_t ch : text) {
            AppendUtf8CodePoint(out, static_cast<std::uint32_t>(ch));
        }
    }

    return out;
}

std::string SerializeListFileUtf8(const std::vector<std::wstring>& paths) {
    std::string out;
    std::size_t approx = 0;
    for (const auto& p : paths) {
        approx += p.size() + 1;
    }
    out.reserve(approx);

    for (const auto& p : paths) {
        out.append(WideToUtf8(p));
        out.push_back('\n');
    }
    return out;
}

std::wstring BuildListFileCommandLine(
    std::wstring_view target_exe,
    Verb verb,
    std::wstring_view list_file_path,
    std::wstring_view output_dir) {
    std::wstring cmd;
    cmd.reserve(target_exe.size() + list_file_path.size() + output_dir.size() + 80);
    cmd.append(QuoteWindowsArg(target_exe));
    cmd.push_back(L' ');
    cmd.append(VerbToCliFlag(verb));
    if (!output_dir.empty()) {
        cmd.push_back(L' ');
        cmd.append(kFlagOutputDir);
        cmd.push_back(L' ');
        cmd.append(QuoteWindowsArg(output_dir));
    }
    cmd.push_back(L' ');
    cmd.append(kFlagDeleteListFile);
    cmd.push_back(L' ');
    cmd.append(kFlagListFile);
    cmd.push_back(L' ');
    cmd.append(QuoteWindowsArg(list_file_path));
    return cmd;
}

LaunchSpec BuildLaunchSpec(
    std::wstring_view target_exe,
    Verb verb,
    const std::vector<std::wstring>& paths,
    std::wstring_view list_file_path,
    std::wstring_view output_dir) {
    LaunchSpec spec;

    if (!paths.empty() && paths.size() <= kMaxDirectPaths) {
        std::wstring direct;
        direct.reserve(target_exe.size() + output_dir.size() + 80 + paths.size() * 64);
        direct.append(QuoteWindowsArg(target_exe));
        direct.push_back(L' ');
        direct.append(VerbToCliFlag(verb));
        if (!output_dir.empty()) {
            direct.push_back(L' ');
            direct.append(kFlagOutputDir);
            direct.push_back(L' ');
            direct.append(QuoteWindowsArg(output_dir));
        }
        direct.push_back(L' ');
        direct.append(kFlagEndOfOptions);

        for (const auto& path : paths) {
            direct.push_back(L' ');
            direct.append(QuoteWindowsArg(path));
        }

        if (direct.size() <= kMaxDirectCmdLineLen) {
            spec.use_list_file = false;
            spec.command_line = std::move(direct);
            return spec;
        }
    }

    spec.use_list_file = true;
    spec.list_file_utf8 = SerializeListFileUtf8(paths);
    if (!list_file_path.empty()) {
        spec.command_line = BuildListFileCommandLine(target_exe, verb, list_file_path, output_dir);
    }
    return spec;
}

} // namespace sealbox::shell
