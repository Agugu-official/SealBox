#pragma once

#include "shell_protocol.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sealbox::shell {

enum class SelectionKind {
    Empty = 0,
    SingleArchive,
    MultipleArchives,
    NonArchiveOrMixed,
};

struct MenuItem {
    bool is_separator = false;
    Verb verb = Verb::Open;
    std::wstring label;
    std::wstring help_text;
};

struct MenuPlan {
    std::wstring root_title;
    SelectionKind kind = SelectionKind::Empty;
    std::vector<MenuItem> items;
};

struct LaunchSpec {
    bool use_list_file = false;
    std::wstring command_line;
    std::string list_file_utf8;
};

// Classification & naming helpers (pure C++, no Win32/COM/HMENU dependency).
bool IsArchivePath(std::wstring_view path);
bool IsFlatMenuStyle(std::wstring_view menu_style);
std::wstring ResolveRootTitle(std::wstring_view build_flavor);

std::wstring TruncateDisplayLabel(std::wstring_view text, std::size_t max_units);
std::wstring EscapeMenuMnemonic(std::wstring_view text);

std::wstring DeriveExtractFolderName(std::wstring_view path, std::size_t max_len = 40);
std::wstring DeriveQuickArchiveStem(
    const std::vector<std::wstring>& selection,
    bool single_is_directory = false,
    std::size_t max_len = 36);

// Dynamic menu builder shared by IContextMenu and future IExplorerCommand adapters.
MenuPlan BuildMenuPlan(
    const std::vector<std::wstring>& selection,
    std::wstring_view build_flavor,
    bool single_is_directory = false);

// Right-drag drop menu builder (DragDropHandlers targeting `drop_target_dir`).
MenuPlan BuildDragDropMenuPlan(
    const std::vector<std::wstring>& selection,
    std::wstring_view drop_target_dir,
    std::wstring_view build_flavor,
    bool single_is_directory = false);

// Verb protocol mapping.
std::wstring_view VerbToCliFlag(Verb verb) noexcept;
std::wstring_view VerbToCanonicalName(Verb verb) noexcept;
std::optional<Verb> ParseCanonicalVerb(std::wstring_view name) noexcept;

// Win32 CommandLineToArgvW-compliant escaping and launch spec builders.
std::wstring QuoteWindowsArg(std::wstring_view arg);
std::string WideToUtf8(std::wstring_view text);
std::string SerializeListFileUtf8(const std::vector<std::wstring>& paths);

std::wstring BuildListFileCommandLine(
    std::wstring_view target_exe,
    Verb verb,
    std::wstring_view list_file_path,
    std::wstring_view output_dir = L"");

LaunchSpec BuildLaunchSpec(
    std::wstring_view target_exe,
    Verb verb,
    const std::vector<std::wstring>& paths,
    std::wstring_view list_file_path = L"",
    std::wstring_view output_dir = L"");

} // namespace sealbox::shell
