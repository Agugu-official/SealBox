#include "thumb_logic.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace sealbox::thumb {
namespace {

constexpr wchar_t AsciiLower(wchar_t ch) noexcept {
    return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch - L'A' + L'a') : ch;
}

constexpr bool IsPathSep(wchar_t ch) noexcept {
    return ch == L'\\' || ch == L'/';
}

constexpr bool IsAsciiDigit(wchar_t ch) noexcept {
    return ch >= L'0' && ch <= L'9';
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

std::wstring_view TrimLeadingSeps(std::wstring_view path) noexcept {
    while (!path.empty() && IsPathSep(path.front())) {
        path.remove_prefix(1);
    }
    return path;
}

std::wstring_view ExtractBaseName(std::wstring_view path) noexcept {
    while (!path.empty() && IsPathSep(path.back())) {
        path.remove_suffix(1);
    }
    if (path.empty()) {
        return {};
    }
    const std::size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring_view::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

std::wstring_view ExtractStem(std::wstring_view filename) noexcept {
    const std::size_t dot = filename.find_last_of(L'.');
    if (dot == std::wstring_view::npos || dot == 0) {
        return filename;
    }
    return filename.substr(0, dot);
}

std::size_t PathDepth(std::wstring_view path) noexcept {
    path = TrimLeadingSeps(path);
    std::size_t depth = 0;
    bool prev_sep = false;
    for (wchar_t ch : path) {
        if (IsPathSep(ch)) {
            if (!prev_sep) {
                ++depth;
                prev_sep = true;
            }
        } else {
            prev_sep = false;
        }
    }
    return depth;
}

std::uint16_t ReadLe16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0]) |
           (static_cast<std::uint16_t>(p[1]) << 8);
}

std::uint32_t ReadLe32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

void AppendCodePoint(std::wstring& out, std::uint32_t cp) {
    if constexpr (sizeof(wchar_t) == 2) {
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<wchar_t>(cp));
        } else if (cp <= 0x10FFFFu) {
            cp -= 0x10000u;
            out.push_back(static_cast<wchar_t>(0xD800u | (cp >> 10)));
            out.push_back(static_cast<wchar_t>(0xDC00u | (cp & 0x3FFu)));
        } else {
            out.push_back(static_cast<wchar_t>(0xFFFDu));
        }
    } else {
        out.push_back(static_cast<wchar_t>(cp));
    }
}

} // namespace

bool IsSupportedCoverImagePath(std::wstring_view path) noexcept {
    if (path.empty() || IsPathSep(path.back())) {
        return false;
    }

    const std::wstring_view name = ExtractBaseName(path);
    const std::size_t dot = name.find_last_of(L'.');
    if (dot == std::wstring_view::npos || dot == 0) {
        return false;
    }

    const std::wstring_view ext = name.substr(dot);
    static constexpr std::array<std::wstring_view, 6> kImageExts = {
        L".jpg",
        L".jpeg",
        L".png",
        L".webp",
        L".bmp",
        L".gif",
    };

    for (std::wstring_view candidate : kImageExts) {
        if (AsciiEqualsIgnoreCase(ext, candidate)) {
            return true;
        }
    }
    return false;
}

bool IsIgnoredCoverEntry(std::wstring_view path) noexcept {
    if (path.empty()) {
        return true;
    }

    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && IsPathSep(path[pos])) {
            ++pos;
        }
        if (pos >= path.size()) {
            break;
        }
        std::size_t end = pos;
        while (end < path.size() && !IsPathSep(path[end])) {
            ++end;
        }
        const std::wstring_view seg = path.substr(pos, end - pos);
        if (AsciiEqualsIgnoreCase(seg, L"__MACOSX")) {
            return true;
        }
        pos = end;
    }

    const std::wstring_view base = ExtractBaseName(path);
    if (base.empty()) {
        return true;
    }
    // Skip macOS AppleDouble forks (._*), hidden dotfiles, and OS metadata files.
    if (base.front() == L'.') {
        return true;
    }
    if (AsciiEqualsIgnoreCase(base, L"Thumbs.db") ||
        AsciiEqualsIgnoreCase(base, L"desktop.ini")) {
        return true;
    }
    return false;
}

bool IsExplicitCoverStem(std::wstring_view stem) noexcept {
    static constexpr std::array<std::wstring_view, 6> kCoverStems = {
        L"cover",
        L"folder",
        L"front",
        L"poster",
        L"thumb",
        L"thumbnail",
    };
    for (std::wstring_view candidate : kCoverStems) {
        if (AsciiEqualsIgnoreCase(stem, candidate)) {
            return true;
        }
    }
    return false;
}

bool IsEligibleCoverCandidate(const CoverCandidate& candidate) noexcept {
    if (candidate.is_dir || candidate.is_encrypted) {
        return false;
    }
    if (candidate.uncompressed_size == 0 || candidate.uncompressed_size > kMaxCoverImageBytes) {
        return false;
    }
    if (IsIgnoredCoverEntry(candidate.path)) {
        return false;
    }
    return IsSupportedCoverImagePath(candidate.path);
}

int NaturalCompareIgnoreCase(std::wstring_view a, std::wstring_view b) noexcept {
    std::size_t ia = 0;
    std::size_t ib = 0;

    while (ia < a.size() && ib < b.size()) {
        wchar_t ca = a[ia];
        wchar_t cb = b[ib];
        if (IsPathSep(ca)) {
            ca = L'/';
        }
        if (IsPathSep(cb)) {
            cb = L'/';
        }

        if (IsAsciiDigit(ca) && IsAsciiDigit(cb)) {
            const std::size_t start_a = ia;
            const std::size_t start_b = ib;
            while (ia < a.size() && IsAsciiDigit(a[ia])) {
                ++ia;
            }
            while (ib < b.size() && IsAsciiDigit(b[ib])) {
                ++ib;
            }

            std::size_t nz_a = start_a;
            while (nz_a < ia && a[nz_a] == L'0') {
                ++nz_a;
            }
            std::size_t nz_b = start_b;
            while (nz_b < ib && b[nz_b] == L'0') {
                ++nz_b;
            }

            const std::size_t sig_a = ia - nz_a;
            const std::size_t sig_b = ib - nz_b;
            if (sig_a != sig_b) {
                return (sig_a < sig_b) ? -1 : 1;
            }
            for (std::size_t k = 0; k < sig_a; ++k) {
                if (a[nz_a + k] != b[nz_b + k]) {
                    return (a[nz_a + k] < b[nz_b + k]) ? -1 : 1;
                }
            }
            // Numerically equal (e.g. "01" vs "1"): prefer shorter digit run for determinism.
            const std::size_t raw_a = ia - start_a;
            const std::size_t raw_b = ib - start_b;
            if (raw_a != raw_b) {
                return (raw_a < raw_b) ? -1 : 1;
            }
            continue;
        }

        const wchar_t la = AsciiLower(ca);
        const wchar_t lb = AsciiLower(cb);
        if (la != lb) {
            return (la < lb) ? -1 : 1;
        }
        ++ia;
        ++ib;
    }

    if (ia == a.size() && ib == b.size()) {
        return 0;
    }
    return (ia == a.size()) ? -1 : 1;
}

bool IsBetterCoverCandidate(const CoverCandidate& lhs, const CoverCandidate& rhs) noexcept {
    const std::wstring_view lhs_stem = ExtractStem(ExtractBaseName(lhs.path));
    const std::wstring_view rhs_stem = ExtractStem(ExtractBaseName(rhs.path));
    const bool lhs_cover = IsExplicitCoverStem(lhs_stem);
    const bool rhs_cover = IsExplicitCoverStem(rhs_stem);
    if (lhs_cover != rhs_cover) {
        return lhs_cover;
    }

    const std::size_t lhs_depth = PathDepth(lhs.path);
    const std::size_t rhs_depth = PathDepth(rhs.path);
    if (lhs_depth != rhs_depth) {
        return lhs_depth < rhs_depth;
    }

    const int cmp = NaturalCompareIgnoreCase(lhs.path, rhs.path);
    if (cmp != 0) {
        return cmp < 0;
    }
    return lhs.index < rhs.index;
}

std::optional<std::uint32_t> SelectBestCoverIndex(
    const std::vector<CoverCandidate>& entries) noexcept {
    const std::size_t limit = (entries.size() < kMaxArchiveScanEntries)
        ? entries.size()
        : static_cast<std::size_t>(kMaxArchiveScanEntries);

    const CoverCandidate* best = nullptr;
    for (std::size_t i = 0; i < limit; ++i) {
        const CoverCandidate& item = entries[i];
        if (!IsEligibleCoverCandidate(item)) {
            continue;
        }
        if (!best || IsBetterCoverCandidate(item, *best)) {
            best = &item;
        }
    }

    if (!best) {
        return std::nullopt;
    }
    return best->index;
}

ThumbnailDimensions ComputeScaledDimensions(
    std::uint32_t src_w,
    std::uint32_t src_h,
    std::uint32_t max_cx) noexcept {
    if (src_w == 0 || src_h == 0 || max_cx == 0) {
        return {};
    }
    if (src_w > kMaxCoverImageDimension || src_h > kMaxCoverImageDimension) {
        return {};
    }

    const std::uint32_t clamped_cx = (max_cx > kMaxThumbnailOutputDim)
        ? kMaxThumbnailOutputDim
        : max_cx;

    if (src_w <= clamped_cx && src_h <= clamped_cx) {
        return {src_w, src_h};
    }

    ThumbnailDimensions out{};
    if (src_w >= src_h) {
        out.width = clamped_cx;
        const std::uint64_t scaled_h =
            (static_cast<std::uint64_t>(src_h) * clamped_cx + (src_w / 2)) / src_w;
        out.height = static_cast<std::uint32_t>((scaled_h == 0) ? 1u : scaled_h);
    } else {
        out.height = clamped_cx;
        const std::uint64_t scaled_w =
            (static_cast<std::uint64_t>(src_w) * clamped_cx + (src_h / 2)) / src_h;
        out.width = static_cast<std::uint32_t>((scaled_w == 0) ? 1u : scaled_w);
    }
    return out;
}

std::wstring Utf8ToWideLossy(std::string_view utf8) {
    std::wstring out;
    out.reserve(utf8.size());

    std::size_t i = 0;
    while (i < utf8.size()) {
        const auto b0 = static_cast<std::uint8_t>(utf8[i]);
        if (b0 < 0x80u) {
            out.push_back(static_cast<wchar_t>(b0));
            ++i;
            continue;
        }

        if ((b0 & 0xE0u) == 0xC0u && i + 1 < utf8.size()) {
            const auto b1 = static_cast<std::uint8_t>(utf8[i + 1]);
            if ((b1 & 0xC0u) == 0x80u) {
                const std::uint32_t cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
                if (cp >= 0x80u) {
                    AppendCodePoint(out, cp);
                    i += 2;
                    continue;
                }
            }
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < utf8.size()) {
            const auto b1 = static_cast<std::uint8_t>(utf8[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(utf8[i + 2]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
                const std::uint32_t cp =
                    ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
                if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                    AppendCodePoint(out, cp);
                    i += 3;
                    continue;
                }
            }
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < utf8.size()) {
            const auto b1 = static_cast<std::uint8_t>(utf8[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(utf8[i + 2]);
            const auto b3 = static_cast<std::uint8_t>(utf8[i + 3]);
            if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
                const std::uint32_t cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) |
                                         ((b2 & 0x3Fu) << 6) | (b3 & 0x3Fu);
                if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                    AppendCodePoint(out, cp);
                    i += 4;
                    continue;
                }
            }
        }

        AppendCodePoint(out, 0xFFFDu);
        ++i;
    }

    return out;
}

bool ExtractCoverFromStoredZip(
    ByteStreamReader& reader,
    std::vector<std::uint8_t>& out_bytes) {
    out_bytes.clear();

    const std::uint64_t file_size = reader.Size();
    constexpr std::uint64_t kEocdMinSize = 22;
    constexpr std::uint64_t kMaxEocdWindow = 22 + 65535;
    if (file_size < kEocdMinSize) {
        return false;
    }

    const std::size_t window_len = static_cast<std::size_t>(
        (file_size < kMaxEocdWindow) ? file_size : kMaxEocdWindow);
    const std::uint64_t window_offset = file_size - window_len;
    std::vector<std::uint8_t> tail(window_len);
    if (!reader.ReadAt(window_offset, tail.data(), window_len)) {
        return false;
    }

    // Locate End of Central Directory (PK\x05\x06) scanning backwards from stream tail.
    bool found_eocd = false;
    std::uint16_t cd_entries = 0;
    std::uint32_t cd_size = 0;
    std::uint32_t cd_offset = 0;
    for (std::size_t back = window_len - kEocdMinSize; ; --back) {
        if (ReadLe32(tail.data() + back) == 0x06054B50u) {
            const std::uint16_t comment_len = ReadLe16(tail.data() + back + 20);
            if (back + kEocdMinSize + comment_len == window_len) {
                const std::uint16_t disk_num = ReadLe16(tail.data() + back + 4);
                const std::uint16_t cd_disk = ReadLe16(tail.data() + back + 6);
                cd_entries = ReadLe16(tail.data() + back + 10);
                cd_size = ReadLe32(tail.data() + back + 12);
                cd_offset = ReadLe32(tail.data() + back + 16);
                // Reject multi-disk archives and ZIP64 sentinels in the lightweight fallback.
                if (disk_num == 0 && cd_disk == 0 &&
                    cd_entries != 0xFFFFu &&
                    cd_size != 0xFFFFFFFFu &&
                    cd_offset != 0xFFFFFFFFu) {
                    found_eocd = true;
                    break;
                }
            }
        }
        if (back == 0) {
            break;
        }
    }

    if (!found_eocd || cd_entries == 0 || cd_size == 0 || cd_size > kMaxZipCentralDirBytes) {
        return false;
    }
    if (static_cast<std::uint64_t>(cd_offset) > file_size ||
        static_cast<std::uint64_t>(cd_size) > file_size - static_cast<std::uint64_t>(cd_offset)) {
        return false;
    }

    std::vector<std::uint8_t> cd(cd_size);
    if (!reader.ReadAt(cd_offset, cd.data(), cd_size)) {
        return false;
    }

    struct StoredZipSelection {
        CoverCandidate candidate;
        std::uint32_t local_header_offset = 0;
        std::uint32_t data_size = 0;
    };

    bool has_best = false;
    StoredZipSelection best{};

    const std::uint32_t scan_limit = (cd_entries < kMaxArchiveScanEntries)
        ? static_cast<std::uint32_t>(cd_entries)
        : kMaxArchiveScanEntries;

    std::size_t pos = 0;
    for (std::uint32_t i = 0; i < scan_limit; ++i) {
        if (pos + 46 > cd.size()) {
            break;
        }
        if (ReadLe32(cd.data() + pos) != 0x02014B50u) {
            break;
        }

        const std::uint16_t gp_flags = ReadLe16(cd.data() + pos + 8);
        const std::uint16_t method = ReadLe16(cd.data() + pos + 10);
        const std::uint32_t comp_size = ReadLe32(cd.data() + pos + 20);
        const std::uint32_t uncomp_size = ReadLe32(cd.data() + pos + 24);
        const std::uint16_t name_len = ReadLe16(cd.data() + pos + 28);
        const std::uint16_t extra_len = ReadLe16(cd.data() + pos + 30);
        const std::uint16_t comment_len = ReadLe16(cd.data() + pos + 32);
        const std::uint32_t local_offset = ReadLe32(cd.data() + pos + 42);

        const std::size_t entry_total =
            46u + static_cast<std::size_t>(name_len) +
            static_cast<std::size_t>(extra_len) +
            static_cast<std::size_t>(comment_len);
        if (entry_total > cd.size() - pos) {
            break;
        }

        const std::string_view raw_name(
            reinterpret_cast<const char*>(cd.data() + pos + 46),
            name_len);
        pos += entry_total;

        // Fallback supports strictly unencrypted Stored (method 0) regular files.
        const bool is_encrypted = (gp_flags & 0x0001u) != 0;
        if (is_encrypted || method != 0) {
            continue;
        }
        if (comp_size == 0xFFFFFFFFu || uncomp_size == 0xFFFFFFFFu || local_offset == 0xFFFFFFFFu) {
            continue;
        }
        if (comp_size != uncomp_size || uncomp_size == 0 || uncomp_size > kMaxCoverImageBytes) {
            continue;
        }

        CoverCandidate cand;
        cand.index = i;
        cand.path = Utf8ToWideLossy(raw_name);
        cand.uncompressed_size = uncomp_size;
        cand.is_dir = !cand.path.empty() && IsPathSep(cand.path.back());
        cand.is_encrypted = false;

        if (!IsEligibleCoverCandidate(cand)) {
            continue;
        }

        if (!has_best || IsBetterCoverCandidate(cand, best.candidate)) {
            has_best = true;
            best.candidate = std::move(cand);
            best.local_header_offset = local_offset;
            best.data_size = comp_size;
        }
    }

    if (!has_best) {
        return false;
    }

    // Validate Local File Header (PK\x03\x04) and read stored payload safely.
    constexpr std::uint64_t kLfhMinSize = 30;
    if (static_cast<std::uint64_t>(best.local_header_offset) > file_size ||
        kLfhMinSize > file_size - static_cast<std::uint64_t>(best.local_header_offset)) {
        return false;
    }

    std::uint8_t lfh[kLfhMinSize]{};
    if (!reader.ReadAt(best.local_header_offset, lfh, kLfhMinSize)) {
        return false;
    }
    if (ReadLe32(lfh) != 0x04034B50u) {
        return false;
    }

    const std::uint16_t lfh_flags = ReadLe16(lfh + 6);
    const std::uint16_t lfh_method = ReadLe16(lfh + 8);
    if ((lfh_flags & 0x0001u) != 0 || lfh_method != 0) {
        return false;
    }

    const std::uint16_t lfh_name_len = ReadLe16(lfh + 26);
    const std::uint16_t lfh_extra_len = ReadLe16(lfh + 28);
    const std::uint64_t data_offset =
        static_cast<std::uint64_t>(best.local_header_offset) + kLfhMinSize +
        static_cast<std::uint64_t>(lfh_name_len) + static_cast<std::uint64_t>(lfh_extra_len);
    if (data_offset > file_size ||
        static_cast<std::uint64_t>(best.data_size) > file_size - data_offset) {
        return false;
    }

    out_bytes.resize(best.data_size);
    if (!reader.ReadAt(data_offset, out_bytes.data(), best.data_size)) {
        out_bytes.clear();
        return false;
    }
    return true;
}

} // namespace sealbox::thumb
