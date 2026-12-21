#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sealbox::thumb {

// Strict security limits for out-of-process Explorer thumbnail generation.
inline constexpr std::uint32_t kMaxArchiveScanEntries = 2000;
inline constexpr std::uint64_t kMaxCoverImageBytes = 16u * 1024u * 1024u; // 16 MiB
inline constexpr std::uint32_t kMaxCoverImageDimension = 16384;
inline constexpr std::uint32_t kMaxThumbnailOutputDim = 2048;
inline constexpr std::uint32_t kMaxZipCentralDirBytes = 4u * 1024u * 1024u; // 4 MiB

struct CoverCandidate {
    std::uint32_t index = 0;
    std::wstring path;
    std::uint64_t uncompressed_size = 0;
    bool is_dir = false;
    bool is_encrypted = false;
};

struct ThumbnailDimensions {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
};

// Abstract seekable byte stream for bounds-checked Stored-ZIP fallback.
class ByteStreamReader {
public:
    virtual ~ByteStreamReader() = default;
    virtual std::uint64_t Size() noexcept = 0;
    virtual bool ReadAt(std::uint64_t offset, std::uint8_t* dst, std::size_t len) noexcept = 0;
};

bool IsSupportedCoverImagePath(std::wstring_view path) noexcept;
bool IsIgnoredCoverEntry(std::wstring_view path) noexcept;
bool IsExplicitCoverStem(std::wstring_view stem) noexcept;
bool IsEligibleCoverCandidate(const CoverCandidate& candidate) noexcept;

// Case-insensitive natural path comparator (e.g. "page2.png" < "page10.png").
int NaturalCompareIgnoreCase(std::wstring_view a, std::wstring_view b) noexcept;

// Returns true when `lhs` is strictly preferred over `rhs` as an archive cover image.
bool IsBetterCoverCandidate(const CoverCandidate& lhs, const CoverCandidate& rhs) noexcept;

// Selects the winning archive entry index among up to `kMaxArchiveScanEntries` candidates.
std::optional<std::uint32_t> SelectBestCoverIndex(
    const std::vector<CoverCandidate>& entries) noexcept;

// Aspect-ratio preserving thumbnail dimensions fitting inside `max_cx x max_cx` without upscaling.
ThumbnailDimensions ComputeScaledDimensions(
    std::uint32_t src_w,
    std::uint32_t src_h,
    std::uint32_t max_cx) noexcept;

// Lossy UTF-8 -> wide string decoder for ZIP Central Directory filenames.
std::wstring Utf8ToWideLossy(std::string_view utf8);

// Bounds-checked pure-C++ Stored-ZIP (method 0) cover extractor fallback.
// Skips encrypted entries, non-stored entries, and anything exceeding security caps.
bool ExtractCoverFromStoredZip(
    ByteStreamReader& reader,
    std::vector<std::uint8_t>& out_bytes);

} // namespace sealbox::thumb
