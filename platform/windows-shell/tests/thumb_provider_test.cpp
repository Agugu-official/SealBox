#include "shell_protocol.hpp"
#include "thumb_logic.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <objidl.h>
#include <propsys.h>
#include <thumbcache.h>
#endif

namespace {

using namespace sealbox::thumb;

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

class MemoryByteReader final : public ByteStreamReader {
public:
    explicit MemoryByteReader(const std::vector<std::uint8_t>& buf) : buf_(buf) {}

    std::uint64_t Size() noexcept override {
        return static_cast<std::uint64_t>(buf_.size());
    }

    bool ReadAt(std::uint64_t offset, std::uint8_t* dst, std::size_t len) noexcept override {
        if (offset > buf_.size() || len > buf_.size() - static_cast<std::size_t>(offset)) {
            return false;
        }
        if (len > 0) {
            std::memcpy(dst, buf_.data() + static_cast<std::size_t>(offset), len);
        }
        return true;
    }

private:
    const std::vector<std::uint8_t>& buf_;
};

void PushLe16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
}

void PushLe32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
}

void PushBe32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
}

std::uint32_t Crc32(const std::uint8_t* data, std::size_t len) {
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

std::uint32_t Adler32(const std::uint8_t* data, std::size_t len) {
    std::uint32_t a = 1;
    std::uint32_t b = 0;
    for (std::size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

// Synthesize a valid RFC 2083 RGBA PNG (uncompressed zlib stored block, decodable by WIC).
std::vector<std::uint8_t> MakeValidRgbaPng(std::uint32_t w, std::uint32_t h) {
    std::vector<std::uint8_t> png = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};

    auto append_chunk = [&](const char type[4], const std::vector<std::uint8_t>& payload) {
        PushBe32(png, static_cast<std::uint32_t>(payload.size()));
        const std::size_t type_off = png.size();
        png.insert(png.end(), type, type + 4);
        png.insert(png.end(), payload.begin(), payload.end());
        const std::uint32_t crc = Crc32(png.data() + type_off, 4 + payload.size());
        PushBe32(png, crc);
    };

    std::vector<std::uint8_t> ihdr;
    PushBe32(ihdr, w);
    PushBe32(ihdr, h);
    ihdr.push_back(8); // bit depth
    ihdr.push_back(6); // color type RGBA
    ihdr.push_back(0); // compression
    ihdr.push_back(0); // filter
    ihdr.push_back(0); // interlace
    append_chunk("IHDR", ihdr);

    // Raw image scanlines: filter byte 0 + RGBA pixels
    std::vector<std::uint8_t> raw;
    raw.reserve(static_cast<std::size_t>(h) * (1 + static_cast<std::size_t>(w) * 4));
    for (std::uint32_t y = 0; y < h; ++y) {
        raw.push_back(0); // filter: None
        for (std::uint32_t x = 0; x < w; ++x) {
            raw.push_back(0x20); // R
            raw.push_back(0xA0); // G
            raw.push_back(0xE0); // B
            raw.push_back(0xFF); // A
        }
    }

    // Zlib wrapper with a single stored deflate block (valid for raw.size() <= 65535).
    std::vector<std::uint8_t> idat;
    idat.push_back(0x78);
    idat.push_back(0x01);
    idat.push_back(0x01); // BFINAL=1, BTYPE=00 (stored)
    const auto len16 = static_cast<std::uint16_t>(raw.size());
    const auto nlen16 = static_cast<std::uint16_t>(~len16);
    PushLe16(idat, len16);
    PushLe16(idat, nlen16);
    idat.insert(idat.end(), raw.begin(), raw.end());
    PushBe32(idat, Adler32(raw.data(), raw.size()));
    append_chunk("IDAT", idat);

    append_chunk("IEND", {});
    return png;
}

// Synthesize a valid 24-bit Windows BMP (decodable by WIC, great for testing downscaling).
std::vector<std::uint8_t> MakeValidRgbBmp(std::uint32_t w, std::uint32_t h) {
    const std::uint32_t row_bytes = (w * 3u + 3u) & ~3u;
    const std::uint32_t pixel_bytes = row_bytes * h;
    const std::uint32_t file_size = 14u + 40u + pixel_bytes;

    std::vector<std::uint8_t> bmp;
    bmp.reserve(file_size);

    // BITMAPFILEHEADER (14 bytes)
    bmp.push_back('B');
    bmp.push_back('M');
    PushLe32(bmp, file_size);
    PushLe16(bmp, 0);
    PushLe16(bmp, 0);
    PushLe32(bmp, 54u);

    // BITMAPINFOHEADER (40 bytes)
    PushLe32(bmp, 40u);
    PushLe32(bmp, w);
    PushLe32(bmp, h);
    PushLe16(bmp, 1u);
    PushLe16(bmp, 24u);
    PushLe32(bmp, 0u); // BI_RGB
    PushLe32(bmp, pixel_bytes);
    PushLe32(bmp, 2835u);
    PushLe32(bmp, 2835u);
    PushLe32(bmp, 0u);
    PushLe32(bmp, 0u);

    // Pixel data (BGR)
    for (std::uint32_t y = 0; y < h; ++y) {
        for (std::uint32_t x = 0; x < w; ++x) {
            bmp.push_back(0xCC); // B
            bmp.push_back(0x66); // G
            bmp.push_back(0x33); // R
        }
        for (std::uint32_t p = w * 3u; p < row_bytes; ++p) {
            bmp.push_back(0);
        }
    }
    return bmp;
}

struct ZipSpecEntry {
    std::string name;
    std::vector<std::uint8_t> data;
    std::uint16_t method = 0;      // 0 = Stored, 8 = Deflate
    std::uint16_t gp_flags = 0x0800; // UTF-8
};

// Wraps raw payload inside a valid RFC 1951 Deflate stored block (method 8, BTYPE=00).
std::vector<std::uint8_t> DeflateWrapStored(const std::vector<std::uint8_t>& raw) {
    std::vector<std::uint8_t> out;
    std::size_t pos = 0;
    while (pos < raw.size() || (raw.empty() && out.empty())) {
        const std::size_t rem = raw.size() - pos;
        const std::uint16_t chunk = (rem > 65535u) ? 65535u : static_cast<std::uint16_t>(rem);
        const bool is_last = (pos + chunk == raw.size());
        out.push_back(is_last ? 0x01u : 0x00u);
        PushLe16(out, chunk);
        PushLe16(out, static_cast<std::uint16_t>(~chunk));
        if (chunk > 0) {
            out.insert(out.end(), raw.begin() + pos, raw.begin() + pos + chunk);
        }
        pos += chunk;
        if (raw.empty()) {
            break;
        }
    }
    return out;
}

std::vector<std::uint8_t> BuildSyntheticZip(const std::vector<ZipSpecEntry>& entries) {
    std::vector<std::uint8_t> zip;
    struct CdRec {
        std::string name;
        std::uint16_t method;
        std::uint16_t flags;
        std::uint32_t crc;
        std::uint32_t comp_size;
        std::uint32_t uncomp_size;
        std::uint32_t lfh_offset;
    };
    std::vector<CdRec> recs;
    recs.reserve(entries.size());

    for (const auto& e : entries) {
        const std::uint32_t lfh_offset = static_cast<std::uint32_t>(zip.size());
        const std::uint32_t crc = Crc32(e.data.data(), e.data.size());
        const std::vector<std::uint8_t> stored_payload =
            (e.method == 8) ? DeflateWrapStored(e.data) : e.data;
        const std::uint32_t comp_size = static_cast<std::uint32_t>(stored_payload.size());
        const std::uint32_t uncomp_size = static_cast<std::uint32_t>(e.data.size());

        // Local File Header
        PushLe32(zip, 0x04034B50u);
        PushLe16(zip, 20u);
        PushLe16(zip, e.gp_flags);
        PushLe16(zip, e.method);
        PushLe16(zip, 0u);
        PushLe16(zip, 0u);
        PushLe32(zip, crc);
        PushLe32(zip, comp_size);
        PushLe32(zip, uncomp_size);
        PushLe16(zip, static_cast<std::uint16_t>(e.name.size()));
        PushLe16(zip, 0u);
        zip.insert(zip.end(), e.name.begin(), e.name.end());
        zip.insert(zip.end(), stored_payload.begin(), stored_payload.end());

        recs.push_back({e.name, e.method, e.gp_flags, crc, comp_size, uncomp_size, lfh_offset});
    }

    const std::uint32_t cd_offset = static_cast<std::uint32_t>(zip.size());
    for (const auto& r : recs) {
        PushLe32(zip, 0x02014B50u);
        PushLe16(zip, 20u);
        PushLe16(zip, 20u);
        PushLe16(zip, r.flags);
        PushLe16(zip, r.method);
        PushLe16(zip, 0u);
        PushLe16(zip, 0u);
        PushLe32(zip, r.crc);
        PushLe32(zip, r.comp_size);
        PushLe32(zip, r.uncomp_size);
        PushLe16(zip, static_cast<std::uint16_t>(r.name.size()));
        PushLe16(zip, 0u);
        PushLe16(zip, 0u);
        PushLe16(zip, 0u);
        PushLe16(zip, 0u);
        PushLe32(zip, 0u);
        PushLe32(zip, r.lfh_offset);
        zip.insert(zip.end(), r.name.begin(), r.name.end());
    }
    const std::uint32_t cd_size = static_cast<std::uint32_t>(zip.size()) - cd_offset;

    // End of Central Directory
    PushLe32(zip, 0x06054B50u);
    PushLe16(zip, 0u);
    PushLe16(zip, 0u);
    PushLe16(zip, static_cast<std::uint16_t>(recs.size()));
    PushLe16(zip, static_cast<std::uint16_t>(recs.size()));
    PushLe32(zip, cd_size);
    PushLe32(zip, cd_offset);
    PushLe16(zip, 0u);
    return zip;
}

void TestCoverSelectionAndNaturalSort() {
    EXPECT_TRUE(IsSupportedCoverImagePath(L"cover.jpg"));
    EXPECT_TRUE(IsSupportedCoverImagePath(L"Vol01/001.JPEG"));
    EXPECT_TRUE(IsSupportedCoverImagePath(L"a\\b\\page.png"));
    EXPECT_TRUE(IsSupportedCoverImagePath(L"art.webp"));
    EXPECT_TRUE(IsSupportedCoverImagePath(L"preview.BMP"));
    EXPECT_TRUE(IsSupportedCoverImagePath(L"anim.gif"));
    EXPECT_FALSE(IsSupportedCoverImagePath(L"readme.txt"));
    EXPECT_FALSE(IsSupportedCoverImagePath(L"folder/"));
    EXPECT_FALSE(IsSupportedCoverImagePath(L".png"));
    EXPECT_FALSE(IsSupportedCoverImagePath(L""));

    EXPECT_TRUE(IsIgnoredCoverEntry(L"__MACOSX/cover.jpg"));
    EXPECT_TRUE(IsIgnoredCoverEntry(L"comic/__MACOSX/001.png"));
    EXPECT_TRUE(IsIgnoredCoverEntry(L"._001.jpg"));
    EXPECT_TRUE(IsIgnoredCoverEntry(L"sub/._cover.png"));
    EXPECT_TRUE(IsIgnoredCoverEntry(L".hidden.jpg"));
    EXPECT_TRUE(IsIgnoredCoverEntry(L"Thumbs.db"));
    EXPECT_FALSE(IsIgnoredCoverEntry(L"Vol01/001.png"));

    EXPECT_TRUE(NaturalCompareIgnoreCase(L"page2.png", L"page10.png") < 0);
    EXPECT_TRUE(NaturalCompareIgnoreCase(L"page10.png", L"page2.png") > 0);
    EXPECT_TRUE(NaturalCompareIgnoreCase(L"001.jpg", L"002.jpg") < 0);
    EXPECT_TRUE(NaturalCompareIgnoreCase(L"Vol1\\2.png", L"vol1/10.png") < 0);
    EXPECT_EQ(NaturalCompareIgnoreCase(L"Cover.JPG", L"cover.jpg"), 0);
    // Overflow-proof multi-digit comparison
    EXPECT_TRUE(NaturalCompareIgnoreCase(
        L"p99999999999999999999999999998.png",
        L"p99999999999999999999999999999.png") < 0);

    // Explicit cover beats 001.png; encrypted & __MACOSX & oversized skipped.
    {
        std::vector<CoverCandidate> entries = {
            {0, L"__MACOSX/cover.jpg", 1024, false, false},
            {1, L"cover.png", 1024, false, true},                 // encrypted -> skip
            {2, L"front.jpg", kMaxCoverImageBytes + 1, false, false}, // > 16 MiB -> skip
            {3, L"Vol01/page10.png", 2048, false, false},
            {4, L"Vol01/page2.png", 2048, false, false},
            {5, L"Vol01/cover.jpg", 2048, false, false},          // explicit cover -> wins!
        };
        const auto best = SelectBestCoverIndex(entries);
        EXPECT_TRUE(best.has_value());
        EXPECT_EQ(*best, 5u);
    }

    // Without explicit cover, natural sort picks page2.png over page10.png; shallower beats deeper.
    {
        std::vector<CoverCandidate> entries = {
            {0, L"Vol01/page10.png", 512, false, false},
            {1, L"Vol01/page2.png", 512, false, false},
            {2, L"Vol01/extra/001.png", 512, false, false},
        };
        const auto best = SelectBestCoverIndex(entries);
        EXPECT_TRUE(best.has_value());
        EXPECT_EQ(*best, 1u);
    }

    // Entry scan cap: entry beyond kMaxArchiveScanEntries (2000) is NOT scanned.
    {
        std::vector<CoverCandidate> entries;
        entries.reserve(2010);
        for (std::uint32_t i = 0; i < 2005; ++i) {
            entries.push_back({i, L"doc_" + std::to_wstring(i) + L".txt", 100, false, false});
        }
        entries.push_back({2005, L"cover.jpg", 1024, false, false});
        EXPECT_FALSE(SelectBestCoverIndex(entries).has_value());
    }

    // All encrypted -> nullopt
    {
        std::vector<CoverCandidate> entries = {
            {0, L"cover.jpg", 1024, false, true},
            {1, L"001.png", 1024, false, true},
        };
        EXPECT_FALSE(SelectBestCoverIndex(entries).has_value());
    }
}

void TestScaledDimensions() {
    const auto d1 = ComputeScaledDimensions(300, 150, 128);
    EXPECT_EQ(d1.width, 128u);
    EXPECT_EQ(d1.height, 64u);

    const auto d2 = ComputeScaledDimensions(150, 300, 128);
    EXPECT_EQ(d2.width, 64u);
    EXPECT_EQ(d2.height, 128u);

    // No upscaling for smaller images
    const auto d3 = ComputeScaledDimensions(48, 32, 256);
    EXPECT_EQ(d3.width, 48u);
    EXPECT_EQ(d3.height, 32u);

    // Reject image-bomb dimensions and zero inputs
    const auto bomb = ComputeScaledDimensions(20000, 100, 256);
    EXPECT_EQ(bomb.width, 0u);
    EXPECT_EQ(bomb.height, 0u);
    EXPECT_EQ(ComputeScaledDimensions(0, 100, 128).width, 0u);
    EXPECT_EQ(ComputeScaledDimensions(100, 100, 0).width, 0u);
}

void TestStoredZipFallbackLogic() {
    const std::vector<std::uint8_t> img_a = {1, 2, 3, 4, 5};
    const std::vector<std::uint8_t> img_b = {9, 8, 7, 6};
    const std::vector<std::uint8_t> img_enc = {0xAA, 0xBB};

    // Picks unencrypted page2.png over page10.png, ignoring __MACOSX & encrypted cover.jpg
    const std::vector<std::uint8_t> zip = BuildSyntheticZip({
        {"__MACOSX/cover.jpg", img_b, 0, 0x0800},
        {"cover.jpg", img_enc, 0, 0x0801}, // bit 0 = encrypted
        {"Vol01/page10.png", img_b, 0, 0x0800},
        {"Vol01/page2.png", img_a, 0, 0x0800},
    });
    MemoryByteReader reader(zip);
    std::vector<std::uint8_t> extracted;
    EXPECT_TRUE(ExtractCoverFromStoredZip(reader, extracted));
    EXPECT_EQ(extracted, img_a);

    // Encrypted-only ZIP returns false
    const std::vector<std::uint8_t> enc_zip = BuildSyntheticZip({
        {"cover.png", img_enc, 0, 0x0801},
    });
    MemoryByteReader enc_reader(enc_zip);
    EXPECT_FALSE(ExtractCoverFromStoredZip(enc_reader, extracted));

    // Deflate-only ZIP is skipped by Stored-ZIP fallback (handled by 7z.dll path instead)
    const std::vector<std::uint8_t> deflate_zip = BuildSyntheticZip({
        {"cover.png", img_a, 8, 0x0800},
    });
    MemoryByteReader deflate_reader(deflate_zip);
    EXPECT_FALSE(ExtractCoverFromStoredZip(deflate_reader, extracted));

    // Truncated / random bytes must cleanly fail
    const std::vector<std::uint8_t> garbage = {'N', 'O', 'T', 'A', 'Z', 'I', 'P'};
    MemoryByteReader garbage_reader(garbage);
    EXPECT_FALSE(ExtractCoverFromStoredZip(garbage_reader, extracted));
}

#ifdef _WIN32
IStream* CreateMemStreamFromBytes(const std::vector<std::uint8_t>& data) {
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, data.size());
    if (!hmem) {
        return nullptr;
    }
    void* ptr = GlobalLock(hmem);
    if (!ptr) {
        GlobalFree(hmem);
        return nullptr;
    }
    if (!data.empty()) {
        std::memcpy(ptr, data.data(), data.size());
    }
    GlobalUnlock(hmem);

    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(hmem, TRUE, &stream))) {
        GlobalFree(hmem);
        return nullptr;
    }
    return stream;
}

void RunThumbProviderSmokeOnDll(
    const std::wstring& dll_path,
    bool expect_deflate_supported) {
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

        // Wrong CLSID must fail with CLASS_E_CLASSNOTAVAILABLE
        IClassFactory* bad_factory = nullptr;
        EXPECT_EQ(
            fn_get(sealbox::shell::CLSID_SealBoxShell, IID_IClassFactory, reinterpret_cast<void**>(&bad_factory)),
            CLASS_E_CLASSNOTAVAILABLE);
        EXPECT_TRUE(bad_factory == nullptr);

        IClassFactory* factory = nullptr;
        EXPECT_EQ(
            fn_get(sealbox::shell::CLSID_SealBoxThumbnail, IID_IClassFactory, reinterpret_cast<void**>(&factory)),
            S_OK);
        EXPECT_TRUE(factory != nullptr);
        EXPECT_EQ(fn_unload(), S_FALSE);

        if (factory) {
            auto run_case = [&](
                const std::vector<std::uint8_t>& archive_bytes,
                UINT cx,
                HRESULT expected_hr,
                int expected_w,
                int expected_h) {
                IInitializeWithStream* init = nullptr;
                EXPECT_EQ(
                    factory->CreateInstance(
                        nullptr, IID_IInitializeWithStream, reinterpret_cast<void**>(&init)),
                    S_OK);
                if (!init) {
                    return;
                }

                IStream* strm = CreateMemStreamFromBytes(archive_bytes);
                EXPECT_TRUE(strm != nullptr);
                if (strm) {
                    EXPECT_EQ(init->Initialize(strm, STGM_READ), S_OK);
                    // Second Initialize must return ERROR_ALREADY_INITIALIZED
                    EXPECT_EQ(
                        init->Initialize(strm, STGM_READ),
                        HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED));

                    IThumbnailProvider* provider = nullptr;
                    EXPECT_EQ(
                        init->QueryInterface(
                            IID_IThumbnailProvider, reinterpret_cast<void**>(&provider)),
                        S_OK);
                    if (provider) {
                        HBITMAP hbmp = nullptr;
                        WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                        const HRESULT hr = provider->GetThumbnail(cx, &hbmp, &alpha);
                        EXPECT_EQ(hr, expected_hr);
                        if (SUCCEEDED(expected_hr)) {
                            EXPECT_TRUE(hbmp != nullptr);
                            EXPECT_EQ(alpha, WTSAT_ARGB);
                            if (hbmp) {
                                DIBSECTION ds{};
                                EXPECT_EQ(
                                    GetObjectW(hbmp, sizeof(ds), &ds),
                                    static_cast<int>(sizeof(ds)));
                                EXPECT_EQ(ds.dsBm.bmWidth, expected_w);
                                EXPECT_EQ(ds.dsBm.bmHeight, expected_h);
                                EXPECT_EQ(ds.dsBm.bmBitsPixel, 32);
                                // Verify pixel buffer has opaque alpha bytes decoded by WIC.
                                if (ds.dsBm.bmBits) {
                                    const auto* px = static_cast<const std::uint32_t*>(ds.dsBm.bmBits);
                                    EXPECT_EQ((px[0] & 0xFF000000u), 0xFF000000u);
                                }
                                DeleteObject(hbmp);
                            }
                        } else {
                            EXPECT_TRUE(hbmp == nullptr);
                        }
                        provider->Release();
                    }
                    strm->Release();
                }
                init->Release();
            };

            // Parameter validation on uninitialized instance
            {
                IThumbnailProvider* uninit = nullptr;
                EXPECT_EQ(
                    factory->CreateInstance(
                        nullptr, IID_IThumbnailProvider, reinterpret_cast<void**>(&uninit)),
                    S_OK);
                if (uninit) {
                    HBITMAP hbmp = nullptr;
                    WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
                    EXPECT_EQ(uninit->GetThumbnail(128, nullptr, &alpha), E_POINTER);
                    EXPECT_EQ(uninit->GetThumbnail(128, &hbmp, nullptr), E_POINTER);
                    EXPECT_EQ(uninit->GetThumbnail(0, &hbmp, &alpha), E_INVALIDARG);
                    EXPECT_EQ(uninit->GetThumbnail(128, &hbmp, &alpha), E_UNEXPECTED);
                    uninit->Release();
                }
            }

            // Case 1: Stored .cbz containing valid 8x4 PNG -> exact 8x4 PBGRA HBITMAP
            const auto png_bytes = MakeValidRgbaPng(8, 4);
            const auto cbz_png = BuildSyntheticZip({
                {"notes.txt", {'h', 'i'}, 0, 0x0800},
                {"001.png", png_bytes, 0, 0x0800},
            });
            run_case(cbz_png, 256, S_OK, 8, 4);

            // Case 2: Stored .cbz with 320x160 BMP + encrypted decoy cover.jpg -> downscaled 128x64
            const auto bmp_bytes = MakeValidRgbBmp(320, 160);
            const auto cbz_bmp = BuildSyntheticZip({
                {"cover.jpg", {0xFF, 0xD8, 0xFF}, 0, 0x0801}, // encrypted -> must skip silently
                {"page01.bmp", bmp_bytes, 0, 0x0800},
            });
            run_case(cbz_bmp, 128, S_OK, 128, 64);

            // Case 3: Encrypted-only .cbz -> returns E_FAIL silently
            const auto cbz_enc = BuildSyntheticZip({
                {"cover.png", png_bytes, 0, 0x0801},
            });
            run_case(cbz_enc, 128, E_FAIL, 0, 0);

            // Case 4: Deflate-compressed (method 8) .cbz -> succeeds when sibling 7z.dll is present!
            if (expect_deflate_supported) {
                const auto cbz_deflate = BuildSyntheticZip({
                    {"cover.png", png_bytes, 8, 0x0800},
                });
                run_case(cbz_deflate, 128, S_OK, 8, 4);
            }

            factory->Release();
        }

        EXPECT_EQ(fn_unload(), S_OK);
    }

    FreeLibrary(mod);
}

void TestThumbComDllSmoke() {
    const HRESULT hr_co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool co_inited = SUCCEEDED(hr_co);

    wchar_t exe_path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring dir(exe_path, len);
        const std::size_t slash = dir.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            dir.resize(slash + 1);
            const std::wstring thumb_dll = dir + L"sealbox_thumb.dll";
            RunThumbProviderSmokeOnDll(thumb_dll, false);

            // Also verify live 7z.dll integration if `build/native/win-x64/7z.dll` exists in workspace.
            std::wstring probe = dir;
            std::wstring seven_zip_dll;
            for (int depth = 0; depth < 6; ++depth) {
                const std::wstring cand = probe + L"build\\native\\win-x64\\7z.dll";
                const DWORD attrs = GetFileAttributesW(cand.c_str());
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    seven_zip_dll = cand;
                    break;
                }
                if (probe.size() <= 3) {
                    break;
                }
                probe.pop_back(); // strip trailing slash
                const std::size_t up = probe.find_last_of(L"\\/");
                if (up == std::wstring::npos) {
                    break;
                }
                probe.resize(up + 1);
            }

            if (!seven_zip_dll.empty()) {
                wchar_t temp_root[MAX_PATH]{};
                const DWORD tlen = GetTempPathW(MAX_PATH, temp_root);
                if (tlen > 0 && tlen < MAX_PATH) {
                    std::wstring stage_dir(temp_root, tlen);
                    stage_dir += L"sealbox_thumb_7z_test_";
                    stage_dir += std::to_wstring(GetCurrentProcessId());
                    CreateDirectoryW(stage_dir.c_str(), nullptr);

                    const std::wstring staged_thumb = stage_dir + L"\\sealbox_thumb.dll";
                    const std::wstring staged_7z = stage_dir + L"\\7z.dll";
                    if (CopyFileW(thumb_dll.c_str(), staged_thumb.c_str(), FALSE) &&
                        CopyFileW(seven_zip_dll.c_str(), staged_7z.c_str(), FALSE)) {
                        RunThumbProviderSmokeOnDll(staged_thumb, true);
                    }

                    DeleteFileW(staged_thumb.c_str());
                    DeleteFileW(staged_7z.c_str());
                    RemoveDirectoryW(stage_dir.c_str());
                }
            }
        }
    }

    if (co_inited) {
        CoUninitialize();
    }
}
#endif

} // namespace

int main() {
    TestCoverSelectionAndNaturalSort();
    TestScaledDimensions();
    TestStoredZipFallbackLogic();
#ifdef _WIN32
    TestThumbComDllSmoke();
#endif

    if (g_failures == 0) {
        std::cout << "All sealbox_thumb_tests passed!\n";
        return EXIT_SUCCESS;
    }
    std::cerr << g_failures << " test assertion(s) failed.\n";
    return EXIT_FAILURE;
}
