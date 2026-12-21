#pragma once

#include <windows.h>
#include <propsys.h>
#include <thumbcache.h>

#include <atomic>

namespace sealbox::thumb {

void ThumbDllAddRef() noexcept;
void ThumbDllRelease() noexcept;
HINSTANCE GetThumbModuleInstance() noexcept;

class SealBoxThumbnailProvider final : public IInitializeWithStream, public IThumbnailProvider {
public:
    SealBoxThumbnailProvider() noexcept;
    ~SealBoxThumbnailProvider() noexcept;

    SealBoxThumbnailProvider(const SealBoxThumbnailProvider&) = delete;
    SealBoxThumbnailProvider& operator=(const SealBoxThumbnailProvider&) = delete;

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override;
    IFACEMETHODIMP_(ULONG) AddRef() noexcept override;
    IFACEMETHODIMP_(ULONG) Release() noexcept override;

    // IInitializeWithStream
    IFACEMETHODIMP Initialize(IStream* pstream, DWORD grf_mode) noexcept override;

    // IThumbnailProvider
    IFACEMETHODIMP GetThumbnail(
        UINT cx,
        HBITMAP* phbmp,
        WTS_ALPHATYPE* pdw_alpha) noexcept override;

private:
    std::atomic<ULONG> ref_count_{1};
    IStream* stream_ = nullptr;
};

} // namespace sealbox::thumb
