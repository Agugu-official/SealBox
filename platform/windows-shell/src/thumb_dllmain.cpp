#include "shell_protocol.hpp"
#include "thumb_provider.hpp"

#include <windows.h>

#include <atomic>
#include <new>

namespace sealbox::thumb {
namespace {

std::atomic<long> g_thumb_dll_ref_count{0};
HINSTANCE g_thumb_module_instance = nullptr;

class SealBoxThumbClassFactory final : public IClassFactory {
public:
    SealBoxThumbClassFactory() noexcept {
        ThumbDllAddRef();
    }

    ~SealBoxThumbClassFactory() noexcept {
        ThumbDllRelease();
    }

    SealBoxThumbClassFactory(const SealBoxThumbClassFactory&) = delete;
    SealBoxThumbClassFactory& operator=(const SealBoxThumbClassFactory&) = delete;

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) {
            return E_POINTER;
        }
        *ppv = nullptr;

        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() noexcept override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    IFACEMETHODIMP_(ULONG) Release() noexcept override {
        const ULONG count = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (count == 0) {
            delete this;
        }
        return count;
    }

    IFACEMETHODIMP CreateInstance(
        IUnknown* outer,
        REFIID riid,
        void** ppv) noexcept override {
        if (!ppv) {
            return E_POINTER;
        }
        *ppv = nullptr;

        if (outer != nullptr) {
            return CLASS_E_NOAGGREGATION;
        }

        try {
            auto* obj = new (std::nothrow) SealBoxThumbnailProvider();
            if (!obj) {
                return E_OUTOFMEMORY;
            }
            const HRESULT hr = obj->QueryInterface(riid, ppv);
            obj->Release();
            return hr;
        } catch (...) {
            return E_FAIL;
        }
    }

    IFACEMETHODIMP LockServer(BOOL lock) noexcept override {
        if (lock) {
            ThumbDllAddRef();
        } else {
            ThumbDllRelease();
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
};

} // namespace

void ThumbDllAddRef() noexcept {
    g_thumb_dll_ref_count.fetch_add(1, std::memory_order_relaxed);
}

void ThumbDllRelease() noexcept {
    g_thumb_dll_ref_count.fetch_sub(1, std::memory_order_acq_rel);
}

HINSTANCE GetThumbModuleInstance() noexcept {
    return g_thumb_module_instance;
}

} // namespace sealbox::thumb

BOOL APIENTRY DllMain(HINSTANCE hinst_dll, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        sealbox::thumb::g_thumb_module_instance = hinst_dll;
#ifdef _DLL
        DisableThreadLibraryCalls(hinst_dll);
#endif
    }
    return TRUE;
}

STDAPI DllCanUnloadNow(void) {
    return (sealbox::thumb::g_thumb_dll_ref_count.load(std::memory_order_acquire) == 0)
        ? S_OK
        : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (!ppv) {
        return E_POINTER;
    }
    *ppv = nullptr;

    if (!IsEqualCLSID(rclsid, sealbox::shell::CLSID_SealBoxThumbnail)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    try {
        auto* factory = new (std::nothrow) sealbox::thumb::SealBoxThumbClassFactory();
        if (!factory) {
            return E_OUTOFMEMORY;
        }
        const HRESULT hr = factory->QueryInterface(riid, ppv);
        factory->Release();
        return hr;
    } catch (...) {
        return E_FAIL;
    }
}
