#include "context_menu.hpp"
#include "shell_protocol.hpp"

#include <windows.h>

#include <atomic>
#include <new>

namespace sealbox::shell {
namespace {

std::atomic<long> g_dll_ref_count{0};
HINSTANCE g_module_instance = nullptr;

class SealBoxClassFactory final : public IClassFactory {
public:
    SealBoxClassFactory() noexcept {
        DllAddRef();
    }

    ~SealBoxClassFactory() noexcept {
        DllRelease();
    }

    SealBoxClassFactory(const SealBoxClassFactory&) = delete;
    SealBoxClassFactory& operator=(const SealBoxClassFactory&) = delete;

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
            auto* obj = new (std::nothrow) SealBoxContextMenu();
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
            DllAddRef();
        } else {
            DllRelease();
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
};

} // namespace

void DllAddRef() noexcept {
    g_dll_ref_count.fetch_add(1, std::memory_order_relaxed);
}

void DllRelease() noexcept {
    g_dll_ref_count.fetch_sub(1, std::memory_order_acq_rel);
}

} // namespace sealbox::shell

BOOL APIENTRY DllMain(HINSTANCE hinst_dll, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        sealbox::shell::g_module_instance = hinst_dll;
#ifdef _DLL
        DisableThreadLibraryCalls(hinst_dll);
#endif
    }
    return TRUE;
}

STDAPI DllCanUnloadNow(void) {
    return (sealbox::shell::g_dll_ref_count.load(std::memory_order_acquire) == 0)
        ? S_OK
        : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (!ppv) {
        return E_POINTER;
    }
    *ppv = nullptr;

    if (!IsEqualCLSID(rclsid, sealbox::shell::CLSID_SealBoxShell)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    try {
        auto* factory = new (std::nothrow) sealbox::shell::SealBoxClassFactory();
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
