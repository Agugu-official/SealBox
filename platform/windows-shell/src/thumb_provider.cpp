#include "thumb_provider.hpp"
#include "shell_protocol.hpp"
#include "thumb_logic.hpp"

#include <oleauto.h>
#include <wincodec.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <new>
#include <string>
#include <vector>

namespace sealbox::thumb {
namespace {

template <typename T>
class ComPtr {
public:
    ComPtr() noexcept = default;
    explicit ComPtr(T* ptr) noexcept : ptr_(ptr) {}
    ~ComPtr() noexcept { reset(); }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    ComPtr(ComPtr&& other) noexcept : ptr_(other.ptr_) {
        other.ptr_ = nullptr;
    }

    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            T* p = other.ptr_;
            other.ptr_ = nullptr;
            reset(p);
        }
        return *this;
    }

    T* get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    T** put() noexcept {
        reset();
        return &ptr_;
    }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset(T* p = nullptr) noexcept {
        T* old = ptr_;
        ptr_ = p;
        if (old) {
            old->Release();
        }
    }

private:
    T* ptr_ = nullptr;
};

struct RegKeyGuard {
    HKEY key = nullptr;
    ~RegKeyGuard() noexcept {
        if (key) {
            RegCloseKey(key);
        }
    }
};

struct ModuleGuard {
    HMODULE mod = nullptr;
    ~ModuleGuard() noexcept {
        if (mod) {
            FreeLibrary(mod);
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

struct PropVariantGuard {
    PROPVARIANT prop{};
    PropVariantGuard() noexcept {
        std::memset(&prop, 0, sizeof(prop));
    }
    ~PropVariantGuard() noexcept {
        VariantClear(reinterpret_cast<VARIANTARG*>(&prop));
    }
    PropVariantGuard(const PropVariantGuard&) = delete;
    PropVariantGuard& operator=(const PropVariantGuard&) = delete;
};

// Minimal self-contained 7-Zip v23+ COM ABI matching `engine/sealbox-engine-7z/src/sevenzip_abi.hpp`.
namespace sz {

inline constexpr GUID make_7z_guid(std::uint8_t group_id, std::uint8_t sub_id) noexcept {
    return GUID{
        0x23170F69u,
        0x40C1u,
        0x278Au,
        {0, 0, 0, group_id, 0, sub_id, 0, 0}
    };
}

inline constexpr GUID kIidISequentialInStream = make_7z_guid(0x03, 0x01);
inline constexpr GUID kIidISequentialOutStream = make_7z_guid(0x03, 0x02);
inline constexpr GUID kIidIInStream = make_7z_guid(0x03, 0x03);
inline constexpr GUID kIidIArchiveOpenCallback = make_7z_guid(0x06, 0x10);
inline constexpr GUID kIidIArchiveExtractCallback = make_7z_guid(0x06, 0x20);
inline constexpr GUID kIidIInArchive = make_7z_guid(0x06, 0x60);

namespace handler_prop {
constexpr PROPID kClassID = 1;
constexpr PROPID kSignature = 6;
constexpr PROPID kMultiSignature = 7;
constexpr PROPID kSignatureOffset = 8;
} // namespace handler_prop

namespace kpid {
constexpr PROPID kPath = 3;
constexpr PROPID kIsDir = 6;
constexpr PROPID kSize = 7;
constexpr PROPID kEncrypted = 15;
} // namespace kpid

namespace ask_mode {
constexpr std::int32_t kExtract = 0;
} // namespace ask_mode

namespace op_result {
constexpr std::int32_t kOK = 0;
} // namespace op_result

struct IProgress : public IUnknown {
    STDMETHOD(SetTotal)(std::uint64_t total) = 0;
    STDMETHOD(SetCompleted)(const std::uint64_t* completeValue) = 0;
};

struct ISequentialInStream : public IUnknown {
    STDMETHOD(Read)(void* data, std::uint32_t size, std::uint32_t* processedSize) = 0;
};

struct ISequentialOutStream : public IUnknown {
    STDMETHOD(Write)(const void* data, std::uint32_t size, std::uint32_t* processedSize) = 0;
};

struct IInStream : public ISequentialInStream {
    STDMETHOD(Seek)(std::int64_t offset, std::uint32_t seekOrigin, std::uint64_t* newPosition) = 0;
};

struct IArchiveOpenCallback : public IUnknown {
    STDMETHOD(SetTotal)(const std::uint64_t* files, const std::uint64_t* bytes) = 0;
    STDMETHOD(SetCompleted)(const std::uint64_t* files, const std::uint64_t* bytes) = 0;
};

struct IArchiveExtractCallback : public IProgress {
    STDMETHOD(GetStream)(std::uint32_t index, ISequentialOutStream** outStream, std::int32_t askExtractMode) = 0;
    STDMETHOD(PrepareOperation)(std::int32_t askExtractMode) = 0;
    STDMETHOD(SetOperationResult)(std::int32_t opRes) = 0;
};

struct IInArchive : public IUnknown {
    STDMETHOD(Open)(IInStream* stream, const std::uint64_t* maxCheckStartPosition, IArchiveOpenCallback* openCallback) = 0;
    STDMETHOD(Close)() = 0;
    STDMETHOD(GetNumberOfItems)(std::uint32_t* numItems) = 0;
    STDMETHOD(GetProperty)(std::uint32_t index, PROPID propID, PROPVARIANT* value) = 0;
    STDMETHOD(Extract)(const std::uint32_t* indices, std::uint32_t numItems, std::int32_t testMode, IArchiveExtractCallback* extractCallback) = 0;
    STDMETHOD(GetArchiveProperty)(PROPID propID, PROPVARIANT* value) = 0;
    STDMETHOD(GetNumberOfProperties)(std::uint32_t* numProps) = 0;
    STDMETHOD(GetPropertyInfo)(std::uint32_t index, BSTR* name, PROPID* propID, VARTYPE* varType) = 0;
    STDMETHOD(GetNumberOfArchiveProperties)(std::uint32_t* numProps) = 0;
    STDMETHOD(GetArchivePropertyInfo)(std::uint32_t index, BSTR* name, PROPID* propID, VARTYPE* varType) = 0;
};

using FuncCreateObject = HRESULT(WINAPI*)(const GUID* clsID, const GUID* iid, void** outObject);
using FuncGetNumberOfFormats = HRESULT(WINAPI*)(std::uint32_t* numFormats);
using FuncGetHandlerProperty2 = HRESULT(WINAPI*)(std::uint32_t index, PROPID propID, PROPVARIANT* value);

class ComInStreamAdapter final : public IInStream {
public:
    explicit ComInStreamAdapter(IStream* stream) noexcept : stream_(stream) {
        if (stream_) {
            stream_->AddRef();
        }
    }
    ~ComInStreamAdapter() noexcept {
        if (stream_) {
            stream_->Release();
        }
    }

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) {
            return E_POINTER;
        }
        if (IsEqualIID(riid, IID_IUnknown) ||
            IsEqualIID(riid, kIidISequentialInStream) ||
            IsEqualIID(riid, kIidIInStream)) {
            *ppv = static_cast<IInStream*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() noexcept override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() noexcept override {
        const ULONG c = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (c == 0) {
            delete this;
        }
        return c;
    }

    STDMETHODIMP Read(void* data, std::uint32_t size, std::uint32_t* processedSize) noexcept override {
        if (processedSize) {
            *processedSize = 0;
        }
        if (!stream_) {
            return E_UNEXPECTED;
        }
        if (size == 0) {
            return S_OK;
        }
        if (!data) {
            return E_INVALIDARG;
        }
        ULONG actual = 0;
        const HRESULT hr = stream_->Read(data, size, &actual);
        if (processedSize) {
            *processedSize = actual;
        }
        // Win32 IStream::Read returns S_FALSE on EOF; 7-Zip expects S_OK with processedSize == 0.
        return (hr == S_FALSE) ? S_OK : hr;
    }

    STDMETHODIMP Seek(
        std::int64_t offset,
        std::uint32_t seekOrigin,
        std::uint64_t* newPosition) noexcept override {
        if (!stream_) {
            return E_UNEXPECTED;
        }
        LARGE_INTEGER li{};
        li.QuadPart = offset;
        ULARGE_INTEGER uli{};
        const HRESULT hr = stream_->Seek(li, seekOrigin, &uli);
        if (SUCCEEDED(hr) && newPosition) {
            *newPosition = uli.QuadPart;
        }
        return hr;
    }

private:
    std::atomic<ULONG> ref_count_{1};
    IStream* stream_ = nullptr;
};

class SilentOpenCallback final : public IArchiveOpenCallback {
public:
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) {
            return E_POINTER;
        }
        // Deliberately does NOT expose ICryptoGetTextPassword so encrypted headers fail silently.
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, kIidIArchiveOpenCallback)) {
            *ppv = static_cast<IArchiveOpenCallback*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() noexcept override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() noexcept override {
        const ULONG c = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (c == 0) {
            delete this;
        }
        return c;
    }

    STDMETHODIMP SetTotal(const std::uint64_t*, const std::uint64_t*) noexcept override {
        return S_OK;
    }

    STDMETHODIMP SetCompleted(const std::uint64_t*, const std::uint64_t*) noexcept override {
        return S_OK;
    }

private:
    std::atomic<ULONG> ref_count_{1};
};

class BoundedMemOutStream final : public ISequentialOutStream {
public:
    BoundedMemOutStream(std::vector<std::uint8_t>* out, std::uint64_t max_bytes) noexcept
        : out_(out), max_bytes_(max_bytes) {}

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) {
            return E_POINTER;
        }
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, kIidISequentialOutStream)) {
            *ppv = static_cast<ISequentialOutStream*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() noexcept override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() noexcept override {
        const ULONG c = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (c == 0) {
            delete this;
        }
        return c;
    }

    STDMETHODIMP Write(const void* data, std::uint32_t size, std::uint32_t* processedSize) noexcept override {
        if (processedSize) {
            *processedSize = 0;
        }
        if (size == 0) {
            return S_OK;
        }
        if (!data || !out_) {
            return E_INVALIDARG;
        }
        if (static_cast<std::uint64_t>(size) > max_bytes_ ||
            static_cast<std::uint64_t>(out_->size()) > max_bytes_ - static_cast<std::uint64_t>(size)) {
            return E_ABORT;
        }
        try {
            const auto* bytes = static_cast<const std::uint8_t*>(data);
            out_->insert(out_->end(), bytes, bytes + size);
            if (processedSize) {
                *processedSize = size;
            }
            return S_OK;
        } catch (...) {
            return E_OUTOFMEMORY;
        }
    }

private:
    std::atomic<ULONG> ref_count_{1};
    std::vector<std::uint8_t>* out_ = nullptr;
    std::uint64_t max_bytes_ = 0;
};

class CoverExtractCallback final : public IArchiveExtractCallback {
public:
    CoverExtractCallback(
        std::uint32_t target_index,
        std::vector<std::uint8_t>* out,
        std::uint64_t max_bytes) noexcept
        : target_index_(target_index), out_(out), max_bytes_(max_bytes) {}

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) {
            return E_POINTER;
        }
        // Deliberately does NOT expose ICryptoGetTextPassword so encrypted entries never prompt.
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, kIidIArchiveExtractCallback)) {
            *ppv = static_cast<IArchiveExtractCallback*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() noexcept override {
        return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    STDMETHODIMP_(ULONG) Release() noexcept override {
        const ULONG c = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (c == 0) {
            delete this;
        }
        return c;
    }

    STDMETHODIMP SetTotal(std::uint64_t) noexcept override { return S_OK; }
    STDMETHODIMP SetCompleted(const std::uint64_t*) noexcept override { return S_OK; }

    STDMETHODIMP GetStream(
        std::uint32_t index,
        ISequentialOutStream** outStream,
        std::int32_t askExtractMode) noexcept override {
        if (!outStream) {
            return E_POINTER;
        }
        *outStream = nullptr;
        if (askExtractMode != ask_mode::kExtract || index != target_index_) {
            return S_OK;
        }
        auto* mem_stream = new (std::nothrow) BoundedMemOutStream(out_, max_bytes_);
        if (!mem_stream) {
            return E_OUTOFMEMORY;
        }
        *outStream = mem_stream;
        return S_OK;
    }

    STDMETHODIMP PrepareOperation(std::int32_t) noexcept override { return S_OK; }

    STDMETHODIMP SetOperationResult(std::int32_t opRes) noexcept override {
        op_result_ = opRes;
        return S_OK;
    }

    std::int32_t op_result() const noexcept { return op_result_; }

private:
    std::atomic<ULONG> ref_count_{1};
    std::uint32_t target_index_ = 0;
    std::vector<std::uint8_t>* out_ = nullptr;
    std::uint64_t max_bytes_ = 0;
    std::int32_t op_result_ = -1;
};

} // namespace sz

class IStreamByteReader final : public ByteStreamReader {
public:
    explicit IStreamByteReader(IStream* stream) noexcept : stream_(stream) {
        if (stream_) {
            LARGE_INTEGER zero{};
            ULARGE_INTEGER end_pos{};
            if (SUCCEEDED(stream_->Seek(zero, STREAM_SEEK_END, &end_pos))) {
                size_ = end_pos.QuadPart;
            }
        }
    }

    std::uint64_t Size() noexcept override {
        return size_;
    }

    bool ReadAt(std::uint64_t offset, std::uint8_t* dst, std::size_t len) noexcept override {
        if (!stream_ || (!dst && len > 0)) {
            return false;
        }
        if (offset > size_ || static_cast<std::uint64_t>(len) > size_ - offset) {
            return false;
        }
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(offset);
        if (FAILED(stream_->Seek(li, STREAM_SEEK_SET, nullptr))) {
            return false;
        }

        std::size_t done = 0;
        while (done < len) {
            const std::size_t rem = len - done;
            const ULONG chunk = (rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : static_cast<ULONG>(rem);
            ULONG got = 0;
            const HRESULT hr = stream_->Read(dst + done, chunk, &got);
            if (FAILED(hr) || got == 0) {
                return false;
            }
            done += got;
        }
        return true;
    }

private:
    IStream* stream_ = nullptr;
    std::uint64_t size_ = 0;
};

bool FileExistsNonDir(const std::wstring& path) noexcept {
    if (path.empty()) {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0);
}

std::wstring ParentDirOf(std::wstring_view path) {
    const std::size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring_view::npos) {
        return {};
    }
    return std::wstring(path.substr(0, slash + 1));
}

std::wstring ReadTargetExeFromRegistry() {
    RegKeyGuard key_guard;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            sealbox::shell::kShellPointerKey,
            0,
            KEY_QUERY_VALUE,
            &key_guard.key) != ERROR_SUCCESS) {
        return {};
    }

    DWORD bytes = 0;
    if (RegGetValueW(
            key_guard.key,
            nullptr,
            sealbox::shell::kValueTargetExe,
            RRF_RT_REG_SZ,
            nullptr,
            nullptr,
            &bytes) != ERROR_SUCCESS ||
        bytes < sizeof(wchar_t)) {
        return {};
    }

    const std::size_t chars =
        (static_cast<std::size_t>(bytes) + sizeof(wchar_t) - 1) / sizeof(wchar_t);
    std::wstring val(chars, L'\0');
    DWORD buf_bytes = static_cast<DWORD>(val.size() * sizeof(wchar_t));
    if (RegGetValueW(
            key_guard.key,
            nullptr,
            sealbox::shell::kValueTargetExe,
            RRF_RT_REG_SZ,
            nullptr,
            val.data(),
            &buf_bytes) != ERROR_SUCCESS) {
        return {};
    }

    val.resize(static_cast<std::size_t>(buf_bytes) / sizeof(wchar_t));
    while (!val.empty() && val.back() == L'\0') {
        val.pop_back();
    }
    return val;
}

std::wstring LocateSiblingSevenZipDll() {
    // 1. Prefer sibling `7z.dll` next to `sealbox_thumb.dll` (portable/staging/test deployments).
    if (HINSTANCE mod = GetThumbModuleInstance()) {
        std::wstring buf(MAX_PATH, L'\0');
        DWORD cap = static_cast<DWORD>(buf.size());
        for (;;) {
            const DWORD copied = GetModuleFileNameW(mod, buf.data(), cap);
            if (copied == 0) {
                break;
            }
            if (copied < cap) {
                buf.resize(copied);
                std::wstring candidate = ParentDirOf(buf) + L"7z.dll";
                if (FileExistsNonDir(candidate)) {
                    return candidate;
                }
                break;
            }
            if (cap >= 32768) {
                break;
            }
            cap *= 2;
            buf.resize(cap);
        }
    }

    // 2. Fallback to sibling `7z.dll` beside HKCU\Software\SealBox\Shell\TargetExe.
    const std::wstring target_exe = ReadTargetExeFromRegistry();
    if (!target_exe.empty()) {
        std::wstring candidate = ParentDirOf(target_exe) + L"7z.dll";
        if (FileExistsNonDir(candidate)) {
            return candidate;
        }
    }

    return {};
}

std::uint64_t PropToU64(const PROPVARIANT& prop, std::uint64_t fallback) noexcept {
    switch (prop.vt) {
        case VT_UI8: return prop.uhVal.QuadPart;
        case VT_I8: return (prop.hVal.QuadPart >= 0) ? static_cast<std::uint64_t>(prop.hVal.QuadPart) : fallback;
        case VT_UI4: return prop.ulVal;
        case VT_I4: return (prop.lVal >= 0) ? static_cast<std::uint64_t>(prop.lVal) : fallback;
        default: return fallback;
    }
}

bool PropToBool(const PROPVARIANT& prop, bool fallback) noexcept {
    if (prop.vt == VT_BOOL) {
        return prop.boolVal != VARIANT_FALSE;
    }
    return fallback;
}

enum class SevenZipResult {
    NotAvailable,
    OpenedNoCover,
    Extracted,
};

SevenZipResult TryExtractCoverViaSevenZip(
    IStream* stream,
    std::vector<std::uint8_t>& out_bytes) {
    out_bytes.clear();

    const std::wstring dll_path = LocateSiblingSevenZipDll();
    if (dll_path.empty()) {
        return SevenZipResult::NotAvailable;
    }

    ModuleGuard mod_guard;
    mod_guard.mod = LoadLibraryExW(
        dll_path.c_str(),
        nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod_guard.mod) {
        mod_guard.mod = LoadLibraryExW(dll_path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    if (!mod_guard.mod) {
        return SevenZipResult::NotAvailable;
    }

    auto fn_create = reinterpret_cast<sz::FuncCreateObject>(
        GetProcAddress(mod_guard.mod, "CreateObject"));
    auto fn_num_formats = reinterpret_cast<sz::FuncGetNumberOfFormats>(
        GetProcAddress(mod_guard.mod, "GetNumberOfFormats"));
    auto fn_get_prop2 = reinterpret_cast<sz::FuncGetHandlerProperty2>(
        GetProcAddress(mod_guard.mod, "GetHandlerProperty2"));
    if (!fn_create || !fn_num_formats || !fn_get_prop2) {
        return SevenZipResult::NotAvailable;
    }

    // Read leading 512 bytes for signature matching (covers ZIP, 7z, RAR4/5, TAR ustar@257, etc.).
    LARGE_INTEGER zero{};
    if (FAILED(stream->Seek(zero, STREAM_SEEK_SET, nullptr))) {
        return SevenZipResult::NotAvailable;
    }
    std::uint8_t header[512]{};
    ULONG header_len = 0;
    if (FAILED(stream->Read(header, sizeof(header), &header_len)) || header_len < 4) {
        return SevenZipResult::OpenedNoCover;
    }

    struct MatchedHandler {
        GUID clsid{};
        std::size_t sig_len = 0;
    };
    std::vector<MatchedHandler> handlers;

    std::uint32_t num_formats = 0;
    if (FAILED(fn_num_formats(&num_formats)) || num_formats == 0) {
        return SevenZipResult::NotAvailable;
    }

    auto match_sig = [&](const std::uint8_t* sig, std::size_t sig_len, std::uint32_t sig_offset) -> bool {
        if (sig_len == 0 || sig_offset >= header_len || sig_len > header_len - sig_offset) {
            return false;
        }
        return std::memcmp(header + sig_offset, sig, sig_len) == 0;
    };

    for (std::uint32_t i = 0; i < num_formats; ++i) {
        PropVariantGuard clsid_p;
        if (fn_get_prop2(i, sz::handler_prop::kClassID, &clsid_p.prop) != S_OK ||
            clsid_p.prop.vt != VT_BSTR ||
            !clsid_p.prop.bstrVal ||
            SysStringByteLen(clsid_p.prop.bstrVal) != sizeof(GUID)) {
            continue;
        }

        std::uint32_t sig_offset = 0;
        PropVariantGuard off_p;
        if (fn_get_prop2(i, sz::handler_prop::kSignatureOffset, &off_p.prop) == S_OK) {
            const std::uint64_t v = PropToU64(off_p.prop, 0);
            if (v <= sizeof(header)) {
                sig_offset = static_cast<std::uint32_t>(v);
            } else {
                continue;
            }
        }

        std::size_t best_sig_len = 0;

        PropVariantGuard sig_p;
        if (fn_get_prop2(i, sz::handler_prop::kSignature, &sig_p.prop) == S_OK &&
            sig_p.prop.vt == VT_BSTR && sig_p.prop.bstrVal) {
            const std::size_t len = SysStringByteLen(sig_p.prop.bstrVal);
            const auto* raw = reinterpret_cast<const std::uint8_t*>(sig_p.prop.bstrVal);
            if (match_sig(raw, len, sig_offset) && len > best_sig_len) {
                best_sig_len = len;
            }
        }

        PropVariantGuard msig_p;
        if (fn_get_prop2(i, sz::handler_prop::kMultiSignature, &msig_p.prop) == S_OK &&
            msig_p.prop.vt == VT_BSTR && msig_p.prop.bstrVal) {
            const std::size_t total = SysStringByteLen(msig_p.prop.bstrVal);
            const auto* raw = reinterpret_cast<const std::uint8_t*>(msig_p.prop.bstrVal);
            std::size_t pos = 0;
            while (pos < total) {
                const std::uint8_t slen = raw[pos++];
                if (slen > 0 && slen <= total - pos) {
                    if (match_sig(raw + pos, slen, sig_offset) && slen > best_sig_len) {
                        best_sig_len = slen;
                    }
                }
                if (slen > total - pos) {
                    break;
                }
                pos += slen;
            }
        }

        if (best_sig_len > 0) {
            MatchedHandler mh{};
            std::memcpy(&mh.clsid, clsid_p.prop.bstrVal, sizeof(GUID));
            mh.sig_len = best_sig_len;
            handlers.push_back(mh);
        }
    }

    if (handlers.empty()) {
        return SevenZipResult::OpenedNoCover;
    }

    std::sort(handlers.begin(), handlers.end(), [](const MatchedHandler& a, const MatchedHandler& b) {
        return a.sig_len > b.sig_len;
    });

    ComPtr<sz::ComInStreamAdapter> in_stream(new (std::nothrow) sz::ComInStreamAdapter(stream));
    ComPtr<sz::SilentOpenCallback> open_cb(new (std::nothrow) sz::SilentOpenCallback());
    if (!in_stream || !open_cb) {
        return SevenZipResult::OpenedNoCover;
    }

    for (const MatchedHandler& handler : handlers) {
        ComPtr<sz::IInArchive> archive;
        if (FAILED(fn_create(
                &handler.clsid,
                &sz::kIidIInArchive,
                reinterpret_cast<void**>(archive.put()))) ||
            !archive) {
            continue;
        }

        if (FAILED(stream->Seek(zero, STREAM_SEEK_SET, nullptr))) {
            continue;
        }

        const std::uint64_t max_check = 0;
        if (FAILED(archive->Open(in_stream.get(), &max_check, open_cb.get()))) {
            continue;
        }

        std::uint32_t num_items = 0;
        if (FAILED(archive->GetNumberOfItems(&num_items)) || num_items == 0) {
            archive->Close();
            return SevenZipResult::OpenedNoCover;
        }

        const std::uint32_t scan_limit =
            (num_items < kMaxArchiveScanEntries) ? num_items : kMaxArchiveScanEntries;

        bool has_best = false;
        CoverCandidate best{};

        for (std::uint32_t idx = 0; idx < scan_limit; ++idx) {
            PropVariantGuard is_dir_p;
            if (archive->GetProperty(idx, sz::kpid::kIsDir, &is_dir_p.prop) == S_OK &&
                PropToBool(is_dir_p.prop, false)) {
                continue;
            }

            PropVariantGuard enc_p;
            if (archive->GetProperty(idx, sz::kpid::kEncrypted, &enc_p.prop) == S_OK &&
                PropToBool(enc_p.prop, false)) {
                continue;
            }

            std::uint64_t item_size = 1; // Default to 1 if archive omits declared size; write cap still enforces 16 MiB.
            PropVariantGuard size_p;
            if (archive->GetProperty(idx, sz::kpid::kSize, &size_p.prop) == S_OK &&
                size_p.prop.vt != VT_EMPTY) {
                item_size = PropToU64(size_p.prop, 0);
                if (item_size == 0 || item_size > kMaxCoverImageBytes) {
                    continue;
                }
            }

            PropVariantGuard path_p;
            if (archive->GetProperty(idx, sz::kpid::kPath, &path_p.prop) != S_OK ||
                path_p.prop.vt != VT_BSTR || !path_p.prop.bstrVal) {
                continue;
            }

            CoverCandidate cand;
            cand.index = idx;
            cand.path.assign(path_p.prop.bstrVal, SysStringLen(path_p.prop.bstrVal));
            cand.uncompressed_size = item_size;
            cand.is_dir = false;
            cand.is_encrypted = false;

            if (!IsEligibleCoverCandidate(cand)) {
                continue;
            }

            if (!has_best || IsBetterCoverCandidate(cand, best)) {
                has_best = true;
                best = std::move(cand);
            }
        }

        if (!has_best) {
            archive->Close();
            return SevenZipResult::OpenedNoCover;
        }

        out_bytes.clear();
        ComPtr<sz::CoverExtractCallback> extract_cb(
            new (std::nothrow) sz::CoverExtractCallback(best.index, &out_bytes, kMaxCoverImageBytes));
        if (!extract_cb) {
            archive->Close();
            return SevenZipResult::OpenedNoCover;
        }

        const HRESULT hr_extract = archive->Extract(&best.index, 1, 0, extract_cb.get());
        archive->Close();

        if (SUCCEEDED(hr_extract) &&
            extract_cb->op_result() == sz::op_result::kOK &&
            !out_bytes.empty()) {
            return SevenZipResult::Extracted;
        }

        out_bytes.clear();
        return SevenZipResult::OpenedNoCover;
    }

    return SevenZipResult::OpenedNoCover;
}

HRESULT DecodeImageBytesToBitmap(
    const std::vector<std::uint8_t>& img_bytes,
    UINT cx,
    HBITMAP* phbmp,
    WTS_ALPHATYPE* pdw_alpha) noexcept {
    if (img_bytes.empty() || img_bytes.size() > kMaxCoverImageBytes) {
        return E_FAIL;
    }

    ComPtr<IWICImagingFactory> wic_factory;
    HRESULT hr = CoCreateInstance(
        CLSID_WICImagingFactory,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(wic_factory.put()));
    if (FAILED(hr) || !wic_factory) {
        return E_FAIL;
    }

    ComPtr<IWICStream> wic_stream;
    hr = wic_factory->CreateStream(wic_stream.put());
    if (FAILED(hr) || !wic_stream) {
        return E_FAIL;
    }

    hr = wic_stream->InitializeFromMemory(
        const_cast<BYTE*>(img_bytes.data()),
        static_cast<DWORD>(img_bytes.size()));
    if (FAILED(hr)) {
        return E_FAIL;
    }

    ComPtr<IWICBitmapDecoder> decoder;
    hr = wic_factory->CreateDecoderFromStream(
        wic_stream.get(),
        nullptr,
        WICDecodeMetadataCacheOnDemand,
        decoder.put());
    if (FAILED(hr) || !decoder) {
        return E_FAIL;
    }

    ComPtr<IWICBitmapFrameDecode> frame;
    hr = decoder->GetFrame(0, frame.put());
    if (FAILED(hr) || !frame) {
        return E_FAIL;
    }

    UINT src_w = 0;
    UINT src_h = 0;
    hr = frame->GetSize(&src_w, &src_h);
    if (FAILED(hr)) {
        return E_FAIL;
    }

    const ThumbnailDimensions dst = ComputeScaledDimensions(src_w, src_h, cx);
    if (dst.width == 0 || dst.height == 0) {
        return E_FAIL;
    }

    ComPtr<IWICBitmapScaler> scaler;
    IWICBitmapSource* source = frame.get();
    if (dst.width != src_w || dst.height != src_h) {
        hr = wic_factory->CreateBitmapScaler(scaler.put());
        if (FAILED(hr) || !scaler) {
            return E_FAIL;
        }
        hr = scaler->Initialize(
            frame.get(),
            dst.width,
            dst.height,
            WICBitmapInterpolationModeHighQualityCubic);
        if (FAILED(hr)) {
            return E_FAIL;
        }
        source = scaler.get();
    }

    ComPtr<IWICFormatConverter> converter;
    hr = wic_factory->CreateFormatConverter(converter.put());
    if (FAILED(hr) || !converter) {
        return E_FAIL;
    }

    hr = converter->Initialize(
        source,
        GUID_WICPixelFormat32bppPBGRA,
        WICBitmapDitherTypeNone,
        nullptr,
        0.0,
        WICBitmapPaletteTypeCustom);
    if (FAILED(hr)) {
        return E_FAIL;
    }

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = static_cast<LONG>(dst.width);
    bmi.bmiHeader.biHeight = -static_cast<LONG>(dst.height); // top-down 32bpp PBGRA DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    BitmapGuard dib_guard;
    dib_guard.bmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!dib_guard.bmp || !bits) {
        return E_OUTOFMEMORY;
    }

    const UINT stride = dst.width * 4u;
    const UINT buf_size = stride * dst.height;
    hr = converter->CopyPixels(nullptr, stride, buf_size, static_cast<BYTE*>(bits));
    if (FAILED(hr)) {
        return E_FAIL;
    }

    *phbmp = dib_guard.release();
    *pdw_alpha = WTSAT_ARGB;
    return S_OK;
}

} // namespace

SealBoxThumbnailProvider::SealBoxThumbnailProvider() noexcept {
    ThumbDllAddRef();
}

SealBoxThumbnailProvider::~SealBoxThumbnailProvider() noexcept {
    if (stream_) {
        stream_->Release();
        stream_ = nullptr;
    }
    ThumbDllRelease();
}

IFACEMETHODIMP SealBoxThumbnailProvider::QueryInterface(REFIID riid, void** ppv) noexcept {
    if (!ppv) {
        return E_POINTER;
    }
    *ppv = nullptr;

    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IThumbnailProvider)) {
        *ppv = static_cast<IThumbnailProvider*>(this);
    } else if (IsEqualIID(riid, IID_IInitializeWithStream)) {
        *ppv = static_cast<IInitializeWithStream*>(this);
    } else {
        return E_NOINTERFACE;
    }

    AddRef();
    return S_OK;
}

IFACEMETHODIMP_(ULONG) SealBoxThumbnailProvider::AddRef() noexcept {
    return ref_count_.fetch_add(1, std::memory_order_relaxed) + 1;
}

IFACEMETHODIMP_(ULONG) SealBoxThumbnailProvider::Release() noexcept {
    const ULONG count = ref_count_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (count == 0) {
        delete this;
    }
    return count;
}

IFACEMETHODIMP SealBoxThumbnailProvider::Initialize(
    IStream* pstream,
    DWORD /*grf_mode*/) noexcept {
    if (!pstream) {
        return E_INVALIDARG;
    }
    if (stream_ != nullptr) {
        return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);
    }
    stream_ = pstream;
    stream_->AddRef();
    return S_OK;
}

IFACEMETHODIMP SealBoxThumbnailProvider::GetThumbnail(
    UINT cx,
    HBITMAP* phbmp,
    WTS_ALPHATYPE* pdw_alpha) noexcept {
    if (!phbmp || !pdw_alpha) {
        return E_POINTER;
    }
    *phbmp = nullptr;
    *pdw_alpha = WTSAT_UNKNOWN;

    if (cx == 0) {
        return E_INVALIDARG;
    }
    if (!stream_) {
        return E_UNEXPECTED;
    }

    try {
        std::vector<std::uint8_t> cover_bytes;

        const SevenZipResult sz_res = TryExtractCoverViaSevenZip(stream_, cover_bytes);
        if (sz_res == SevenZipResult::NotAvailable) {
            IStreamByteReader byte_reader(stream_);
            if (!ExtractCoverFromStoredZip(byte_reader, cover_bytes)) {
                return E_FAIL;
            }
        } else if (sz_res != SevenZipResult::Extracted) {
            return E_FAIL;
        }

        if (cover_bytes.empty()) {
            return E_FAIL;
        }

        return DecodeImageBytesToBitmap(cover_bytes, cx, phbmp, pdw_alpha);
    } catch (...) {
        return E_FAIL;
    }
}

} // namespace sealbox::thumb
