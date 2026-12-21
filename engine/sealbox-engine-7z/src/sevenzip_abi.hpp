#pragma once

// Minimal, self-contained 7-Zip v23+ COM ABI declarations.
// Works identically with both `mcmilk/7-Zip-zstd` and official `7-Zip` shared libraries
// across Windows (`7z.dll`), Linux (`7z.so`), macOS (`7z.so`/`7z.dylib`), and Android (`lib7z.so`).

#include <cstdint>
#include <cstring>
#include <limits>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <oleauto.h>
#include <unknwn.h>
#else
#include <cstdlib>
#include <cwchar>

#define WINAPI
#define STDMETHODCALLTYPE
#define STDMETHOD_(t, f) virtual t f
#define STDMETHOD(f) virtual int32_t f
#define STDMETHODIMP_(t) t
#define STDMETHODIMP int32_t

using HRESULT = int32_t;
using ULONG = uint32_t;
using LONG = int32_t;
using DWORD = uint32_t;
using WORD = uint16_t;
using PROPID = uint32_t;
using VARTYPE = uint16_t;
using VARIANT_BOOL = int16_t;
using OLECHAR = wchar_t;
using BSTR = OLECHAR*;

struct GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
};
using REFIID = const GUID&;

struct FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

union LARGE_INTEGER {
    int64_t QuadPart;
};
union ULARGE_INTEGER {
    uint64_t QuadPart;
};

static constexpr HRESULT S_OK = 0x00000000;
static constexpr HRESULT S_FALSE = 0x00000001;
static constexpr HRESULT E_NOTIMPL = static_cast<HRESULT>(0x80004001);
static constexpr HRESULT E_NOINTERFACE = static_cast<HRESULT>(0x80004002);
static constexpr HRESULT E_ABORT = static_cast<HRESULT>(0x80004004);
static constexpr HRESULT E_FAIL = static_cast<HRESULT>(0x80004005);
static constexpr HRESULT E_OUTOFMEMORY = static_cast<HRESULT>(0x8007000E);
static constexpr HRESULT E_INVALIDARG = static_cast<HRESULT>(0x80070057);
static constexpr HRESULT STG_E_INVALIDFUNCTION = static_cast<HRESULT>(0x80030001);

static constexpr VARIANT_BOOL VARIANT_TRUE = -1;
static constexpr VARIANT_BOOL VARIANT_FALSE = 0;

static constexpr VARTYPE VT_EMPTY = 0;
static constexpr VARTYPE VT_I4 = 3;
static constexpr VARTYPE VT_BSTR = 8;
static constexpr VARTYPE VT_BOOL = 11;
static constexpr VARTYPE VT_UI4 = 19;
static constexpr VARTYPE VT_I8 = 20;
static constexpr VARTYPE VT_UI8 = 21;
static constexpr VARTYPE VT_FILETIME = 64;

static constexpr uint32_t STREAM_SEEK_SET = 0;
static constexpr uint32_t STREAM_SEEK_CUR = 1;
static constexpr uint32_t STREAM_SEEK_END = 2;

struct PROPVARIANT {
    VARTYPE vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        int32_t lVal;
        uint32_t ulVal;
        LARGE_INTEGER hVal;
        ULARGE_INTEGER uhVal;
        VARIANT_BOOL boolVal;
        FILETIME filetime;
        BSTR bstrVal;
    };
};

struct IUnknown {
    virtual HRESULT QueryInterface(REFIID iid, void** outObject) = 0;
    virtual ULONG AddRef() = 0;
    virtual ULONG Release() = 0;
};

inline bool IsEqualGUID(const GUID& a, const GUID& b) {
    return std::memcmp(&a, &b, sizeof(GUID)) == 0;
}

inline BSTR sb_sys_alloc_string_len(const wchar_t* s, uint32_t len) {
    static_assert(sizeof(size_t) >= sizeof(uint32_t), "size_t must be at least 32-bit");
    constexpr size_t kMaxBytes = static_cast<size_t>((std::numeric_limits<uint32_t>::max)());
    constexpr size_t kMaxBstrChars = ((kMaxBytes - sizeof(uint32_t)) / sizeof(wchar_t)) - 1;
    if (static_cast<size_t>(len) > kMaxBstrChars) {
        return nullptr;
    }
    const size_t bytes = sizeof(uint32_t) + (static_cast<size_t>(len) + 1) * sizeof(wchar_t);
    auto* raw = static_cast<uint8_t*>(std::malloc(bytes));
    if (!raw) return nullptr;
    const uint32_t byte_len = len * static_cast<uint32_t>(sizeof(wchar_t));
    std::memcpy(raw, &byte_len, sizeof(uint32_t));
    auto* str = reinterpret_cast<wchar_t*>(raw + sizeof(uint32_t));
    if (s && len > 0) {
        std::memcpy(str, s, static_cast<size_t>(len) * sizeof(wchar_t));
    }
    str[len] = L'\0';
    return str;
}

inline uint32_t sb_sys_string_byte_len(BSTR bstr) {
    if (!bstr) return 0;
    uint32_t byte_len = 0;
    std::memcpy(&byte_len, reinterpret_cast<const uint8_t*>(bstr) - sizeof(uint32_t), sizeof(uint32_t));
    return byte_len;
}

inline void sb_sys_free_string(BSTR bstr) {
    if (!bstr) return;
    std::free(reinterpret_cast<uint8_t*>(bstr) - sizeof(uint32_t));
}

inline void sb_propvariant_clear(PROPVARIANT* p) {
    if (!p) return;
    if (p->vt == VT_BSTR && p->bstrVal) {
        sb_sys_free_string(p->bstrVal);
    }
    std::memset(p, 0, sizeof(PROPVARIANT));
}
#endif

#ifdef _WIN32
inline BSTR sb_sys_alloc_string_len(const wchar_t* s, uint32_t len) {
    return ::SysAllocStringLen(s, len);
}

inline uint32_t sb_sys_string_byte_len(BSTR bstr) {
    return bstr ? ::SysStringByteLen(bstr) : 0;
}

inline void sb_sys_free_string(BSTR bstr) {
    if (bstr) ::SysFreeString(bstr);
}

inline void sb_propvariant_clear(PROPVARIANT* p) {
    if (p) ::VariantClear(reinterpret_cast<VARIANTARG*>(p));
}
#endif

namespace sb7z {

inline constexpr GUID make_7z_guid(uint8_t group_id, uint8_t sub_id) {
    return GUID{
        0x23170F69u,
        0x40C1u,
        0x278Au,
        {0, 0, 0, group_id, 0, sub_id, 0, 0}
    };
}

inline constexpr GUID kIidIUnknown = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
};
inline constexpr GUID kIidIProgress = make_7z_guid(0x00, 0x05);
inline constexpr GUID kIidISequentialInStream = make_7z_guid(0x03, 0x01);
inline constexpr GUID kIidISequentialOutStream = make_7z_guid(0x03, 0x02);
inline constexpr GUID kIidIInStream = make_7z_guid(0x03, 0x03);
inline constexpr GUID kIidIOutStream = make_7z_guid(0x03, 0x04);
inline constexpr GUID kIidICryptoGetTextPassword = make_7z_guid(0x05, 0x10);
inline constexpr GUID kIidICryptoGetTextPassword2 = make_7z_guid(0x05, 0x11);
inline constexpr GUID kIidISetProperties = make_7z_guid(0x06, 0x03);
inline constexpr GUID kIidIArchiveOpenCallback = make_7z_guid(0x06, 0x10);
inline constexpr GUID kIidIArchiveExtractCallback = make_7z_guid(0x06, 0x20);
inline constexpr GUID kIidIArchiveOpenVolumeCallback = make_7z_guid(0x06, 0x30);
inline constexpr GUID kIidIInArchiveGetStream = make_7z_guid(0x06, 0x40);
inline constexpr GUID kIidIInArchive = make_7z_guid(0x06, 0x60);
inline constexpr GUID kIidIArchiveUpdateCallback = make_7z_guid(0x06, 0x80);
inline constexpr GUID kIidIOutArchive = make_7z_guid(0x06, 0xA0);

namespace handler_prop {
    constexpr PROPID kName = 0;
    constexpr PROPID kClassID = 1;
    constexpr PROPID kExtension = 2;
    constexpr PROPID kUpdate = 4;
    constexpr PROPID kSignature = 6;
    constexpr PROPID kMultiSignature = 7;
    constexpr PROPID kSignatureOffset = 8;
}

namespace kpid {
    constexpr PROPID kMainSubfile = 1;
    constexpr PROPID kPath = 3;
    constexpr PROPID kName = 4;
    constexpr PROPID kIsDir = 6;
    constexpr PROPID kSize = 7;
    constexpr PROPID kPackSize = 8;
    constexpr PROPID kAttrib = 9;
    constexpr PROPID kCTime = 10;
    constexpr PROPID kATime = 11;
    constexpr PROPID kMTime = 12;
    constexpr PROPID kSolid = 13;
    constexpr PROPID kEncrypted = 15;
    constexpr PROPID kCRC = 19;
    constexpr PROPID kIsAnti = 21;
    constexpr PROPID kComment = 28;
    constexpr PROPID kIsVolume = 35;
    constexpr PROPID kNumVolumes = 39;
    constexpr PROPID kPosixAttrib = 53;
    constexpr PROPID kSymLink = 54;
    constexpr PROPID kError = 55;
    constexpr PROPID kErrorFlags = 71;
    constexpr PROPID kTotalPhySize = 79;
    constexpr PROPID kHardLink = 90;
    constexpr PROPID kReadOnly = 93;
}

namespace ask_mode {
    constexpr int32_t kExtract = 0;
    constexpr int32_t kTest = 1;
    constexpr int32_t kSkip = 2;
}

namespace op_result {
    constexpr int32_t kOK = 0;
    constexpr int32_t kUnsupportedMethod = 1;
    constexpr int32_t kDataError = 2;
    constexpr int32_t kCRCError = 3;
    constexpr int32_t kUnavailable = 4;
    constexpr int32_t kUnexpectedEnd = 5;
    constexpr int32_t kDataAfterEnd = 6;
    constexpr int32_t kIsNotArc = 7;
    constexpr int32_t kHeadersError = 8;
    constexpr int32_t kWrongPassword = 9;
}

namespace error_flags {
    constexpr uint32_t kIsNotArc = 1u << 0;
    constexpr uint32_t kHeadersError = 1u << 1;
    constexpr uint32_t kEncryptedHeadersError = 1u << 2;
    constexpr uint32_t kUnavailableStart = 1u << 3;
    constexpr uint32_t kUnconfirmedStart = 1u << 4;
    constexpr uint32_t kUnexpectedEnd = 1u << 5;
    constexpr uint32_t kDataAfterEnd = 1u << 6;
    constexpr uint32_t kUnsupportedMethod = 1u << 7;
    constexpr uint32_t kUnsupportedFeature = 1u << 8;
    constexpr uint32_t kDataError = 1u << 9;
    constexpr uint32_t kCrcError = 1u << 10;
}

struct IProgress : public IUnknown {
    STDMETHOD(SetTotal)(uint64_t total) = 0;
    STDMETHOD(SetCompleted)(const uint64_t* completeValue) = 0;
};

struct ISequentialInStream : public IUnknown {
    STDMETHOD(Read)(void* data, uint32_t size, uint32_t* processedSize) = 0;
};

struct ISequentialOutStream : public IUnknown {
    STDMETHOD(Write)(const void* data, uint32_t size, uint32_t* processedSize) = 0;
};

struct IInStream : public ISequentialInStream {
    STDMETHOD(Seek)(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) = 0;
};

struct IOutStream : public ISequentialOutStream {
    STDMETHOD(Seek)(int64_t offset, uint32_t seekOrigin, uint64_t* newPosition) = 0;
    STDMETHOD(SetSize)(uint64_t newSize) = 0;
};

struct ISetProperties : public IUnknown {
    STDMETHOD(SetProperties)(const wchar_t* const* names, const PROPVARIANT* values, uint32_t numProps) = 0;
};

struct ICryptoGetTextPassword : public IUnknown {
    STDMETHOD(CryptoGetTextPassword)(BSTR* password) = 0;
};

struct ICryptoGetTextPassword2 : public IUnknown {
    STDMETHOD(CryptoGetTextPassword2)(int32_t* passwordIsDefined, BSTR* password) = 0;
};

struct IArchiveOpenCallback : public IUnknown {
    STDMETHOD(SetTotal)(const uint64_t* files, const uint64_t* bytes) = 0;
    STDMETHOD(SetCompleted)(const uint64_t* files, const uint64_t* bytes) = 0;
};

struct IArchiveOpenVolumeCallback : public IUnknown {
    STDMETHOD(GetProperty)(PROPID propID, PROPVARIANT* value) = 0;
    STDMETHOD(GetStream)(const wchar_t* name, IInStream** inStream) = 0;
};

struct IInArchiveGetStream : public IUnknown {
    STDMETHOD(GetStream)(uint32_t index, ISequentialInStream** stream) = 0;
};

struct IArchiveExtractCallback : public IProgress {
    STDMETHOD(GetStream)(uint32_t index, ISequentialOutStream** outStream, int32_t askExtractMode) = 0;
    STDMETHOD(PrepareOperation)(int32_t askExtractMode) = 0;
    STDMETHOD(SetOperationResult)(int32_t opRes) = 0;
};

struct IArchiveUpdateCallback : public IProgress {
    STDMETHOD(GetUpdateItemInfo)(uint32_t index, int32_t* newData, int32_t* newProps, uint32_t* indexInArchive) = 0;
    STDMETHOD(GetProperty)(uint32_t index, PROPID propID, PROPVARIANT* value) = 0;
    STDMETHOD(GetStream)(uint32_t index, ISequentialInStream** inStream) = 0;
    STDMETHOD(SetOperationResult)(int32_t operationResult) = 0;
};

struct IOutArchive : public IUnknown {
    STDMETHOD(UpdateItems)(ISequentialOutStream* outStream, uint32_t numItems, IArchiveUpdateCallback* updateCallback) = 0;
    STDMETHOD(GetFileTimeType)(uint32_t* type) = 0;
};

struct IInArchive : public IUnknown {
    STDMETHOD(Open)(IInStream* stream, const uint64_t* maxCheckStartPosition, IArchiveOpenCallback* openCallback) = 0;
    STDMETHOD(Close)() = 0;
    STDMETHOD(GetNumberOfItems)(uint32_t* numItems) = 0;
    STDMETHOD(GetProperty)(uint32_t index, PROPID propID, PROPVARIANT* value) = 0;
    STDMETHOD(Extract)(const uint32_t* indices, uint32_t numItems, int32_t testMode, IArchiveExtractCallback* extractCallback) = 0;
    STDMETHOD(GetArchiveProperty)(PROPID propID, PROPVARIANT* value) = 0;
    STDMETHOD(GetNumberOfProperties)(uint32_t* numProps) = 0;
    STDMETHOD(GetPropertyInfo)(uint32_t index, BSTR* name, PROPID* propID, VARTYPE* varType) = 0;
    STDMETHOD(GetNumberOfArchiveProperties)(uint32_t* numProps) = 0;
    STDMETHOD(GetArchivePropertyInfo)(uint32_t index, BSTR* name, PROPID* propID, VARTYPE* varType) = 0;
};

using FuncCreateObject = HRESULT(WINAPI*)(const GUID* clsID, const GUID* iid, void** outObject);
using FuncGetNumberOfFormats = HRESULT(WINAPI*)(uint32_t* numFormats);
using FuncGetHandlerProperty2 = HRESULT(WINAPI*)(uint32_t index, PROPID propID, PROPVARIANT* value);

struct PropVariantGuard {
    PROPVARIANT prop{};
    PropVariantGuard() { std::memset(&prop, 0, sizeof(prop)); }
    ~PropVariantGuard() { sb_propvariant_clear(&prop); }
    PropVariantGuard(const PropVariantGuard&) = delete;
    PropVariantGuard& operator=(const PropVariantGuard&) = delete;
};

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    explicit ComPtr(T* ptr) : ptr_(ptr) {}
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ComPtr(ComPtr&& other) noexcept : ptr_(other.ptr_) { other.ptr_ = nullptr; }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            T* new_ptr = other.ptr_;
            other.ptr_ = nullptr;
            reset(new_ptr);
        }
        return *this;
    }

    T* get() const { return ptr_; }
    T* operator->() const { return ptr_; }
    T** put() { reset(); return &ptr_; }
    T* detach() { T* tmp = ptr_; ptr_ = nullptr; return tmp; }
    explicit operator bool() const { return ptr_ != nullptr; }

    void reset(T* p = nullptr) {
        T* old = ptr_;
        ptr_ = p;
        if (old) old->Release();
    }

private:
    T* ptr_ = nullptr;
};

} // namespace sb7z
