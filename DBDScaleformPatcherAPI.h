#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#define DBD_SFP_API_VERSION 1u

#ifdef __cplusplus
extern "C" {
#endif

typedef enum DBDScaleformPatchMode {
    DBD_SFP_MODE_UPSERT  = 0u, /* Replace if DoABC name exists; otherwise insert before SymbolClass/ShowFrame/End. */
    DBD_SFP_MODE_REPLACE = 1u, /* Replace only if DoABC name already exists; skip otherwise. */
    DBD_SFP_MODE_ADD     = 2u  /* Insert only if DoABC name does not exist; skip duplicate otherwise. */
} DBDScaleformPatchMode;

typedef enum DBDScaleformPatchResult {
    DBD_SFP_OK                   =  0,
    DBD_SFP_OK_ALREADY_LOADED    =  1, /* Registered, but target SWF was already loaded before registration. */
    DBD_SFP_ERR_INVALID_ARG      = -1,
    DBD_SFP_ERR_INVALID_ABC      = -2,
    DBD_SFP_ERR_NOT_FOUND        = -3, /* DBDScaleformPatcher.asi or required export not found. */
    DBD_SFP_ERR_VERSION_MISMATCH = -4
} DBDScaleformPatchResult;

typedef uint32_t (*PFN_DBDScaleformPatcher_GetVersion)(void);
typedef int32_t  (*PFN_DBDScaleformPatcher_RegisterDoABC)(
    const char*    modName,
    const char*    swfFilter,
    const char*    doAbcName,
    const uint8_t* abcBytes,
    uint32_t       abcSize,
    uint32_t       flags,
    uint32_t       mode);
typedef int32_t  (*PFN_DBDScaleformPatcher_RegisterDoABCTagPayload)(
    const char*    modName,
    const char*    swfFilter,
    const uint8_t* tagPayload,
    uint32_t       tagPayloadSize,
    uint32_t       mode);
typedef uint32_t (*PFN_DBDScaleformPatcher_GetAppliedPatchCount)(void);

#ifdef DBD_SFP_EXPORTS
#define DBD_SFP_API __declspec(dllexport)
#else
#define DBD_SFP_API __declspec(dllimport)
#endif

#ifdef DBD_SFP_EXPORTS
DBD_SFP_API uint32_t DBDScaleformPatcher_GetVersion(void);
DBD_SFP_API int32_t  DBDScaleformPatcher_RegisterDoABC(
    const char*    modName,
    const char*    swfFilter,
    const char*    doAbcName,
    const uint8_t* abcBytes,
    uint32_t       abcSize,
    uint32_t       flags,
    uint32_t       mode);
DBD_SFP_API int32_t  DBDScaleformPatcher_RegisterDoABCTagPayload(
    const char*    modName,
    const char*    swfFilter,
    const uint8_t* tagPayload,
    uint32_t       tagPayloadSize,
    uint32_t       mode);
DBD_SFP_API uint32_t DBDScaleformPatcher_GetAppliedPatchCount(void);
#endif

#ifdef __cplusplus
} /* extern "C" */
#endif

#if defined(__cplusplus) && defined(_WIN32) && !defined(DBD_SFP_EXPORTS)

#include <string>

namespace DBDScaleformPatcher {

/*
 * Locate or load DBDScaleformPatcher.asi from the caller's directory so mods
 * work regardless of alphabetical .asi load order.
 *
 * WARNING: NEVER call EnsureLoaded() (or any LoadLibraryW helper) from inside
 * DllMain(DLL_PROCESS_ATTACH) due to Windows loader-lock deadlock rules.
 * Call from a worker thread or deferred init hook before Root loads.
 */
inline HMODULE EnsureLoaded(HMODULE callerModule = nullptr) {
    if (HMODULE mod = GetModuleHandleW(L"DBDScaleformPatcher.asi")) {
        return mod;
    }

    if (callerModule != nullptr) {
        wchar_t pathBuf[MAX_PATH] = {};
        const DWORD len = GetModuleFileNameW(callerModule, pathBuf, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            std::wstring dir(pathBuf, len);
            const size_t slash = dir.find_last_of(L"\\/");
            if (slash != std::wstring::npos) {
                const std::wstring sibling = dir.substr(0, slash + 1) + L"DBDScaleformPatcher.asi";
                if (HMODULE mod = LoadLibraryW(sibling.c_str())) {
                    return mod;
                }
            }
        }
    }

    return LoadLibraryW(L"DBDScaleformPatcher.asi");
}

inline int32_t CheckVersion(HMODULE mod) {
    auto fnGetVer = reinterpret_cast<PFN_DBDScaleformPatcher_GetVersion>(
        GetProcAddress(mod, "DBDScaleformPatcher_GetVersion"));
    if (!fnGetVer) {
        return DBD_SFP_ERR_NOT_FOUND;
    }
    const uint32_t ver = fnGetVer();
    if (ver < DBD_SFP_API_VERSION) {
        return DBD_SFP_ERR_VERSION_MISMATCH;
    }
    return DBD_SFP_OK;
}

inline int32_t RegisterDoABC(
    const char*    modName,
    const char*    swfFilter,
    const char*    doAbcName,
    const uint8_t* abcBytes,
    uint32_t       abcSize,
    uint32_t       flags = 1u,
    uint32_t       mode = DBD_SFP_MODE_UPSERT,
    HMODULE        callerModule = nullptr) {
    HMODULE mod = EnsureLoaded(callerModule);
    if (!mod) {
        return DBD_SFP_ERR_NOT_FOUND;
    }
    const int32_t verRc = CheckVersion(mod);
    if (verRc != DBD_SFP_OK) {
        return verRc;
    }
    auto fn = reinterpret_cast<PFN_DBDScaleformPatcher_RegisterDoABC>(
        GetProcAddress(mod, "DBDScaleformPatcher_RegisterDoABC"));
    if (!fn) {
        return DBD_SFP_ERR_NOT_FOUND;
    }
    return fn(modName, swfFilter, doAbcName, abcBytes, abcSize, flags, mode);
}

inline int32_t RegisterDoABCTagPayload(
    const char*    modName,
    const char*    swfFilter,
    const uint8_t* tagPayload,
    uint32_t       tagPayloadSize,
    uint32_t       mode = DBD_SFP_MODE_UPSERT,
    HMODULE        callerModule = nullptr) {
    HMODULE mod = EnsureLoaded(callerModule);
    if (!mod) {
        return DBD_SFP_ERR_NOT_FOUND;
    }
    const int32_t verRc = CheckVersion(mod);
    if (verRc != DBD_SFP_OK) {
        return verRc;
    }
    auto fn = reinterpret_cast<PFN_DBDScaleformPatcher_RegisterDoABCTagPayload>(
        GetProcAddress(mod, "DBDScaleformPatcher_RegisterDoABCTagPayload"));
    if (!fn) {
        return DBD_SFP_ERR_NOT_FOUND;
    }
    return fn(modName, swfFilter, tagPayload, tagPayloadSize, mode);
}

inline uint32_t GetAppliedPatchCount(HMODULE callerModule = nullptr) {
    HMODULE mod = GetModuleHandleW(L"DBDScaleformPatcher.asi");
    if (!mod && callerModule != nullptr) {
        mod = EnsureLoaded(callerModule);
    }
    if (!mod) {
        return 0u;
    }
    auto fn = reinterpret_cast<PFN_DBDScaleformPatcher_GetAppliedPatchCount>(
        GetProcAddress(mod, "DBDScaleformPatcher_GetAppliedPatchCount"));
    return fn ? fn() : 0u;
}

} // namespace DBDScaleformPatcher

#endif /* __cplusplus && _WIN32 && !DBD_SFP_EXPORTS */
