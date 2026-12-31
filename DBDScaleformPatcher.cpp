#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#define DBD_SFP_EXPORTS
#include "DBDScaleformPatcherAPI.h"
#include "SwfDoAbcPatcher.h"

namespace {

// ============================================================================
// Verified RVAs & Offsets for DeadByDaylight-Win64-Shipping.exe (6.7.2)
// ============================================================================
constexpr uintptr_t kRvaLoadMovieDef      = 0x6B58C50; // 16-byte RIP-independent prologue
constexpr uintptr_t kRvaSwfStaticClass    = 0x6B70980; // USwfMovie::StaticClass()
constexpr uintptr_t kRvaStaticLoadObject  = 0x55B3F80; // UE 4.27 8-param StaticLoadObject
constexpr uintptr_t kRvaFMemoryRealloc    = 0x528FA20; // FMemory::Realloc(Original, Count, Alignment)
constexpr uintptr_t kRvaFMemoryFree       = 0x5280AC0; // FMemory::Free(Original)

constexpr size_t kOffsetSwfRawData        = 0x90;      // USwfMovie::RawData (TArray<uint8>)
constexpr size_t kLoadMovieDefPrologueLen = 16u;
constexpr uint8_t kExpectedPrologue[kLoadMovieDefPrologueLen] = {
    0x40, 0x55, 0x53, 0x57, 0x48, 0x8D, 0x6C, 0x24,
    0xB0, 0x48, 0x81, 0xEC, 0x50, 0x01, 0x00, 0x00
};

struct FStringRaw {
    const wchar_t* Data;
    int32_t        Num;
    int32_t        Max;
};

struct TArrayByteRaw {
    uint8_t* Data;
    int32_t  Num;
    int32_t  Max;
};

struct PatchedObjectRecord {
    uint8_t* LastDataPtr = nullptr;
    int32_t  LastNum     = 0;
};

using FnLoadMovieDef     = void* (*)(void* gfxEngine, const FStringRaw* path, void* movieInfo);
using FnSwfStaticClass   = void* (*)();
using FnStaticLoadObject = void* (*)(
    void*          objectClass,
    void*          inOuter,
    const wchar_t* inName,
    const wchar_t* filename,
    uint32_t       loadFlags,
    void*          sandbox,
    bool           bAllowObjectReconciliation,
    const void*    instancingContext);
using FnFMemoryRealloc   = void* (*)(void* original, size_t count, uint32_t alignment);

// ============================================================================
// Loader-lock-safe static globals (no CRT heap/I/O in DllMain)
// ============================================================================
SRWLOCK        g_lock                   = SRWLOCK_INIT;
HMODULE        g_hModule                = nullptr;
uintptr_t      g_exeBase                = 0;
wchar_t        g_modulePathBuf[MAX_PATH] = {};
FnLoadMovieDef g_origLoadMovieDef       = nullptr;
bool           g_earlyHookInstalled     = false;
char           g_earlyHookMsg[256]      = {};

// ============================================================================
// Post-DllMain state (protected by g_lock)
// ============================================================================
bool         g_initialized = false;
bool         g_logTruncated = false;
std::wstring g_asiDir;
std::wstring g_logPath;
std::wstring g_patchesDir;

std::vector<std::string>                        g_pendingLogs;
std::vector<ScaleformPatcher::DoAbcPatchEntry>  g_apiPatches;
std::vector<ScaleformPatcher::DoAbcPatchEntry>  g_diskPatches;
std::unordered_set<std::string>                 g_loadedSwfPaths;
std::unordered_set<std::string>                 g_loggedNoPatchSwfs;
std::unordered_map<void*, PatchedObjectRecord>  g_patchedObjects;
std::atomic<uint32_t>                           g_appliedPatchCount{0u};

void CopyAscii(char* dst, size_t cap, const char* src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1u < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

std::string WideToUtf8(const wchar_t* src, int len = -1) {
    if (!src || len == 0) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, src, len, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, src, len, out.data(), needed, nullptr, nullptr);
    if (len < 0 && !out.empty() && out.back() == '\0') {
        out.pop_back();
    }
    return out;
}

std::wstring ToLowerWide(const std::wstring& s) {
    std::wstring out = s;
    for (wchar_t& c : out) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c + (L'a' - L'A'));
        }
    }
    return out;
}

bool EndsWithNoCaseWide(const std::wstring& s, const std::wstring& suffix) {
    if (s.size() < suffix.size()) return false;
    const std::wstring tail = ToLowerWide(s.substr(s.size() - suffix.size()));
    return tail == ToLowerWide(suffix);
}

// Caller must NOT hold g_lock when calling LogLine.
void WriteLogRawUnlocked(const std::string& line) {
    if (g_logPath.empty()) {
        g_pendingLogs.push_back(line);
        return;
    }
    SYSTEMTIME st{};
    GetLocalTime(&st);
    const wchar_t* mode = g_logTruncated ? L"ab" : L"wb";
    FILE* f = nullptr;
    if (_wfopen_s(&f, g_logPath.c_str(), mode) == 0 && f != nullptr) {
        g_logTruncated = true;
        std::fprintf(f, "[%02u:%02u:%02u.%03u] %s\r\n",
                     st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, line.c_str());
        std::fclose(f);
    }
}

void LogLine(const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    AcquireSRWLockExclusive(&g_lock);
    WriteLogRawUnlocked(std::string(buf));
    ReleaseSRWLockExclusive(&g_lock);
}

void LogString(const std::string& s) {
    AcquireSRWLockExclusive(&g_lock);
    WriteLogRawUnlocked(s);
    ReleaseSRWLockExclusive(&g_lock);
}

bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& outBytes) {
    outBytes.clear();
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0 ||
        fileSize.QuadPart > static_cast<LONGLONG>(ScaleformPatcher::kMaxSwfFileSize)) {
        CloseHandle(hFile);
        return false;
    }

    const size_t total = static_cast<size_t>(fileSize.QuadPart);
    outBytes.resize(total);
    size_t offset = 0;
    while (offset < total) {
        const DWORD chunk = static_cast<DWORD>(
            (total - offset) > (16u * 1024u * 1024u) ? (16u * 1024u * 1024u) : (total - offset));
        DWORD readBytes = 0;
        if (!ReadFile(hFile, outBytes.data() + offset, chunk, &readBytes, nullptr) || readBytes == 0) {
            outBytes.clear();
            CloseHandle(hFile);
            return false;
        }
        offset += readBytes;
    }
    CloseHandle(hFile);
    return true;
}

struct DiscoveredPatchFile {
    std::wstring fullPath;
    std::wstring relPath;
    std::wstring topSubdir; // Immediate directory under ScaleformPatches\, or empty if at root.
};

void ScanDirectoryRecursive(
    const std::wstring&               dirPath,
    const std::wstring&               relPrefix,
    const std::wstring&               topSubdir,
    std::vector<DiscoveredPatchFile>& outFiles) {
    const std::wstring pattern = dirPath + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        const std::wstring childFull = dirPath + L"\\" + fd.cFileName;
        const std::wstring childRel = relPrefix.empty() ? fd.cFileName : (relPrefix + L"\\" + fd.cFileName);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            const std::wstring nextTop = topSubdir.empty() ? fd.cFileName : topSubdir;
            ScanDirectoryRecursive(childFull, childRel, nextTop, outFiles);
        } else if (EndsWithNoCaseWide(fd.cFileName, L".abc")) {
            outFiles.push_back({ childFull, childRel, topSubdir });
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

// Must be called with g_lock held.
void EnsureInitializedLocked() {
    if (g_initialized) {
        return;
    }
    g_initialized = true;

    std::wstring modPath(g_modulePathBuf);
    const size_t slash = modPath.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        g_asiDir = modPath.substr(0, slash + 1u);
    } else {
        g_asiDir = L".\\";
    }
    g_logPath = g_asiDir + L"DBDScaleformPatcher.log";
    g_patchesDir = g_asiDir + L"ScaleformPatches";

    WriteLogRawUnlocked("DBDScaleformPatcher v1 initialized");
    if (g_earlyHookMsg[0] != '\0') {
        WriteLogRawUnlocked(std::string(g_earlyHookMsg));
    }

    for (const std::string& pending : g_pendingLogs) {
        WriteLogRawUnlocked(pending);
    }
    g_pendingLogs.clear();

    const DWORD attrs = GetFileAttributesW(g_patchesDir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        WriteLogRawUnlocked("ScaleformPatches folder not found (disk drop-in scanning skipped)");
        return;
    }

    std::vector<DiscoveredPatchFile> files;
    ScanDirectoryRecursive(g_patchesDir, L"", L"", files);
    std::sort(files.begin(), files.end(), [](const DiscoveredPatchFile& a, const DiscoveredPatchFile& b) {
        const std::wstring la = ToLowerWide(a.relPath);
        const std::wstring lb = ToLowerWide(b.relPath);
        if (la != lb) return la < lb;
        return a.relPath < b.relPath;
    });

    char summary[160];
    std::snprintf(summary, sizeof(summary), "Discovered %zu drop-in .abc file(s) in ScaleformPatches\\",
                  files.size());
    WriteLogRawUnlocked(summary);

    for (const DiscoveredPatchFile& file : files) {
        std::vector<uint8_t> bytes;
        const std::string relUtf8 = WideToUtf8(file.relPath.c_str());
        if (!ReadWholeFile(file.fullPath, bytes)) {
            WriteLogRawUnlocked("[WARN] Failed to read drop-in patch file: " + relUtf8);
            continue;
        }

        const std::string defaultFilter = WideToUtf8(file.topSubdir.c_str());
        const std::string sourceLabel = "disk:" + relUtf8;
        ScaleformPatcher::DoAbcPatchEntry entry;
        std::string err;
        if (!ScaleformPatcher::ParseDropInPatchFile(
                bytes.data(), bytes.size(), defaultFilter, sourceLabel, entry, err)) {
            WriteLogRawUnlocked("[WARN] Invalid drop-in patch '" + relUtf8 + "': " + err);
            continue;
        }

        char msg[512];
        std::snprintf(msg, sizeof(msg),
                      "Loaded disk patch '%s' (swf='%s', class='%s', abc=%zuB, flags=%u, mode=%u)",
                      relUtf8.c_str(), entry.swfFilter.c_str(), entry.doAbcName.c_str(),
                      entry.abcBytes.size(), entry.flags, entry.mode);
        WriteLogRawUnlocked(msg);
        g_diskPatches.push_back(std::move(entry));
    }
}

void* Hook_LoadMovieDef(void* gfxEngine, const FStringRaw* path, void* movieInfo);

bool InstallLoadMovieDefHookEarly(uintptr_t exeBase) {
    g_earlyHookInstalled = false;
    if (exeBase == 0) {
        CopyAscii(g_earlyHookMsg, sizeof(g_earlyHookMsg),
                  "[ERROR] Early hook failed: exeBase == 0");
        return false;
    }

    uint8_t* target = reinterpret_cast<uint8_t*>(exeBase + kRvaLoadMovieDef);
    if (std::memcmp(target, kExpectedPrologue, kLoadMovieDefPrologueLen) != 0) {
        CopyAscii(g_earlyHookMsg, sizeof(g_earlyHookMsg),
                  "[ERROR] Early hook aborted: prologue mismatch at RVA 0x6B58C50");
        return false;
    }

    uint8_t* tramp = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kLoadMovieDefPrologueLen + 14u,
                     MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!tramp) {
        CopyAscii(g_earlyHookMsg, sizeof(g_earlyHookMsg),
                  "[ERROR] Early hook failed: VirtualAlloc");
        return false;
    }

    std::memcpy(tramp, target, kLoadMovieDefPrologueLen);
    tramp[kLoadMovieDefPrologueLen + 0u] = 0xFF;
    tramp[kLoadMovieDefPrologueLen + 1u] = 0x25;
    std::memset(tramp + kLoadMovieDefPrologueLen + 2u, 0x00, 4u);
    const uint64_t returnAddr = reinterpret_cast<uint64_t>(target + kLoadMovieDefPrologueLen);
    std::memcpy(tramp + kLoadMovieDefPrologueLen + 6u, &returnAddr, 8u);
    FlushInstructionCache(GetCurrentProcess(), tramp, kLoadMovieDefPrologueLen + 14u);

    g_origLoadMovieDef = reinterpret_cast<FnLoadMovieDef>(tramp);

    DWORD oldProt = 0;
    if (!VirtualProtect(target, kLoadMovieDefPrologueLen, PAGE_EXECUTE_READWRITE, &oldProt)) {
        CopyAscii(g_earlyHookMsg, sizeof(g_earlyHookMsg),
                  "[ERROR] Early hook failed: VirtualProtect");
        return false;
    }

    uint8_t patch[kLoadMovieDefPrologueLen];
    patch[0] = 0xFF;
    patch[1] = 0x25;
    std::memset(patch + 2, 0x00, 4u);
    const uint64_t detourAddr = reinterpret_cast<uint64_t>(&Hook_LoadMovieDef);
    std::memcpy(patch + 6, &detourAddr, 8u);
    patch[14] = 0x90;
    patch[15] = 0x90;
    std::memcpy(target, patch, kLoadMovieDefPrologueLen);

    DWORD tmpProt = 0;
    VirtualProtect(target, kLoadMovieDefPrologueLen, oldProt, &tmpProt);
    FlushInstructionCache(GetCurrentProcess(), target, kLoadMovieDefPrologueLen);

    g_earlyHookInstalled = true;
    CopyAscii(g_earlyHookMsg, sizeof(g_earlyHookMsg),
              "Installed hook: FGFxEngine::LoadMovieDef at RVA 0x6B58C50 (early DllMain, prologue=16)");
    return true;
}

void* Hook_LoadMovieDef(void* gfxEngine, const FStringRaw* path, void* movieInfo) {
    static thread_local bool t_inHook = false;
    if (t_inHook || !path || !path->Data || path->Num <= 1) {
        return g_origLoadMovieDef(gfxEngine, path, movieInfo);
    }

    t_inHook = true;
    struct Guard {
        bool& flag;
        ~Guard() { flag = false; }
    } guard{ t_inHook };

    const int wideLen = path->Num - 1;
    const std::string swfPathUtf8 = WideToUtf8(path->Data, wideLen);
    const std::string normSwf = ScaleformPatcher::NormalizeSwfPath(swfPathUtf8);

    std::vector<ScaleformPatcher::DoAbcPatchEntry> effectivePatches;
    std::vector<std::string> conflictWarnings;
    bool logNoPatch = false;

    AcquireSRWLockExclusive(&g_lock);
    EnsureInitializedLocked();
    g_loadedSwfPaths.insert(normSwf);
    ScaleformPatcher::ResolveEffectivePatches(
        g_apiPatches, g_diskPatches, swfPathUtf8, effectivePatches, conflictWarnings);
    if (effectivePatches.empty() && g_loggedNoPatchSwfs.insert(normSwf).second) {
        logNoPatch = true;
    }
    ReleaseSRWLockExclusive(&g_lock);

    for (const std::string& w : conflictWarnings) {
        LogString(w);
    }

    if (effectivePatches.empty()) {
        if (logNoPatch) {
            LogLine("Pass-through SWF '%s' (no matching patches)", swfPathUtf8.c_str());
        }
        return g_origLoadMovieDef(gfxEngine, path, movieInfo);
    }

    const auto fnStaticClass = reinterpret_cast<FnSwfStaticClass>(g_exeBase + kRvaSwfStaticClass);
    const auto fnStaticLoadObject = reinterpret_cast<FnStaticLoadObject>(g_exeBase + kRvaStaticLoadObject);
    void* swfClass = fnStaticClass();
    void* swfObj = swfClass
        ? fnStaticLoadObject(swfClass, nullptr, path->Data, nullptr, 0u, nullptr, true, nullptr)
        : nullptr;

    if (!swfObj) {
        LogLine("[WARN] StaticLoadObject returned null for '%s'; forwarding unmodified",
                swfPathUtf8.c_str());
        return g_origLoadMovieDef(gfxEngine, path, movieInfo);
    }

    TArrayByteRaw* rawData = reinterpret_cast<TArrayByteRaw*>(
        reinterpret_cast<uint8_t*>(swfObj) + kOffsetSwfRawData);
    if (!rawData->Data || rawData->Num < 21 || rawData->Max < rawData->Num) {
        LogLine("[WARN] Invalid RawData on USwfMovie '%s' (Data=%p Num=%d Max=%d); forwarding unmodified",
                swfPathUtf8.c_str(), rawData->Data, rawData->Num, rawData->Max);
        return g_origLoadMovieDef(gfxEngine, path, movieInfo);
    }

    bool alreadyPatched = false;
    AcquireSRWLockShared(&g_lock);
    auto it = g_patchedObjects.find(swfObj);
    if (it != g_patchedObjects.end() &&
        it->second.LastDataPtr == rawData->Data &&
        it->second.LastNum == rawData->Num) {
        alreadyPatched = true;
    }
    ReleaseSRWLockShared(&g_lock);

    if (alreadyPatched) {
        LogLine("Skipping already-patched USwfMovie '%s' (%p, %d bytes)",
                swfPathUtf8.c_str(), swfObj, rawData->Num);
        return g_origLoadMovieDef(gfxEngine, path, movieInfo);
    }

    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    const size_t origSize = static_cast<size_t>(rawData->Num);
    std::vector<uint8_t> patchedBuf;
    ScaleformPatcher::PatchStats stats{};
    std::vector<std::string> patchLogs;
    std::string patchErr;
    const bool ok = ScaleformPatcher::PatchSwfBuffer(
        rawData->Data, origSize, effectivePatches, patchedBuf, stats, patchLogs, patchErr);

    QueryPerformanceCounter(&t1);
    const double elapsedMs = (freq.QuadPart > 0)
        ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart))
        : 0.0;

    if (!ok) {
        LogLine("[ERROR] Failed to patch SWF '%s' (%s); falling back to unmodified buffer",
                swfPathUtf8.c_str(), patchErr.c_str());
        return g_origLoadMovieDef(gfxEngine, path, movieInfo);
    }

    for (const std::string& l : patchLogs) {
        LogString("  " + l);
    }

    if (stats.modified) {
        if (patchedBuf.size() > static_cast<size_t>(rawData->Max)) {
            const auto fnRealloc = reinterpret_cast<FnFMemoryRealloc>(g_exeBase + kRvaFMemoryRealloc);
            void* newMem = fnRealloc(rawData->Data, patchedBuf.size(), 0u);
            if (!newMem) {
                LogLine("[ERROR] FMemory::Realloc failed (%zu bytes) for '%s'; falling back to unmodified buffer",
                        patchedBuf.size(), swfPathUtf8.c_str());
                return g_origLoadMovieDef(gfxEngine, path, movieInfo);
            }
            rawData->Data = static_cast<uint8_t*>(newMem);
            rawData->Max = static_cast<int32_t>(patchedBuf.size());
        }

        std::memcpy(rawData->Data, patchedBuf.data(), patchedBuf.size());
        rawData->Num = static_cast<int32_t>(patchedBuf.size());

        AcquireSRWLockExclusive(&g_lock);
        g_patchedObjects[swfObj] = { rawData->Data, rawData->Num };
        ReleaseSRWLockExclusive(&g_lock);

        g_appliedPatchCount.fetch_add(
            static_cast<uint32_t>(stats.replacedCount + stats.addedCount),
            std::memory_order_relaxed);

        LogLine("Patched SWF '%s': replaced=%zu added=%zu skipped=%zu tags=%zu->%zu size=%zu->%zu (%+lldB) in %.2fms",
                swfPathUtf8.c_str(), stats.replacedCount, stats.addedCount, stats.skippedCount,
                stats.totalInputTags, stats.totalOutputTags, origSize, patchedBuf.size(),
                static_cast<long long>(patchedBuf.size()) - static_cast<long long>(origSize),
                elapsedMs);
    } else {
        LogLine("No changes applied to SWF '%s' (skipped=%zu, %.2fms)",
                swfPathUtf8.c_str(), stats.skippedCount, elapsedMs);
    }

    return g_origLoadMovieDef(gfxEngine, path, movieInfo);
}

int32_t RegisterEntryCommon(ScaleformPatcher::DoAbcPatchEntry entry) {
    bool alreadyLoaded = false;
    AcquireSRWLockExclusive(&g_lock);
    for (const std::string& loaded : g_loadedSwfPaths) {
        if (ScaleformPatcher::DoesSwfFilterMatch(entry.swfFilter, loaded)) {
            alreadyLoaded = true;
            break;
        }
    }
    char msg[512];
    std::snprintf(msg, sizeof(msg),
                  "Registered C-ABI patch '%s' (swf='%s', class='%s', abc=%zuB, flags=%u, mode=%u%s)",
                  entry.sourceLabel.c_str(), entry.swfFilter.c_str(), entry.doAbcName.c_str(),
                  entry.abcBytes.size(), entry.flags, entry.mode,
                  alreadyLoaded ? ", ALREADY_LOADED" : "");
    g_apiPatches.push_back(std::move(entry));
    WriteLogRawUnlocked(msg);
    ReleaseSRWLockExclusive(&g_lock);

    return alreadyLoaded ? DBD_SFP_OK_ALREADY_LOADED : DBD_SFP_OK;
}

} // namespace

// ============================================================================
// Exported C-ABI
// ============================================================================
extern "C" {

__declspec(dllexport) uint32_t DBDScaleformPatcher_GetVersion(void) {
    return DBD_SFP_API_VERSION;
}

__declspec(dllexport) int32_t DBDScaleformPatcher_RegisterDoABC(
    const char*    modName,
    const char*    swfFilter,
    const char*    doAbcName,
    const uint8_t* abcBytes,
    uint32_t       abcSize,
    uint32_t       flags,
    uint32_t       mode) {
    if (!swfFilter || swfFilter[0] == '\0' || !doAbcName || doAbcName[0] == '\0' ||
        !abcBytes || abcSize == 0u || mode > DBD_SFP_MODE_ADD) {
        return DBD_SFP_ERR_INVALID_ARG;
    }

    std::string nameStr(doAbcName);
    if (!ScaleformPatcher::detail::IsValidDoAbcName(nameStr)) {
        return DBD_SFP_ERR_INVALID_ARG;
    }

    std::string err;
    if (!ScaleformPatcher::ValidateAbcBytes(abcBytes, abcSize, err)) {
        LogLine("[WARN] Rejected C-ABI patch '%s' for '%s': %s",
                modName ? modName : "unknown", doAbcName, err.c_str());
        return DBD_SFP_ERR_INVALID_ABC;
    }

    ScaleformPatcher::DoAbcPatchEntry entry;
    entry.sourceLabel = std::string("api:") + (modName && modName[0] ? modName : "unknown");
    entry.swfFilter = swfFilter;
    entry.doAbcName = std::move(nameStr);
    entry.flags = flags;
    entry.mode = mode;
    entry.fromDisk = false;
    entry.abcBytes.assign(abcBytes, abcBytes + abcSize);
    return RegisterEntryCommon(std::move(entry));
}

__declspec(dllexport) int32_t DBDScaleformPatcher_RegisterDoABCTagPayload(
    const char*    modName,
    const char*    swfFilter,
    const uint8_t* tagPayload,
    uint32_t       tagPayloadSize,
    uint32_t       mode) {
    if (!swfFilter || swfFilter[0] == '\0' || !tagPayload || tagPayloadSize == 0u ||
        mode > DBD_SFP_MODE_ADD) {
        return DBD_SFP_ERR_INVALID_ARG;
    }

    uint32_t flags = 0u;
    std::string nameStr;
    const uint8_t* abcPtr = nullptr;
    size_t abcSize = 0u;
    std::string err;
    if (!ScaleformPatcher::ParseTag82Payload(
            tagPayload, tagPayloadSize, flags, nameStr, abcPtr, abcSize, err)) {
        LogLine("[WARN] Rejected C-ABI Tag 82 payload from '%s': %s",
                modName ? modName : "unknown", err.c_str());
        return DBD_SFP_ERR_INVALID_ABC;
    }

    ScaleformPatcher::DoAbcPatchEntry entry;
    entry.sourceLabel = std::string("api:") + (modName && modName[0] ? modName : "unknown");
    entry.swfFilter = swfFilter;
    entry.doAbcName = std::move(nameStr);
    entry.flags = flags;
    entry.mode = mode;
    entry.fromDisk = false;
    entry.abcBytes.assign(abcPtr, abcPtr + abcSize);
    return RegisterEntryCommon(std::move(entry));
}

__declspec(dllexport) uint32_t DBDScaleformPatcher_GetAppliedPatchCount(void) {
    return g_appliedPatchCount.load(std::memory_order_relaxed);
}

} // extern "C"

// ============================================================================
// DllMain (kernel32-only, zero CRT I/O or LoadLibrary under loader lock)
// ============================================================================
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_hModule = hModule;
        GetModuleFileNameW(hModule, g_modulePathBuf, MAX_PATH);
        g_exeBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        InstallLoadMovieDefHookEarly(g_exeBase);
    }
    return TRUE;
}
