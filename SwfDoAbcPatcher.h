#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include "DBDScaleformPatcherAPI.h"

namespace ScaleformPatcher {

constexpr uint16_t kTagEnd         = 0u;
constexpr uint16_t kTagShowFrame   = 1u;
constexpr uint16_t kTagSymbolClass = 76u;
constexpr uint16_t kTagDoABC       = 82u;

constexpr uint16_t kExpectedAbcMinor = 16u; // 0x0010
constexpr uint16_t kExpectedAbcMajor = 46u; // 0x002E

constexpr uint16_t kSfp1Version = 1u;
constexpr size_t   kSfp1HeaderSize = 20u;
constexpr size_t   kMaxSwfFileSize = 0x7FFFFFFFu;

struct DoAbcPatchEntry {
    std::string          sourceLabel;
    std::string          swfFilter;
    std::string          doAbcName;
    uint32_t             flags = 1u;
    uint32_t             mode = DBD_SFP_MODE_UPSERT;
    bool                 fromDisk = false;
    std::vector<uint8_t> abcBytes;
};

struct PatchStats {
    size_t replacedCount   = 0;
    size_t addedCount      = 0;
    size_t skippedCount    = 0;
    size_t totalInputTags  = 0;
    size_t totalOutputTags = 0;
    bool   modified        = false;
};

namespace detail {

inline uint16_t ReadU16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline void AppendU16(std::vector<uint8_t>& out, uint16_t v) {
    const size_t off = out.size();
    out.resize(off + sizeof(v));
    std::memcpy(out.data() + off, &v, sizeof(v));
}

inline void AppendU32(std::vector<uint8_t>& out, uint32_t v) {
    const size_t off = out.size();
    out.resize(off + sizeof(v));
    std::memcpy(out.data() + off, &v, sizeof(v));
}

inline void AppendBytes(std::vector<uint8_t>& out, const uint8_t* data, size_t len) {
    if (len == 0) return;
    const size_t off = out.size();
    out.resize(off + len);
    std::memcpy(out.data() + off, data, len);
}

inline void WriteU32At(std::vector<uint8_t>& out, size_t off, uint32_t v) {
    std::memcpy(out.data() + off, &v, sizeof(v));
}

inline bool IsValidDoAbcName(const std::string& name) {
    if (name.empty()) return false;
    for (unsigned char c : name) {
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    return true;
}

inline std::string ToLowerAscii(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline bool EndsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

struct ParsedTag {
    uint16_t             code = 0;
    bool                 wasLong = false;
    std::vector<uint8_t> payload;
};

inline bool ParseSwfHeaderAndTags(
    const uint8_t*          inData,
    size_t                  inSize,
    std::vector<uint8_t>&   outHeader,
    std::vector<ParsedTag>& outTags,
    std::string&            outError) {
    outHeader.clear();
    outTags.clear();

    if (!inData || inSize < 21u) {
        outError = "SWF buffer too small (< 21 bytes)";
        return false;
    }

    if (std::memcmp(inData, "CWS", 3) == 0 ||
        std::memcmp(inData, "CFX", 3) == 0 ||
        std::memcmp(inData, "ZWS", 3) == 0) {
        outError = "Compressed SWF/GFX stream is not supported (expected uncompressed GFX/FWS)";
        return false;
    }

    if (std::memcmp(inData, "GFX", 3) != 0 && std::memcmp(inData, "FWS", 3) != 0) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "Invalid SWF magic: %02X %02X %02X",
                      inData[0], inData[1], inData[2]);
        outError = buf;
        return false;
    }

    const uint32_t declaredLen = ReadU32(inData + 4);
    if (declaredLen != inSize) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "SWF header length mismatch (declared=%u, actual=%zu)",
                      declaredLen, inSize);
        outError = buf;
        return false;
    }

    const uint32_t nbits = static_cast<uint32_t>(inData[8] >> 3);
    const size_t rectBits = 5u + 4u * static_cast<size_t>(nbits);
    const size_t rectBytes = (rectBits + 7u) / 8u;
    const size_t tagsStart = 8u + rectBytes + 4u;
    if (tagsStart > inSize) {
        outError = "SWF RECT header extends past end of buffer";
        return false;
    }

    outHeader.assign(inData, inData + tagsStart);

    size_t pos = tagsStart;
    bool sawEnd = false;
    while (pos < inSize) {
        if (pos + 2u > inSize) {
            outError = "Truncated SWF tag header";
            return false;
        }
        const uint16_t rc = ReadU16(inData + pos);
        pos += 2u;

        const uint16_t code = static_cast<uint16_t>(rc >> 6);
        uint32_t length = static_cast<uint32_t>(rc & 0x3Fu);
        const bool wasLong = (length == 0x3Fu);
        if (wasLong) {
            if (pos + 4u > inSize) {
                outError = "Truncated SWF long tag length";
                return false;
            }
            length = ReadU32(inData + pos);
            pos += 4u;
        }

        if (static_cast<size_t>(length) > inSize - pos) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "SWF tag %u length %u exceeds remaining %zu bytes",
                          static_cast<unsigned>(code), length, inSize - pos);
            outError = buf;
            return false;
        }

        ParsedTag tag{};
        tag.code = code;
        tag.wasLong = wasLong;
        tag.payload.assign(inData + pos, inData + pos + length);
        pos += length;
        outTags.push_back(std::move(tag));

        if (code == kTagEnd) {
            sawEnd = true;
            break;
        }
    }

    if (!sawEnd) {
        outError = "SWF tag stream missing End tag (code 0)";
        return false;
    }
    if (pos != inSize) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "Trailing bytes after SWF End tag (pos=%zu, size=%zu)",
                      pos, inSize);
        outError = buf;
        return false;
    }

    return true;
}

inline std::vector<uint8_t> BuildTag82Payload(const DoAbcPatchEntry& entry) {
    std::vector<uint8_t> payload;
    payload.reserve(4u + entry.doAbcName.size() + 1u + entry.abcBytes.size());
    AppendU32(payload, entry.flags);
    AppendBytes(payload, reinterpret_cast<const uint8_t*>(entry.doAbcName.data()),
                entry.doAbcName.size());
    payload.push_back(0u);
    AppendBytes(payload, entry.abcBytes.data(), entry.abcBytes.size());
    return payload;
}

inline bool ExtractTag82Name(const std::vector<uint8_t>& payload, std::string& outName) {
    outName.clear();
    if (payload.size() < 6u) {
        return false;
    }
    const uint8_t* start = payload.data() + 4u;
    const size_t maxLen = payload.size() - 4u;
    const void* nul = std::memchr(start, 0, maxLen);
    if (!nul) {
        return false;
    }
    const size_t nameLen = static_cast<size_t>(static_cast<const uint8_t*>(nul) - start);
    if (nameLen == 0u) {
        return false;
    }
    outName.assign(reinterpret_cast<const char*>(start), nameLen);
    return true;
}

inline void AppendSerializedTag(std::vector<uint8_t>& out, const ParsedTag& tag) {
    const size_t len = tag.payload.size();
    const bool useLong = tag.wasLong || tag.code == kTagDoABC || len >= 0x3Fu;
    if (useLong) {
        const uint16_t rc = static_cast<uint16_t>((tag.code << 6) | 0x3Fu);
        AppendU16(out, rc);
        AppendU32(out, static_cast<uint32_t>(len));
    } else {
        const uint16_t rc = static_cast<uint16_t>((tag.code << 6) | static_cast<uint16_t>(len));
        AppendU16(out, rc);
    }
    AppendBytes(out, tag.payload.data(), len);
}

} // namespace detail

inline bool ValidateAbcBytes(const uint8_t* data, size_t size, std::string& err) {
    if (!data || size < 8u) {
        err = "ABC bytecode too small (< 8 bytes)";
        return false;
    }
    const uint16_t minor = detail::ReadU16(data);
    const uint16_t major = detail::ReadU16(data + 2u);
    if (minor != kExpectedAbcMinor || major != kExpectedAbcMajor) {
        char buf[96];
        std::snprintf(buf, sizeof(buf),
                      "Unsupported ABC version %u.%u (expected %u.%u)",
                      static_cast<unsigned>(major), static_cast<unsigned>(minor),
                      static_cast<unsigned>(kExpectedAbcMajor), static_cast<unsigned>(kExpectedAbcMinor));
        err = buf;
        return false;
    }
    return true;
}

inline bool ParseTag82Payload(
    const uint8_t*  payload,
    size_t          size,
    uint32_t&       outFlags,
    std::string&    outName,
    const uint8_t*& outAbc,
    size_t&         outAbcSize,
    std::string&    err) {
    outFlags = 0u;
    outName.clear();
    outAbc = nullptr;
    outAbcSize = 0u;

    if (!payload || size < 13u) {
        err = "Tag 82 payload too small";
        return false;
    }

    const uint32_t flags = detail::ReadU32(payload);
    const uint8_t* nameStart = payload + 4u;
    const size_t rem = size - 4u;
    const void* nulPtr = std::memchr(nameStart, 0, rem);
    if (!nulPtr) {
        err = "Tag 82 payload missing NUL terminator for DoABC name";
        return false;
    }

    const size_t nameLen = static_cast<size_t>(static_cast<const uint8_t*>(nulPtr) - nameStart);
    std::string name(reinterpret_cast<const char*>(nameStart), nameLen);
    if (!detail::IsValidDoAbcName(name)) {
        err = "Tag 82 DoABC name is empty or contains control characters";
        return false;
    }

    const size_t abcOffset = 4u + nameLen + 1u;
    if (abcOffset >= size) {
        err = "Tag 82 payload missing ABC bytecode after name";
        return false;
    }

    const uint8_t* abcPtr = payload + abcOffset;
    const size_t abcLen = size - abcOffset;
    if (!ValidateAbcBytes(abcPtr, abcLen, err)) {
        return false;
    }

    outFlags = flags;
    outName = std::move(name);
    outAbc = abcPtr;
    outAbcSize = abcLen;
    return true;
}

inline bool ParseDropInPatchFile(
    const uint8_t*     data,
    size_t             size,
    const std::string& defaultSwfFilter,
    const std::string& sourceLabel,
    DoAbcPatchEntry&   out,
    std::string&       err) {
    out = DoAbcPatchEntry{};
    if (!data || size < 13u) {
        err = "Patch file too small";
        return false;
    }

    if (size >= kSfp1HeaderSize && std::memcmp(data, "SFP1", 4) == 0) {
        const uint16_t version      = detail::ReadU16(data + 4u);
        const uint16_t mode         = detail::ReadU16(data + 6u);
        const uint32_t flags        = detail::ReadU32(data + 8u);
        const uint16_t swfFilterLen = detail::ReadU16(data + 12u);
        const uint16_t doAbcNameLen = detail::ReadU16(data + 14u);
        const uint32_t abcSize      = detail::ReadU32(data + 16u);

        if (version != kSfp1Version) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "Unsupported SFP1 version %u", static_cast<unsigned>(version));
            err = buf;
            return false;
        }
        if (mode > DBD_SFP_MODE_ADD) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "Invalid SFP1 mode %u", static_cast<unsigned>(mode));
            err = buf;
            return false;
        }

        const size_t expectedSize = kSfp1HeaderSize +
                                    static_cast<size_t>(swfFilterLen) +
                                    static_cast<size_t>(doAbcNameLen) +
                                    static_cast<size_t>(abcSize);
        if (expectedSize != size) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "SFP1 size mismatch (expected=%zu, actual=%zu)",
                          expectedSize, size);
            err = buf;
            return false;
        }

        size_t pos = kSfp1HeaderSize;
        std::string swfFilter;
        if (swfFilterLen > 0u) {
            swfFilter.assign(reinterpret_cast<const char*>(data + pos), swfFilterLen);
            pos += swfFilterLen;
        } else {
            swfFilter = defaultSwfFilter;
        }

        std::string doAbcName(reinterpret_cast<const char*>(data + pos), doAbcNameLen);
        pos += doAbcNameLen;

        if (swfFilter.empty()) {
            err = "SFP1 patch has empty swfFilter and is not inside a SWF subfolder";
            return false;
        }
        if (!detail::IsValidDoAbcName(doAbcName)) {
            err = "SFP1 DoABC name is empty or contains control characters";
            return false;
        }
        if (!ValidateAbcBytes(data + pos, abcSize, err)) {
            return false;
        }

        out.sourceLabel = sourceLabel;
        out.swfFilter = std::move(swfFilter);
        out.doAbcName = std::move(doAbcName);
        out.flags = flags;
        out.mode = mode;
        out.fromDisk = true;
        out.abcBytes.assign(data + pos, data + pos + abcSize);
        return true;
    }

    if (defaultSwfFilter.empty()) {
        err = "Raw Tag 82 .abc file must live in ScaleformPatches\\<SwfName>\\ (or use SFP1 header)";
        return false;
    }

    uint32_t flags = 0u;
    std::string doAbcName;
    const uint8_t* abcPtr = nullptr;
    size_t abcSize = 0u;
    if (!ParseTag82Payload(data, size, flags, doAbcName, abcPtr, abcSize, err)) {
        return false;
    }

    out.sourceLabel = sourceLabel;
    out.swfFilter = defaultSwfFilter;
    out.doAbcName = std::move(doAbcName);
    out.flags = flags;
    out.mode = DBD_SFP_MODE_UPSERT;
    out.fromDisk = true;
    out.abcBytes.assign(abcPtr, abcPtr + abcSize);
    return true;
}

inline std::string NormalizeSwfPath(const std::string& path) {
    std::string out;
    out.reserve(path.size());
    for (unsigned char c : path) {
        if (c == '\\') {
            out.push_back('/');
        } else {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    while (out.size() > 1u && out.back() == '/') {
        out.pop_back();
    }
    // Strip trailing UE4 object suffix (e.g. "/Game/UI/Root/Root.Root" -> "/game/ui/root/root")
    const size_t lastSlash = out.find_last_of('/');
    const size_t lastDot = out.find_last_of('.');
    if (lastDot != std::string::npos &&
        (lastSlash == std::string::npos || lastDot > lastSlash)) {
        out.resize(lastDot);
    }
    return out;
}

inline bool DoesSwfFilterMatch(const std::string& filter, const std::string& swfPath) {
    if (filter.empty() || swfPath.empty()) {
        return false;
    }
    if (filter == "*") {
        return true;
    }

    std::string nf = detail::ToLowerAscii(filter);
    for (char& c : nf) {
        if (c == '\\') c = '/';
    }
    while (!nf.empty() && nf.back() == '/') {
        nf.pop_back();
    }
    if (detail::EndsWith(nf, ".gfx") || detail::EndsWith(nf, ".swf")) {
        nf.resize(nf.size() - 4u);
    }
    if (nf.empty()) {
        return false;
    }
    if (nf == "*") {
        return true;
    }

    const std::string np = NormalizeSwfPath(swfPath);
    if (nf.find('/') != std::string::npos) {
        if (np == nf) {
            return true;
        }
        if (nf.front() != '/') {
            return detail::EndsWith(np, "/" + nf);
        }
        return false;
    }

    const size_t slash = np.find_last_of('/');
    const std::string base = (slash == std::string::npos) ? np : np.substr(slash + 1u);
    return base == nf;
}

inline void ResolveEffectivePatches(
    const std::vector<DoAbcPatchEntry>& apiPatches,
    const std::vector<DoAbcPatchEntry>& diskPatches,
    const std::string&                  swfPath,
    std::vector<DoAbcPatchEntry>&       outResolved,
    std::vector<std::string>&           outWarnings) {
    outResolved.clear();
    outWarnings.clear();

    std::unordered_map<std::string, size_t> indexByName;
    const std::string normSwf = NormalizeSwfPath(swfPath);

    auto processList = [&](const std::vector<DoAbcPatchEntry>& list) {
        for (const DoAbcPatchEntry& entry : list) {
            if (!DoesSwfFilterMatch(entry.swfFilter, normSwf)) {
                continue;
            }
            auto it = indexByName.find(entry.doAbcName);
            if (it != indexByName.end()) {
                const std::string prevSource = outResolved[it->second].sourceLabel;
                outWarnings.push_back(
                    "[WARN] CONFLICT on SWF '" + swfPath + "' class '" + entry.doAbcName +
                    "': '" + entry.sourceLabel + "' overrides '" + prevSource + "'");
                outResolved[it->second] = entry;
            } else {
                indexByName.emplace(entry.doAbcName, outResolved.size());
                outResolved.push_back(entry);
            }
        }
    };

    // Priority: C-ABI registration order first, then disk patches (sorted case-insensitively).
    processList(apiPatches);
    processList(diskPatches);
}

inline bool PatchSwfBuffer(
    const uint8_t*                      inData,
    size_t                              inSize,
    const std::vector<DoAbcPatchEntry>& patches,
    std::vector<uint8_t>&               outData,
    PatchStats&                         outStats,
    std::vector<std::string>&           outLogs,
    std::string&                        outError) {
    outData.clear();
    outStats = PatchStats{};
    outLogs.clear();
    outError.clear();

    std::vector<uint8_t> header;
    std::vector<detail::ParsedTag> tags;
    if (!detail::ParseSwfHeaderAndTags(inData, inSize, header, tags, outError)) {
        return false;
    }

    outStats.totalInputTags = tags.size();

    if (patches.empty()) {
        outStats.totalOutputTags = tags.size();
        return true;
    }

    std::unordered_map<std::string, size_t> patchIndexByName;
    patchIndexByName.reserve(patches.size());
    for (size_t i = 0; i < patches.size(); ++i) {
        patchIndexByName[patches[i].doAbcName] = i;
    }
    std::vector<bool> matched(patches.size(), false);

    // Replace pass
    for (detail::ParsedTag& tag : tags) {
        if (tag.code != kTagDoABC) {
            continue;
        }
        std::string name;
        if (!detail::ExtractTag82Name(tag.payload, name)) {
            continue;
        }
        auto it = patchIndexByName.find(name);
        if (it == patchIndexByName.end()) {
            continue;
        }
        const size_t idx = it->second;
        matched[idx] = true;
        const DoAbcPatchEntry& entry = patches[idx];

        if (entry.mode == DBD_SFP_MODE_ADD) {
            outLogs.push_back(
                "[WARN] Skipping ADD patch '" + entry.sourceLabel + "' for '" + entry.doAbcName +
                "': DoABC block already exists");
            ++outStats.skippedCount;
            continue;
        }

        tag.payload = detail::BuildTag82Payload(entry);
        tag.wasLong = true;
        ++outStats.replacedCount;
        outLogs.push_back(
            "Replaced DoABC '" + entry.doAbcName + "' from '" + entry.sourceLabel + "'");
    }

    // Collect unmatched patches to add
    std::vector<detail::ParsedTag> tagsToInsert;
    for (size_t i = 0; i < patches.size(); ++i) {
        if (matched[i]) {
            continue;
        }
        const DoAbcPatchEntry& entry = patches[i];
        if (entry.mode == DBD_SFP_MODE_REPLACE) {
            outLogs.push_back(
                "[WARN] Skipping REPLACE patch '" + entry.sourceLabel + "' for '" + entry.doAbcName +
                "': DoABC block not found");
            ++outStats.skippedCount;
            continue;
        }

        detail::ParsedTag newTag{};
        newTag.code = kTagDoABC;
        newTag.wasLong = true;
        newTag.payload = detail::BuildTag82Payload(entry);
        tagsToInsert.push_back(std::move(newTag));
        ++outStats.addedCount;
        outLogs.push_back(
            "Added DoABC '" + entry.doAbcName + "' from '" + entry.sourceLabel + "'");
    }

    if (outStats.replacedCount == 0 && outStats.addedCount == 0) {
        outStats.totalOutputTags = tags.size();
        outStats.modified = false;
        return true;
    }

    if (!tagsToInsert.empty()) {
        // Insert immediately before first SymbolClass (76) or ShowFrame (1),
        // falling back to End (0) only if neither exists.
        size_t insertPos = tags.size();
        for (size_t i = 0; i < tags.size(); ++i) {
            if (tags[i].code == kTagSymbolClass || tags[i].code == kTagShowFrame) {
                insertPos = i;
                break;
            }
        }
        if (insertPos == tags.size()) {
            for (size_t i = 0; i < tags.size(); ++i) {
                if (tags[i].code == kTagEnd) {
                    insertPos = i;
                    break;
                }
            }
        }
        tags.insert(tags.begin() + static_cast<std::ptrdiff_t>(insertPos),
                    std::make_move_iterator(tagsToInsert.begin()),
                    std::make_move_iterator(tagsToInsert.end()));
    }

    outStats.totalOutputTags = tags.size();

    size_t estimatedSize = header.size();
    for (const detail::ParsedTag& tag : tags) {
        estimatedSize += 6u + tag.payload.size();
    }
    outData.reserve(estimatedSize);
    detail::AppendBytes(outData, header.data(), header.size());
    for (const detail::ParsedTag& tag : tags) {
        detail::AppendSerializedTag(outData, tag);
    }

    if (outData.size() > kMaxSwfFileSize) {
        outData.clear();
        outError = "Patched SWF exceeds maximum 32-bit signed TArray size";
        return false;
    }

    detail::WriteU32At(outData, 4u, static_cast<uint32_t>(outData.size()));

    // Structural sanity re-parse of rebuilt buffer.
    std::vector<uint8_t> verifyHeader;
    std::vector<detail::ParsedTag> verifyTags;
    std::string verifyErr;
    if (!detail::ParseSwfHeaderAndTags(outData.data(), outData.size(), verifyHeader, verifyTags, verifyErr)) {
        outData.clear();
        outError = "Post-build SWF validation failed: " + verifyErr;
        return false;
    }

    outStats.modified = true;
    return true;
}

} // namespace ScaleformPatcher
