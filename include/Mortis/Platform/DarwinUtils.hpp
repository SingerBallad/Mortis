#pragma once

#include <Mortis/Config.hpp>
#include <Mortis/Process.hpp>

#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_prot.h>
#include <mach/vm_region.h>
#include <sys/mman.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Mortis::DarwinDetail {

struct LeafRegionInfo {
    Address   start         = 0;
    Address   end           = 0;
    vm_prot_t protection    = VM_PROT_NONE;
    vm_prot_t maxProtection = VM_PROT_NONE;
    bool      isSubmap      = false;
};

struct ImageInfo {
    const mach_header_64* header = nullptr;
    std::intptr_t         slide  = 0;
    const char*           name   = nullptr;
};

inline auto PageSize() noexcept -> std::size_t { return vm_page_size; }

/// @brief Convert portable MemoryProtection flags to Mach vm_prot_t.
inline auto ToNativeProtection(const MemoryProtection prot) noexcept -> vm_prot_t {
    vm_prot_t flags = VM_PROT_NONE;
    if (HasFlag(prot, MemoryProtection::Read)) flags |= VM_PROT_READ;
    if (HasFlag(prot, MemoryProtection::Write)) flags |= VM_PROT_WRITE;
    if (HasFlag(prot, MemoryProtection::Execute)) flags |= VM_PROT_EXECUTE;
    return flags;
}

/// @brief Convert Mach vm_prot_t flags to portable MemoryProtection.
inline auto FromNativeProtection(const vm_prot_t prot) noexcept -> MemoryProtection {
    auto result = MemoryProtection::None;
    if ((prot & VM_PROT_READ) != 0) result = result | MemoryProtection::Read;
    if ((prot & VM_PROT_WRITE) != 0) result = result | MemoryProtection::Write;
    if ((prot & VM_PROT_EXECUTE) != 0) result = result | MemoryProtection::Execute;
    return result;
}

inline auto CaseInsensitiveEqual(const std::string_view a, const std::string_view b) noexcept -> bool {
    if (a.size() != b.size()) return false;
    return std::equal(a.begin(), a.end(), b.begin(), [](const char ca, const char cb) {
        return std::tolower(static_cast<unsigned char>(ca)) == std::tolower(static_cast<unsigned char>(cb));
    });
}

inline auto CaseInsensitiveContains(const std::string_view haystack, const std::string_view needle) noexcept -> bool {
    if (needle.empty()) return true;
    if (haystack.size() < needle.size()) return false;
    const auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(), [](char a, char b) {
        return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
    });
    return it != haystack.end();
}

inline auto Basename(const std::string_view path) noexcept -> std::string_view {
    const auto pos = path.rfind('/');
    return pos == std::string_view::npos ? path : path.substr(pos + 1);
}

/// @brief Query the leaf Mach VM region containing @p address (descending into submaps).
inline auto QueryLeafRegion(const Address address) noexcept -> std::optional<LeafRegionInfo> {
    const mach_port_t self  = mach_task_self();
    natural_t         depth = 0;

    for (int iter = 0; iter < 16; ++iter) {
        auto                            queryAddr = static_cast<mach_vm_address_t>(address);
        mach_vm_size_t                  regionSz  = 0;
        vm_region_submap_info_data_64_t info{};
        mach_msg_type_number_t          count = VM_REGION_SUBMAP_INFO_COUNT_64;

        const kern_return_t kr = mach_vm_region_recurse(
            self,
            &queryAddr,
            &regionSz,
            &depth,
            reinterpret_cast<vm_region_recurse_info_t>(&info),
            &count
        );
        if (kr != KERN_SUCCESS) return std::nullopt;
        if (queryAddr > address || regionSz == 0) return std::nullopt; // address lies in an unmapped gap
        if (info.is_submap) {
            ++depth;
            continue;
        }

        const auto start = static_cast<Address>(queryAddr);
        const auto end   = start + static_cast<Address>(regionSz);
        if (end <= start || address >= end) return std::nullopt;
        return LeafRegionInfo{start, end, info.protection, info.max_protection, false};
    }
    return std::nullopt;
}

/// @brief Collect readable mapped sub-ranges within [regionBase, regionBase + regionSize).
inline auto GetReadableMappedRanges(const Address regionBase, const std::size_t regionSize)
    -> std::vector<std::pair<Address, std::size_t>> {
    std::vector<std::pair<Address, std::size_t>> ranges;
    if (regionSize == 0) return ranges;

    const Address regionEnd = regionBase + regionSize;
    if (regionEnd <= regionBase) return ranges;

    const mach_port_t self   = mach_task_self();
    auto              cursor = static_cast<mach_vm_address_t>(regionBase);
    natural_t         depth  = 0;

    while (cursor < regionEnd) {
        mach_vm_address_t               queryAddr = cursor;
        mach_vm_size_t                  sz        = 0;
        vm_region_submap_info_data_64_t info{};
        mach_msg_type_number_t          count = VM_REGION_SUBMAP_INFO_COUNT_64;

        const kern_return_t kr = mach_vm_region_recurse(
            self,
            &queryAddr,
            &sz,
            &depth,
            reinterpret_cast<vm_region_recurse_info_t>(&info),
            &count
        );
        if (kr != KERN_SUCCESS) {
            if (depth > 0) {
                --depth;
                continue;
            }
            break;
        }
        if (queryAddr >= regionEnd) break;
        if (info.is_submap) {
            cursor = queryAddr;
            ++depth;
            continue;
        }

        const Address segStart = std::max(static_cast<Address>(queryAddr), regionBase);
        const Address rawEnd   = queryAddr + sz;
        const Address segEnd   = std::min(rawEnd, regionEnd);

        if ((info.protection & VM_PROT_READ) != 0 && segEnd > segStart) {
            if (!ranges.empty() && ranges.back().first + ranges.back().second == segStart) {
                ranges.back().second += (segEnd - segStart);
            } else {
                ranges.emplace_back(segStart, segEnd - segStart);
            }
        }

        if (rawEnd <= cursor) break;
        cursor = rawEnd;
    }

    return ranges;
}

/// @brief Compute [base, size) for a 64-bit Mach-O image.
inline auto ComputeImageRange(const mach_header_64* mh, const std::intptr_t slide) noexcept
    -> std::optional<std::pair<Address, std::size_t>> {
    if (!mh || mh->magic != MH_MAGIC_64) return std::nullopt;

    const bool  inSharedCache = (mh->flags & MH_DYLIB_IN_CACHE) != 0;
    Address     lo            = ~Address{0};
    Address     hi            = 0;
    const auto* lc            = reinterpret_cast<const load_command*>(mh + 1);

    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
            if (const std::string_view segName(seg->segname, strnlen(seg->segname, 16));
                seg->vmsize != 0 && segName != "__PAGEZERO") {
                const auto segStart = static_cast<Address>(static_cast<std::intptr_t>(seg->vmaddr) + slide);
                const auto segEnd   = segStart + static_cast<Address>(seg->vmsize);
                if (inSharedCache) {
                    if (segName == "__TEXT") return std::pair{segStart, static_cast<std::size_t>(seg->vmsize)};
                } else {
                    if (segStart < lo) lo = segStart;
                    if (segEnd > hi) hi = segEnd;
                }
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }

    if (hi <= lo) return std::nullopt;
    return std::pair{lo, (hi - lo)};
}

/// @brief Collect readable segment ranges belonging strictly to @p mod.
inline auto GetModuleReadableRanges(const Module& mod) -> std::vector<std::pair<Address, std::size_t>> {
    const std::uint32_t count = _dyld_image_count();
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto* mh = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        if (reinterpret_cast<Address>(mh) != mod.base()) continue;

        const std::intptr_t slide         = _dyld_get_image_vmaddr_slide(i);
        const bool          inSharedCache = (mh->flags & MH_DYLIB_IN_CACHE) != 0;
        const auto*         lc            = reinterpret_cast<const load_command*>(mh + 1);

        std::vector<std::pair<Address, std::size_t>> ranges;
        for (std::uint32_t k = 0; k < mh->ncmds; ++k) {
            if (lc->cmd == LC_SEGMENT_64) {
                const auto*            seg = reinterpret_cast<const segment_command_64*>(lc);
                const std::string_view segName(seg->segname, strnlen(seg->segname, 16));
                if (seg->vmsize != 0 && seg->initprot != 0 && segName != "__PAGEZERO"
                    && !(inSharedCache && segName == "__LINKEDIT")) {
                    const auto segStart = static_cast<Address>(static_cast<std::intptr_t>(seg->vmaddr) + slide);
                    auto       sub      = GetReadableMappedRanges(segStart, seg->vmsize);
                    for (auto& r : sub) ranges.push_back(r);
                }
            }
            lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
        }
        return ranges;
    }

    return GetReadableMappedRanges(mod.base(), mod.size());
}

/// @brief Find a loaded dyld image by name (empty = main executable).
inline auto FindImage(const std::string_view moduleName) -> std::optional<ImageInfo> {
    const std::uint32_t count = _dyld_image_count();

    if (moduleName.empty()) {
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto* mh = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
            if (mh && mh->magic == MH_MAGIC_64 && mh->filetype == MH_EXECUTE) {
                return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), _dyld_get_image_name(i)};
            }
        }
        return std::nullopt;
    }

    // Exact path or exact basename match (case-insensitive, with optional .dylib suffix).
    const auto targetBase = Basename(moduleName);
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto* mh   = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
        const char* path = _dyld_get_image_name(i);
        if (!mh || mh->magic != MH_MAGIC_64 || !path) continue;

        const std::string_view pathView(path);
        const auto             base = Basename(pathView);
        if (CaseInsensitiveEqual(pathView, moduleName) || CaseInsensitiveEqual(base, targetBase)) {
            return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), path};
        }
        if (base.size() == targetBase.size() + 6 && CaseInsensitiveEqual(base.substr(base.size() - 6), ".dylib")
            && CaseInsensitiveEqual(base.substr(0, targetBase.size()), targetBase)) {
            return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), path};
        }
    }

    // dlopen(RTLD_NOLOAD) handle identity match (handles @rpath / symlinks / umbrella aliases).
    if (void* targetHandle = dlopen(std::string(moduleName).c_str(), RTLD_LAZY | RTLD_NOLOAD)) {
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto* mh   = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
            const char* path = _dyld_get_image_name(i);
            if (!mh || mh->magic != MH_MAGIC_64 || !path) continue;
            if (void* h = dlopen(path, RTLD_LAZY | RTLD_NOLOAD)) {
                const bool match = (h == targetHandle);
                dlclose(h);
                if (match) {
                    dlclose(targetHandle);
                    return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), path};
                }
            }
        }
        dlclose(targetHandle);
    }

    // Case-sensitive basename substring, then case-insensitive basename / full-path substring.
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto* mh   = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
        const char* path = _dyld_get_image_name(i);
        if (!mh || mh->magic != MH_MAGIC_64 || !path) continue;
        if (Basename(path).find(moduleName) != std::string_view::npos) {
            return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), path};
        }
    }
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto* mh   = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
        const char* path = _dyld_get_image_name(i);
        if (!mh || mh->magic != MH_MAGIC_64 || !path) continue;
        if (CaseInsensitiveContains(Basename(path), moduleName) || CaseInsensitiveContains(path, moduleName)) {
            return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), path};
        }
    }

    return std::nullopt;
}

/// @brief Find a loaded dyld image by exact header base address.
inline auto FindImageByBase(const Address base) noexcept -> std::optional<ImageInfo> {
    const std::uint32_t count = _dyld_image_count();
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto* mh = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        if (reinterpret_cast<Address>(mh) == base) {
            return ImageInfo{mh, _dyld_get_image_vmaddr_slide(i), _dyld_get_image_name(i)};
        }
    }
    return std::nullopt;
}

/// @brief Resolve a [fileoff, fileoff + size) blob inside __LINKEDIT in memory.
inline auto ResolveLinkeditPtr(
    const mach_header_64* mh,
    const std::intptr_t   slide,
    const std::uint64_t   fileoff,
    const std::uint64_t   size
) noexcept -> const std::uint8_t* {
    if (!mh || mh->magic != MH_MAGIC_64 || size == 0) return nullptr;

    const auto* lc = reinterpret_cast<const load_command*>(mh + 1);
    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
            if (const std::string_view segName(seg->segname, strnlen(seg->segname, 16)); segName == "__LINKEDIT") {
                if (fileoff < seg->fileoff || fileoff + size > seg->fileoff + seg->filesize) return nullptr;
                const auto addr = static_cast<Address>(static_cast<std::intptr_t>(seg->vmaddr) + slide)
                                + static_cast<Address>(fileoff - seg->fileoff);
                return reinterpret_cast<const std::uint8_t*>(addr);
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
    return nullptr;
}

/// @brief Lock-free, heap-free, W^X-compliant atomic code/memory patcher via mach_vm_remap.
inline auto PatchCode(const Address dest, const void* source, const std::size_t size) noexcept -> kern_return_t {
    if (size == 0) return KERN_SUCCESS;

    const mach_port_t self     = mach_task_self();
    const std::size_t pageSize = PageSize();
    const auto*       srcBytes = static_cast<const std::uint8_t*>(source);
    const auto        selfCode = reinterpret_cast<Address>(&PatchCode);

    std::size_t written = 0;
    while (written < size) {
        const Address     curAddr      = dest + written;
        const Address     pageAddr     = curAddr & ~(pageSize - 1);
        const std::size_t offsetInPage = curAddr - pageAddr;
        const std::size_t chunk        = std::min(size - written, pageSize - offsetInPage);

        const auto region = QueryLeafRegion(pageAddr);
        if (!region) return KERN_INVALID_ADDRESS;

        mach_vm_address_t scratch = 0;
        kern_return_t     kr      = mach_vm_allocate(self, &scratch, pageSize, VM_FLAGS_ANYWHERE);
        if (kr != KERN_SUCCESS) return kr;

        mach_vm_size_t outSize = 0;
        kr                     = mach_vm_read_overwrite(self, pageAddr, pageSize, scratch, &outSize);
        if (kr != KERN_SUCCESS || outSize != pageSize) {
            mach_vm_deallocate(self, scratch, pageSize);
            return kr != KERN_SUCCESS ? kr : KERN_MEMORY_ERROR;
        }

        std::memcpy(reinterpret_cast<std::uint8_t*>(scratch) + offsetInPage, srcBytes + written, chunk);
        sys_dcache_flush(reinterpret_cast<void*>(scratch), pageSize);
        sys_icache_invalidate(reinterpret_cast<void*>(scratch), pageSize);

        // Enforce strict W^X on the scratch page before remapping into place.
        const vm_prot_t remapProt = (region->protection & VM_PROT_EXECUTE) != 0
                                      ? (VM_PROT_READ | VM_PROT_EXECUTE)
                                      : ((region->protection & VM_PROT_ALL) | VM_PROT_READ);

        kr = mach_vm_protect(self, scratch, pageSize, FALSE, remapProt);
        if (kr != KERN_SUCCESS) {
            mach_vm_deallocate(self, scratch, pageSize);
            return kr;
        }

        auto      destPage = static_cast<mach_vm_address_t>(pageAddr);
        vm_prot_t curProt  = 0;
        vm_prot_t maxProt  = 0;
        kr                 = mach_vm_remap(
            self,
            &destPage,
            pageSize,
            0,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            self,
            scratch,
            TRUE,
            &curProt,
            &maxProt,
            VM_INHERIT_COPY
        );

        // Dyld shared-cache submap entries can carry VM_ENTRY_PERMANENT (KERN_NO_SPACE on overwrite);
        // break the permanent submap entry with VM_PROT_COPY first (never same-page as Mortis).
        if (kr == KERN_NO_SPACE && (selfCode < pageAddr || selfCode >= pageAddr + pageSize)) {
            (void)mach_vm_protect(self, pageAddr, pageSize, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
            destPage = static_cast<mach_vm_address_t>(pageAddr);
            kr       = mach_vm_remap(
                self,
                &destPage,
                pageSize,
                0,
                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                self,
                scratch,
                TRUE,
                &curProt,
                &maxProt,
                VM_INHERIT_COPY
            );
            if (kr != KERN_SUCCESS) {
                // Direct copy fallback if VM_PROT_COPY made the page writable in-place.
                if (const auto after = QueryLeafRegion(pageAddr); after && (after->protection & VM_PROT_WRITE) != 0) {
                    std::memcpy(reinterpret_cast<std::uint8_t*>(pageAddr) + offsetInPage, srcBytes + written, chunk);
                    (void)mach_vm_protect(self, pageAddr, pageSize, FALSE, remapProt);
                    kr = KERN_SUCCESS;
                }
            }
        }

        mach_vm_deallocate(self, scratch, pageSize);
        if (kr != KERN_SUCCESS) return kr;

        // If the original page was RWX (possible on macOS x64), restore its exact protection.
        if ((region->protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
            (void)mach_vm_protect(self, pageAddr, pageSize, FALSE, region->protection & VM_PROT_ALL);
        }

        sys_dcache_flush(reinterpret_cast<void*>(curAddr), chunk);
        sys_icache_invalidate(reinterpret_cast<void*>(curAddr), chunk);

        written += chunk;
    }

    return KERN_SUCCESS;
}

} // namespace Mortis::DarwinDetail
