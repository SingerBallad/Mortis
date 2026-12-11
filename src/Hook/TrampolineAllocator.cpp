#include <Mortis/Hook/CodePatcher.hpp>
#include <Mortis/Hook/TrampolineAllocator.hpp>

#ifdef MORTIS_ARCH_ARM64
#include <Mortis/Arch/ARM64.hpp>
#endif

#include <algorithm>
#include <array>
#include <cstring>

#ifdef MORTIS_OS_WINDOWS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#elif defined(MORTIS_OS_MACOS)
#include <Mortis/Platform/DarwinUtils.hpp>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#else
#include <cinttypes>
#include <fstream>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace Mortis::HookEngine {

namespace {

/// @brief Region size (64KB — Detours compatibility; 4 × 16KB pages on Apple Silicon).
constexpr std::size_t kRegionSize = 64 * 1024;

#ifdef MORTIS_ARCH_X64
/// @brief Near-range limit for x64 JMP rel32.
constexpr std::int64_t kX64NearRange = 0x7FFF0000LL; // leave some slack
constexpr std::uint8_t kPoisonByte   = 0xCC;         // INT3
#elif defined(MORTIS_ARCH_ARM64)
/// @brief Near-range limit for ARM64 B imm26 (leave one instruction for slack).
constexpr std::int64_t kArm64BranchRange = ARM64::kBRange - static_cast<std::int64_t>(ARM64::kInsnSize);
constexpr std::uint8_t kPoisonByte       = 0x00; // UDF #0
#else
constexpr std::int64_t kDefaultNearRange = 0x7FFF0000LL;
constexpr std::uint8_t kPoisonByte       = 0xCC;
#endif

#if defined(MORTIS_ARCH_X64) || defined(MORTIS_ARCH_ARM64)
constexpr std::size_t kSlotSize = kTrampolineSlotSize;
#else
// Fallback for IDE static analysis when architecture macros are unavailable.
constexpr std::size_t kSlotSize = 184;
#endif

auto GetNearRange() -> std::int64_t {
#ifdef MORTIS_ARCH_X64
    return kX64NearRange;
#elif defined(MORTIS_ARCH_ARM64)
    return kArm64BranchRange;
#else
    return kDefaultNearRange;
#endif
}

/// @brief System page size.
auto GetPageSize() -> std::size_t {
#ifdef MORTIS_OS_WINDOWS
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    return static_cast<std::size_t>(si.dwAllocationGranularity);
#elif defined(MORTIS_OS_MACOS)
    return DarwinDetail::PageSize();
#else
    return static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
#endif
}

/// @brief Round up to allocation granularity.
auto AlignUp(const std::size_t value, const std::size_t alignment) -> std::size_t {
    return (value + alignment - 1) & ~(alignment - 1);
}

/// @brief Check if @p addr is within architecture near-range of @p center.
auto IsInRange(const std::uint64_t addr, const std::uint64_t center) -> bool {
    const auto delta = static_cast<std::int64_t>(addr) - static_cast<std::int64_t>(center);
    const auto range = GetNearRange();
    return delta >= -range && delta <= range;
}

/// @brief Check if an entire [addr, addr + size) block lies within near-range of @p center.
auto IsBlockInRange(const std::uint64_t addr, const std::size_t size, const std::uint64_t center) -> bool {
    if (size == 0) return IsInRange(addr, center);
    return IsInRange(addr, center) && IsInRange(addr + size - 1, center);
}

/// @brief Free a page allocation.
void FreePages(void* base, [[maybe_unused]] const std::size_t size) {
#ifdef MORTIS_OS_WINDOWS
    VirtualFree(base, 0, MEM_RELEASE);
#else
    munmap(base, size);
#endif
}

void CopyOrAtomicStore64(void* dst, const void* src, const std::size_t size) noexcept {
    if (size == sizeof(std::uint64_t) && (reinterpret_cast<std::uintptr_t>(dst) & 7u) == 0) {
        std::uint64_t val{};
        std::memcpy(&val, src, sizeof(val));
#if defined(MORTIS_ARCH_X64) && (defined(MORTIS_COMPILER_GCC) || defined(MORTIS_COMPILER_CLANG))
        __asm__ volatile("movq %1, (%0)" ::"r"(dst), "r"(val) : "memory");
#elif defined(MORTIS_COMPILER_GCC) || defined(MORTIS_COMPILER_CLANG)
        __atomic_store_n(static_cast<std::uint64_t*>(dst), val, __ATOMIC_RELEASE);
#else
        std::memcpy(dst, &val, sizeof(val));
#endif
    } else {
        std::memcpy(dst, src, size);
    }
}

void WriteRegionBytes(const bool isJit, void* dst, const void* src, const std::size_t size) noexcept {
    if (size == 0) return;
#if defined(MORTIS_OS_MACOS) && defined(MORTIS_ARCH_ARM64)
    if (isJit) {
        const bool toggle = pthread_jit_write_protect_supported_np() != 0;
        if (toggle) pthread_jit_write_protect_np(0);
        CopyOrAtomicStore64(dst, src, size);
        if (toggle) pthread_jit_write_protect_np(1);
        FlushCode(dst, size);
        return;
    }
    (void)DarwinDetail::PatchCode(reinterpret_cast<Address>(dst), src, size);
#else
    (void)isJit;
    CopyOrAtomicStore64(dst, src, size);
    FlushCode(dst, size);
#endif
}

void FillRegionByte(const bool isJit, void* dst, const std::uint8_t value, const std::size_t size) noexcept {
    if (size == 0) return;
#if defined(MORTIS_OS_MACOS) && defined(MORTIS_ARCH_ARM64)
    if (isJit) {
        const bool toggle = pthread_jit_write_protect_supported_np() != 0;
        if (toggle) pthread_jit_write_protect_np(0);
        std::memset(dst, value, size);
        if (toggle) pthread_jit_write_protect_np(1);
        FlushCode(dst, size);
        return;
    }
    std::array<std::uint8_t, kSlotSize> fillBuf{};
    fillBuf.fill(value);
    auto*       out = static_cast<std::uint8_t*>(dst);
    std::size_t rem = size;
    while (rem > 0) {
        const std::size_t chunk = std::min(rem, fillBuf.size());
        (void)DarwinDetail::PatchCode(reinterpret_cast<Address>(out), fillBuf.data(), chunk);
        out += chunk;
        rem -= chunk;
    }
#else
    (void)isJit;
    std::memset(dst, value, size);
    FlushCode(dst, size);
#endif
}

} // anonymous namespace

// Public API
TrampolineAllocator::~TrampolineAllocator() {
    for (auto& region : regions_) {
        if (region.base && region.used == 0) FreePages(region.base, region.size);
    }
}

auto TrampolineAllocator::allocate(const std::uint64_t nearAddr) -> Result<std::span<std::uint8_t>> {
    std::lock_guard lock(mutex_);

    // 1. Try existing regions first.
    if (const auto existing = allocateFromExisting(nearAddr); !existing.empty())
        return Result<std::span<std::uint8_t>>::Ok(existing);

    // 2. Allocate a new region.
    auto regionResult = allocateNewRegion(nearAddr);
    if (!regionResult) return Result<std::span<std::uint8_t>>::Err(regionResult.code(), regionResult.error());

    const auto slot = allocateFromExisting(nearAddr);
    if (slot.empty()) {
        return Result<std::span<std::uint8_t>>::Err(
            ErrorCode::HookInstallFailed,
            "Failed to allocate from freshly created region"
        );
    }
    return Result<std::span<std::uint8_t>>::Ok(slot);
}

void TrampolineAllocator::free(void* slot) {
    std::lock_guard lock(mutex_);
    const auto      addr = static_cast<std::uint8_t*>(slot);

    for (auto& region : regions_) {
        if (const auto base = static_cast<std::uint8_t*>(region.base); addr >= base && addr < base + region.size) {
            const auto index = static_cast<std::size_t>(addr - base) / kSlotSize;

            // Guard against double-free: if this slot is already in the free list, bail.
            if (std::find(region.freeList.begin(), region.freeList.end(), index) != region.freeList.end()) {
                return;
            }

            if (region.used > 0) --region.used;

            // Recycle this slot on subsequent allocations.
            region.freeList.push_back(index);

            // Poison freed slot for safety.
            FillRegionByte(region.isJit, addr, kPoisonByte, kSlotSize);
            return;
        }
    }
}

void TrampolineAllocator::writeMemory(void* dst, const void* src, const std::size_t size) {
    bool isJit       = false;
    bool foundRegion = false;
#if defined(MORTIS_OS_MACOS) && defined(MORTIS_ARCH_ARM64)
    {
        std::lock_guard lock(mutex_);
        const auto*     addr = static_cast<const std::uint8_t*>(dst);
        for (const auto& region : regions_) {
            const auto* base = static_cast<const std::uint8_t*>(region.base);
            if (addr >= base && addr < base + region.size) {
                isJit       = region.isJit;
                foundRegion = true;
                break;
            }
        }
    }
    if (!foundRegion) {
        CopyOrAtomicStore64(dst, src, size);
        return;
    }
#else
    (void)foundRegion;
#endif
    WriteRegionBytes(isJit, dst, src, size);
}

// Private helpers
auto TrampolineAllocator::allocateFromExisting(const std::uint64_t nearAddr) -> std::span<std::uint8_t> {
    for (auto& region : regions_) {
        const auto base = static_cast<std::uint8_t*>(region.base);

        // Prefer free-list recycling.
        for (std::size_t i = region.freeList.size(); i > 0; --i) {
            const auto idx      = region.freeList[i - 1];
            auto*      slotPtr  = base + idx * kSlotSize;
            const auto slotAddr = reinterpret_cast<std::uint64_t>(slotPtr);
            if (!IsBlockInRange(slotAddr, kSlotSize, nearAddr)) continue;

            region.freeList.erase(region.freeList.begin() + static_cast<std::ptrdiff_t>(i - 1));
            ++region.used;
            return {slotPtr, kSlotSize};
        }

        // Linear bump.
        if (region.used < region.capacity) {
            const auto offset   = region.used * kSlotSize;
            auto*      slotPtr  = base + offset;
            const auto slotAddr = reinterpret_cast<std::uint64_t>(slotPtr);
            if (!IsBlockInRange(slotAddr, kSlotSize, nearAddr)) continue;

            ++region.used;
            return {slotPtr, kSlotSize};
        }
    }
    return {};
}

auto TrampolineAllocator::allocateNewRegion(const std::uint64_t nearAddr) -> Result<TrampolineRegion*> {
    bool isJit      = false;
    auto pageResult = findFreePageNear(nearAddr, kRegionSize, isJit);
    if (!pageResult) return Result<TrampolineRegion*>::Err(pageResult.code(), pageResult.error());

    void*            base       = *pageResult;
    const auto       actualSize = AlignUp(kRegionSize, GetPageSize());
    TrampolineRegion region;
    region.base     = base;
    region.size     = actualSize;
    region.used     = 0;
    region.capacity = actualSize / kSlotSize;
    region.isJit    = isJit;

    region.freeList.reserve(region.capacity);

    // Fill with INT3 (x64) / UDF #0 (ARM64) for safety.
    FillRegionByte(region.isJit, base, kPoisonByte, actualSize);

    regions_.push_back(std::move(region));
    return Result<TrampolineRegion*>::Ok(&regions_.back());
}

auto TrampolineAllocator::findFreePageNear(const std::uint64_t center, const std::size_t size, bool& outIsJit)
    -> Result<void*> {
    outIsJit                   = false;
    const auto pageGranularity = GetPageSize();
    const auto alignedSize     = AlignUp(size, pageGranularity);

#ifdef MORTIS_OS_WINDOWS
    // VirtualQuery sliding search
    const auto nearRange = GetNearRange();
    auto       lo        = static_cast<std::uint64_t>(
        std::max(static_cast<std::int64_t>(center) - nearRange, static_cast<std::int64_t>(0x10000))
    );
    const auto hi = center + static_cast<std::uint64_t>(nearRange);

    lo = AlignUp(lo, pageGranularity);

    auto probeHi = AlignUp(center, pageGranularity);
    auto probeLo = probeHi >= pageGranularity ? probeHi - pageGranularity : 0ULL;

    for (int attempts = 0; attempts < 4096; ++attempts) {
        if (probeHi <= hi) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<void*>(probeHi), &mbi, sizeof(mbi)) > 0) {
                if (mbi.State == MEM_FREE && mbi.RegionSize >= alignedSize) {
                    const auto candidate = AlignUp(reinterpret_cast<std::size_t>(mbi.BaseAddress), pageGranularity);
                    auto*      page      = VirtualAlloc(
                        reinterpret_cast<void*>(candidate),
                        alignedSize,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE
                    );
                    if (page && IsBlockInRange(reinterpret_cast<std::uint64_t>(page), alignedSize, center))
                        return Result<void*>::Ok(page);
                    if (page) VirtualFree(page, 0, MEM_RELEASE);
                }
                probeHi = reinterpret_cast<std::uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
                probeHi = AlignUp(probeHi, pageGranularity);
            } else {
                probeHi = hi + 1;
            }
        }

        if (probeLo >= lo) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<void*>(probeLo), &mbi, sizeof(mbi)) > 0) {
                if (mbi.State == MEM_FREE && mbi.RegionSize >= alignedSize) {
                    const auto candidate = AlignUp(reinterpret_cast<std::size_t>(mbi.BaseAddress), pageGranularity);
                    auto*      page      = VirtualAlloc(
                        reinterpret_cast<void*>(candidate),
                        alignedSize,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE
                    );
                    if (page && IsBlockInRange(reinterpret_cast<std::uint64_t>(page), alignedSize, center))
                        return Result<void*>::Ok(page);
                    if (page) VirtualFree(page, 0, MEM_RELEASE);
                }
            }
            probeLo = probeLo >= pageGranularity ? probeLo - pageGranularity : 0;
        }

        if (probeHi > hi && probeLo < lo) break;
    }

#elif defined(MORTIS_OS_MACOS)
    const auto tryMapAtHint = [&](void* hint) -> void* {
#ifdef MORTIS_ARCH_ARM64
        // Primary on Apple Silicon: MAP_JIT provides per-thread hardware APRR W^X toggling so
        // trampoline slots on the same 16 KB page can be updated while other threads execute.
        if (void* p = mmap(
                hint,
                alignedSize,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT,
                -1,
                0
            );
            p != MAP_FAILED) {
            if (IsBlockInRange(reinterpret_cast<std::uint64_t>(p), alignedSize, center)) {
                outIsJit = true;
                return p;
            }
            munmap(p, alignedSize);
        }

        // Fallback when MAP_JIT is disallowed (e.g. Hardened Runtime without allow-jit):
        // allocate RW, transition to RX, and update slots via atomic mach_vm_remap swaps.
        if (void* p = mmap(hint, alignedSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            p != MAP_FAILED) {
            if (IsBlockInRange(reinterpret_cast<std::uint64_t>(p), alignedSize, center)
                && mprotect(p, alignedSize, PROT_READ | PROT_EXEC) == 0) {
                outIsJit = false;
                return p;
            }
            munmap(p, alignedSize);
        }
        return nullptr;
#else
        if (void* p = mmap(hint, alignedSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            p != MAP_FAILED) {
            if (IsBlockInRange(reinterpret_cast<std::uint64_t>(p), alignedSize, center)) {
                outIsJit = false;
                return p;
            }
            munmap(p, alignedSize);
        }
        return nullptr;
#endif
    };

    // 1. Direct hint at center first (XNU scans upward from the rounded hint).
    if (void* p = tryMapAtHint(reinterpret_cast<void*>(AlignUp(center, pageGranularity)))) {
        return Result<void*>::Ok(p);
    }

    // 2. Enumerate top-level Mach VM regions to find free gaps closest to center (above & below).
    struct MemRange {
        std::uint64_t start;
        std::uint64_t end;
    };
    std::vector<MemRange> mappings;
    {
        const mach_port_t self = mach_task_self();
        mach_vm_address_t addr = 0;
        while (true) {
            mach_vm_size_t                  sz    = 0;
            natural_t                       depth = 0;
            vm_region_submap_info_data_64_t info{};
            mach_msg_type_number_t          count = VM_REGION_SUBMAP_INFO_COUNT_64;
            if (mach_vm_region_recurse(
                    self,
                    &addr,
                    &sz,
                    &depth,
                    reinterpret_cast<vm_region_recurse_info_t>(&info),
                    &count
                )
                != KERN_SUCCESS) {
                break;
            }
            mappings.push_back({.start = addr, .end = (addr + sz)});
            if (addr + sz <= addr) break;
            addr += sz;
        }
    }

    const auto                 nearRange = GetNearRange();
    const std::uint64_t        minAddr   = std::max<std::uint64_t>(pageGranularity, 0x100000000ULL); // past __PAGEZERO
    std::vector<std::uint64_t> candidates;

    const auto considerGap = [&](std::uint64_t gapStart, const std::uint64_t gapEnd) {
        if (gapStart < minAddr) gapStart = minAddr;
        const auto alignedLo = AlignUp(gapStart, pageGranularity);
        if (alignedLo + alignedSize > gapEnd) return;
        const auto alignedHi = gapEnd - alignedSize & ~(pageGranularity - 1);

        std::uint64_t best = alignedLo;
        if (center >= alignedLo && center <= alignedHi) {
            best = AlignUp(center, pageGranularity);
            if (best > alignedHi) best = alignedHi;
        } else if (center > alignedHi) {
            best = alignedHi;
        }
        if (IsBlockInRange(best, alignedSize, center)) {
            candidates.push_back(best);
        }
    };

    for (std::size_t i = 0; i < mappings.size(); ++i) {
        const auto gapStart = (i == 0) ? minAddr : mappings[i - 1].end;
        const auto gapEnd   = mappings[i].start;
        if (gapEnd > gapStart) considerGap(gapStart, gapEnd);
    }
    if (!mappings.empty()) {
        const auto gapStart = mappings.back().end;
        const auto gapEnd   = gapStart + static_cast<std::uint64_t>(nearRange);
        if (gapEnd > gapStart) considerGap(gapStart, gapEnd);
    }

    std::sort(candidates.begin(), candidates.end(), [center](const std::uint64_t a, const std::uint64_t b) {
        const auto da = a >= center ? a - center : center - a;
        const auto db = b >= center ? b - center : center - b;
        return da < db;
    });

    for (const auto candidate : candidates) {
        if (void* p = tryMapAtHint(reinterpret_cast<void*>(candidate))) {
            return Result<void*>::Ok(p);
        }
    }

    // 3. Fallback: let OS decide without hint.
    if (void* p = tryMapAtHint(nullptr)) {
        return Result<void*>::Ok(p);
    }

#else
    const auto nearRange = GetNearRange();

    // Linux: scan /proc/self/maps for gaps (Dobby 3-level approach)
    struct MemRange {
        std::uint64_t start;
        std::uint64_t end;
    };
    std::vector<MemRange> mappings;

    {
        std::ifstream maps("/proc/self/maps");
        std::string   line;
        while (std::getline(maps, line)) {
            std::uint64_t s = 0, e = 0;
            if (std::sscanf(line.c_str(), "%" SCNx64 "-%" SCNx64, &s, &e) == 2) mappings.push_back({s, e});
        }
    }

    std::sort(mappings.begin(), mappings.end(), [](auto& a, auto& b) { return a.start < b.start; });

    auto tryGap = [&](std::uint64_t gapStart, std::uint64_t gapEnd) -> void* {
        if (gapEnd <= gapStart) return nullptr;
        auto aligned = AlignUp(static_cast<std::size_t>(gapStart), pageGranularity);
        if (aligned + alignedSize > gapEnd) return nullptr;
        if (!IsBlockInRange(aligned, alignedSize, center)) return nullptr;

        void* p = mmap(
            reinterpret_cast<void*>(aligned),
            alignedSize,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0
        );
        if (p != MAP_FAILED) return p;
        return nullptr;
    };

    for (std::size_t i = 0; i < mappings.size(); ++i) {
        auto gapStart = (i == 0) ? 0x10000ULL : mappings[i - 1].end;
        auto gapEnd   = mappings[i].start;

        if (auto* p = tryGap(gapStart, gapEnd)) {
            if (IsBlockInRange(reinterpret_cast<std::uint64_t>(p), alignedSize, center)) return Result<void*>::Ok(p);
            munmap(p, alignedSize);
        }
    }

    if (!mappings.empty()) {
        auto gapStart = mappings.back().end;
        auto gapEnd   = gapStart + static_cast<std::uint64_t>(nearRange);
        if (auto* p = tryGap(gapStart, gapEnd)) return Result<void*>::Ok(p);
    }

    {
        void* p = mmap(nullptr, alignedSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED && IsBlockInRange(reinterpret_cast<std::uint64_t>(p), alignedSize, center))
            return Result<void*>::Ok(p);
        if (p != MAP_FAILED) munmap(p, alignedSize);
    }

#endif

    return Result<void*>::Err(ErrorCode::HookInstallFailed, "Cannot allocate trampoline memory near target");
}

} // namespace Mortis::HookEngine
