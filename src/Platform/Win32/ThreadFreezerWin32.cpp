#include <Mortis/Hook/ThreadFreezer.hpp>
#include <Mortis/Platform/Win32Utils.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>

// clang-format off
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <winternl.h>
// clang-format on

namespace Mortis::HookEngine {

namespace {

constexpr std::size_t kMaxFrozenThreads = 4096;

/// @brief NtGetNextThread — fast thread enumeration (Vista+).
using NtGetNextThread_t = NTSTATUS(NTAPI*)(
    HANDLE      ProcessHandle,
    HANDLE      ThreadHandle,
    ACCESS_MASK DesiredAccess,
    ULONG       HandleAttributes,
    ULONG       Flags,
    PHANDLE     NewThreadHandle
);

auto GetNtGetNextThread() -> NtGetNextThread_t {
    static const auto fn = Win32Detail::ResolveNtdllProc<NtGetNextThread_t>("NtGetNextThread");
    return fn;
}

auto GetIp(const CONTEXT& ctx) noexcept -> std::uint64_t {
#ifdef MORTIS_ARCH_X64
    return ctx.Rip;
#else
    return ctx.Pc;
#endif
}

void SetIp(CONTEXT& ctx, const std::uint64_t ip) noexcept {
#ifdef MORTIS_ARCH_X64
    ctx.Rip = ip;
#else
    ctx.Pc = ip;
#endif
}

#ifdef MORTIS_ARCH_ARM64
/// @brief Return address (link register) of a frozen thread.
/// Part of CONTEXT_CONTROL on ARM64.
auto GetLr(const CONTEXT& ctx) noexcept -> std::uint64_t { return ctx.Lr; }
#endif

/// Static .bss buffers serialized by HookMutex() — zero heap allocations/frees while threads are suspended.
HANDLE      g_candidateHandles[kMaxFrozenThreads]{};
HANDLE      g_frozenHandles[kMaxFrozenThreads]{};
std::size_t g_frozenCount = 0;

/// @brief Suspend all candidate handles in place with zero heap operations,
///        performing a GetThreadContext barrier so remote CPU cores have stopped retiring user code.
void SuspendCandidates(const std::size_t candidateCount) noexcept {
    for (std::size_t i = 0; i < candidateCount; ++i) {
        HANDLE h = g_candidateHandles[i];
        if (SuspendThread(h) == static_cast<DWORD>(-1)) {
            CloseHandle(h);
            continue;
        }
        // GetThreadContext forces the Windows kernel APC barrier to wait until the thread
        // is off-CPU on SMP systems before we inspect IPs or overwrite code pages.
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(h, &ctx)) {
            ResumeThread(h);
            CloseHandle(h);
            continue;
        }
        g_frozenHandles[g_frozenCount++] = h;
    }
}

/// @brief Enumerate threads using NtGetNextThread (fast path).
/// @return 1 on success, 0 if API unavailable, -1 on kMaxFrozenThreads overflow.
auto EnumerateFast() noexcept -> int {
    auto ntGetNextThread = GetNtGetNextThread();
    if (!ntGetNextThread) return 0;

    const DWORD           currentTid     = GetCurrentThreadId();
    HANDLE                hProcess       = GetCurrentProcess();
    HANDLE                hThread        = nullptr;
    std::size_t           candidateCount = 0;
    bool                  overflowed     = false;
    constexpr ACCESS_MASK kAccess =
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION;

    while (true) {
        HANDLE   hNext  = nullptr;
        NTSTATUS status = ntGetNextThread(hProcess, hThread, kAccess, 0, 0, &hNext);
        if (hThread) {
            CloseHandle(hThread);
            hThread = nullptr;
        }
        if (status != 0) break; // STATUS_NO_MORE_ENTRIES or error

        hThread = hNext;

        if (GetThreadId(hThread) == currentTid) continue;

        HANDLE hDup = nullptr;
        if (DuplicateHandle(hProcess, hThread, hProcess, &hDup, kAccess, FALSE, 0)) {
            if (candidateCount < kMaxFrozenThreads) {
                g_candidateHandles[candidateCount++] = hDup;
            } else {
                CloseHandle(hDup);
                overflowed = true;
            }
        }
    }
    if (hThread) CloseHandle(hThread);

    if (overflowed) {
        for (std::size_t i = 0; i < candidateCount; ++i) CloseHandle(g_candidateHandles[i]);
        return -1;
    }

    SuspendCandidates(candidateCount);
    return 1;
}

auto RemapIP(
    const std::uint64_t               ip,
    const std::uint64_t               srcBase,
    const std::size_t                 srcSize,
    const std::uint64_t               dstBase,
    const std::span<const AlignEntry> alignMap,
    const bool                        reverse
) noexcept -> std::uint64_t {
    if (ip < srcBase || ip >= srcBase + srcSize) return 0;

    const auto offset = ip - srcBase;

    for (std::size_t i = 0; i + 1 < alignMap.size(); ++i) {
        std::uint8_t loSrc, hiSrc, loDst;
        if (!reverse) {
            loSrc = alignMap[i].targetOffset;
            hiSrc = alignMap[i + 1].targetOffset;
            loDst = alignMap[i].trampolineOffset;
        } else {
            loSrc = alignMap[i].trampolineOffset;
            hiSrc = alignMap[i + 1].trampolineOffset;
            loDst = alignMap[i].targetOffset;
        }
        if (offset >= loSrc && offset < hiSrc) {
            return dstBase + loDst + (offset - loSrc);
        }
    }

    if (!alignMap.empty()) {
        const auto sentinelSrc =
            static_cast<std::uint8_t>(reverse ? alignMap.back().trampolineOffset : alignMap.back().targetOffset);
        if (offset == sentinelSrc) {
            const auto sentinelDst =
                static_cast<std::uint8_t>(reverse ? alignMap.back().targetOffset : alignMap.back().trampolineOffset);
            return dstBase + sentinelDst;
        }
    }
    return 0;
}

} // anonymous namespace

auto ThreadFreezer::Create() -> Result<ThreadFreezer> {
    ThreadFreezer freezer;
    g_frozenCount = 0;

    const int fastStatus = EnumerateFast();
    if (fastStatus < 0) {
        return Result<ThreadFreezer>::Err(
            ErrorCode::HookInstallFailed,
            "Process thread count exceeds kMaxFrozenThreads (" + std::to_string(kMaxFrozenThreads) + ")"
        );
    }

    if (fastStatus == 0) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            return Result<ThreadFreezer>::Err(ErrorCode::HookInstallFailed, "CreateToolhelp32Snapshot failed");
        }

        const DWORD currentTid     = GetCurrentThreadId();
        const DWORD currentPid     = GetCurrentProcessId();
        std::size_t candidateCount = 0;
        bool        overflowed     = false;

        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != currentPid) continue;
                if (te.th32ThreadID == currentTid) continue;

                HANDLE hThread =
                    OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
                if (hThread) {
                    if (candidateCount < kMaxFrozenThreads) {
                        g_candidateHandles[candidateCount++] = hThread;
                    } else {
                        CloseHandle(hThread);
                        overflowed = true;
                    }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);

        if (overflowed) {
            for (std::size_t i = 0; i < candidateCount; ++i) CloseHandle(g_candidateHandles[i]);
            return Result<ThreadFreezer>::Err(
                ErrorCode::HookInstallFailed,
                "Process thread count exceeds kMaxFrozenThreads (" + std::to_string(kMaxFrozenThreads) + ")"
            );
        }

        SuspendCandidates(candidateCount);
    }

    freezer.active_ = true;
    return Result<ThreadFreezer>::Ok(std::move(freezer));
}

ThreadFreezer::~ThreadFreezer() {
    if (!active_) return;

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        ResumeThread(g_frozenHandles[i]);
        CloseHandle(g_frozenHandles[i]);
    }
    g_frozenCount = 0;
}

void ThreadFreezer::remapThreadIPs(
    void*                             target,
    const std::size_t                 prologueSize,
    void*                             trampoline,
    const std::span<const AlignEntry> alignMap
) const {
    if (!active_ || alignMap.empty()) return;

    const auto targetAddr     = reinterpret_cast<std::uint64_t>(target);
    const auto trampolineAddr = reinterpret_cast<std::uint64_t>(trampoline);

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(g_frozenHandles[i], &ctx)) continue;

        const auto ip = GetIp(ctx);
        if (const auto remapped = RemapIP(ip, targetAddr, prologueSize, trampolineAddr, alignMap, false);
            remapped != 0) {
            SetIp(ctx, remapped);
            SetThreadContext(g_frozenHandles[i], &ctx);
        }
    }
}

void ThreadFreezer::remapRange(const std::uint64_t lo, const std::uint64_t hi, const std::uint64_t dest) const {
    if (!active_ || lo >= hi) return;

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(g_frozenHandles[i], &ctx)) continue;

        if (const auto ip = GetIp(ctx); ip >= lo && ip < hi) {
            SetIp(ctx, dest);
            SetThreadContext(g_frozenHandles[i], &ctx);
        }
    }
}

auto ThreadFreezer::anyThreadInRange(const std::uint64_t lo, const std::uint64_t hi) const -> bool {
    if (!active_ || lo >= hi) return false;

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(g_frozenHandles[i], &ctx)) continue;
        if (const auto ip = GetIp(ctx); ip >= lo && ip < hi) return true;
#ifdef MORTIS_ARCH_ARM64
        if (const auto lr = GetLr(ctx); lr >= lo && lr < hi) return true;
#endif
    }
    return false;
}

void ThreadFreezer::reverseRemapThreadIPs(
    void*                             trampoline,
    void*                             target,
    const std::span<const AlignEntry> alignMap
) const {
    if (!active_ || alignMap.empty()) return;

    const auto trampolineAddr = reinterpret_cast<std::uint64_t>(trampoline);
    const auto targetAddr     = reinterpret_cast<std::uint64_t>(target);
    const auto relocatedSize  = static_cast<std::size_t>(alignMap.back().trampolineOffset);

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(g_frozenHandles[i], &ctx)) continue;

        const auto ip = GetIp(ctx);
        if (const auto remapped = RemapIP(ip, trampolineAddr, relocatedSize, targetAddr, alignMap, true);
            remapped != 0) {
            SetIp(ctx, remapped);
            SetThreadContext(g_frozenHandles[i], &ctx);
        }
    }
}

} // namespace Mortis::HookEngine
