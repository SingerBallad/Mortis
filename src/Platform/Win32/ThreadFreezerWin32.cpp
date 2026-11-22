#include <Mortis/Hook/ThreadFreezer.hpp>
#include <Mortis/Platform/Win32Utils.hpp>

#include <utility>
#include <vector>

// clang-format off
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <winternl.h>
// clang-format on

namespace Mortis::HookEngine {

namespace {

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

auto GetIp(const CONTEXT& ctx) -> std::uint64_t {
#ifdef MORTIS_ARCH_X64
    return ctx.Rip;
#else
    return ctx.Pc;
#endif
}

void SetIp(CONTEXT& ctx, std::uint64_t ip) {
#ifdef MORTIS_ARCH_X64
    ctx.Rip = ip;
#else
    ctx.Pc = ip;
#endif
}

#ifdef MORTIS_ARCH_ARM64
/// @brief Return address (link register) of a frozen thread.
/// Part of CONTEXT_CONTROL on ARM64.
auto GetLr(const CONTEXT& ctx) -> std::uint64_t { return ctx.Lr; }
#endif

/// @brief The one process-wide buffer holding the currently frozen thread
///        handles. Freezes are serialized by the hook mutex, so exactly one
///        freezer uses it at a time.
std::vector<void*> g_frozenHandles;

/// @brief Address range [base, end) of ntdll in this process (cached).
auto NtdllRange() -> std::pair<std::uint64_t, std::uint64_t> {
    static const auto range = [] -> std::pair<std::uint64_t, std::uint64_t> {
        HMODULE mod = GetModuleHandleW(L"ntdll.dll");
        if (!mod) return {0, 0};
        const auto  base = reinterpret_cast<std::uint64_t>(mod);
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(mod);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return {0, 0};
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return {0, 0};
        return {base, base + nt->OptionalHeader.SizeOfImage};
    }();
    return range;
}

/// @brief Whether an instruction pointer lies inside ntdll.
auto IsInNtdll(const std::uint64_t ip) -> bool {
    const auto [lo, hi] = NtdllRange();
    return lo != 0 && ip >= lo && ip < hi;
}

/// @brief Enumerate threads using NtGetNextThread (fast path).
/// @return true if threads were enumerated, false if API not available.
auto EnumerateFast(std::vector<void*>& handles) -> bool {
    auto ntGetNextThread = GetNtGetNextThread();
    if (!ntGetNextThread) return false;

    const DWORD           currentTid = GetCurrentThreadId();
    HANDLE                hProcess   = GetCurrentProcess();
    HANDLE                hThread    = nullptr;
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

        // Skip the calling thread.
        if (GetThreadId(hThread) == currentTid) continue;

        // Duplicate so the handle stays valid after the iterator advances.
        HANDLE hDup = nullptr;
        if (DuplicateHandle(hProcess, hThread, hProcess, &hDup, kAccess, FALSE, 0)) {
            handles.push_back(static_cast<void*>(hDup));
        }
    }
    if (hThread) CloseHandle(hThread);

    std::size_t kept = 0;
    for (std::size_t i = 0; i < handles.size(); ++i) {
        auto* h = static_cast<HANDLE>(handles[i]);
        if (SuspendThread(h) == static_cast<DWORD>(-1)) {
            CloseHandle(h);
            continue;
        }
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(h, &ctx) && IsInNtdll(GetIp(ctx))) {
            ResumeThread(h);
            CloseHandle(h);
            continue;
        }
        handles[kept++] = h;
    }
    handles.resize(kept);
    return true;
}

} // anonymous namespace

auto ThreadFreezer::Create() -> Result<ThreadFreezer> {
    ThreadFreezer freezer;

    // Reuse the process-wide buffer (its capacity persists; clearing frees
    // nothing). This runs before any suspend, so the growth EnumerateFast may
    // still do is safe. Mark this object the freeze owner.
    g_frozenHandles.clear();
    freezer.active_ = true;

    if (!EnumerateFast(g_frozenHandles)) {
        // Fallback: Toolhelp snapshot (slower, but universally available).
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            return Result<ThreadFreezer>::Err(ErrorCode::HookInstallFailed, "CreateToolhelp32Snapshot failed");
        }

        DWORD currentTid = GetCurrentThreadId();
        DWORD currentPid = GetCurrentProcessId();

        // Same two-phase, heap-op-free discipline as EnumerateFast (see there):
        // open every target thread into the static buffer while nothing is
        // frozen, then suspend in place with no alloc OR free.
        auto&         handles = g_frozenHandles;
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != currentPid) continue;
                if (te.th32ThreadID == currentTid) continue;

                HANDLE hThread =
                    OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
                if (hThread) handles.push_back(static_cast<void*>(hThread));
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);

        std::size_t kept = 0;
        for (std::size_t i = 0; i < handles.size(); ++i) {
            auto* hThread = static_cast<HANDLE>(handles[i]);
            if (SuspendThread(hThread) == static_cast<DWORD>(-1)) {
                CloseHandle(hThread);
                continue;
            }
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(hThread, &ctx) && IsInNtdll(GetIp(ctx))) {
                ResumeThread(hThread); // in the loader/heap/syscall — don't freeze (see EnumerateFast)
                CloseHandle(hThread);
                continue;
            }
            handles[kept++] = hThread;
        }
        handles.resize(kept);
    }

    return Result<ThreadFreezer>::Ok(std::move(freezer));
}

ThreadFreezer::~ThreadFreezer() {
    if (!active_) return; // moved-from husk: owns no freeze.

    for (auto* h : g_frozenHandles) {
        ResumeThread(static_cast<HANDLE>(h));
        CloseHandle(static_cast<HANDLE>(h));
    }
    // clear() drops the handle values (trivial elements) and keeps the buffer's
    // capacity — no heap free, which matters because a thread we just resumed
    // may still hold the heap lock for an instant.
    g_frozenHandles.clear();
}

void ThreadFreezer::remapThreadIPs(
    void*                             target,
    const std::size_t                 prologueSize,
    void*                             trampoline,
    const std::span<const AlignEntry> alignMap
) const {
    const auto targetAddr     = reinterpret_cast<std::uint64_t>(target);
    const auto trampolineAddr = reinterpret_cast<std::uint64_t>(trampoline);

    for (auto* h : g_frozenHandles) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(h, &ctx)) continue;

        const auto ip = GetIp(ctx);
        if (ip < targetAddr || ip >= targetAddr + prologueSize) continue;

        const auto offset = static_cast<std::uint8_t>(ip - targetAddr);
        for (const auto& [targetOffset, trampolineOffset] : alignMap) {
            if (targetOffset == offset) {
                SetIp(ctx, trampolineAddr + trampolineOffset);
                SetThreadContext(h, &ctx);
                break;
            }
        }
    }
}

void ThreadFreezer::remapRange(const std::uint64_t lo, const std::uint64_t hi, const std::uint64_t dest) const {
    if (lo >= hi) return;

    for (auto* h : g_frozenHandles) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(h, &ctx)) continue;

        if (const auto ip = GetIp(ctx); ip >= lo && ip < hi) {
            SetIp(ctx, dest);
            SetThreadContext(h, &ctx);
        }
    }
}

auto ThreadFreezer::anyThreadInRange(const std::uint64_t lo, const std::uint64_t hi) const -> bool {
    if (lo >= hi) return false;

    for (auto* h : g_frozenHandles) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(h, &ctx)) continue;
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
    if (alignMap.empty()) return;

    const auto trampolineAddr = reinterpret_cast<std::uint64_t>(trampoline);
    const auto targetAddr     = reinterpret_cast<std::uint64_t>(target);
    const auto relocatedSize  = static_cast<std::size_t>(alignMap.back().trampolineOffset);

    for (auto* h : g_frozenHandles) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(h, &ctx)) continue;

        const auto ip = GetIp(ctx);
        if (ip < trampolineAddr || ip >= trampolineAddr + relocatedSize) continue;

        const auto offset = static_cast<std::uint8_t>(ip - trampolineAddr);
        for (const auto& [targetOffset, trampolineOffset] : alignMap) {
            if (trampolineOffset == offset) {
                SetIp(ctx, targetAddr + targetOffset);
                SetThreadContext(h, &ctx);
                break;
            }
        }
    }
}

} // namespace Mortis::HookEngine
