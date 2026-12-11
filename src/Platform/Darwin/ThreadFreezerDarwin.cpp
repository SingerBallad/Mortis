#include <Mortis/Hook/ThreadFreezer.hpp>

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/thread_act.h>
#ifdef MORTIS_ARCH_X64
#include <mach/i386/thread_status.h>
#elif defined(MORTIS_ARCH_ARM64)
#include <mach/arm/thread_status.h>
#endif

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>

namespace Mortis::HookEngine {

namespace {

constexpr std::size_t kMaxFrozenThreads = 4096;

/// Static .bss buffer serialized by HookMutex()
thread_act_t g_frozenThreads[kMaxFrozenThreads]{};
std::size_t  g_frozenCount = 0;

#ifdef MORTIS_ARCH_X64
using NativeThreadState                             = x86_thread_state64_t;
constexpr thread_state_flavor_t  kThreadStateFlavor = x86_THREAD_STATE64;
constexpr mach_msg_type_number_t kThreadStateCount  = x86_THREAD_STATE64_COUNT;

auto GetIP(const NativeThreadState& st) noexcept -> std::uint64_t { return st.__rip; }

void SetIP(NativeThreadState& st, const std::uint64_t ip) noexcept { st.__rip = ip; }

#elif defined(MORTIS_ARCH_ARM64)
using NativeThreadState                             = arm_thread_state64_t;
constexpr thread_state_flavor_t  kThreadStateFlavor = ARM_THREAD_STATE64;
constexpr mach_msg_type_number_t kThreadStateCount  = ARM_THREAD_STATE64_COUNT;

auto GetIP(const NativeThreadState& st) noexcept -> std::uint64_t {
    return static_cast<std::uint64_t>(arm_thread_state64_get_pc(st));
}

auto GetLR(const NativeThreadState& st) noexcept -> std::uint64_t {
    return static_cast<std::uint64_t>(arm_thread_state64_get_lr(st));
}

void SetIP(NativeThreadState& st, const std::uint64_t ip) noexcept {
    arm_thread_state64_set_pc_fptr(st, reinterpret_cast<void*>(static_cast< std::uintptr_t>(ip)));
}
#endif

auto ReadThreadState(const thread_act_t thread, NativeThreadState& st) noexcept -> bool {
    mach_msg_type_number_t count = kThreadStateCount;
    return thread_get_state(thread, kThreadStateFlavor, reinterpret_cast<thread_state_t>(&st), &count) == KERN_SUCCESS;
}

auto WriteThreadState(const thread_act_t thread, NativeThreadState& st) noexcept -> bool {
    return thread_set_state(thread, kThreadStateFlavor, reinterpret_cast<thread_state_t>(&st), kThreadStateCount)
        == KERN_SUCCESS;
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

    const mach_port_t  selfTask   = mach_task_self();
    const thread_act_t selfThread = mach_thread_self();

    thread_act_array_t     threadList  = nullptr;
    mach_msg_type_number_t threadCount = 0;
    const kern_return_t    kr          = task_threads(selfTask, &threadList, &threadCount);
    if (kr != KERN_SUCCESS) {
        mach_port_deallocate(selfTask, selfThread);
        return Result<ThreadFreezer>::Err(ErrorCode::HookInstallFailed, "task_threads failed");
    }

    if (threadCount > kMaxFrozenThreads + 1) {
        for (mach_msg_type_number_t i = 0; i < threadCount; ++i) {
            mach_port_deallocate(selfTask, threadList[i]);
        }
        mach_vm_deallocate(
            selfTask,
            reinterpret_cast<mach_vm_address_t>(threadList),
            static_cast<mach_vm_size_t>(threadCount) * sizeof(thread_act_t)
        );
        mach_port_deallocate(selfTask, selfThread);
        return Result<ThreadFreezer>::Err(
            ErrorCode::HookInstallFailed,
            "Process thread count exceeds kMaxFrozenThreads (" + std::to_string(kMaxFrozenThreads) + ")"
        );
    }

    for (mach_msg_type_number_t i = 0; i < threadCount; ++i) {
        const thread_act_t th = threadList[i];
        if (th == selfThread) {
            mach_port_deallocate(selfTask, th);
            continue;
        }

        if (thread_suspend(th) != KERN_SUCCESS) {
            mach_port_deallocate(selfTask, th);
            continue;
        }

        NativeThreadState syncState{};
        (void)ReadThreadState(th, syncState);

        g_frozenThreads[g_frozenCount++] = th;
    }

    if (threadList && threadCount > 0) {
        mach_vm_deallocate(
            selfTask,
            reinterpret_cast<mach_vm_address_t>(threadList),
            static_cast<mach_vm_size_t>(threadCount) * sizeof(thread_act_t)
        );
    }
    mach_port_deallocate(selfTask, selfThread);

    freezer.active_ = true;
    return Result<ThreadFreezer>::Ok(std::move(freezer));
}

ThreadFreezer::~ThreadFreezer() {
    if (!active_) return;

    const mach_port_t selfTask = mach_task_self();
    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        (void)thread_resume(g_frozenThreads[i]);
        (void)mach_port_deallocate(selfTask, g_frozenThreads[i]);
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
        NativeThreadState st{};
        if (!ReadThreadState(g_frozenThreads[i], st)) continue;

        const auto ip = GetIP(st);
        if (const auto remapped = RemapIP(ip, targetAddr, prologueSize, trampolineAddr, alignMap, false);
            remapped != 0) {
            SetIP(st, remapped);
            (void)WriteThreadState(g_frozenThreads[i], st);
        }
    }
}

void ThreadFreezer::remapRange(const std::uint64_t lo, const std::uint64_t hi, const std::uint64_t dest) const {
    if (!active_ || lo >= hi) return;

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        NativeThreadState st{};
        if (!ReadThreadState(g_frozenThreads[i], st)) continue;

        if (const auto ip = GetIP(st); ip >= lo && ip < hi) {
            SetIP(st, dest);
            (void)WriteThreadState(g_frozenThreads[i], st);
        }
    }
}

auto ThreadFreezer::anyThreadInRange(const std::uint64_t lo, const std::uint64_t hi) const -> bool {
    if (!active_ || lo >= hi) return false;

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        NativeThreadState st{};
        if (!ReadThreadState(g_frozenThreads[i], st)) continue;

        if (const auto ip = GetIP(st); ip >= lo && ip < hi) return true;
#ifdef MORTIS_ARCH_ARM64
        if (const auto lr = GetLR(st); lr >= lo && lr < hi) return true;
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

    const auto        trampolineAddr = reinterpret_cast<std::uint64_t>(trampoline);
    const auto        targetAddr     = reinterpret_cast<std::uint64_t>(target);
    const std::size_t relocatedSize  = alignMap.back().trampolineOffset;

    for (std::size_t i = 0; i < g_frozenCount; ++i) {
        NativeThreadState st{};
        if (!ReadThreadState(g_frozenThreads[i], st)) continue;

        const auto ip = GetIP(st);
        if (const auto remapped = RemapIP(ip, trampolineAddr, relocatedSize, targetAddr, alignMap, true);
            remapped != 0) {
            SetIP(st, remapped);
            (void)WriteThreadState(g_frozenThreads[i], st);
        }
    }
}

} // namespace Mortis::HookEngine
