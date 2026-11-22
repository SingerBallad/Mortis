#include <Mortis/Hook/ThreadFreezer.hpp>

#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>

namespace Mortis::HookEngine {

namespace {

/// @brief Maximum number of threads simultaneously frozen.
constexpr int kMaxFrozenThreads = 4096;

/// @brief Upper bound on spins waiting for frozen threads to restore their signal
///        mask on teardown (sigreturn is near-instant, so this breaks after one or
///        two passes in practice; the cap only bounds the pathological case where a
///        thread re-blocks the freeze signal for its own reasons).
constexpr int kMaskRestoreMaxSpins = 2'000;

/// @brief How many times to re-read a thread's SigBlk before concluding it
///        *genuinely* blocks the freeze signal rather than merely unwinding from a
///        previous freeze's handler (where the kernel masks it until sigreturn).
constexpr int kBlockerConfirmReads = 8;

/// @brief Maximum time (20 ms) to wait for a task stuck in kernel D-state
///        (e.g. parent blocked in clone(CLONE_VFORK) or synchronous disk I/O).
///        A thread in kernel D-state cannot execute user-space code while we patch.
constexpr std::int64_t kUninterruptibleWaitNs = 20'000'000LL;

/// @brief Ultimate safety deadline (500 ms) on waiting for signalled threads or
///        handler exits so pathological kernel tasks can never deadlock the host.
constexpr std::int64_t kMaxFreezeWaitNs = 500'000'000LL;

/// @brief Kernel ABI layout for SYS_getdents64 entries.
struct LinuxDirent64 {
    std::uint64_t  d_ino;
    std::int64_t   d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char           d_name[1];
};

struct ThreadInfo {
    pid_t         tid     = 0;
    std::uint64_t blocked = 0;
};

/// @brief Global freeze coordination state (serialized by g_hookMutex).
///
/// Every buffer used before, during, and after the freeze lives in static .bss
/// storage so ThreadFreezer::Create() and ~ThreadFreezer() perform ZERO heap
/// allocations/frees and acquire ZERO libc stdio/malloc locks while arbitrary
/// threads are parked in FreezeSignalHandler.
struct FreezeState {
    /// Futex word: 1 = freeze active, 0 = threads should resume.
    std::atomic<std::int32_t> active{0};

    /// Number of threads that entered the handler and are ready.
    std::atomic<int> readyCount{0};

    /// Number of threads that fully exited the handler.
    std::atomic<int> exitCount{0};

    /// Number of stored context pointers.
    std::atomic<int> contextCount{0};

    /// Saved ucontext pointers from each frozen thread.
    std::atomic<ucontext_t*> contexts[kMaxFrozenThreads]{};

    /// TID of the thread that stored each context (parallel to @ref contexts).
    std::atomic<pid_t> ackTids[kMaxFrozenThreads]{};

    void Reset() noexcept {
        active.store(0, std::memory_order_relaxed);
        readyCount.store(0, std::memory_order_relaxed);
        exitCount.store(0, std::memory_order_relaxed);
        contextCount.store(0, std::memory_order_relaxed);
        for (auto& ctx : contexts) {
            ctx.store(nullptr, std::memory_order_relaxed);
        }
        for (auto& t : ackTids) {
            t.store(0, std::memory_order_relaxed);
        }
    }
};

FreezeState g_freezeState;

ThreadInfo  g_enumerated[kMaxFrozenThreads]{};
pid_t       g_toSignal[kMaxFrozenThreads]{};
pid_t       g_frozenTids[kMaxFrozenThreads]{};
std::size_t g_frozenCount = 0;
pid_t       g_pendingTids[kMaxFrozenThreads]{};

/// @brief Bit mask value for a signal number in a /proc SigBlk-style mask.
constexpr auto SignalBit(const int sig) noexcept -> std::uint64_t { return std::uint64_t{1} << (sig - 1); }

auto MonotonicNs() noexcept -> std::int64_t {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<std::int64_t>(ts.tv_sec) * 1'000'000'000LL + static_cast<std::int64_t>(ts.tv_nsec);
}

auto ParsePositiveTid(const char* s) noexcept -> pid_t {
    if (!s || s[0] < '1' || s[0] > '9') return 0;
    std::int64_t v = 0;
    for (std::size_t i = 0; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (s[i] - '0');
        if (v > std::numeric_limits<pid_t>::max()) return 0;
    }
    return static_cast<pid_t>(v);
}

/// @brief Build "/proc/self/task/<tid>/status" into @p out without stdio/locale locks.
void FormatTaskStatusPath(pid_t tid, char (&out)[64]) noexcept {
    constexpr char kPrefix[] = "/proc/self/task/";
    constexpr char kSuffix[] = "/status";
    std::size_t    pos       = sizeof(kPrefix) - 1;
    std::memcpy(out, kPrefix, pos);

    char        digits[20];
    std::size_t ndigits = 0;
    auto        val     = static_cast<unsigned int>(tid);
    do {
        digits[ndigits++]  = static_cast<char>('0' + (val % 10u));
        val               /= 10u;
    } while (val != 0 && ndigits < sizeof(digits));

    while (ndigits > 0) {
        out[pos++] = digits[--ndigits];
    }
    std::memcpy(out + pos, kSuffix, sizeof(kSuffix)); // includes NUL
}

auto ParseHexMask(const char* p, const char* end) noexcept -> std::uint64_t {
    while (p < end && (*p == ' ' || *p == '\t')) ++p;
    std::uint64_t val = 0;
    while (p < end) {
        const char c = *p;
        unsigned   d = 0;
        if (c >= '0' && c <= '9') {
            d = static_cast<unsigned>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = static_cast<unsigned>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            d = static_cast<unsigned>(c - 'A' + 10);
        } else {
            break;
        }
        val = (val << 4) | d;
        ++p;
    }
    return val;
}

struct TaskStatus {
    bool          alive  = false;
    char          state  = '\0';
    std::uint64_t sigPnd = 0;
    std::uint64_t shdPnd = 0;
    std::uint64_t sigBlk = 0;
};

/// @brief Lock-free, heap-free reader for /proc/self/task/<tid>/status using raw syscalls.
auto ReadTaskStatus(const pid_t tid) noexcept -> TaskStatus {
    TaskStatus st{};
    char       path[64];
    FormatTaskStatusPath(tid, path);

    const long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        return st;
    }

    char        buf[4096];
    std::size_t total = 0;
    while (total < sizeof(buf)) {
        const long n = syscall(SYS_read, static_cast<int>(fd), buf + total, sizeof(buf) - total);
        if (n > 0) {
            total += static_cast<std::size_t>(n);
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            break;
        }
    }
    syscall(SYS_close, static_cast<int>(fd));

    if (total == 0) {
        return st;
    }
    st.alive = true;

    const char*       line = buf;
    const char* const end  = buf + total;
    int               seen = 0;
    while (line < end && seen < 4) {
        const char* nl  = static_cast<const char*>(std::memchr(line, '\n', static_cast<std::size_t>(end - line)));
        const char* le  = nl ? nl : end;
        const auto  len = static_cast<std::size_t>(le - line);

        if (len > 6 && std::memcmp(line, "State:", 6) == 0) {
            const char* p = line + 6;
            while (p < le && (*p == ' ' || *p == '\t')) ++p;
            if (p < le) st.state = *p;
            ++seen;
        } else if (len > 7 && std::memcmp(line, "SigPnd:", 7) == 0) {
            st.sigPnd = ParseHexMask(line + 7, le);
            ++seen;
        } else if (len > 7 && std::memcmp(line, "ShdPnd:", 7) == 0) {
            st.shdPnd = ParseHexMask(line + 7, le);
            ++seen;
        } else if (len > 7 && std::memcmp(line, "SigBlk:", 7) == 0) {
            st.sigBlk = ParseHexMask(line + 7, le);
            ++seen;
        }

        line = nl ? (nl + 1) : end;
    }
    return st;
}

constexpr auto IsDeadOrZombie(const char state) noexcept -> bool {
    return state == 'Z' || state == 'X' || state == 'x';
}

constexpr auto IsStoppedOrTraced(const char state) noexcept -> bool { return state == 'T' || state == 't'; }

enum class LaggardVerdict : std::uint8_t {
    KeepWaiting,
    DropDead,
    DropLiveSignalPending,
};

/// @brief Evaluate whether a signalled thread can still enter FreezeSignalHandler.
auto EvaluateLaggard(const pid_t tid, const std::uint64_t freezeBit, const std::int64_t elapsedNs) noexcept
    -> LaggardVerdict {
    const TaskStatus st = ReadTaskStatus(tid);
    if (!st.alive || IsDeadOrZombie(st.state)) {
        return LaggardVerdict::DropDead;
    }
    if (IsStoppedOrTraced(st.state)) {
        return LaggardVerdict::DropLiveSignalPending;
    }
    if (((st.sigPnd | st.shdPnd) & st.sigBlk & freezeBit) != 0) {
        return LaggardVerdict::DropLiveSignalPending;
    }
    if (st.state == 'D' && elapsedNs >= kUninterruptibleWaitNs) {
        return LaggardVerdict::DropLiveSignalPending;
    }
    if (elapsedNs >= kMaxFreezeWaitNs) {
        return LaggardVerdict::DropLiveSignalPending;
    }
    return LaggardVerdict::KeepWaiting;
}

/// @brief Signal handler: stores ucontext, then blocks on futex until released.
void FreezeSignalHandler(int /*sig*/, siginfo_t* /*info*/, void* rawCtx) {
    const int savedErrno = errno;
    auto*     uc         = static_cast<ucontext_t*>(rawCtx);

    if (g_freezeState.active.load(std::memory_order_acquire) == 0) {
        errno = savedErrno;
        return;
    }

    if (const int slot = g_freezeState.contextCount.fetch_add(1, std::memory_order_relaxed); slot < kMaxFrozenThreads) {
        g_freezeState.contexts[slot].store(uc, std::memory_order_release);
        g_freezeState.ackTids[slot].store(static_cast<pid_t>(syscall(SYS_gettid)), std::memory_order_release);
    }

    // Signal readiness.
    g_freezeState.readyCount.fetch_add(1, std::memory_order_release);

    // Block until released. futex(2) is async-signal-safe (raw syscall).
    while (g_freezeState.active.load(std::memory_order_acquire) != 0) {
        syscall(SYS_futex, &g_freezeState.active, FUTEX_WAIT, 1, nullptr, nullptr, 0);
    }

    // Signal handler exit so the destructor can confirm completion.
    g_freezeState.exitCount.fetch_add(1, std::memory_order_release);
    errno = savedErrno;
}

/// @brief Whether @p oldSa is safe for us to install over (unused SIG_DFL or our own handler).
auto IsReusableDisposition(const struct sigaction& oldSa) noexcept -> bool {
    if ((oldSa.sa_flags & SA_SIGINFO) != 0) {
        return oldSa.sa_sigaction == &FreezeSignalHandler;
    }
    return oldSa.sa_handler == SIG_DFL;
}

/// @brief Wake all threads currently parked in FreezeSignalHandler and wait for exit.
void ReleaseFrozenThreads(const int freezeSig) noexcept {
    g_freezeState.active.store(0, std::memory_order_release);
    syscall(
        SYS_futex,
        &g_freezeState.active,
        FUTEX_WAKE,
        std::numeric_limits<std::int32_t>::max(),
        nullptr,
        nullptr,
        0
    );

    const std::int64_t waitStartNs = MonotonicNs();
    while (g_freezeState.exitCount.load(std::memory_order_acquire)
           < g_freezeState.readyCount.load(std::memory_order_acquire)) {
        if (MonotonicNs() - waitStartNs >= kMaxFreezeWaitNs) {
            break;
        }
        sched_yield();
    }

    if (freezeSig != 0) {
        const std::uint64_t freezeBit = SignalBit(freezeSig);
        for (int spins = 0; spins < kMaskRestoreMaxSpins; ++spins) {
            bool allRestored = true;
            for (std::size_t i = 0; i < g_frozenCount; ++i) {
                const TaskStatus st = ReadTaskStatus(g_frozenTids[i]);
                if (st.alive && !IsDeadOrZombie(st.state) && (st.sigBlk & freezeBit) != 0) {
                    allRestored = false;
                    break;
                }
            }
            if (allRestored) break;
            sched_yield();
        }
    }

    g_frozenCount = 0;
    g_freezeState.Reset();
}

/// @brief Read the instruction pointer from a ucontext.
auto GetIP(const ucontext_t* uc) noexcept -> std::uint64_t {
#ifdef MORTIS_ARCH_X64
    return static_cast<std::uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
#elif defined(MORTIS_ARCH_ARM64)
    return static_cast<std::uint64_t>(uc->uc_mcontext.pc);
#else
    (void)uc;
    return 0;
#endif
}

/// @brief Write the instruction pointer in a ucontext.
void SetIP(ucontext_t* uc, const std::uint64_t ip) noexcept {
#ifdef MORTIS_ARCH_X64
    uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(ip);
#elif defined(MORTIS_ARCH_ARM64)
    uc->uc_mcontext.pc = ip;
#else
    (void)uc;
    (void)ip;
#endif
}

#ifdef MORTIS_ARCH_ARM64
/// @brief Read the return address (link register, X30) from a ucontext.
auto GetLR(const ucontext_t* uc) noexcept -> std::uint64_t {
    return static_cast<std::uint64_t>(uc->uc_mcontext.regs[30]);
}
#endif

/// @brief Remap an IP from a source region to a destination region
///        using the AlignEntry map.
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

    // Exact sentinel match — map to the end of the destination.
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
    const auto    selfTid = static_cast<pid_t>(syscall(SYS_gettid));
    const auto    selfPid = static_cast<pid_t>(syscall(SYS_getpid));

    g_freezeState.Reset();
    g_frozenCount = 0;

    const long dirFd = syscall(SYS_openat, AT_FDCWD, "/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dirFd < 0) {
        return Result<ThreadFreezer>::Err(ErrorCode::HookInstallFailed, "Cannot open /proc/self/task");
    }

    std::size_t   threadCount  = 0;
    std::uint64_t blockedUnion = 0;
    bool          overflowed   = false;

    alignas(LinuxDirent64) char dirBuf[4096];
    for (;;) {
        const long nread = syscall(SYS_getdents64, static_cast<int>(dirFd), dirBuf, sizeof(dirBuf));
        if (nread <= 0) {
            if (nread < 0 && errno == EINTR) continue;
            break;
        }
        for (long bpos = 0; bpos < nread;) {
            const auto* d = reinterpret_cast<const LinuxDirent64*>(dirBuf + bpos);
            if (d->d_name[0] != '.') {
                const pid_t tid = ParsePositiveTid(d->d_name);
                if (tid != 0 && tid != selfTid) {
                    const TaskStatus st = ReadTaskStatus(tid);
                    if (st.alive && !IsDeadOrZombie(st.state) && !IsStoppedOrTraced(st.state)) {
                        if (threadCount < kMaxFrozenThreads) {
                            g_enumerated[threadCount++]  = ThreadInfo{tid, st.sigBlk};
                            blockedUnion                |= st.sigBlk;
                        } else {
                            overflowed = true;
                        }
                    }
                }
            }
            bpos += d->d_reclen;
        }
    }
    syscall(SYS_close, static_cast<int>(dirFd));

    if (overflowed) {
        return Result<ThreadFreezer>::Err(
            ErrorCode::HookInstallFailed,
            "Process thread count exceeds kMaxFrozenThreads (" + std::to_string(kMaxFrozenThreads) + ")"
        );
    }

    if (threadCount == 0) {
        return Result<ThreadFreezer>::Ok(std::move(freezer));
    }

    struct sigaction sa{};
    struct sigaction oldSa{};
    sa.sa_sigaction = FreezeSignalHandler;
    sa.sa_flags     = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigfillset(&sa.sa_mask);

    const int rtMin     = SIGRTMIN;
    const int rtMax     = SIGRTMAX;
    int       freezeSig = 0;

    // Scan from SIGRTMAX downward for an unblocked signal with SIG_DFL
    // (or already FreezeSignalHandler) so we never clobber host signal handlers.
    for (int candidate = rtMax; candidate >= rtMin; --candidate) {
        if ((blockedUnion & SignalBit(candidate)) != 0) continue;
        struct sigaction probe{};
        if (sigaction(candidate, nullptr, &probe) != 0 || !IsReusableDisposition(probe)) continue;
        if (sigaction(candidate, &sa, &oldSa) == 0) {
            freezeSig = candidate;
            break;
        }
    }
    // Allow signals blocked by some thread, still refusing to clobber host handlers.
    if (freezeSig == 0) {
        for (int candidate = rtMax; candidate >= rtMin; --candidate) {
            struct sigaction probe{};
            if (sigaction(candidate, nullptr, &probe) != 0 || !IsReusableDisposition(probe)) continue;
            if (sigaction(candidate, &sa, &oldSa) == 0) {
                freezeSig = candidate;
                break;
            }
        }
    }
    // Last-resort fallback if every RT signal had a non-default handler.
    if (freezeSig == 0) {
        for (int candidate = rtMax; candidate >= rtMin; --candidate) {
            if (sigaction(candidate, &sa, &oldSa) == 0) {
                freezeSig = candidate;
                break;
            }
        }
    }
    if (freezeSig == 0) {
        return Result<ThreadFreezer>::Err(ErrorCode::HookInstallFailed, "Failed to install freeze signal handler");
    }

    const std::uint64_t freezeBit = SignalBit(freezeSig);

    const auto genuinelyBlocks = [freezeBit](const pid_t tid) noexcept {
        for (int i = 0; i < kBlockerConfirmReads; ++i) {
            const TaskStatus st = ReadTaskStatus(tid);
            if (!st.alive || IsDeadOrZombie(st.state)) return true;
            if ((st.sigBlk & freezeBit) == 0) return false;
            sched_yield();
        }
        return true;
    };

    std::size_t toSignalCount = 0;
    for (std::size_t i = 0; i < threadCount; ++i) {
        const auto& [tid, blocked] = g_enumerated[i];
        if ((blocked & freezeBit) == 0 || !genuinelyBlocks(tid)) {
            g_toSignal[toSignalCount++] = tid;
        }
    }

    if (toSignalCount == 0) {
        sigaction(freezeSig, &oldSa, nullptr);
        return Result<ThreadFreezer>::Ok(std::move(freezer));
    }

    freezer.freezeSig_ = freezeSig;
    freezer.active_    = true;
    g_freezeState.active.store(1, std::memory_order_release);

    std::size_t pendingCount = 0;
    for (std::size_t i = 0; i < toSignalCount; ++i) {
        const pid_t tid = g_toSignal[i];
        if (syscall(SYS_tgkill, selfPid, tid, freezeSig) == 0) {
            g_frozenTids[g_frozenCount++] = tid;
            g_pendingTids[pendingCount++] = tid;
        }
    }

    bool               anyLiveSignalPending = false;
    const std::int64_t freezeStartNs        = MonotonicNs();

    while (pendingCount > 0) {
        const int acked = std::min(g_freezeState.contextCount.load(std::memory_order_acquire), kMaxFrozenThreads);
        for (int i = 0; i < acked && pendingCount > 0; ++i) {
            const pid_t ackTid = g_freezeState.ackTids[i].load(std::memory_order_acquire);
            if (ackTid == 0) continue;
            for (std::size_t j = 0; j < pendingCount;) {
                if (g_pendingTids[j] == ackTid) {
                    g_pendingTids[j] = g_pendingTids[--pendingCount];
                } else {
                    ++j;
                }
            }
        }
        if (pendingCount == 0) break;

        const std::int64_t elapsedNs = MonotonicNs() - freezeStartNs;
        for (std::size_t j = 0; j < pendingCount;) {
            const LaggardVerdict verdict = EvaluateLaggard(g_pendingTids[j], freezeBit, elapsedNs);
            if (verdict != LaggardVerdict::KeepWaiting) {
                if (verdict == LaggardVerdict::DropLiveSignalPending) {
                    anyLiveSignalPending = true;
                }
                g_pendingTids[j] = g_pendingTids[--pendingCount];
            } else {
                ++j;
            }
        }
        if (pendingCount == 0) break;
        sched_yield();
    }

    if (!anyLiveSignalPending) {
        sigaction(freezeSig, &oldSa, nullptr);
    }

    const int finalCount = g_freezeState.contextCount.load(std::memory_order_acquire);
    if (finalCount > kMaxFrozenThreads) {
        ReleaseFrozenThreads(freezer.freezeSig_);
        freezer.active_    = false;
        freezer.freezeSig_ = 0;
        return Result<ThreadFreezer>::Err(
            ErrorCode::HookInstallFailed,
            "Thread context count (" + std::to_string(finalCount) + ") exceeds kMaxFrozenThreads ("
                + std::to_string(kMaxFrozenThreads) + "); IP remapping may be incomplete"
        );
    }

    return Result<ThreadFreezer>::Ok(std::move(freezer));
}

ThreadFreezer::~ThreadFreezer() {
    if (!active_) return;
    ReleaseFrozenThreads(freezeSig_);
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

    const int count = g_freezeState.contextCount.load(std::memory_order_acquire);
    for (int i = 0; i < count && i < kMaxFrozenThreads; ++i) {
        auto* uc = g_freezeState.contexts[i].load(std::memory_order_acquire);
        if (!uc) continue;

        const auto ip = GetIP(uc);
        if (const auto remapped = RemapIP(ip, targetAddr, prologueSize, trampolineAddr, alignMap, false);
            remapped != 0) {
            SetIP(uc, remapped);
        }
    }
}

void ThreadFreezer::remapRange(const std::uint64_t lo, const std::uint64_t hi, const std::uint64_t dest) const {
    if (!active_ || lo >= hi) return;

    const int count = g_freezeState.contextCount.load(std::memory_order_acquire);
    for (int i = 0; i < count && i < kMaxFrozenThreads; ++i) {
        auto* uc = g_freezeState.contexts[i].load(std::memory_order_acquire);
        if (!uc) continue;

        if (const auto ip = GetIP(uc); ip >= lo && ip < hi) {
            SetIP(uc, dest);
        }
    }
}

auto ThreadFreezer::anyThreadInRange(const std::uint64_t lo, const std::uint64_t hi) const -> bool {
    if (!active_ || lo >= hi) return false;

    const int count = g_freezeState.contextCount.load(std::memory_order_acquire);
    for (int i = 0; i < count && i < kMaxFrozenThreads; ++i) {
        auto* uc = g_freezeState.contexts[i].load(std::memory_order_acquire);
        if (!uc) continue;
        if (const auto ip = GetIP(uc); ip >= lo && ip < hi) return true;
#ifdef MORTIS_ARCH_ARM64
        if (const auto lr = GetLR(uc); lr >= lo && lr < hi) return true;
#endif
    }
    return false;
}

void ThreadFreezer::reverseRemapThreadIPs(void* trampoline, void* target, std::span<const AlignEntry> alignMap) const {
    if (!active_ || alignMap.empty()) return;

    const auto trampolineAddr = reinterpret_cast<std::uint64_t>(trampoline);
    const auto targetAddr     = reinterpret_cast<std::uint64_t>(target);

    // The sentinel entry gives us the total relocated code size.
    const std::size_t relocatedSize = alignMap.back().trampolineOffset;

    const int count = g_freezeState.contextCount.load(std::memory_order_acquire);
    for (int i = 0; i < count && i < kMaxFrozenThreads; ++i) {
        auto* uc = g_freezeState.contexts[i].load(std::memory_order_acquire);
        if (!uc) continue;

        const auto ip = GetIP(uc);
        if (const auto remapped = RemapIP(ip, trampolineAddr, relocatedSize, targetAddr, alignMap, true);
            remapped != 0) {
            SetIP(uc, remapped);
        }
    }
}

} // namespace Mortis::HookEngine
