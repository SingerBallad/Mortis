#pragma once

#include <Mortis/Hook/HookRegistry.hpp>
#include <Mortis/Platform/PlatformTypes.hpp>

#include <Mortis/Config.hpp>
#include <Mortis/Result.hpp>

#include <cstdint>
#include <span>
#include <utility>

namespace Mortis::HookEngine {

/// @brief Suspends all threads for safe code patching; resumes on destruction.
class ThreadFreezer {
public:
    ThreadFreezer(const ThreadFreezer&)                    = delete;
    auto operator=(const ThreadFreezer&) -> ThreadFreezer& = delete;

#ifdef MORTIS_OS_LINUX
    ThreadFreezer(ThreadFreezer&& other) noexcept
    : active_(std::exchange(other.active_, false)),
      freezeSig_(std::exchange(other.freezeSig_, 0)) {}
    auto operator=(ThreadFreezer&& other) noexcept -> ThreadFreezer& {
        if (this != &other) {
            active_    = std::exchange(other.active_, false);
            freezeSig_ = std::exchange(other.freezeSig_, 0);
        }
        return *this;
    }
#else
    ThreadFreezer(ThreadFreezer&& other) noexcept : active_(std::exchange(other.active_, false)) {}
    auto operator=(ThreadFreezer&& other) noexcept -> ThreadFreezer& {
        if (this != &other) active_ = std::exchange(other.active_, false);
        return *this;
    }
#endif
    ~ThreadFreezer();

    /// @brief Create a ThreadFreezer (suspends all other threads).
    [[nodiscard]] static auto Create() -> Result<ThreadFreezer>;

    /// @brief Remap frozen thread IPs from target prologue to trampoline.
    void remapThreadIPs(
        void*                       target,
        std::size_t                 prologueSize,
        void*                       trampoline,
        std::span<const AlignEntry> alignMap
    ) const;

    /// @brief Reverse-remap thread IPs from trampoline back to target.
    void reverseRemapThreadIPs(void* trampoline, void* target, std::span<const AlignEntry> alignMap) const;

    /// @brief Redirect any frozen thread whose IP lies in [lo, hi) to @p dest.
    void remapRange(std::uint64_t lo, std::uint64_t hi, std::uint64_t dest) const;

    /// @brief Whether any frozen thread's IP lies in [lo, hi).
    [[nodiscard]] auto anyThreadInRange(std::uint64_t lo, std::uint64_t hi) const -> bool;

private:
    ThreadFreezer() = default;

    /// Whether this object owns the active freeze (true for the live freezer,
    /// false for moved-from husks) — gates the destructor's resume.
    bool active_ = false;

#ifdef MORTIS_OS_LINUX
    /// Signal number used for signal-based thread freezing (Linux only).
    int freezeSig_ = 0;
#endif
};

} // namespace Mortis::HookEngine
