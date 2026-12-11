#pragma once

#include <Mortis/Config.hpp>
#include <Mortis/Process.hpp>
#include <Mortis/Result.hpp>

#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace Mortis::HookEngine {

/// @brief Pre-freeze code-page write guard (unprotects before ThreadFreezer on Windows/Linux;
///        no-op on macOS where PatchEntry/UnpatchEntry uses atomic W^X mach_vm_remap).
class ScopedCodeWriteWindow {
public:
    ScopedCodeWriteWindow(const ScopedCodeWriteWindow&)                    = delete;
    auto operator=(const ScopedCodeWriteWindow&) -> ScopedCodeWriteWindow& = delete;

    ScopedCodeWriteWindow(ScopedCodeWriteWindow&& other) noexcept
    : address_(std::exchange(other.address_, 0)),
      size_(std::exchange(other.size_, 0)),
      oldProt_(std::exchange(other.oldProt_, MemoryProtection::None)),
      oldRawProt_(std::exchange(other.oldRawProt_, 0)),
      active_(std::exchange(other.active_, false)),
      preWritable_(std::exchange(other.preWritable_, false)) {}

    auto operator=(ScopedCodeWriteWindow&& other) noexcept -> ScopedCodeWriteWindow&;
    ~ScopedCodeWriteWindow();

    [[nodiscard]] static auto Create(void* target, std::size_t size) -> Result<ScopedCodeWriteWindow>;

    [[nodiscard]] auto isPreWritable() const noexcept -> bool { return preWritable_; }

private:
    ScopedCodeWriteWindow() = default;
    void Restore() noexcept;

    Address          address_     = 0;
    std::size_t      size_        = 0;
    MemoryProtection oldProt_     = MemoryProtection::None;
    std::uint32_t    oldRawProt_  = 0;
    bool             active_      = false;
    bool             preWritable_ = false;
};

/// @brief Patch function entry with a jump (handles page protection).
[[nodiscard]] auto PatchEntry(void* target, std::span<const std::uint8_t> jumpBytes) -> Result<void>;

/// @brief Restore the original prologue at the target function entry.
[[nodiscard]] auto UnpatchEntry(void* target, std::span<const std::uint8_t> savedPrologue) -> Result<void>;

/// @brief Save the prologue bytes before overwriting.
[[nodiscard]] auto SavePrologue(void* target, std::size_t size) -> Result<std::vector<std::uint8_t>>;

/// @brief Flush the instruction cache for a range.
void FlushCode(void* address, std::size_t size);

/// @brief Patch function entry (assumes RWX, skips protection).
[[nodiscard]] auto PatchEntryAssumeWritable(void* target, std::span<const std::uint8_t> jumpBytes) -> Result<void>;

/// @brief Restore the original prologue (assumes memory is writable).
///
/// @param target         The function entry address.
/// @param savedPrologue  Original bytes that were overwritten.
/// @return Success or error.
[[nodiscard]] auto UnpatchEntryAssumeWritable(void* target, std::span<const std::uint8_t> savedPrologue)
    -> Result<void>;

} // namespace Mortis::HookEngine
