#include <Mortis/Hook/CodePatcher.hpp>
#include <Mortis/Process.hpp>

#include <cstring>

#ifdef MORTIS_OS_WINDOWS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#elif defined(MORTIS_OS_MACOS)
#include <Mortis/Platform/DarwinUtils.hpp>
#include <libkern/OSCacheControl.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace Mortis::HookEngine {

auto ScopedCodeWriteWindow::operator=(ScopedCodeWriteWindow&& other) noexcept -> ScopedCodeWriteWindow& {
    if (this != &other) {
        Restore();
        address_     = std::exchange(other.address_, 0);
        size_        = std::exchange(other.size_, 0);
        oldProt_     = std::exchange(other.oldProt_, MemoryProtection::None);
        oldRawProt_  = std::exchange(other.oldRawProt_, 0);
        active_      = std::exchange(other.active_, false);
        preWritable_ = std::exchange(other.preWritable_, false);
    }
    return *this;
}

ScopedCodeWriteWindow::~ScopedCodeWriteWindow() { Restore(); }

void ScopedCodeWriteWindow::Restore() noexcept {
    if (!active_) return;
#ifdef MORTIS_OS_WINDOWS
    DWORD dummy = 0;
    (void)VirtualProtect(reinterpret_cast<void*>(address_), size_, static_cast<DWORD>(oldRawProt_), &dummy);
#elif defined(MORTIS_OS_LINUX)
    (void)Process::SetProtectionRaw(address_, size_, oldProt_);
#endif
    active_ = false;
}

auto ScopedCodeWriteWindow::Create(void* target, const std::size_t size) -> Result<ScopedCodeWriteWindow> {
    ScopedCodeWriteWindow win;
    win.address_ = reinterpret_cast<Address>(target);
    win.size_    = size;

#ifdef MORTIS_OS_WINDOWS
    DWORD oldProtect = 0;
    if (!VirtualProtect(target, size, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return Result<ScopedCodeWriteWindow>::Err(ErrorCode::ProtectionFailed, "VirtualProtect RWX failed");
    }
    win.oldRawProt_  = static_cast<std::uint32_t>(oldProtect);
    win.active_      = true;
    win.preWritable_ = true;
#elif defined(MORTIS_OS_LINUX)
    auto oldProt = Process::QueryProtection(win.address_);
    if (!oldProt) {
        return Result<ScopedCodeWriteWindow>::Err(oldProt.code(), oldProt.error());
    }
    if (auto setProt = Process::SetProtectionRaw(win.address_, size, MemoryProtection::ReadWriteExec); !setProt) {
        return Result<ScopedCodeWriteWindow>::Err(setProt.code(), setProt.error());
    }
    win.oldProt_     = oldProt.value();
    win.active_      = true;
    win.preWritable_ = true;
#else
    // macOS enforces hardware W^X on Apple Silicon; PatchEntry/UnpatchEntry performs
    // atomic RW -> RX mach_vm_remap inside the ThreadFreezer window instead.
    win.active_      = false;
    win.preWritable_ = false;
#endif

    return Result<ScopedCodeWriteWindow>::Ok(std::move(win));
}

// FlushCode
void FlushCode(void* address, const std::size_t size) {
#ifdef MORTIS_OS_WINDOWS
    FlushInstructionCache(GetCurrentProcess(), address, size);
#elif defined(MORTIS_OS_MACOS)
    sys_dcache_flush(address, size);
    sys_icache_invalidate(address, size);
#else
    // GCC/Clang built-in: __builtin___clear_cache.
    auto* begin = static_cast<char*>(address);
    __builtin___clear_cache(begin, begin + size);
#endif
}

// SavePrologue
auto SavePrologue(void* target, const std::size_t size) -> Result<std::vector<std::uint8_t>> {
    std::vector<std::uint8_t> saved(size);
    const auto                addr = reinterpret_cast<Address>(target);

    if (const auto result = Process::ReadMemory(saved.data(), addr, size); !result) {
        return Result<std::vector<std::uint8_t>>::Err(
            ErrorCode::MemoryNotReadable,
            "Failed to save prologue bytes: " + result.error()
        );
    }
    return Result<std::vector<std::uint8_t>>::Ok(std::move(saved));
}

// PatchEntry
auto PatchEntry(void* target, const std::span<const std::uint8_t> jumpBytes) -> Result<void> {
#ifdef MORTIS_OS_MACOS
    const auto addr = reinterpret_cast<Address>(target);
    if (DarwinDetail::PatchCode(addr, jumpBytes.data(), jumpBytes.size()) != KERN_SUCCESS) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "PatchEntry failed");
    }
    return Result<void>::Ok();
#elif defined(MORTIS_OS_WINDOWS)
    DWORD oldProtect = 0;
    if (!VirtualProtect(target, jumpBytes.size(), PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "Patch failed");
    }
    std::memcpy(target, jumpBytes.data(), jumpBytes.size());
    FlushCode(target, jumpBytes.size());
    DWORD dummy = 0;
    (void)VirtualProtect(target, jumpBytes.size(), oldProtect, &dummy);
    return Result<void>::Ok();
#else
    const auto addr = reinterpret_cast<Address>(target);
    // Change protection to RWX (guard held until function returns).
    const auto guard = ScopedProtect::Create(addr, jumpBytes.size(), MemoryProtection::ReadWriteExec);
    if (!guard) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "PatchEntry: cannot set RWX: " + guard.error());
    }

    // Write the jump bytes.
    if (const auto wr = Process::WriteMemory(addr, jumpBytes.data(), jumpBytes.size()); !wr) {
        return Result<void>::Err(ErrorCode::MemoryNotWritable, "PatchEntry: write failed: " + wr.error());
    }

    // Flush instruction cache.
    FlushCode(target, jumpBytes.size());

    return Result<void>::Ok();
#endif
}

// PatchEntryAssumeWritable
auto PatchEntryAssumeWritable(void* target, const std::span<const std::uint8_t> jumpBytes) -> Result<void> {
    std::memcpy(target, jumpBytes.data(), jumpBytes.size());
    FlushCode(target, jumpBytes.size());
    return Result<void>::Ok();
}

// UnpatchEntry
auto UnpatchEntry(void* target, const std::span<const std::uint8_t> savedPrologue) -> Result<void> {
#ifdef MORTIS_OS_MACOS
    const auto addr = reinterpret_cast<Address>(target);
    if (DarwinDetail::PatchCode(addr, savedPrologue.data(), savedPrologue.size()) != KERN_SUCCESS) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "UnpatchEntry failed");
    }
    return Result<void>::Ok();
#elif defined(MORTIS_OS_WINDOWS)
    DWORD oldProtect = 0;
    if (!VirtualProtect(target, savedPrologue.size(), PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "Unpatch failed");
    }
    std::memcpy(target, savedPrologue.data(), savedPrologue.size());
    FlushCode(target, savedPrologue.size());
    DWORD dummy = 0;
    (void)VirtualProtect(target, savedPrologue.size(), oldProtect, &dummy);
    return Result<void>::Ok();
#else
    const auto addr  = reinterpret_cast<Address>(target);
    const auto guard = ScopedProtect::Create(addr, savedPrologue.size(), MemoryProtection::ReadWriteExec);
    if (!guard) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "UnpatchEntry: cannot set RWX: " + guard.error());
    }

    if (const auto wr = Process::WriteMemory(addr, savedPrologue.data(), savedPrologue.size()); !wr) {
        return Result<void>::Err(ErrorCode::MemoryNotWritable, "UnpatchEntry: write failed: " + wr.error());
    }

    FlushCode(target, savedPrologue.size());

    return Result<void>::Ok();
#endif
}

// UnpatchEntryAssumeWritable
auto UnpatchEntryAssumeWritable(void* target, const std::span<const std::uint8_t> savedPrologue) -> Result<void> {
    std::memcpy(target, savedPrologue.data(), savedPrologue.size());
    FlushCode(target, savedPrologue.size());
    return Result<void>::Ok();
}

} // namespace Mortis::HookEngine
