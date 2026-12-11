#include <Mortis/MemoryScanner.hpp>
#include <Mortis/Process.hpp>

#ifdef MORTIS_OS_LINUX
#include <Mortis/Platform/LinuxUtils.hpp>
#elif defined(MORTIS_OS_MACOS)
#include <Mortis/Platform/DarwinUtils.hpp>
#endif

#include <libhat/process.hpp>
#include <libhat/scanner.hpp>
#include <libhat/signature.hpp>

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Mortis {

namespace {

/// Convert Mortis ScanAlignment to libhat.
auto ToHatAlignment(const ScanAlignment a) noexcept -> hat::scan_alignment {
    return static_cast<hat::scan_alignment>(static_cast<std::uint8_t>(a));
}

/// Convert Mortis ScanHint to libhat.
auto ToHatHint(const ScanHint h) noexcept -> hat::scan_hint {
    return static_cast<hat::scan_hint>(static_cast<std::uint64_t>(h));
}

/// Convert SignatureView to a libhat signature.
auto ToHatSignature(const SignatureView sig) -> hat::signature {
    hat::signature result;
    result.reserve(sig.size());
    for (const auto& [value, mask] : sig) {
        result.emplace_back(value, mask);
    }
    return result;
}

/// Convert a libhat signature to Signature.
auto FromHatSignature(const hat::signature& hatSig) -> Signature {
    std::vector<SignatureElement> elements;
    elements.reserve(hatSig.size());
    for (const auto& e : hatSig) {
        elements.push_back({e.value(), e.mask()});
    }
    return Signature(std::move(elements));
}

/// Resolve a libhat module by name (with substring fallback on macOS/Linux via Process::FindModule).
auto ResolveModule(const std::string_view moduleName) -> std::optional<hat::process::module> {
    if (moduleName.empty()) {
        return hat::process::get_process_module();
    }
    if (auto mod = hat::process::get_module(moduleName)) {
        return mod;
    }
    if (const auto mortisMod = Process::FindModule(moduleName)) {
        if (auto byPath = hat::process::get_module(mortisMod->name())) {
            return byPath;
        }
        return hat::process::module_at(reinterpret_cast<const void*>(mortisMod->base()));
    }
    return std::nullopt;
}

auto FindFirstInRange(const std::span<const std::byte> data, const hat::signature& hatSig, const ScanOptions opts)
    -> ScanResult {
    if (data.empty()) return {};
    const auto result =
        hat::find_pattern(data.begin(), data.end(), hatSig, ToHatAlignment(opts.alignment), ToHatHint(opts.hints));
    if (!result.has_result()) return {};
    return ScanResult{result.get()};
}

void AppendAllInRange(
    std::vector<ScanResult>&         out,
    const std::span<const std::byte> data,
    const hat::signature&            hatSig,
    const ScanOptions                opts
) {
    if (data.empty()) return;
    const auto hatResults =
        hat::find_all_pattern(data.begin(), data.end(), hatSig, ToHatAlignment(opts.alignment), ToHatHint(opts.hints));
    out.reserve(out.size() + hatResults.size());
    for (const auto& r : hatResults) {
        out.emplace_back(r.get());
    }
}

auto FindAllInRange(const std::span<const std::byte> data, const hat::signature& hatSig, const ScanOptions opts)
    -> std::vector<ScanResult> {
    std::vector<ScanResult> results;
    AppendAllInRange(results, data, hatSig, opts);
    return results;
}

auto ResolveSectionData(const hat::process::module& mod, const std::string_view sectionName)
    -> std::span<const std::byte> {
    if (const auto data = mod.get_section_data(sectionName); !data.empty()) {
        return data;
    }
#ifdef MORTIS_OS_MACOS
    if (sectionName == ".text") return mod.get_section_data("__TEXT,__text");
    if (sectionName == ".data") return mod.get_section_data("__DATA,__data");
    if (sectionName == ".bss") {
        if (const auto d = mod.get_section_data("__DATA,__bss"); !d.empty()) return d;
        return mod.get_section_data("__DATA,__common");
    }
    if (sectionName == ".rodata" || sectionName == ".rdata") {
        if (const auto d = mod.get_section_data("__TEXT,__const"); !d.empty()) return d;
        return mod.get_section_data("__DATA_CONST,__const");
    }
    if (sectionName == ".cstring") return mod.get_section_data("__TEXT,__cstring");
    if (sectionName == ".got") {
        if (const auto d = mod.get_section_data("__DATA_CONST,__got"); !d.empty()) return d;
        return mod.get_section_data("__DATA,__got");
    }
#endif
    return {};
}

} // anonymous namespace

auto Signature::toString() const -> std::string {
    constexpr std::string_view hex{"0123456789ABCDEF"};
    std::string                result;
    result.reserve(elements_.size() * 3);
    for (const auto& e : elements_) {
        if (e.isWildcard()) {
            result += "? ";
        } else if (e.isConcrete()) {
            const auto v  = static_cast<std::uint8_t>(e.value);
            result       += hex[(v >> 4) & 0xFu];
            result       += hex[v & 0xFu];
            result       += ' ';
        } else {
            const auto v  = static_cast<std::uint8_t>(e.value);
            const auto m  = static_cast<std::uint8_t>(e.mask);
            result       += (m & 0xF0) ? hex[(v >> 4) & 0xFu] : '?';
            result       += (m & 0x0F) ? hex[v & 0xFu] : '?';
            result       += ' ';
        }
    }
    if (!result.empty()) result.pop_back();
    return result;
}

auto ScanResult::toPointer() const noexcept -> Pointer { return Pointer(get()); }

auto MemoryScanner::ParseSignature(const std::string_view pattern) -> std::optional<Signature> {
    const auto result = hat::parse_signature(pattern);
    if (!result.has_value()) return std::nullopt;
    return FromHatSignature(result.value());
}

auto MemoryScanner::FindFirst(const std::string_view moduleName, const std::string_view pattern, const ScanOptions opts)
    -> ScanResult {
    const auto parsed = ParseSignature(pattern);
    if (!parsed) return {};
    return FindFirst(moduleName, SignatureView{*parsed}, opts);
}

auto MemoryScanner::FindFirst(const Module& module, const std::string_view pattern, const ScanOptions opts)
    -> ScanResult {
    const auto parsed = ParseSignature(pattern);
    if (!parsed) return {};
    return FindFirst(module, SignatureView{*parsed}, opts);
}

auto MemoryScanner::FindAll(const std::string_view moduleName, const std::string_view pattern, const ScanOptions opts)
    -> std::vector<ScanResult> {
    const auto parsed = ParseSignature(pattern);
    if (!parsed) return {};
    return FindAll(moduleName, SignatureView{*parsed}, opts);
}

auto MemoryScanner::FindAll(const Module& module, const std::string_view pattern, const ScanOptions opts)
    -> std::vector<ScanResult> {
    const auto parsed = ParseSignature(pattern);
    if (!parsed) return {};
    return FindAll(module, SignatureView{*parsed}, opts);
}

auto MemoryScanner::FindFirst(const std::string_view moduleName, const SignatureView signature, const ScanOptions opts)
    -> ScanResult {
    const auto mod = ResolveModule(moduleName);
    if (!mod) return {};

    const auto hatSig = ToHatSignature(signature);
    ScanResult found;
    mod->for_each_segment([&](const std::span<std::byte> data, const hat::protection prot) -> bool {
        if (!static_cast<bool>(prot & hat::protection::Read) || data.empty()) return true;
        found = FindFirstInRange(data, hatSig, opts);
        if (found.hasResult()) {
            return false;
        }
        return true;
    });
    return found;
}

auto MemoryScanner::FindFirst(const Module& module, const SignatureView signature, const ScanOptions opts)
    -> ScanResult {
    const auto hatSig = ToHatSignature(signature);
#ifdef MORTIS_OS_LINUX
    for (const auto ranges = LinuxDetail::GetReadableMappedRanges(module.base(), module.size());
         const auto& [start, size] : ranges) {
        const auto data = std::span{reinterpret_cast<const std::byte*>(start), size};
        if (auto result = FindFirstInRange(data, hatSig, opts); result.hasResult()) return result;
    }
    return {};
#elif defined(MORTIS_OS_MACOS)
    for (const auto ranges = DarwinDetail::GetModuleReadableRanges(module); const auto& [start, size] : ranges) {
        const auto data = std::span{reinterpret_cast<const std::byte*>(start), size};
        if (auto result = FindFirstInRange(data, hatSig, opts); result.hasResult()) return result;
    }
    return {};
#else
    const auto data = std::span{reinterpret_cast<const std::byte*>(module.base()), module.size()};
    return FindFirstInRange(data, hatSig, opts);
#endif
}

auto MemoryScanner::FindAll(const std::string_view moduleName, const SignatureView signature, const ScanOptions opts)
    -> std::vector<ScanResult> {
    const auto mod = ResolveModule(moduleName);
    if (!mod) return {};

    const auto              hatSig = ToHatSignature(signature);
    std::vector<ScanResult> results;
    mod->for_each_segment([&](const std::span<std::byte> data, const hat::protection prot) -> bool {
        if (!static_cast<bool>(prot & hat::protection::Read) || data.empty()) return true;
        AppendAllInRange(results, data, hatSig, opts);
        return true;
    });
    return results;
}

auto MemoryScanner::FindAll(const Module& module, const SignatureView signature, const ScanOptions opts)
    -> std::vector<ScanResult> {
    const auto hatSig = ToHatSignature(signature);
#ifdef MORTIS_OS_LINUX
    std::vector<ScanResult> results;
    for (const auto ranges = LinuxDetail::GetReadableMappedRanges(module.base(), module.size());
         const auto& [start, size] : ranges) {
        const auto data = std::span{reinterpret_cast<const std::byte*>(start), size};
        AppendAllInRange(results, data, hatSig, opts);
    }
    return results;
#elif defined(MORTIS_OS_MACOS)
    std::vector<ScanResult> results;
    for (const auto ranges = DarwinDetail::GetModuleReadableRanges(module); const auto& [start, size] : ranges) {
        const auto data = std::span{reinterpret_cast<const std::byte*>(start), size};
        AppendAllInRange(results, data, hatSig, opts);
    }
    return results;
#else
    const auto data = std::span{reinterpret_cast<const std::byte*>(module.base()), module.size()};
    return FindAllInRange(data, hatSig, opts);
#endif
}

auto MemoryScanner::FindInSection(
    const std::string_view moduleName,
    const std::string_view sectionName,
    const SignatureView    signature,
    const ScanOptions      opts
) -> ScanResult {
    const auto hatSig = ToHatSignature(signature);
    const auto mod    = ResolveModule(moduleName);
    if (!mod) return {};

    const auto data = ResolveSectionData(*mod, sectionName);
    if (data.empty()) return {};
    return FindFirstInRange(data, hatSig, opts);
}

auto MemoryScanner::FindInSection(
    const Module&          module,
    const std::string_view sectionName,
    const SignatureView    signature,
    const ScanOptions      opts
) -> ScanResult {
    const auto sectionInfo = module.findSection(sectionName);
    if (!sectionInfo) return {};
    const auto [base, size] = *sectionInfo;
    const auto data         = std::span{reinterpret_cast<const std::byte*>(base), size};
    return ScanBuffer(data, signature, opts);
}

auto MemoryScanner::FindAllInSection(
    const std::string_view moduleName,
    const std::string_view sectionName,
    const SignatureView    signature,
    const ScanOptions      opts
) -> std::vector<ScanResult> {
    const auto hatSig = ToHatSignature(signature);
    const auto mod    = ResolveModule(moduleName);
    if (!mod) return {};

    const auto data = ResolveSectionData(*mod, sectionName);
    if (data.empty()) return {};
    return FindAllInRange(data, hatSig, opts);
}

auto MemoryScanner::FindAllInSection(
    const Module&          module,
    const std::string_view sectionName,
    const SignatureView    signature,
    const ScanOptions      opts
) -> std::vector<ScanResult> {
    const auto sectionInfo = module.findSection(sectionName);
    if (!sectionInfo) return {};
    const auto [base, size] = *sectionInfo;
    const auto data         = std::span{reinterpret_cast<const std::byte*>(base), size};
    return ScanBufferAll(data, signature, opts);
}

auto MemoryScanner::ScanBuffer(
    const std::span<const std::byte> buffer,
    const SignatureView              signature,
    const ScanOptions                opts
) -> ScanResult {
    const auto hatSig = ToHatSignature(signature);
    return FindFirstInRange(buffer, hatSig, opts);
}

auto MemoryScanner::ScanBufferAll(
    const std::span<const std::byte> buffer,
    const SignatureView              signature,
    const ScanOptions                opts
) -> std::vector<ScanResult> {
    const auto hatSig = ToHatSignature(signature);
    return FindAllInRange(buffer, hatSig, opts);
}

} // namespace Mortis
