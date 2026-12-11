#include <Mortis/Process.hpp>

#include <Mortis/Platform/DarwinUtils.hpp>

#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_prot.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Mortis {

auto Process::Self() -> Process& {
    static Process instance;
    return instance;
}

auto Process::FindModule(const std::string_view moduleName) -> std::optional<Module> {
    const auto img = DarwinDetail::FindImage(moduleName);
    if (!img) return std::nullopt;

    const auto range = DarwinDetail::ComputeImageRange(img->header, img->slide);
    if (!range) return std::nullopt;

    std::string name = (img->name && img->name[0] != '\0') ? img->name : "main";
    return Module(std::move(name), range->first, range->second);
}

auto Process::EnumerateModules() -> std::vector<Module> {
    std::vector<Module> modules;
    const std::uint32_t count = _dyld_image_count();
    modules.reserve(count);

    for (std::uint32_t i = 0; i < count; ++i) {
        const auto* mh = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
        if (!mh || mh->magic != MH_MAGIC_64) continue;

        const std::intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (const auto range = DarwinDetail::ComputeImageRange(mh, slide)) {
            const char* rawName = _dyld_get_image_name(i);
            std::string name    = (rawName && rawName[0] != '\0') ? rawName : "main";
            modules.emplace_back(std::move(name), range->first, range->second);
        }
    }
    return modules;
}

auto Process::ReadMemory(void* dest, const Address source, const std::size_t size) -> Result<void> {
    if (size == 0) return Result<void>::Ok();
    if (!dest) return Result<void>::Err(ErrorCode::InvalidArgument, "Destination buffer is null");
    if (!IsReadable(source, size)) {
        return Result<void>::Err(ErrorCode::MemoryNotReadable, "Memory at address is not readable");
    }

    mach_vm_size_t outSize = 0;
    const auto     kr =
        mach_vm_read_overwrite(mach_task_self(), source, size, reinterpret_cast<mach_vm_address_t>(dest), &outSize);
    if (kr != KERN_SUCCESS || outSize != size) {
        return Result<void>::Err(ErrorCode::MemoryNotReadable, "mach_vm_read_overwrite failed");
    }
    return Result<void>::Ok();
}

auto Process::WriteMemory(const Address dest, const void* source, const std::size_t size) -> Result<void> {
    if (size == 0) return Result<void>::Ok();
    if (!source) return Result<void>::Err(ErrorCode::InvalidArgument, "Source buffer is null");

    if (IsWritable(dest, size)) {
        const auto* src = static_cast<const std::uint8_t*>(source);
        std::copy_n(src, size, reinterpret_cast<std::uint8_t*>(dest));
        if (const auto prot = QueryProtection(dest); prot && HasFlag(*prot, MemoryProtection::Execute)) {
            sys_dcache_flush(reinterpret_cast<void*>(dest), size);
            sys_icache_invalidate(reinterpret_cast<void*>(dest), size);
        }
        return Result<void>::Ok();
    }

    if (const kern_return_t kr = DarwinDetail::PatchCode(dest, source, size); kr != KERN_SUCCESS) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "Failed to patch non-writable memory on macOS");
    }
    return Result<void>::Ok();
}

namespace {

auto ApplyMachProtection(const Address address, const std::size_t size, const MemoryProtection newProtection)
    -> Result<void> {
    const auto pageSize = DarwinDetail::PageSize();
    const auto aligned  = address & ~(pageSize - 1);
    const auto endAddr  = address + (size == 0 ? 1 : size);
    if (endAddr < address) {
        return Result<void>::Err(ErrorCode::InvalidArgument, "Address range overflow");
    }
    const auto totalSize = ((endAddr - aligned) + pageSize - 1) & ~(pageSize - 1);

    const mach_port_t self       = mach_task_self();
    const vm_prot_t   nativeProt = DarwinDetail::ToNativeProtection(newProtection);

    kern_return_t kr = mach_vm_protect(self, aligned, totalSize, FALSE, nativeProt);
    if (kr != KERN_SUCCESS && (nativeProt & VM_PROT_WRITE) != 0) {
        kr = mach_vm_protect(self, aligned, totalSize, FALSE, nativeProt | VM_PROT_COPY);
    }

    if (kr != KERN_SUCCESS && (nativeProt & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
        const auto selfAddr = reinterpret_cast<Address>(&ApplyMachProtection);
        const auto retAddr  = reinterpret_cast<Address>(__builtin_extract_return_addr(__builtin_return_address(0)));
        const bool samePage = (selfAddr >= aligned && selfAddr < aligned + totalSize)
                           || (retAddr >= aligned && retAddr < aligned + totalSize);
        if (!samePage) {
            const vm_prot_t rwProt = (nativeProt & ~VM_PROT_EXECUTE) | VM_PROT_READ;
            kr                     = mach_vm_protect(self, aligned, totalSize, FALSE, rwProt);
            if (kr != KERN_SUCCESS) {
                kr = mach_vm_protect(self, aligned, totalSize, FALSE, rwProt | VM_PROT_COPY);
            }
        }
    }

    if (kr != KERN_SUCCESS) {
        return Result<void>::Err(ErrorCode::ProtectionFailed, "mach_vm_protect failed");
    }
    return Result<void>::Ok();
}

} // anonymous namespace

auto Process::SetProtection(const Address address, const std::size_t size, const MemoryProtection newProtection)
    -> Result<MemoryProtection> {
    auto oldProt = QueryProtection(address);
    if (!oldProt) return Result<MemoryProtection>::Err(oldProt.code(), oldProt.error());

    if (const auto res = ApplyMachProtection(address, size, newProtection); !res) {
        return Result<MemoryProtection>::Err(res.code(), res.error());
    }
    return Result<MemoryProtection>::Ok(oldProt.value());
}

auto Process::SetProtectionRaw(const Address address, const std::size_t size, const MemoryProtection newProtection)
    -> Result<void> {
    return ApplyMachProtection(address, size, newProtection);
}

auto Process::QueryProtection(const Address address) -> Result<MemoryProtection> {
    const auto region = DarwinDetail::QueryLeafRegion(address);
    if (!region) {
        return Result<MemoryProtection>::Err(ErrorCode::ProtectionFailed, "Failed to query Mach VM region");
    }
    return Result<MemoryProtection>::Ok(DarwinDetail::FromNativeProtection(region->protection));
}

auto Process::IsReadable(const Address address, std::size_t size) -> bool {
    if (size == 0) size = 1;
    const Address endAddr = address + size;
    if (endAddr <= address) return false;

    Address cursor = address;
    while (cursor < endAddr) {
        const auto region = DarwinDetail::QueryLeafRegion(cursor);
        if (!region || (region->protection & VM_PROT_READ) == 0) return false;
        if (region->end <= cursor) return false;
        cursor = region->end;
    }
    return true;
}

auto Process::IsWritable(const Address address, std::size_t size) -> bool {
    if (size == 0) size = 1;
    const Address endAddr = address + size;
    if (endAddr <= address) return false;

    Address cursor = address;
    while (cursor < endAddr) {
        const auto region = DarwinDetail::QueryLeafRegion(cursor);
        if (!region || (region->protection & VM_PROT_WRITE) == 0) return false;
        if (region->end <= cursor) return false;
        cursor = region->end;
    }
    return true;
}

auto Module::findExport(const std::string_view symbolName) const -> std::optional<Address> {
    if (symbolName.empty()) return std::nullopt;

    const auto img = DarwinDetail::FindImageByBase(base_);
    if (!img) return std::nullopt;

    auto lookupWithHandle = [&](void* handle) -> std::optional<Address> {
        const std::string sym(symbolName);
        void*             addr = dlsym(handle, sym.c_str());
        if (!addr && sym[0] == '_' && sym.size() > 1) {
            addr = dlsym(handle, sym.c_str() + 1);
        }
        return addr ? std::optional{reinterpret_cast<Address>(addr)} : std::nullopt;
    };

    if (img->header->filetype == MH_EXECUTE) {
        return lookupWithHandle(RTLD_MAIN_ONLY);
    }

    const char* path = (img->name && img->name[0] != '\0') ? img->name : name_.c_str();
    void*       h    = dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
    if (!h) return std::nullopt;

    auto res = lookupWithHandle(h);
    dlclose(h);
    return res;
}

namespace {

auto ReadUleb128(const std::uint8_t*& p, const std::uint8_t* const end) noexcept -> std::optional<std::uint64_t> {
    std::uint64_t result = 0;
    int           bit    = 0;
    while (p < end) {
        const std::uint8_t byte = *p++;
        if (bit >= 64 || (bit == 63 && (byte & 0x7Fu) > 1u)) return std::nullopt;
        result |= static_cast<std::uint64_t>(byte & 0x7Fu) << bit;
        if ((byte & 0x80u) == 0) return result;
        bit += 7;
    }
    return std::nullopt;
}

auto StripMachOUnderscore(const std::string_view raw) -> std::string {
    if (!raw.empty() && raw[0] == '_') return std::string(raw.substr(1));
    return std::string(raw);
}

auto ResolveOrdinalDylibPath(const mach_header_64* mh, const std::uint64_t ordinal) noexcept -> const char* {
    if (!mh || ordinal == 0) return nullptr;
    const auto*   lc  = reinterpret_cast<const load_command*>(mh + 1);
    std::uint64_t idx = 0;
    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB
            || lc->cmd == LC_LOAD_UPWARD_DYLIB) {
            ++idx;
            if (idx == ordinal) {
                const auto* dl = reinterpret_cast<const dylib_command*>(lc);
                if (dl->dylib.name.offset < lc->cmdsize) {
                    return reinterpret_cast<const char*>(lc) + dl->dylib.name.offset;
                }
                return nullptr;
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
    return nullptr;
}

auto GetExportTrieRange(const mach_header_64* mh, const std::intptr_t slide) noexcept
    -> std::pair<const std::uint8_t*, std::size_t> {
    const auto* lc = reinterpret_cast<const load_command*>(mh + 1);
    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            const auto* le = reinterpret_cast<const linkedit_data_command*>(lc);
            if (le->dataoff != 0 && le->datasize != 0) {
                if (const auto* ptr = DarwinDetail::ResolveLinkeditPtr(mh, slide, le->dataoff, le->datasize)) {
                    return {ptr, le->datasize};
                }
            }
        } else if (lc->cmd == LC_DYLD_INFO || lc->cmd == LC_DYLD_INFO_ONLY) {
            const auto* di = reinterpret_cast<const dyld_info_command*>(lc);
            if (di->export_off != 0 && di->export_size != 0) {
                if (const auto* ptr = DarwinDetail::ResolveLinkeditPtr(mh, slide, di->export_off, di->export_size)) {
                    return {ptr, di->export_size};
                }
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
    return {nullptr, 0};
}

void CollectImageExports(
    const DarwinDetail::ImageInfo&             img,
    std::unordered_map<std::string, Address>&  out,
    std::unordered_set<const mach_header_64*>& visited
);

void WalkExportTrie(
    const DarwinDetail::ImageInfo&            img,
    const std::uint8_t* const                 trie,
    const std::size_t                         trieSize,
    const std::uint64_t                       nodeOffset,
    std::string&                              prefix,
    std::unordered_map<std::string, Address>& out,
    std::unordered_set<std::uint64_t>&        visitedNodes,
    const int                                 depth
) {
    if (nodeOffset >= trieSize || depth > 256 || !visitedNodes.insert(nodeOffset).second) return;

    const std::uint8_t*       p       = trie + nodeOffset;
    const std::uint8_t* const trieEnd = trie + trieSize;

    const auto termSizeOpt = ReadUleb128(p, trieEnd);
    if (!termSizeOpt) return;
    const std::uint64_t termSize = *termSizeOpt;

    if (termSize != 0) {
        if (static_cast<std::size_t>(trieEnd - p) < termSize) return;
        const std::uint8_t* const termEnd  = p + termSize;
        const auto                flagsOpt = ReadUleb128(p, termEnd);
        if (!flagsOpt) return;
        const std::uint64_t flags = *flagsOpt;

        if ((flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0) {
            if (const auto ordOpt = ReadUleb128(p, termEnd)) {
                const auto* importStr = reinterpret_cast<const char*>(p);
                const auto  maxLen    = static_cast<std::size_t>(termEnd - p);
                const auto  importLen = strnlen(importStr, maxLen);
                const auto  targetSym = (importLen > 0 && importLen < maxLen)
                                          ? StripMachOUnderscore(std::string_view(importStr, importLen))
                                          : StripMachOUnderscore(prefix);
                if (const char* dylibPath = ResolveOrdinalDylibPath(img.header, *ordOpt)) {
                    if (void* h = dlopen(dylibPath, RTLD_LAZY | RTLD_NOLOAD)) {
                        if (void* resolved = dlsym(h, targetSym.c_str())) {
                            out.try_emplace(StripMachOUnderscore(prefix), reinterpret_cast<Address>(resolved));
                        }
                        dlclose(h);
                    }
                }
            }
        } else if ((flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0) {
            const auto stubOffOpt = ReadUleb128(p, termEnd);
            (void)ReadUleb128(p, termEnd); // resolver offset
            if (stubOffOpt) {
                auto        cleanName = StripMachOUnderscore(prefix);
                Address     resolved  = reinterpret_cast<Address>(img.header) + static_cast<Address>(*stubOffOpt);
                const char* path      = img.name;
                if (path && path[0] != '\0') {
                    if (void* h = dlopen(path, RTLD_LAZY | RTLD_NOLOAD)) {
                        if (void* sym = dlsym(h, cleanName.c_str())) {
                            resolved = reinterpret_cast<Address>(sym);
                        }
                        dlclose(h);
                    }
                }
                out.try_emplace(std::move(cleanName), resolved);
            }
        } else {
            if (const auto symOffOpt = ReadUleb128(p, termEnd)) {
                const auto kind = flags & EXPORT_SYMBOL_FLAGS_KIND_MASK;
                Address    addr = 0;
                if (kind == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE) {
                    addr = static_cast<Address>(*symOffOpt);
                } else {
                    addr = reinterpret_cast<Address>(img.header) + static_cast<Address>(*symOffOpt);
                }
                if (!prefix.empty()) {
                    out.try_emplace(StripMachOUnderscore(prefix), addr);
                }
            }
        }
        p = termEnd;
    }

    if (p >= trieEnd) return;
    const std::uint8_t childCount = *p++;

    for (std::uint8_t i = 0; i < childCount; ++i) {
        const auto* edgeStart = reinterpret_cast<const char*>(p);
        const auto  rem       = static_cast<std::size_t>(trieEnd - p);
        const auto  edgeLen   = strnlen(edgeStart, rem);
        if (edgeLen >= rem) return; // missing NUL terminator
        p += edgeLen + 1;

        const auto childOffOpt = ReadUleb128(p, trieEnd);
        if (!childOffOpt) return;

        const std::size_t prevLen = prefix.size();
        prefix.append(edgeStart, edgeLen);
        WalkExportTrie(img, trie, trieSize, *childOffOpt, prefix, out, visitedNodes, depth + 1);
        prefix.resize(prevLen);
    }
}

void CollectSymtabFallback(const DarwinDetail::ImageInfo& img, std::unordered_map<std::string, Address>& out) {
    const auto* lc = reinterpret_cast<const load_command*>(img.header + 1);
    for (std::uint32_t i = 0; i < img.header->ncmds; ++i) {
        if (lc->cmd == LC_SYMTAB) {
            const auto* st       = reinterpret_cast<const symtab_command*>(lc);
            const auto  symBytes = static_cast<std::uint64_t>(st->nsyms) * sizeof(nlist_64);
            const auto* symPtr   = DarwinDetail::ResolveLinkeditPtr(img.header, img.slide, st->symoff, symBytes);
            const auto* strPtr   = DarwinDetail::ResolveLinkeditPtr(img.header, img.slide, st->stroff, st->strsize);
            if (!symPtr || !strPtr) return;

            const auto* syms   = reinterpret_cast<const nlist_64*>(symPtr);
            const auto* strtab = reinterpret_cast<const char*>(strPtr);

            for (std::uint32_t k = 0; k < st->nsyms; ++k) {
                const auto& sym = syms[k];
                if ((sym.n_type & N_EXT) == 0 || (sym.n_type & N_STAB) != 0) continue;
                if ((sym.n_type & N_TYPE) != N_SECT || sym.n_value == 0) continue;
                if (sym.n_un.n_strx == 0 || sym.n_un.n_strx >= st->strsize) continue;

                const char* rawName = strtab + sym.n_un.n_strx;
                const auto  maxLen  = static_cast<std::size_t>(st->strsize - sym.n_un.n_strx);
                const auto  len     = strnlen(rawName, maxLen);
                if (len == 0 || len >= maxLen) continue;

                const auto addr = static_cast<Address>(static_cast<std::intptr_t>(sym.n_value) + img.slide);
                out.try_emplace(StripMachOUnderscore(std::string_view(rawName, len)), addr);
            }
            return;
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
}

void CollectImageExports(
    const DarwinDetail::ImageInfo&             img,
    std::unordered_map<std::string, Address>&  out,
    std::unordered_set<const mach_header_64*>& visited
) {
    if (!img.header || !visited.insert(img.header).second) return;

    if (const auto [trie, trieSize] = GetExportTrieRange(img.header, img.slide); trie && trieSize > 0) {
        std::string                       prefix;
        std::unordered_set<std::uint64_t> visitedNodes;
        WalkExportTrie(img, trie, trieSize, 0, prefix, out, visitedNodes, 0);
    } else {
        CollectSymtabFallback(img, out);
    }

    const auto* lc = reinterpret_cast<const load_command*>(img.header + 1);
    for (std::uint32_t i = 0; i < img.header->ncmds; ++i) {
        if (lc->cmd == LC_REEXPORT_DYLIB) {
            const auto* dl = reinterpret_cast<const dylib_command*>(lc);
            if (dl->dylib.name.offset < lc->cmdsize) {
                const char* subPath = reinterpret_cast<const char*>(lc) + dl->dylib.name.offset;
                if (const auto subImg = DarwinDetail::FindImage(subPath)) {
                    CollectImageExports(*subImg, out, visited);
                }
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
}

auto FindMachOSectionExact(const mach_header_64* mh, const std::intptr_t slide, const std::string_view query) noexcept
    -> std::optional<std::pair<Address, std::size_t>> {
    const auto* lc = reinterpret_cast<const load_command*>(mh + 1);
    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg      = reinterpret_cast<const segment_command_64*>(lc);
            const auto* sections = reinterpret_cast<const section_64*>(seg + 1);
            for (std::uint32_t k = 0; k < seg->nsects; ++k) {
                const auto&            sec = sections[k];
                const std::string_view segName(sec.segname, strnlen(sec.segname, 16));
                const std::string_view secName(sec.sectname, strnlen(sec.sectname, 16));

                const bool qualified = query.size() == segName.size() + 1 + secName.size() && query.starts_with(segName)
                                    && query[segName.size()] == ',' && query.ends_with(secName);
                if (qualified || secName == query) {
                    const auto secAddr = static_cast<Address>(static_cast<std::intptr_t>(sec.addr) + slide);
                    return std::pair{secAddr, static_cast<std::size_t>(sec.size)};
                }
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
    return std::nullopt;
}

} // anonymous namespace

auto Module::enumerateExports() const -> std::unordered_map<std::string, Address> {
    std::unordered_map<std::string, Address> result;
    const auto                               img = DarwinDetail::FindImageByBase(base_);
    if (!img) return result;

    std::unordered_set<const mach_header_64*> visited;
    CollectImageExports(*img, result, visited);
    return result;
}

auto Module::findSection(const std::string_view sectionName) const -> std::optional<std::pair<Address, std::size_t>> {
    if (sectionName.empty()) return std::nullopt;

    const auto img = DarwinDetail::FindImageByBase(base_);
    if (!img) return std::nullopt;

    if (const auto exact = FindMachOSectionExact(img->header, img->slide, sectionName)) {
        return exact;
    }

    if (sectionName == ".text") return FindMachOSectionExact(img->header, img->slide, "__TEXT,__text");
    if (sectionName == ".data") return FindMachOSectionExact(img->header, img->slide, "__DATA,__data");
    if (sectionName == ".bss") {
        if (const auto bss = FindMachOSectionExact(img->header, img->slide, "__DATA,__bss")) return bss;
        return FindMachOSectionExact(img->header, img->slide, "__DATA,__common");
    }
    if (sectionName == ".rodata" || sectionName == ".rdata") {
        if (const auto ro = FindMachOSectionExact(img->header, img->slide, "__TEXT,__const")) return ro;
        return FindMachOSectionExact(img->header, img->slide, "__DATA_CONST,__const");
    }
    if (sectionName == ".cstring") return FindMachOSectionExact(img->header, img->slide, "__TEXT,__cstring");
    if (sectionName == ".got") {
        if (const auto got = FindMachOSectionExact(img->header, img->slide, "__DATA_CONST,__got")) return got;
        return FindMachOSectionExact(img->header, img->slide, "__DATA,__got");
    }

    return std::nullopt;
}

} // namespace Mortis
