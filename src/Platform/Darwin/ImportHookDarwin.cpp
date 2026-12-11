#include <Mortis/Config.hpp>
#include <Mortis/Detail/ImportHookImpl.hpp>
#include <Mortis/Platform/DarwinUtils.hpp>

#include <dlfcn.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_prot.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Mortis::ImportHookImpl {

namespace {

struct MatchedImportSlot {
    void**      slot      = nullptr;
    bool        isLazy    = false;
    const char* dylibPath = nullptr;
    std::string cleanName;
};

auto StripDylibExt(std::string_view name) noexcept -> std::string_view {
    name = DarwinDetail::Basename(name);
    if (name.size() > 6 && DarwinDetail::CaseInsensitiveEqual(name.substr(name.size() - 6), ".dylib")) {
        return name.substr(0, name.size() - 6);
    }
    return name;
}

auto DylibMatchesImportFilter(
    const char*            ordinalDylibPath,
    const std::string_view importModule,
    const std::string&     cleanSymbolName
) -> bool {
    if (importModule.empty()) return true;
    if (!ordinalDylibPath || ordinalDylibPath[0] == '\0') return false;

    const std::string_view ordPath(ordinalDylibPath);
    const auto             ordBase    = DarwinDetail::Basename(ordPath);
    const auto             filterBase = DarwinDetail::Basename(importModule);

    if (DarwinDetail::CaseInsensitiveEqual(ordPath, importModule)
        || DarwinDetail::CaseInsensitiveEqual(ordBase, filterBase)
        || DarwinDetail::CaseInsensitiveEqual(StripDylibExt(ordBase), StripDylibExt(filterBase))
        || DarwinDetail::CaseInsensitiveContains(ordBase, filterBase)) {
        return true;
    }

    const auto filterImg = DarwinDetail::FindImage(importModule);
    if (!filterImg || !filterImg->name || !filterImg->header) return false;

    void*       hOrd   = dlopen(ordinalDylibPath, RTLD_LAZY | RTLD_NOLOAD);
    const void* symOrd = hOrd ? dlsym(hOrd, cleanSymbolName.c_str()) : nullptr;
    if (hOrd) dlclose(hOrd);
    if (!symOrd) return false;

    Dl_info dlinfo{};
    if (!dladdr(symOrd, &dlinfo) || !dlinfo.dli_fbase) return false;
    if (dlinfo.dli_fbase == filterImg->header) return true;

    const auto* lc = reinterpret_cast<const load_command*>(filterImg->header + 1);
    for (std::uint32_t i = 0; i < filterImg->header->ncmds; ++i) {
        if (lc->cmd == LC_REEXPORT_DYLIB) {
            if (const auto* dl = reinterpret_cast<const dylib_command*>(lc); dl->dylib.name.offset < lc->cmdsize) {
                const char* subPath = reinterpret_cast<const char*>(lc) + dl->dylib.name.offset;
                if (const auto subImg = DarwinDetail::FindImage(subPath);
                    subImg && subImg->header == dlinfo.dli_fbase) {
                    return true;
                }
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }
    return false;
}

struct FoundSlots {
    std::vector<MatchedImportSlot> slots;
    Address                        textLo = 0;
    Address                        textHi = 0;
};

auto FindImportSlots(
    const DarwinDetail::ImageInfo& img,
    const std::string_view         importModule,
    const std::string_view         functionName
) -> Result<FoundSlots> {
    if (functionName.empty()) {
        return Result<FoundSlots>::Err(ErrorCode::InvalidArgument, "Function name cannot be empty");
    }

    const mach_header_64*    mh        = img.header;
    const std::intptr_t      slide     = img.slide;
    const symtab_command*    symtabCmd = nullptr;
    const dysymtab_command*  dysymCmd  = nullptr;
    std::vector<const char*> dylibPaths;
    Address                  textLo = 0;
    Address                  textHi = 0;

    const auto* lc = reinterpret_cast<const load_command*>(mh + 1);
    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_SYMTAB) {
            symtabCmd = reinterpret_cast<const symtab_command*>(lc);
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymCmd = reinterpret_cast<const dysymtab_command*>(lc);
        } else if (
            lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB
            || lc->cmd == LC_LOAD_UPWARD_DYLIB
        ) {
            const auto* dl = reinterpret_cast<const dylib_command*>(lc);
            dylibPaths.push_back(
                dl->dylib.name.offset < lc->cmdsize ? reinterpret_cast<const char*>(lc) + dl->dylib.name.offset
                                                    : nullptr
            );
        } else if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
            if (const std::string_view segName(seg->segname, strnlen(seg->segname, 16)); segName == "__TEXT") {
                textLo = static_cast<Address>(static_cast<std::intptr_t>(seg->vmaddr) + slide);
                textHi = textLo + static_cast<Address>(seg->vmsize);
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }

    if (!symtabCmd || !dysymCmd || dysymCmd->nindirectsyms == 0) {
        return Result<FoundSlots>::Err(ErrorCode::ImportNotFound, "Mach-O indirect symbol table unavailable");
    }

    if (!importModule.empty()) {
        bool anyKnown = DarwinDetail::FindImage(importModule).has_value();
        if (!anyKnown) {
            for (const char* p : dylibPaths) {
                if (p && DarwinDetail::CaseInsensitiveContains(DarwinDetail::Basename(p), importModule)) {
                    anyKnown = true;
                    break;
                }
            }
        }
        if (!anyKnown) {
            return Result<FoundSlots>::Err(ErrorCode::ImportNotFound, "Import dylib not found");
        }
    }

    const auto  symBytes    = static_cast<std::uint64_t>(symtabCmd->nsyms) * sizeof(nlist_64);
    const auto  indBytes    = static_cast<std::uint64_t>(dysymCmd->nindirectsyms) * sizeof(std::uint32_t);
    const auto* symPtr      = DarwinDetail::ResolveLinkeditPtr(mh, slide, symtabCmd->symoff, symBytes);
    const auto* strPtr      = DarwinDetail::ResolveLinkeditPtr(mh, slide, symtabCmd->stroff, symtabCmd->strsize);
    const auto* indirectPtr = DarwinDetail::ResolveLinkeditPtr(mh, slide, dysymCmd->indirectsymoff, indBytes);
    if (!symPtr || !strPtr || !indirectPtr) {
        return Result<FoundSlots>::Err(ErrorCode::ImportNotFound, "Mach-O __LINKEDIT symbol tables unmapped");
    }

    const auto* symtab   = reinterpret_cast<const nlist_64*>(symPtr);
    const auto* strtab   = reinterpret_cast<const char*>(strPtr);
    const auto* indirect = reinterpret_cast<const std::uint32_t*>(indirectPtr);

    FoundSlots found{};
    found.textLo = textLo;
    found.textHi = textHi;

    lc = reinterpret_cast<const load_command*>(mh + 1);
    for (std::uint32_t i = 0; i < mh->ncmds; ++i) {
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg      = reinterpret_cast<const segment_command_64*>(lc);
            const auto* sections = reinterpret_cast<const section_64*>(seg + 1);
            for (std::uint32_t k = 0; k < seg->nsects; ++k) {
                const auto&         sec  = sections[k];
                const std::uint32_t type = sec.flags & SECTION_TYPE;
                if (type != S_NON_LAZY_SYMBOL_POINTERS && type != S_LAZY_SYMBOL_POINTERS) continue;

                const std::size_t slotCount = static_cast<std::size_t>(sec.size) / sizeof(void*);
                const auto        secAddr   = static_cast<Address>(static_cast<std::intptr_t>(sec.addr) + slide);
                auto**            slots     = reinterpret_cast<void**>(secAddr);
                const auto        indBase   = sec.reserved1;

                for (std::size_t j = 0; j < slotCount; ++j) {
                    if (indBase + j >= dysymCmd->nindirectsyms) break;
                    const std::uint32_t symIdx = indirect[indBase + j];
                    if (symIdx == INDIRECT_SYMBOL_ABS || symIdx == INDIRECT_SYMBOL_LOCAL
                        || symIdx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
                        continue;
                    }
                    if (symIdx >= symtabCmd->nsyms) continue;

                    const auto& sym = symtab[symIdx];
                    if (sym.n_un.n_strx == 0 || sym.n_un.n_strx >= symtabCmd->strsize) continue;

                    const char* rawName = strtab + sym.n_un.n_strx;
                    const auto  maxLen  = static_cast<std::size_t>(symtabCmd->strsize - sym.n_un.n_strx);
                    const auto  rawLen  = strnlen(rawName, maxLen);
                    if (rawLen == 0 || rawLen >= maxLen) continue;

                    const std::string_view rawView(rawName, rawLen);
                    const std::string_view cleanView =
                        (!rawView.empty() && rawView[0] == '_') ? rawView.substr(1) : rawView;
                    if (cleanView != functionName && rawView != functionName) continue;

                    const std::string cleanStr(cleanView);
                    const int         ord = GET_LIBRARY_ORDINAL(sym.n_desc);
                    const char*       lib = (ord > 0 && static_cast<std::size_t>(ord) <= dylibPaths.size())
                                              ? dylibPaths[static_cast<std::size_t>(ord - 1)]
                                              : nullptr;

                    if (!importModule.empty() && ord != DYNAMIC_LOOKUP_ORDINAL) {
                        if (!DylibMatchesImportFilter(lib, importModule, cleanStr)) continue;
                    }

                    found.slots.push_back(MatchedImportSlot{&slots[j], type == S_LAZY_SYMBOL_POINTERS, lib, cleanStr});
                }
            }
        }
        lc = reinterpret_cast<const load_command*>(reinterpret_cast<const std::uint8_t*>(lc) + lc->cmdsize);
    }

    if (found.slots.empty()) {
        return Result<FoundSlots>::Err(ErrorCode::ImportNotFound, "GOT / symbol pointer entry not found");
    }
    return Result<FoundSlots>::Ok(std::move(found));
}

auto WriteGotSlot(void** slot, void* value) -> Result<void> {
    const auto        pageSize = DarwinDetail::PageSize();
    const auto        slotAddr = reinterpret_cast<Address>(slot);
    const auto        pageAddr = slotAddr & ~(pageSize - 1);
    const mach_port_t self     = mach_task_self();

    if (!Process::IsWritable(slotAddr, sizeof(void*))) {
        kern_return_t kr = mach_vm_protect(self, pageAddr, pageSize, FALSE, VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) {
            kr = mach_vm_protect(self, pageAddr, pageSize, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        }
        if (kr != KERN_SUCCESS) {
            return Result<void>::Err(ErrorCode::ProtectionFailed, "Failed to make Mach-O GOT page writable");
        }
    }

    std::atomic_ref(*slot).store(value, std::memory_order_release);
    return Result<void>::Ok();
}

} // anonymous namespace

auto PatchImportEntry(
    const std::string_view moduleName,
    const std::string_view importModule,
    const std::string_view functionName,
    void*                  newFunction,
    void**                 originalFunction
) -> Result<void> {
    const auto img = DarwinDetail::FindImage(moduleName);
    if (!img) return Result<void>::Err(ErrorCode::ModuleNotFound, "Module not found");

    const auto foundResult = FindImportSlots(*img, importModule, functionName);
    if (!foundResult) return Result<void>::Err(foundResult.code(), foundResult.error());
    const auto& [slots, textLo, textHi] = *foundResult;

    void* resolvedOriginal = nullptr;
    for (const auto& entry : slots) {
        void*      cur = std::atomic_ref(*entry.slot).load(std::memory_order_acquire);
        const auto ca  = reinterpret_cast<Address>(cur);
        if (!entry.isLazy || ca < textLo || ca >= textHi) {
            resolvedOriginal = cur;
            if (!entry.isLazy) break;
        }
    }
    if (!resolvedOriginal) {
        const auto& first = slots.front();
        if (first.dylibPath) {
            if (void* h = dlopen(first.dylibPath, RTLD_LAZY | RTLD_NOLOAD)) {
                resolvedOriginal = dlsym(h, first.cleanName.c_str());
                dlclose(h);
            }
        }
        if (!resolvedOriginal) {
            resolvedOriginal = dlsym(RTLD_DEFAULT, first.cleanName.c_str());
        }
        if (!resolvedOriginal) {
            resolvedOriginal = std::atomic_ref(*first.slot).load(std::memory_order_acquire);
        }
    }

    if (originalFunction) *originalFunction = resolvedOriginal;

    for (const auto& entry : slots) {
        if (auto wr = WriteGotSlot(entry.slot, newFunction); !wr) return wr;
    }
    return Result<void>::Ok();
}

auto UnpatchImportEntry(
    const std::string_view moduleName,
    const std::string_view importModule,
    const std::string_view functionName,
    void*                  originalFunction
) -> Result<void> {
    const auto img = DarwinDetail::FindImage(moduleName);
    if (!img) return Result<void>::Err(ErrorCode::ModuleNotFound, "Module not found");

    const auto foundResult = FindImportSlots(*img, importModule, functionName);
    if (!foundResult) return Result<void>::Err(foundResult.code(), foundResult.error());

    for (const auto& entry : foundResult->slots) {
        if (auto wr = WriteGotSlot(entry.slot, originalFunction); !wr) return wr;
    }
    return Result<void>::Ok();
}

} // namespace Mortis::ImportHookImpl
