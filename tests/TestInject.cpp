#include <Mortis/Inject.hpp>

#include <gtest/gtest.h>

#include <Windows.h>
#include <winternl.h>

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>
#include <thread>

using namespace Mortis;

namespace {

class ScopedEnvironmentVariable {
public:
    ScopedEnvironmentVariable(const wchar_t* name, const std::wstring& value) : name_(name) {
        const DWORD needed = GetEnvironmentVariableW(name_.c_str(), nullptr, 0);
        if (needed > 0) {
            oldValue_.resize(needed - 1);
            GetEnvironmentVariableW(name_.c_str(), oldValue_.data(), needed);
            hadOldValue_ = true;
        }
        SetEnvironmentVariableW(name_.c_str(), value.c_str());
    }

    ScopedEnvironmentVariable(const ScopedEnvironmentVariable&)                    = delete;
    auto operator=(const ScopedEnvironmentVariable&) -> ScopedEnvironmentVariable& = delete;

    ~ScopedEnvironmentVariable() { SetEnvironmentVariableW(name_.c_str(), hadOldValue_ ? oldValue_.c_str() : nullptr); }

private:
    std::wstring name_;
    std::wstring oldValue_;
    bool         hadOldValue_ = false;
};

auto TestBinaryDirectory() -> std::filesystem::path {
    std::wstring buffer(MAX_PATH, L'\0');
    DWORD        length = 0;
    while (true) {
        length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) return {};
        if (length < buffer.size() - 1) break;
        buffer.resize(buffer.size() * 2);
    }
    buffer.resize(length);
    return std::filesystem::path(buffer).parent_path();
}

auto InjectionTargetPath() -> std::filesystem::path { return TestBinaryDirectory() / L"MortisInjectionTarget.exe"; }

auto InjectionDllPath() -> std::filesystem::path { return TestBinaryDirectory() / L"MortisInjectionDll.dll"; }

auto UniqueSignalPath() -> std::filesystem::path {
    return std::filesystem::temp_directory_path()
         / (L"MortisInject_" + std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(GetTickCount64())
            + L".txt");
}

auto WaitForFile(const std::filesystem::path& path, const DWORD timeoutMs) -> bool {
    const auto start = GetTickCount64();
    while (GetTickCount64() - start < timeoutMs) {
        std::error_code ec;
        if (std::filesystem::exists(path, ec) && !ec) return true;
        Sleep(50);
    }
    return false;
}

auto LaunchTarget(const std::filesystem::path& target) -> Result<ProcessInfo> {
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);

    PROCESS_INFORMATION info{};
    std::wstring        commandLine = L"\"" + target.wstring() + L"\"";
    if (!CreateProcessW(
            target.wstring().c_str(),
            commandLine.data(),
            nullptr,
            nullptr,
            FALSE,
            0,
            nullptr,
            nullptr,
            &startup,
            &info
        )) {
        return Result<ProcessInfo>::Err(ErrorCode::ProcessCreateFailed, "CreateProcessW failed");
    }
    return Result<ProcessInfo>::Ok(ProcessInfo(info));
}

} // namespace

TEST(Inject, RemoteThreadInjectsDll) {
    const auto target = InjectionTargetPath();
    const auto dll    = InjectionDllPath();
    ASSERT_TRUE(std::filesystem::exists(target));
    ASSERT_TRUE(std::filesystem::exists(dll));

    const auto signal = UniqueSignalPath();
    std::filesystem::remove(signal);
    ScopedEnvironmentVariable signalEnv(L"MORTIS_INJECT_SIGNAL", signal.wstring());
    ScopedEnvironmentVariable sleepEnv(L"MORTIS_INJECT_TARGET_SLEEP_MS", L"10000");

    auto process = LaunchTarget(target);
    ASSERT_TRUE(process) << process.error();

    auto injected = RemoteThreadInjector::Inject(process->processHandle(), dll);
    if (!injected) {
        (void)process->terminate(0);
        FAIL() << injected.error();
    }
    EXPECT_EQ(injected->processId, process->processId());
    EXPECT_NE(injected->threadExitCode, 0u);
    EXPECT_NE(injected->remoteModuleBase, 0u);
    EXPECT_TRUE(WaitForFile(signal, 5000));

    (void)process->terminate(0);
    WaitForSingleObject(process->processHandle(), 5000);
    std::filesystem::remove(signal);
}

TEST(Inject, ImportTableCreateProcessWithDlls) {
    const auto target = InjectionTargetPath();
    const auto dll    = InjectionDllPath();
    ASSERT_TRUE(std::filesystem::exists(target));
    ASSERT_TRUE(std::filesystem::exists(dll));

    const auto signal = UniqueSignalPath();
    std::filesystem::remove(signal);
    ScopedEnvironmentVariable signalEnv(L"MORTIS_INJECT_SIGNAL", signal.wstring());
    ScopedEnvironmentVariable sleepEnv(L"MORTIS_INJECT_TARGET_SLEEP_MS", L"250");

    ProcessCreateOptions options;
    options.application = target;

    const std::array dlls{dll};
    auto process = ImportTableInjector::CreateProcessWithDlls(options, std::span<const std::filesystem::path>(dlls));
    ASSERT_TRUE(process) << process.error();

    EXPECT_TRUE(WaitForFile(signal, 5000));
    EXPECT_EQ(WaitForSingleObject(process->processHandle(), 5000), WAIT_OBJECT_0);
    std::filesystem::remove(signal);
}

TEST(Inject, ImportTableCreateProcessExWithParentAndStdHandles) {
    const auto target = InjectionTargetPath();
    const auto dll    = InjectionDllPath();
    ASSERT_TRUE(std::filesystem::exists(target));
    ASSERT_TRUE(std::filesystem::exists(dll));

    // Spawn a long-lived donor parent process whose handle has PROCESS_CREATE_PROCESS | PROCESS_DUP_HANDLE.
    ProcessInfo donorParent;
    {
        ScopedEnvironmentVariable donorSleep(L"MORTIS_INJECT_TARGET_SLEEP_MS", L"10000");
        auto                      launched = LaunchTarget(target);
        ASSERT_TRUE(launched) << launched.error();
        donorParent = std::move(*launched);
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength        = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE pipeRead   = nullptr;
    HANDLE pipeWrite  = nullptr;
    ASSERT_NE(CreatePipe(&pipeRead, &pipeWrite, &sa, 0), FALSE);
    ASSERT_NE(SetHandleInformation(pipeRead, HANDLE_FLAG_INHERIT, 0), FALSE);

    const auto signal = UniqueSignalPath();
    std::filesystem::remove(signal);
    ScopedEnvironmentVariable signalEnv(L"MORTIS_INJECT_SIGNAL", signal.wstring());
    ScopedEnvironmentVariable sleepEnv(L"MORTIS_INJECT_TARGET_SLEEP_MS", L"200");

    ProcessCreateExOptions options;
    options.application                        = target;
    options.parentProcess                      = donorParent.processHandle();
    options.inheritHandles                     = true;
    options.startupInfo.StartupInfo.dwFlags    = STARTF_USESTDHANDLES;
    options.startupInfo.StartupInfo.hStdInput  = nullptr;
    options.startupInfo.StartupInfo.hStdOutput = pipeWrite;
    options.startupInfo.StartupInfo.hStdError  = pipeWrite;

    const std::array dlls{dll};
    auto child = ImportTableInjector::CreateProcessWithDlls(options, std::span<const std::filesystem::path>(dlls));

    // Close our local write end immediately; if Mortis also closed its temporary
    // duplicate inside donorParent, ReadFile will observe EOF as soon as child exits
    // even though donorParent is still running.
    CloseHandle(pipeWrite);
    pipeWrite = nullptr;

    if (!child) {
        CloseHandle(pipeRead);
        (void)donorParent.terminate(0);
        FAIL() << child.error();
    }

    using NtQueryInformationProcess_t = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    if (const auto ntdll = GetModuleHandleW(L"ntdll.dll")) {
        if (const auto ntQuery =
                reinterpret_cast<NtQueryInformationProcess_t>(GetProcAddress(ntdll, "NtQueryInformationProcess"))) {
            PROCESS_BASIC_INFORMATION pbi{};
            ULONG                     retLen = 0;
            if (ntQuery(child->processHandle(), ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) >= 0) {
                const auto inheritedParentPid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(pbi.Reserved3));
                EXPECT_EQ(inheritedParentPid, donorParent.processId());
            }
        }
    }

    EXPECT_TRUE(WaitForFile(signal, 5000));
    EXPECT_EQ(WaitForSingleObject(child->processHandle(), 5000), WAIT_OBJECT_0);

    // Verify pipe reaches EOF without hanging while donorParent is still alive!
    std::atomic<bool> eofObserved{false};
    std::thread       reader([pipeRead, &eofObserved] {
        char  buf[64];
        DWORD n = 0;
        while (ReadFile(pipeRead, buf, sizeof(buf), &n, nullptr) && n > 0) {}
        eofObserved.store(true, std::memory_order_release);
    });

    const auto waitStart = GetTickCount64();
    while (!eofObserved.load(std::memory_order_acquire) && GetTickCount64() - waitStart < 2000) {
        Sleep(20);
    }
    EXPECT_TRUE(eofObserved.load(std::memory_order_acquire));
    if (!eofObserved.load(std::memory_order_acquire)) {
        (void)donorParent.terminate(0);
    }
    reader.join();
    CloseHandle(pipeRead);

    (void)donorParent.terminate(0);
    WaitForSingleObject(donorParent.processHandle(), 5000);
    std::filesystem::remove(signal);
}

TEST(Inject, ImportTableCreateProcessExWithCustomAttributeList) {
    const auto target = InjectionTargetPath();
    const auto dll    = InjectionDllPath();
    ASSERT_TRUE(std::filesystem::exists(target));
    ASSERT_TRUE(std::filesystem::exists(dll));

    ProcessInfo donorParent;
    {
        ScopedEnvironmentVariable donorSleep(L"MORTIS_INJECT_TARGET_SLEEP_MS", L"10000");
        auto                      launched = LaunchTarget(target);
        ASSERT_TRUE(launched) << launched.error();
        donorParent = std::move(*launched);
    }

    SIZE_T attrSize = 0;
    ASSERT_EQ(InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize), FALSE);
    ASSERT_EQ(GetLastError(), static_cast<DWORD>(ERROR_INSUFFICIENT_BUFFER));
    auto* attrList = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(), 0, attrSize));
    ASSERT_NE(attrList, nullptr);
    ASSERT_NE(InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize), FALSE);
    HANDLE parentHandle = donorParent.processHandle();
    ASSERT_NE(
        UpdateProcThreadAttribute(
            attrList,
            0,
            PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
            &parentHandle,
            sizeof(HANDLE),
            nullptr,
            nullptr
        ),
        FALSE
    );

    const auto signal = UniqueSignalPath();
    std::filesystem::remove(signal);
    ScopedEnvironmentVariable signalEnv(L"MORTIS_INJECT_SIGNAL", signal.wstring());
    ScopedEnvironmentVariable sleepEnv(L"MORTIS_INJECT_TARGET_SLEEP_MS", L"200");

    ProcessCreateExOptions options;
    options.application                 = target;
    options.startupInfo.lpAttributeList = attrList;

    const std::array dlls{dll};
    auto child = ImportTableInjector::CreateProcessWithDlls(options, std::span<const std::filesystem::path>(dlls));

    DeleteProcThreadAttributeList(attrList);
    HeapFree(GetProcessHeap(), 0, attrList);

    if (!child) {
        (void)donorParent.terminate(0);
        FAIL() << child.error();
    }

    EXPECT_TRUE(WaitForFile(signal, 5000));
    EXPECT_EQ(WaitForSingleObject(child->processHandle(), 5000), WAIT_OBJECT_0);

    (void)donorParent.terminate(0);
    WaitForSingleObject(donorParent.processHandle(), 5000);
    std::filesystem::remove(signal);
}
