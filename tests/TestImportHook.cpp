#include "TestHelpers.hpp"
#include <gtest/gtest.h>

#ifdef MORTIS_OS_WINDOWS
#include <Windows.h>
#else
#include <unistd.h>
#endif
#include <utility>

using namespace Mortis;

// NOINLINE wrapper to force a fresh IAT / Mach-O GOT dereference each call, preventing
// the optimizer from hoisting the import load out of the call-site.

#ifdef MORTIS_OS_WINDOWS
using TestPid                                 = DWORD;
constexpr const char*          kTestImportLib = "kernel32.dll";
constexpr const char*          kTestImportFn  = "GetCurrentProcessId";
MORTIS_NOINLINE static TestPid CallGetCurrentProcessId() { return GetCurrentProcessId(); }
#else
using TestPid                                 = pid_t;
constexpr const char*          kTestImportLib = "libSystem.B.dylib";
constexpr const char*          kTestImportFn  = "getpid";
MORTIS_NOINLINE static TestPid CallGetCurrentProcessId() { return getpid(); }
#endif

// ImportHook — Core

TEST(ImportHook, HookSystemProcessIdFunction) {
    TestPid realPid = CallGetCurrentProcessId();
    EXPECT_NE(realPid, static_cast<TestPid>(0));

    auto hook = ImportHook::Create<TestPid()>(
        "", // main executable
        kTestImportLib,
        kTestImportFn,
        [](auto& original) -> TestPid { return original() + 1; }
    );
    ASSERT_TRUE(hook) << hook.error();
    EXPECT_TRUE(hook->isEnabled());

    TestPid hookedPid = CallGetCurrentProcessId();
    EXPECT_EQ(hookedPid, realPid + 1);

    ASSERT_TRUE(hook->disable());
    EXPECT_FALSE(hook->isEnabled());
    EXPECT_EQ(CallGetCurrentProcessId(), realPid);

    ASSERT_TRUE(hook->enable());
    EXPECT_TRUE(hook->isEnabled());
    EXPECT_EQ(CallGetCurrentProcessId(), realPid + 1);
}

TEST(ImportHook, ScopeRestore) {
    TestPid realPid = CallGetCurrentProcessId();
    {
        auto hook = ImportHook::Create<TestPid()>("", kTestImportLib, kTestImportFn, [](auto& original) -> TestPid {
            return original() + 999;
        });
        ASSERT_TRUE(hook) << hook.error();
        EXPECT_EQ(CallGetCurrentProcessId(), realPid + 999);
    }
    EXPECT_EQ(CallGetCurrentProcessId(), realPid);
}

TEST(ImportHook, MoveConstruction) {
    TestPid realPid = CallGetCurrentProcessId();
    auto    hook    = ImportHook::Create<TestPid()>("", kTestImportLib, kTestImportFn, [](auto& original) -> TestPid {
        return original() + 42;
    });
    ASSERT_TRUE(hook) << hook.error();
    EXPECT_EQ(CallGetCurrentProcessId(), realPid + 42);

    auto moved = std::move(hook.value());
    EXPECT_TRUE(moved.isEnabled());
    EXPECT_EQ(CallGetCurrentProcessId(), realPid + 42);
}

TEST(ImportHook, NonexistentFunction) {
    auto hook = ImportHook::Create<void()>("", kTestImportLib, "ThisFunctionDoesNotExist_XYZ", [](auto& original) {
        original();
    });
    EXPECT_FALSE(hook);
    EXPECT_EQ(hook.code(), ErrorCode::ImportNotFound);
}

TEST(ImportHook, NonexistentModule) {
    auto hook = ImportHook::Create<void()>("", "nonexistent_module_xyz.dll", "SomeFunction", [](auto& original) {
        original();
    });
    EXPECT_FALSE(hook);
}

#ifdef MORTIS_OS_MACOS
TEST(ImportHook, DarwinTwoLevelNamespaceFilters) {
    TestPid realPid = CallGetCurrentProcessId();
    {
        auto hook = ImportHook::Create<TestPid()>("", "", "getpid", [](auto& original) -> TestPid {
            return original() + 10;
        });
        ASSERT_TRUE(hook) << hook.error();
        EXPECT_EQ(CallGetCurrentProcessId(), realPid + 10);
    }
    EXPECT_EQ(CallGetCurrentProcessId(), realPid);
    {
        auto hook =
            ImportHook::Create<TestPid()>("", "libsystem_kernel.dylib", "getpid", [](auto& original) -> TestPid {
                return original() + 20;
            });
        ASSERT_TRUE(hook) << hook.error();
        EXPECT_EQ(CallGetCurrentProcessId(), realPid + 20);
    }
    EXPECT_EQ(CallGetCurrentProcessId(), realPid);
    {
        auto badHook = ImportHook::Create<TestPid()>("", "libc++.1.dylib", "getpid", [](auto& original) -> TestPid {
            return original();
        });
        EXPECT_FALSE(badHook);
        EXPECT_EQ(badHook.code(), ErrorCode::ImportNotFound);
    }
}
#endif
