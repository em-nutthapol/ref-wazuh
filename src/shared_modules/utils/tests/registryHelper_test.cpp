/*
 * Wazuh shared modules utils
 * Copyright (C) 2015, Wazuh Inc.
 * October 19, 2020.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#ifdef WIN32
#include "registryHelper_test.h"
#include "registryHelper.h"

constexpr auto CENTRAL_PROCESSOR_REGISTRY {"HARDWARE\\DESCRIPTION\\System\\CentralProcessor"};
constexpr auto CENTRAL_PROCESSOR_REGISTRY_0 {"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"};

void RegistryUtilsTest::SetUp() {};

void RegistryUtilsTest::TearDown() {};

TEST_F(RegistryUtilsTest, RegistryString)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    const auto result{reg.string("ProcessorNameString")};
    EXPECT_FALSE(result.empty());
}

TEST_F(RegistryUtilsTest, RegistryStringNoThrow)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    std::string value;
    const auto result{reg.string("SomeWrongValue", value)};
    EXPECT_TRUE(value.empty());
    EXPECT_FALSE(result);
}

constexpr auto STRING_TEST_SUBKEY {"WazuhTestString"};
constexpr auto PACKAGE_NAME {"Security Update for Microsoft PowerPoint 2010 (KB4504702) 64-Bit Edition"};
constexpr auto PACKAGE_NAME_W
{
    L"Security Update for Microsoft PowerPoint 2010 (KB4504702) 64-Bit Edition"
};

// Writes raw value data under HKCU\WazuhTestString, bypassing any size fix-up.
static void setRawValue(const wchar_t* name, const DWORD type, const void* data, const DWORD size)
{
    HKEY handler;
    ASSERT_EQ(ERROR_SUCCESS, RegCreateKeyEx(HKEY_CURRENT_USER, STRING_TEST_SUBKEY, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr));
    ASSERT_EQ(ERROR_SUCCESS, RegSetValueExW(handler, name, 0, type, reinterpret_cast<const BYTE*>(data), size));
    RegCloseKey(handler);
}

class RegistryStringTest : public ::testing::Test
{
    protected:
        void TearDown() override
        {
            RegDeleteTree(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);
        }
};

TEST_F(RegistryStringTest, WellFormedString)
{
    setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>((wcslen(PACKAGE_NAME_W) + 1) * sizeof(wchar_t)));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name"));
}

TEST_F(RegistryStringTest, StringWithoutTerminator)
{
    setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>(wcslen(PACKAGE_NAME_W) * sizeof(wchar_t)));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name"));
}

TEST_F(RegistryStringTest, StringWithOddByteCount)
{
    // Half of the terminator is stored: the ANSI API returns the characters without any terminator.
    setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>(wcslen(PACKAGE_NAME_W) * sizeof(wchar_t) + 1));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name"));
}

TEST_F(RegistryStringTest, ExpandStringWithOddByteCount)
{
    setRawValue(L"Path", REG_EXPAND_SZ, L"C:\\Wazuh", static_cast<DWORD>(wcslen(L"C:\\Wazuh") * sizeof(wchar_t) + 1));

    EXPECT_EQ("C:\\Wazuh", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Path"));
}

TEST_F(RegistryStringTest, StringTooShortForOneCharacter)
{
    setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, 1);

    std::string value {"untouched"};
    EXPECT_TRUE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name", value));
    EXPECT_TRUE(value.size() <= 1u);
}

TEST_F(RegistryStringTest, EmptyStringWithoutData)
{
    setRawValue(L"Name", REG_SZ, nullptr, 0);

    std::string value {"untouched"};
    EXPECT_TRUE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name", value));
    EXPECT_TRUE(value.empty());
}

TEST_F(RegistryStringTest, MultiStringReturnsFirstString)
{
    constexpr wchar_t data[] {L"first\0second\0"};
    setRawValue(L"Multi", REG_MULTI_SZ, data, sizeof(data));

    EXPECT_EQ("first", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Multi"));
}

TEST_F(RegistryStringTest, BinaryValueIsNotAString)
{
    setRawValue(L"Name", REG_BINARY, PACKAGE_NAME, static_cast<DWORD>(strlen(PACKAGE_NAME)));

    const Utils::Registry reg(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);
    EXPECT_THROW(reg.string("Name"), std::runtime_error);

    std::string value;
    EXPECT_FALSE(reg.string("Name", value));
    EXPECT_TRUE(value.empty());
}

TEST_F(RegistryStringTest, EmptyBinaryValueIsNotAString)
{
    setRawValue(L"Name", REG_BINARY, nullptr, 0);

    std::string value;
    EXPECT_FALSE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name", value));
    EXPECT_TRUE(value.empty());
}

TEST_F(RegistryStringTest, DwordValueIsNotAString)
{
    const DWORD data {0x41414141};
    setRawValue(L"Version", REG_DWORD, &data, sizeof(data));

    std::string value;
    EXPECT_FALSE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Version", value));
    EXPECT_TRUE(value.empty());
}

TEST_F(RegistryUtilsTest, RegistryDWORD)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    const auto result{reg.dword("~MHz")};
    EXPECT_NE(0u, result);
}

TEST_F(RegistryUtilsTest, RegistryDWORDNoThrow)
{
    DWORD value{0};
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    const auto result{reg.dword("SomeWrongValue", value)};
    EXPECT_FALSE(result);
}

TEST_F(RegistryUtilsTest, RegistryQWORD)
{
    HKEY handler;
    const LPCTSTR subkey { TEXT("WazuhTest") };
    LPCTSTR value { TEXT("Test") };
    ULONGLONG data { 0xF00000000000000 };
    ULONGLONG valueRead { 0 };

    auto result { RegCreateKeyEx(HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr) };
    EXPECT_EQ(ERROR_SUCCESS, result);

    result = RegSetValueEx(handler, value, 0, REG_QWORD, reinterpret_cast<LPBYTE>(&data), sizeof(ULONGLONG));
    EXPECT_EQ(ERROR_SUCCESS, result);

    Utils::Registry reg(HKEY_CURRENT_USER, subkey);
    result = reg.qword(value, valueRead);
    EXPECT_TRUE(result);
    EXPECT_EQ(data, valueRead);

    RegDeleteKeyEx(HKEY_CURRENT_USER, subkey, KEY_WOW64_64KEY, 0);
    RegCloseKey(handler);
}

TEST_F(RegistryUtilsTest, RegistryQWORDNoThrow)
{
    HKEY handler;
    const LPCTSTR subkey { TEXT("WazuhTest") };
    LPCTSTR value { TEXT("Test") };
    DWORD data { 1 };
    ULONGLONG valueRead { 0 };

    auto result { RegCreateKeyEx(HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr) };
    EXPECT_EQ(ERROR_SUCCESS, result);

    result = RegSetValueEx(handler, value, 0, REG_DWORD, reinterpret_cast<LPBYTE>(&data), sizeof(ULONGLONG));
    EXPECT_EQ(ERROR_SUCCESS, result);

    Utils::Registry reg(HKEY_CURRENT_USER, subkey);
    result = reg.qword(value, valueRead);
    EXPECT_FALSE(result);
    EXPECT_EQ(0u, valueRead);

    RegDeleteKeyEx(HKEY_CURRENT_USER, subkey, KEY_WOW64_64KEY, 0);
    RegCloseKey(handler);
}

TEST_F(RegistryUtilsTest, RegistryEnumerate)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY, KEY_ENUMERATE_SUB_KEYS | KEY_READ);
    const auto result{reg.enumerate()};
    EXPECT_NE(0u, result.size());
}

TEST_F(RegistryUtilsTest, RegistryEnumerateNoThrow)
{
    std::vector<std::string> values;
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0, KEY_ENUMERATE_SUB_KEYS | KEY_READ);
    reg.enumerate(values);
    EXPECT_EQ(0u, values.size());
}

TEST_F(RegistryUtilsTest, ExpandRegistryPathSkipsKeysNamedWithWildcards)
{
    HKEY handler;
    ASSERT_EQ(ERROR_SUCCESS, RegCreateKeyEx(HKEY_CURRENT_USER, TEXT("WazuhTestExpand\\*\\InstallPath"), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr));
    RegCloseKey(handler);
    ASSERT_EQ(ERROR_SUCCESS, RegCreateKeyEx(HKEY_CURRENT_USER, TEXT("WazuhTestExpand\\3.12\\InstallPath"), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr));
    RegCloseKey(handler);

    std::vector<std::string> keys;
    Utils::expandRegistryPath(HKEY_CURRENT_USER, "WazuhTestExpand\\*\\InstallPath", keys);

    EXPECT_EQ(std::vector<std::string> {"WazuhTestExpand\\3.12\\InstallPath"}, keys);

    RegDeleteTree(HKEY_CURRENT_USER, TEXT("WazuhTestExpand"));
}

#endif
