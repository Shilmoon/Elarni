// Native boundary checks: no Flutter engine, registry registration, or VPN.
#include <windows.h>
#include <shellapi.h>
#include <atomic>
#include <cstdio>
#include <exception>
#include <stdexcept>
#include <thread>
#include <flutter/method_result_functions.h>
#include "../runner/utils.h"

static std::atomic<int> icon_calls{0};
static std::atomic<DWORD> icon_thread{0};
static std::atomic<bool> pause_next_icon{false};
static HANDLE icon_entered, icon_release;
static DWORD_PTR CheckedFileInfo(LPCWSTR, DWORD, SHFILEINFOW*, UINT, UINT) {
  ++icon_calls;
  icon_thread = GetCurrentThreadId();
  if (pause_next_icon.exchange(false)) {
    SetEvent(icon_entered);
    WaitForSingleObject(icon_release, 10000);
  }
  return 0;  // No file or share is ever opened by this fixture.
}
#define SHGetFileInfoW CheckedFileInfo
#include "../runner/routing_applications.cpp"
#undef SHGetFileInfoW

void Require(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}

bool MakeShortcut(const std::wstring& shortcut, const std::wstring& target) {
  Microsoft::WRL::ComPtr<IShellLinkW> link;
  Microsoft::WRL::ComPtr<IPersistFile> file;
  return SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))) &&
      SUCCEEDED(link->SetPath(target.c_str())) && SUCCEEDED(link.As(&file)) && SUCCEEDED(file->Save(shortcut.c_str(), TRUE));
}

int main() {
  winrt::init_apartment(winrt::apartment_type::single_threaded);
  try {
    using flutter::EncodableValue;
    // The tray speaks the language Flutter resolves: the first English or Russian entry, here Russian.
    ULONG languages = 0;
    Require(SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"uk-UA\0ru-RU\0en-US\0", &languages) && RussianInterface(),
            "the runner did not pick Russian from uk-UA, ru-RU, en-US");
    std::puts("PASS the tray picks its language as Flutter does");
    const auto foreground = GetCurrentThreadId();
    for (const auto* path : {L"\\\\server.invalid\\share\\app.exe", L"//server.invalid/share/app.exe",
                            L"\\\\?\\UNC\\server.invalid\\share\\app.exe", L"\\\\.\\pipe\\fixture",
                            L"Z:\\remote\\app.exe", L"C:\\local\\app.exe"}) {
      const auto app = RoutingApplication(path);
      Require(!app.contains(EncodableValue("iconPng")), "imported path requested file metadata");
      Require(!std::get<std::string>(app.at(EncodableValue("process"))).empty(), "routing string lost");
    }
    Require(icon_calls == 0, "imported paths reached shell metadata");
    std::puts("PASS imported network, device, mapped-drive and local paths never request metadata");
    Require(!LocalApplicationPath(L"\\\\server.invalid\\share\\app.exe") &&
            !LocalApplicationPath(L"\\\\?\\C:\\app.exe") &&
            !LocalApplicationPath(L"//server.invalid/share/app.exe") &&
            !LocalApplicationPath(L"C:app.exe"), "non-local running path accepted");
    std::puts("PASS automatic running-process icon lookup rejects UNC/device/relative paths");

    // Discord's layout: <root>\Update.exe, a <root>\Discord.exe stub that the Start menu
    // shortcut starts, and the real <root>\app-<version>\Discord.exe that each update replaces.
    wchar_t squirrel_temp[MAX_PATH]{};
    Require(GetTempPathW(MAX_PATH, squirrel_temp) > 0, "no temporary directory");
    const auto base = std::wstring(squirrel_temp) + L"elarni-squirrel-check-" + std::to_wstring(GetCurrentProcessId());
    const auto squirrel = base + L"\\Discord", lone = base + L"\\Lone", updater = base + L"\\Updater";
    const std::wstring folders[] = {base, squirrel, squirrel + L"\\app-1.0.9265", lone, lone + L"\\app-1.0", updater};
    const std::wstring files[] = {squirrel + L"\\Update.exe", squirrel + L"\\Discord.exe",
        squirrel + L"\\app-1.0.9265\\Discord.exe", lone + L"\\app-1.0\\Tool.exe",
        updater + L"\\Update.exe", updater + L"\\app-notes.txt"};
    bool created = true;
    for (const auto& folder : folders) created = CreateDirectoryW(folder.c_str(), nullptr) && created;
    for (const auto& file : files) {
      const HANDLE handle = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
      created = handle != INVALID_HANDLE_VALUE && created;
      if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    }
    std::wstring rules[std::size(files)];
    for (size_t index = 0; index < std::size(files); ++index) rules[index] = ExecutableRule(files[index]);
    const auto squirrel_app = RoutingApplication(files[2], false, rules[2]);
    // A rule saved for app-1.0.9265 is offered the folder rule; an exact rule that survives is not.
    const bool suggested = UpdateProofRule(files[2]) == squirrel + L"\\" && UpdateProofRule(files[3]).empty() &&
        UpdateProofRule(squirrel + L"\\").empty();
    for (const auto& file : files) DeleteFileW(file.c_str());
    for (auto folder = std::rbegin(folders); folder != std::rend(folders); ++folder) RemoveDirectoryW(folder->c_str());
    Require(created, "could not create the Squirrel fixture");
    for (size_t index = 0; index < 3; ++index) {
      if (rules[index] != squirrel + L"\\") std::fwprintf(stderr, L"%ls -> %ls\n", files[index].c_str(), rules[index].c_str());
      Require(rules[index] == squirrel + L"\\", "a Squirrel executable did not match its install folder");
    }
    Require(rules[3] == files[3] && rules[4] == files[4], "a non-Squirrel executable lost its exact path");
    Require(std::get<std::string>(squirrel_app.at(EncodableValue("process"))) == RoutingUTF8((squirrel + L"\\").c_str()),
        "the Squirrel folder rule was not offered");
    const std::wstring remote = L"\\\\server.invalid\\share\\Discord\\app-1.0\\Discord.exe";
    Require(ExecutableRule(remote) == remote, "a network path was resolved");
    Require(suggested && UpdateProofRule(remote).empty(), "a saved Squirrel version rule was not offered its folder");
    std::puts("PASS Squirrel apps such as Discord match their install folder across updates");

    // Microsoft Store apps such as Claude run from WindowsApps\<name>_<version>_<arch>_<resource>_<publisher>\,
    // which each update replaces; the core compares that folder as <name>_<publisher>, its package family.
    const std::wstring store = L"C:\\Program Files\\WindowsApps\\";
    const auto family = store + L"Claude_pzs8sxrjxfjjc\\";
    Require(ExecutableRule(store + L"Claude_4.23118.0.0_x64__pzs8sxrjxfjjc\\app\\Claude.exe") == family &&
        ExecutableRule(store + L"Claude_4.24001.0.0_x64__pzs8sxrjxfjjc\\app\\Claude.exe") == family &&
        // A bundle's resource id is ~.
        ExecutableRule(store + L"5319275A.WhatsAppDesktop_2.2450.6.0_neutral_~_cv1g1gvanyjgm\\WhatsApp.exe") ==
            store + L"5319275A.WhatsAppDesktop_cv1g1gvanyjgm\\",
        "a Store app did not match its package family");
    // "Add to list" in Recent connections saved a Store app's program by its one-version path.
    Require(UpdateProofRule(store + L"Claude_4.23118.0.0_x64__pzs8sxrjxfjjc\\app\\Claude.exe") == family &&
        UpdateProofRule(family).empty(),
        "a Store app's program was not offered its package rule");
    for (const auto& path : {store + L"Tools\\tool.exe", store + L"Claude_4.23118_x64__pzs8sxrjxfjjc\\Claude.exe",
                             store + L"Claude_4.23118.0.0_x64__pzs8sxrjxfjj\\Claude.exe",
                             std::wstring(L"C:\\Apps\\Claude_4.23118.0.0_x64__pzs8sxrjxfjjc\\Claude.exe")}) {
      Require(ExecutableRule(path) == path, "a folder that is not a Store package lost its exact path");
    }
    Require(std::get<std::string>(RoutingApplication(family).at(EncodableValue("name"))) == "Claude" &&
        std::get<std::string>(RoutingApplication(store + L"5319275A.WhatsAppDesktop_cv1g1gvanyjgm\\")
            .at(EncodableValue("name"))) == "WhatsAppDesktop",
        "a Store app was not named after its package");
    std::puts("PASS Store apps such as Claude match their package across updates");

    // Claude Code as the Claude app installs it: <root>\claude-code\<version>\<build>\claude.exe, a new
    // version folder with each update, beside the previous one. A version folder matches the folder of
    // versions only when that folder holds nothing else.
    const auto versions = std::wstring(squirrel_temp) + L"elarni-versions-check-" + std::to_wstring(GetCurrentProcessId());
    const auto claude = versions + L"\\claude-code", node = versions + L"\\node", mixed = versions + L"\\Mixed";
    const std::wstring version_folders[] = {versions, claude, claude + L"\\2.1.309", claude + L"\\2.1.309\\9078b9c1d466",
        claude + L"\\2.1.317", claude + L"\\2.1.317\\a33aa5518497", node, node + L"\\22.1.0", mixed, mixed + L"\\1.0",
        mixed + L"\\plugins"};
    const std::wstring version_files[] = {claude + L"\\2.1.309\\9078b9c1d466\\claude.exe",
        claude + L"\\2.1.317\\a33aa5518497\\claude.exe", node + L"\\22.1.0\\node.exe", mixed + L"\\1.0\\tool.exe"};
    created = true;
    for (const auto& folder : version_folders) created = CreateDirectoryW(folder.c_str(), nullptr) && created;
    for (const auto& file : version_files) {
      const HANDLE handle = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
      created = handle != INVALID_HANDLE_VALUE && created;
      if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    }
    std::wstring version_rules[std::size(version_files)];
    for (size_t index = 0; index < std::size(version_files); ++index) version_rules[index] = ExecutableRule(version_files[index]);
    // A rule saved for a version that an update already removed.
    const auto stale = UpdateProofRule(claude + L"\\2.1.300\\0f1e2d3c4b5a\\claude.exe");
    for (const auto& file : version_files) DeleteFileW(file.c_str());
    for (auto folder = std::rbegin(version_folders); folder != std::rend(version_folders); ++folder) RemoveDirectoryW(folder->c_str());
    Require(created, "could not create the versioned fixture");
    const std::wstring version_expected[] = {claude + L"\\", claude + L"\\", node + L"\\", version_files[3]};
    for (size_t index = 0; index < std::size(version_files); ++index) {
      if (version_rules[index] != version_expected[index]) std::fwprintf(stderr, L"%ls -> %ls\n",
          version_files[index].c_str(), version_rules[index].c_str());
    }
    Require(version_rules[0] == version_expected[0] && version_rules[1] == version_expected[1],
        "Claude Code did not match its folder of versions");
    Require(version_rules[2] == version_expected[2], "an executable in a version folder did not match its folder of versions");
    Require(version_rules[3] == version_expected[3], "a version folder beside other folders widened the rule");
    Require(stale == claude + L"\\", "a rule saved for a removed version was not offered the folder of versions");
    std::puts("PASS apps in version folders, such as Claude Code, match every version");

    // svchost runs most services; each is listed by its own rule, named by its display name. The
    // RPC service runs on every Windows.
    bool rpc = false;
    size_t services = 0;
    for (const auto& app : RunningApplications()) {
      const auto& map = std::get<flutter::EncodableMap>(app);
      const auto& process = std::get<std::string>(map.at(EncodableValue("process")));
      if (process.rfind("service:", 0) != 0) continue;
      ++services;
      Require(!std::get<std::string>(map.at(EncodableValue("name"))).empty(), "a service has no name");
      rpc = rpc || _stricmp(process.c_str(), "service:RpcSs") == 0;
    }
    Require(rpc && services > 1, "running services were not listed by their rules");
    std::puts("PASS svchost services are listed by their own rules");

    // Start menu shortcuts list installed apps by their executables and the shortcuts' names;
    // uninstallers and shortcuts whose file is gone are left out, as are rules already listed.
    {
      wchar_t temp[MAX_PATH]{};
      Require(GetTempPathW(MAX_PATH, temp) > 0, "no temporary folder");
      const std::wstring root = std::wstring(temp) + L"elarni-shortcuts-" + std::to_wstring(GetCurrentProcessId());
      const std::wstring programs = root + L"\\Programs", menu = programs + L"\\Example", install = root + L"\\Example";
      wchar_t self[MAX_PATH]{};
      GetModuleFileNameW(nullptr, self, MAX_PATH);
      const auto app = install + L"\\example.exe", uninstaller = install + L"\\unins000.exe";
      const bool made = SHCreateDirectoryExW(nullptr, menu.c_str(), nullptr) == ERROR_SUCCESS &&
          SHCreateDirectoryExW(nullptr, install.c_str(), nullptr) == ERROR_SUCCESS &&
          CopyFileW(self, app.c_str(), FALSE) && CopyFileW(self, uninstaller.c_str(), FALSE) &&
          MakeShortcut(menu + L"\\Example App.lnk", app) && MakeShortcut(menu + L"\\Uninstall Example.lnk", uninstaller) &&
          CopyFileW(self, (install + L"\\removed.exe").c_str(), FALSE) &&
          MakeShortcut(menu + L"\\Removed.lnk", install + L"\\removed.exe") &&
          DeleteFileW((install + L"\\removed.exe").c_str()) && MakeShortcut(programs + L"\\Helper.lnk", uninstaller);
      std::set<std::wstring> seen;
      const auto found = made ? ShortcutApplications({programs}, seen) : flutter::EncodableList{};
      std::set<std::wstring> listed{Lowered(app)};
      const auto again = made ? ShortcutApplications({programs}, listed) : flutter::EncodableList{};
      for (const auto* file : {L"\\Programs\\Example\\Example App.lnk", L"\\Programs\\Example\\Uninstall Example.lnk",
               L"\\Programs\\Example\\Removed.lnk", L"\\Programs\\Helper.lnk", L"\\Example\\example.exe",
               L"\\Example\\unins000.exe"}) DeleteFileW((root + file).c_str());
      for (const auto* folder : {L"\\Programs\\Example", L"\\Programs", L"\\Example", L""}) RemoveDirectoryW((root + folder).c_str());
      Require(made, "could not create the Start menu fixture");
      Require(found.size() == 1, "the Start menu fixture did not list exactly its one app");
      const auto& entry = std::get<flutter::EncodableMap>(found.front());
      Require(std::get<std::string>(entry.at(EncodableValue("name"))) == "Example App" &&
              std::get<std::string>(entry.at(EncodableValue("process"))) == RoutingUTF8(app.c_str()),
              "a Start menu app was not listed by its shortcut's name and executable");
      Require(again.empty(), "a Start menu app already listed was listed again");
    }
    std::puts("PASS Start menu shortcuts list installed apps, without uninstallers or removed files");

    // Installed Store apps are listed by package family; the list runs off the window thread.
    size_t packaged = 0;
    bool families = true;
    std::exception_ptr packages_failed;
    std::thread([&] {
      winrt::init_apartment(winrt::apartment_type::multi_threaded);
      try {
        std::set<std::wstring> seen;
        for (const auto& app : PackagedApplications(seen)) {
          const auto& map = std::get<flutter::EncodableMap>(app);
          const auto rule = std::wstring(winrt::to_hstring(std::get<std::string>(map.at(EncodableValue("process")))));
          families = families && !PackageAppName(rule).empty() && !std::get<std::string>(map.at(EncodableValue("name"))).empty();
          ++packaged;
        }
      } catch (...) { packages_failed = std::current_exception(); }
      winrt::uninit_apartment();
    }).join();
    if (packages_failed) std::rethrow_exception(packages_failed);
    Require(families, "a Store app was not listed by its package family and name");
    std::printf("PASS installed Microsoft Store apps are listed by package family (%zu here)\n", packaged);

    auto lookup = std::make_shared<RoutingApplicationLookup>();
    bool complete = false, failed = false, running_marked = false, service_marked = false;
    DWORD reply_thread = 0;
    std::string reply_error;
    auto reply = std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
      [&](const EncodableValue* value) {
        reply_thread = GetCurrentThreadId();
        failed = reply_thread != foreground || value == nullptr;
        // A program found only running is marked, as this check's own program is; a service never is.
        const auto* list = value ? std::get_if<flutter::EncodableList>(value) : nullptr;
        if (list) for (const auto& app : *list) {
          const auto* map = std::get_if<flutter::EncodableMap>(&app);
          if (!map) continue;
          const auto process = map->find(EncodableValue("process"));
          const auto running = map->find(EncodableValue("running"));
          const auto* name = process == map->end() ? nullptr : std::get_if<std::string>(&process->second);
          const auto* flag = running == map->end() ? nullptr : std::get_if<bool>(&running->second);
          if (!flag || !*flag) continue;
          running_marked = true;
          service_marked = service_marked || (name && name->rfind("service:", 0) == 0);
        }
        complete = true;
      }, [&](const std::string& code, const std::string&, const EncodableValue*) {
        reply_thread = GetCurrentThreadId(); reply_error = code; failed = complete = true;
      },
      [&] { failed = complete = true; });
    lookup->Load({}, std::move(reply));
    Require(!complete, "metadata call blocked for completion on the window thread");
    const auto deadline = GetTickCount64() + 10000;
    while (!complete && GetTickCount64() < deadline) {
      MSG message{};
      while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message); DispatchMessageW(&message);
      }
      MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
    }
    if (!complete || failed) std::fprintf(stderr,
        "Lookup completion=%d failed=%d reply_thread=%lu foreground=%lu error=%s icon_calls=%d\n",
        complete, failed, reply_thread, foreground, reply_error.c_str(), icon_calls.load());
    Require(complete && !failed, "lookup did not reply on its original window thread");
    Require(icon_calls > 0 && icon_thread != foreground, "running icons were not checked on a worker");
    lookup->Stop();
    std::puts("PASS metadata work is asynchronous and completion returns to the window thread");
    Require(running_marked, "no program found only running was marked as running");
    Require(!service_marked, "a service was marked as running");
    std::puts("PASS programs found only running are marked, services are not");

    icon_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    icon_release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Require(icon_entered && icon_release, "fixture events unavailable");
    pause_next_icon = true;
    auto closing = std::make_shared<RoutingApplicationLookup>();
    bool replied_after_close = false, released = false, busy_replied = false;
    struct Receipt {
      bool& released;
      explicit Receipt(bool& value) : released(value) {}
      ~Receipt() { released = true; }
    };
    auto receipt = std::make_shared<Receipt>(released);
    auto late = std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
      [&, receipt](const EncodableValue*) { replied_after_close = true; },
      [&, receipt](const std::string&, const std::string&, const EncodableValue*) { replied_after_close = true; },
      [&, receipt] { replied_after_close = true; });
    receipt.reset();
    closing->Load({}, std::move(late));
    Require(WaitForSingleObject(icon_entered, 10000) == WAIT_OBJECT_0, "worker did not reach pause");
    auto duplicate = std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
      [&](const EncodableValue*) { failed = true; },
      [&](const std::string& code, const std::string&, const EncodableValue*) { busy_replied = code == "busy"; },
      [&] { failed = true; });
    closing->Load({}, std::move(duplicate));
    Require(busy_replied && !failed, "overlapping lookup was not bounded");
    std::puts("PASS overlapping metadata requests do not start unbounded workers");
    closing->Stop();
    closing.reset();
    SetEvent(icon_release);
    const auto close_deadline = GetTickCount64() + 10000;
    while (!released && GetTickCount64() < close_deadline) {
      MSG message{};
      while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message); DispatchMessageW(&message);
      }
      MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
    }
    Require(released && !replied_after_close, "late lookup replied after window shutdown");
    CloseHandle(icon_entered); CloseHandle(icon_release);
    std::puts("PASS closing the window suppresses late replies and releases worker ownership");

    // An export name near the 255-character limit leaves no room to suffix the temporary file's name.
    wchar_t temp[MAX_PATH]{};
    Require(GetTempPathW(MAX_PATH, temp) > 0, "no temporary directory");
    const auto directory = L"\\\\?\\" + std::wstring(temp) + L"elarni-save-check-" + std::to_wstring(GetCurrentProcessId());
    Require(CreateDirectoryW(directory.c_str(), nullptr), "could not create the save directory");
    const auto target = directory + L"\\" + std::wstring(230, L'a') + L".json";
    const bool saved = SaveReplacing(target, "{}") && SaveReplacing(target, "{\"saved\":2}");
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    const bool replaced = GetFileAttributesExW(target.c_str(), GetFileExInfoStandard, &attributes) && attributes.nFileSizeLow == 11;
    DeleteFileW(target.c_str()); RemoveDirectoryW(directory.c_str());
    Require(saved && replaced, "an export with a long file name was not saved");
    std::puts("PASS an export with a long file name saves and replaces the previous file");
    // Windows paths are case-insensitive, so a Run value written through another casing is still ours.
    Require(IsLaunchCommand(L"\"C:\\Program Files\\Elarni\\elarni.exe\"", L"c:\\program files\\elarni\\Elarni.exe") &&
        !IsLaunchCommand(L"\"C:\\Other\\elarni.exe\"", L"C:\\Program Files\\Elarni\\elarni.exe") &&
        !IsLaunchCommand(L"C:\\Program Files\\Elarni\\elarni.exe", L"C:\\Program Files\\Elarni\\elarni.exe"),
        "launch at login compares the Run value with the wrong case rule");
    std::puts("PASS launch at login matches its Run value in any letter case");
    // The Run value carries the start hidden in the tray; a value with any other argument is not ours.
    const std::wstring app = L"C:\\Program Files\\Elarni\\elarni.exe";
    bool hidden = true;
    Require(LaunchCommand(app, false) == L"\"C:\\Program Files\\Elarni\\elarni.exe\"" &&
        LaunchCommand(app, true) == L"\"C:\\Program Files\\Elarni\\elarni.exe\" --hidden",
        "launch at login writes the wrong Run value");
    Require(IsLaunchCommand(LaunchCommand(app, false), app, &hidden) && !hidden &&
        IsLaunchCommand(LaunchCommand(app, true), app, &hidden) && hidden &&
        IsLaunchCommand(L"\"c:\\program files\\elarni\\ELARNI.exe\"", app, &hidden) && !hidden &&
        IsLaunchCommand(L"\"c:\\program files\\elarni\\ELARNI.exe\" --hidden", app, &hidden) && hidden,
        "launch at login does not read its own Run value back");
    Require(!IsLaunchCommand(L"\"C:\\Other\\elarni.exe\" --hidden", app) &&
        !IsLaunchCommand(L"C:\\Program Files\\Elarni\\elarni.exe --hidden", app) &&
        !IsLaunchCommand(LaunchCommand(app, false) + L" --minimized", app) &&
        !IsLaunchCommand(LaunchCommand(app, true) + L" --minimized", app) &&
        !IsLaunchCommand(LaunchCommand(app, true) + L" --hidden", app) &&
        !IsLaunchCommand(LaunchCommand(app, false) + L" --HIDDEN", app) &&
        !IsLaunchCommand(LaunchCommand(app, false) + L"  --hidden", app) &&
        !IsLaunchCommand(LaunchCommand(app, true) + L" ", app) &&
        !IsLaunchCommand(LaunchCommand(app, false) + L"--hidden", app),
        "launch at login accepts a Run value other than its two forms");
    Require(IsHiddenStart({"--hidden"}) && !IsHiddenStart({}) && !IsHiddenStart({"--HIDDEN"}) &&
        !IsHiddenStart({"--hidden", "elarni://open"}) && !IsHiddenStart({"elarni://open", "--hidden"}) &&
        !IsHiddenStart({"--minimized"}),
        "a start other than the login entry's hides the window");
    std::puts("PASS launch at login starts hidden in the tray only from its own Run value");
    std::puts("16 native routing metadata checks passed");
  } catch (const std::exception& error) {
    std::fprintf(stderr, "FAIL %s\n", error.what()); return 1;
  } catch (...) { std::fputs("FAIL native routing metadata check\n", stderr); return 1; }
  winrt::uninit_apartment();
}
