// Native boundary checks: no Flutter engine, registry registration, or VPN.
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <atomic>
#include <cstdio>
#include <exception>
#include <memory>
#include <set>
#include <stdexcept>
#include <thread>
#include <flutter/method_result_functions.h>
#include "../runner/utils.h"
#include "../../native/shared/version_folder_fixture_json.h"

static std::atomic<int> icon_calls{0};
static std::atomic<DWORD> icon_thread{0};
static std::atomic<bool> pause_next_icon{false}, pause_next_list{false};
// Pauses the icon read with this number (icon_calls after it starts), once.
static std::atomic<int> pause_icon_call{0};
static HANDLE icon_entered, icon_release, list_entered, list_release;
// The system's application icon stands in for every file's: no file or share is ever opened.
static DWORD_PTR CheckedFileInfo(LPCWSTR, DWORD, SHFILEINFOW* info, UINT, UINT) {
  const int call = ++icon_calls;
  icon_thread = GetCurrentThreadId();
  int numbered = call;
  if (pause_next_icon.exchange(false) || pause_icon_call.compare_exchange_strong(numbered, 0)) {
    SetEvent(icon_entered);
    WaitForSingleObject(icon_release, 10000);
  }
  info->hIcon = CopyIcon(LoadIconW(nullptr, IDI_APPLICATION));
  return info->hIcon ? 1 : 0;
}
// The list reads the running programs once; a check can hold it there.
static HANDLE WINAPI CheckedSnapshot(DWORD flags, DWORD process) {
  if (pause_next_list.exchange(false)) {
    SetEvent(list_entered);
    WaitForSingleObject(list_release, 10000);
  }
  return CreateToolhelp32Snapshot(flags, process);
}
#define SHGetFileInfoW CheckedFileInfo
#define CreateToolhelp32Snapshot CheckedSnapshot
#include "../runner/routing_applications.cpp"
#undef CreateToolhelp32Snapshot
#undef SHGetFileInfoW

void Require(bool value, const char* message) {
  if (!value) throw std::runtime_error(message);
}

// Runs the window thread's messages until done is set or the time is up.
void PumpUntil(const bool& done, ULONGLONG milliseconds = 10000) {
  const auto deadline = GetTickCount64() + milliseconds;
  while (!done && GetTickCount64() < deadline) {
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
      TranslateMessage(&message); DispatchMessageW(&message);
    }
    MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
  }
}

// Runs the window thread's messages until the object is gone or the time is up.
template <class T>
bool PumpUntilGone(const std::weak_ptr<T>& object, ULONGLONG milliseconds = 10000) {
  const auto deadline = GetTickCount64() + milliseconds;
  while (!object.expired() && GetTickCount64() < deadline) {
    bool never = false;
    PumpUntil(never, 10);
  }
  return object.expired();
}

// The ids an icon reply lists as not read in time.
std::set<int64_t> Unread(const flutter::EncodableValue& value) {
  std::set<int64_t> ids;
  const auto* map = std::get_if<flutter::EncodableMap>(&value);
  const auto found = map ? map->find(flutter::EncodableValue(kRoutingIconsUnread)) : flutter::EncodableMap::const_iterator{};
  if (!map || found == map->end()) return ids;
  for (const auto& id : std::get<flutter::EncodableList>(found->second)) ids.insert(std::get<int64_t>(id));
  return ids;
}

// The icons an icon reply carries, by id.
std::set<int64_t> IconIds(const flutter::EncodableValue& value) {
  std::set<int64_t> ids;
  if (const auto* map = std::get_if<flutter::EncodableMap>(&value)) {
    for (const auto& [key, png] : *map) {
      if (const auto* id = std::get_if<int64_t>(&key); id && std::get_if<std::vector<uint8_t>>(&png)) ids.insert(*id);
    }
  }
  return ids;
}

// A method result that keeps what it got.
struct Reply {
  bool complete = false, failed = false;
  DWORD thread = 0;
  std::string error;
  flutter::EncodableValue value;
  std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> Result() {
    return std::make_unique<flutter::MethodResultFunctions<flutter::EncodableValue>>(
      [this](const flutter::EncodableValue* got) {
        thread = GetCurrentThreadId(); if (got) value = *got; complete = true;
      },
      [this](const std::string& code, const std::string&, const flutter::EncodableValue*) {
        thread = GetCurrentThreadId(); error = code; failed = complete = true;
      },
      [this] { failed = complete = true; });
  }
};

bool MakeShortcut(const std::wstring& shortcut, const std::wstring& target) {
  Microsoft::WRL::ComPtr<IShellLinkW> link;
  Microsoft::WRL::ComPtr<IPersistFile> file;
  return SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))) &&
      SUCCEEDED(link->SetPath(target.c_str())) && SUCCEEDED(link.As(&file)) && SUCCEEDED(file->Save(shortcut.c_str(), TRUE));
}

using elarni::test_fixture::FixtureJson;

std::string ReadFixtureFile(const std::wstring& path) {
  const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return {};
  std::string out;
  char chunk[4096];
  DWORD got = 0;
  while (ReadFile(file, chunk, static_cast<DWORD>(sizeof(chunk)), &got, nullptr) && got > 0) out.append(chunk, got);
  CloseHandle(file);
  return out;
}

std::wstring WideFromUTF8(const std::string& text) {
  return std::wstring(winrt::to_hstring(text));
}

void ReplayVersionFolderFixture() {
  const std::wstring relative = L"native\\elarni-domain\\tests\\fixtures\\version_folder_cases.json";
  std::string raw = ReadFixtureFile(relative);
  if (raw.empty()) {
    std::wstring here = WideFromUTF8(__FILE__);
    for (int up = 0; up < 3; ++up) {
      const auto sep = here.find_last_of(L"\\/");
      if (sep != std::wstring::npos) here.resize(sep);
    }
    raw = ReadFixtureFile(here + L"\\" + relative);
  }
  Require(!raw.empty(), "version_folder_cases.json fixture missing");
  size_t pos = 0;
  FixtureJson root;
  Require(elarni::test_fixture::Parse(raw, pos, root) && root.kind == FixtureJson::Kind::kObject,
      "version_folder_cases.json failed to parse");
  const auto& name_cases = root.fields.at("versionNameCases").items;
  Require(name_cases.size() >= 20, "version_folder_cases.json has fewer than 20 versionNameCases");
  for (const auto& entry : name_cases) {
    const auto name = WideFromUTF8(entry.fields.at("name").text);
    const bool expected = entry.fields.at("expected").flag;
    Require(elarni::version_folder::IsVersionName(name) == expected,
        "IsVersionName disagreed with version_folder_cases.json");
  }
  size_t windows_cases = 0;
  for (const auto& entry : root.fields.at("folderRuleCases").items) {
    if (entry.fields.at("platform").text != "windows") continue;
    ++windows_cases;
    const auto path = WideFromUTF8(entry.fields.at("path").text);
    const auto& exp_root_field = entry.fields.at("expectedCandidateRoot");
    const auto& exp_folder_field = entry.fields.at("expectedFolder");
    const std::wstring expected_root = exp_root_field.kind == FixtureJson::Kind::kString
        ? WideFromUTF8(exp_root_field.text) : std::wstring{};
    const std::wstring expected_folder = exp_folder_field.kind == FixtureJson::Kind::kString
        ? WideFromUTF8(exp_folder_field.text) : std::wstring{};
    const auto& dir = entry.fields.at("directory");
    const std::string status = dir.fields.at("status").text;
    std::vector<std::wstring> entries;
    if (status == "entries") {
      for (const auto& item : dir.fields.at("entries").items) entries.push_back(WideFromUTF8(item.text));
    }
    Require(elarni::version_folder::CandidateRoot(path, elarni::version_folder::WindowsOptions()) == expected_root,
        ("CandidateRoot disagreed for " + entry.fields.at("name").text).c_str());
    const auto got = elarni::version_folder::VersionFolderRule(
        path, elarni::version_folder::WindowsOptions(),
        [&](const std::wstring& root_dir, auto&& on_entry) {
          Require(root_dir == expected_root, "VersionFolderRule listed unexpected root");
          if (status != "entries") return false;
          for (const auto& name : entries) {
            if (!on_entry(name)) break;
          }
          return true;
        });
    Require(got == expected_folder, ("VersionFolderRule disagreed for " + entry.fields.at("name").text).c_str());
  }
  Require(windows_cases > 0, "version_folder_cases.json contained no windows cases");
  Require(ExecutableRule(L"C:\\Tools\\1.0\\tool.exe") == L"C:\\Tools\\1.0\\tool.exe" &&
          VersionsRule(L"C:\\Tools\\1.0\\tool.exe").empty(),
      "a shallow version folder widened to C:\\Tools\\");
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
      Require(!app.contains(EncodableValue("iconPng")) && !app.contains(EncodableValue(kRoutingIconSource)),
          "imported path requested file metadata");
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
    const auto claude = versions + L"\\claude-code", node = versions + L"\\node", mixed = versions + L"\\Mixed",
        nested = versions + L"\\nested";
    const std::wstring version_folders[] = {versions, claude, claude + L"\\2.1.309", claude + L"\\2.1.309\\9078b9c1d466",
        claude + L"\\2.1.317", claude + L"\\2.1.317\\a33aa5518497", node, node + L"\\22.1.0", mixed, mixed + L"\\1.0",
        mixed + L"\\plugins", nested, nested + L"\\1.0", nested + L"\\1.1", nested + L"\\1.0\\2.0",
        nested + L"\\1.0\\plugins"};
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
    // A saved folder rule ending in a separator must check its own folder first and never bypass a mixed parent.
    const auto nested_mixed_folder = UpdateProofRule(nested + L"\\1.0\\2.0\\");
    const auto nested_clean_folder = UpdateProofRule(nested + L"\\1.0\\");
    // "Add to list" of a connection asks for one program's rule, off the window thread.
    auto rules_lookup = std::make_shared<RoutingApplicationLookup>();
    Reply versioned, exact;
    rules_lookup->Rule(version_files[1], versioned.Result());
    rules_lookup->Rule(version_files[3], exact.Result());
    PumpUntil(versioned.complete);
    PumpUntil(exact.complete);
    rules_lookup->Stop();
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
    Require(nested_mixed_folder.empty(), "a saved folder rule bypassed a mixed parent directory");
    Require(nested_clean_folder == nested + L"\\", "a saved folder rule in a clean version directory did not widen");
    ReplayVersionFolderFixture();
    std::puts("PASS apps in version folders, such as Claude Code, match every version");
    const auto* offered = std::get_if<std::string>(&versioned.value);
    Require(versioned.complete && !versioned.failed && versioned.thread == foreground && offered &&
            *offered == RoutingUTF8((claude + L"\\").c_str()) &&
            exact.complete && !exact.failed && exact.value.IsNull(),
        "one program's rule was not offered on the window thread");
    std::puts("PASS one program's path gets the rule the app list gives it, without the list");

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
      // Windows may name this folder by its short 8.3 path; a shortcut answers with the long one.
      wchar_t short_temp[MAX_PATH]{}, temp[MAX_PATH]{};
      Require(GetTempPathW(MAX_PATH, short_temp) > 0 && GetLongPathNameW(short_temp, temp, MAX_PATH) > 0, "no temporary folder");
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

    // Windows reports a program under the path that started it; one started through its short 8.3
    // path is listed by its long one, once.
    {
      wchar_t temp[MAX_PATH]{}, long_temp[MAX_PATH]{}, system[MAX_PATH]{};
      Require(GetTempPathW(MAX_PATH, temp) > 0 && GetLongPathNameW(temp, long_temp, MAX_PATH) > 0 &&
          GetSystemDirectoryW(system, MAX_PATH) > 0, "no temporary folder");
      const std::wstring folder = std::wstring(long_temp) + L"elarni short path check " + std::to_wstring(GetCurrentProcessId());
      const std::wstring program = folder + L"\\a program with a long name.exe";
      const bool made = CreateDirectoryW(folder.c_str(), nullptr) &&
          CopyFileW((std::wstring(system) + L"\\cmd.exe").c_str(), program.c_str(), FALSE);
      wchar_t short_path[MAX_PATH]{};
      const bool shortened = made && GetShortPathNameW(program.c_str(), short_path, MAX_PATH) > 0;
      STARTUPINFOW startup{sizeof(startup)};
      PROCESS_INFORMATION process{};
      // Suspended: it is listed without running.
      const bool started = shortened && CreateProcessW(short_path, nullptr, nullptr, nullptr, FALSE,
          CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
      const auto running = started ? RunningApplications() : flutter::EncodableList{};
      if (started) {
        TerminateProcess(process.hProcess, 0);
        WaitForSingleObject(process.hProcess, 10000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
      }
      // A Run value saved while the app ran under its short path still starts this app, and only it.
      const std::wstring other = folder + L"\\a program with another name.exe";
      wchar_t short_other[MAX_PATH]{};
      // The folder by its long name, the file by its short one; both have a short name that differs.
      const std::wstring half_short = folder + (shortened ? wcsrchr(short_path, L'\\') : L"");
      const bool paired = shortened && _wcsicmp(half_short.c_str(), program.c_str()) != 0 && _wcsicmp(half_short.c_str(), short_path) != 0 &&
          CopyFileW(program.c_str(), other.c_str(), FALSE) &&
          GetShortPathNameW(other.c_str(), short_other, MAX_PATH) > 0 && _wcsicmp(short_path, short_other) != 0;
      // A junction, which needs no privilege, leads to the program too, but is not the app's path.
      const std::wstring link = folder + L" link";
      const std::wstring linked = link + (shortened ? wcsrchr(short_path, L'\\') : L"");
      const bool joined = paired && _wsystem((L"mklink /J \"" + link + L"\" \"" + folder + L"\" >nul").c_str()) == 0 &&
          GetFileAttributesW(linked.c_str()) != INVALID_FILE_ATTRIBUTES;
      bool flagged = true;
      const bool recognised = paired && IsLaunchCommand(LaunchCommand(short_path, false), program, &flagged) && !flagged &&
          IsLaunchCommand(LaunchCommand(short_path, true), program, &flagged) && flagged &&
          IsLaunchCommand(LaunchCommand(half_short, false), program);
      const std::wstring quoted = LaunchCommand(short_path, false);
      const bool foreign = paired && (IsLaunchCommand(LaunchCommand(short_other, false), program) ||
          IsLaunchCommand(LaunchCommand(short_other, true), program) || IsLaunchCommand(short_path, program) ||
          IsLaunchCommand(std::wstring(short_path) + L" --hidden", program) || IsLaunchCommand(quoted + L" --minimized", program) ||
          IsLaunchCommand(quoted + L" --hidden --hidden", program) || IsLaunchCommand(quoted + L" --HIDDEN", program) ||
          IsLaunchCommand(quoted + L"--hidden", program) || IsLaunchCommand(quoted + L" ", program) ||
          IsLaunchCommand(L"\"" + std::wstring(short_path), program) || IsLaunchCommand(LaunchCommand(half_short + L"\\", false), program) ||
          IsLaunchCommand(LaunchCommand(linked, false), program) || IsLaunchCommand(LaunchCommand(linked, true), program));
      RemoveDirectoryW(link.c_str());
      DeleteFileW(other.c_str());
      DeleteFileW(program.c_str());
      RemoveDirectoryW(folder.c_str());
      Require(paired, "could not make two programs with short paths that differ from the long ones");
      Require(joined, "could not reach the program through a junction");
      Require(recognised, "launch at login does not know its Run value by the app's short path");
      Require(!foreign, "launch at login takes a short path's Run value that is not its own");
      Require(started, "could not start a program through its short path");
      Require(LongPath(program) == program && LongPath(L"C:\\no such folder\\GONE~1.EXE") == L"C:\\no such folder\\GONE~1.EXE",
          "a path without short names, or one that is gone, changed");
      Require(std::count_if(running.begin(), running.end(), [&](const EncodableValue& app) {
        return std::get<std::string>(std::get<flutter::EncodableMap>(app).at(EncodableValue("process"))) == RoutingUTF8(program.c_str());
      }) == 1, "a program started through its short path was not listed by its long one");
    }
    std::puts("PASS a program started through its short 8.3 path is listed by its long one");
    std::puts("PASS launch at login knows its Run value by the app's short path, and no other program's");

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
    wchar_t self_path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self_path, MAX_PATH);
    const auto self_rule = RoutingUTF8(ExecutableRule(self_path).c_str());
    Reply listed;
    lookup->Load({EncodableValue("C:\\local\\saved.exe"), EncodableValue("\\\\server.invalid\\share\\saved.exe")},
        listed.Result());
    Require(!listed.complete, "metadata call blocked for completion on the window thread");
    PumpUntil(listed.complete);
    if (!listed.complete || listed.failed) std::fprintf(stderr,
        "Lookup completion=%d failed=%d reply_thread=%lu foreground=%lu error=%s icon_calls=%d\n",
        listed.complete, listed.failed, listed.thread, foreground, listed.error.c_str(), icon_calls.load());
    Require(listed.complete && !listed.failed && listed.thread == foreground,
        "lookup did not reply on its original window thread");
    Require(icon_calls == 0, "the list read icons before it replied");
    std::puts("PASS metadata work is asynchronous, completion returns to the window thread, and the list reads no icon");
    bool running_marked = false, service_marked = false, saved_icons = false;
    int64_t self_icon = -1, other_icon = -1;
    std::string other_process;
    for (const auto& app : std::get<flutter::EncodableList>(listed.value)) {
      const auto& map = std::get<flutter::EncodableMap>(app);
      const auto& process = std::get<std::string>(map.at(EncodableValue("process")));
      const auto running = map.find(EncodableValue("running"));
      const auto icon = map.find(EncodableValue("iconId"));
      // Store apps keep their logos in the list.
      Require(!map.contains(EncodableValue(kRoutingIconSource)) &&
              (!map.contains(EncodableValue("iconPng")) || process.find("WindowsApps") != std::string::npos),
          "a listed program carried its icon or its icon's file");
      if (running != map.end() && std::get<bool>(running->second)) {
        running_marked = true;
        service_marked = service_marked || process.rfind("service:", 0) == 0;
      }
      saved_icons = saved_icons || (process.find("saved.exe") != std::string::npos && icon != map.end());
      if (icon == map.end()) continue;
      const auto id = std::get<int64_t>(icon->second);
      if (_stricmp(process.c_str(), self_rule.c_str()) == 0) self_icon = id;
      else if (other_icon < 0) { other_icon = id; other_process = process; }
    }
    Require(running_marked, "no program found only running was marked as running");
    Require(!service_marked, "a service was marked as running");
    std::puts("PASS programs found only running are marked, services are not");
    Require(!saved_icons, "a saved rule was given an icon");
    Require(self_icon > 0 && other_icon > 0, "listed programs got no icon ids");

    // Icons come by the list's ids, read on a thread of their own, and are kept for the next ask.
    Reply icons;
    lookup->Icons({EncodableValue(self_icon), EncodableValue(int64_t{1} << 40)}, icons.Result());
    PumpUntil(icons.complete);
    const auto* pngs = std::get_if<flutter::EncodableMap>(&icons.value);
    const auto self_png = pngs ? pngs->find(EncodableValue(self_icon)) : flutter::EncodableMap::const_iterator{};
    const auto* png = pngs && self_png != pngs->end() ? std::get_if<std::vector<uint8_t>>(&self_png->second) : nullptr;
    Require(icons.complete && !icons.failed && icons.thread == foreground && pngs && pngs->size() == 1 && png &&
            png->size() > 8 && (*png)[0] == 0x89 && (*png)[1] == 'P',
        "an icon id of the list did not get its PNG on the window thread");
    Require(icon_calls == 1 && icon_thread != foreground, "the icon was not read once, off the window thread");
    Reply again;
    lookup->Icons({EncodableValue(static_cast<int32_t>(self_icon))}, again.Result());
    PumpUntil(again.complete);
    const auto* kept = std::get_if<flutter::EncodableMap>(&again.value);
    Require(again.complete && kept && kept->size() == 1 && icon_calls == 1, "a read icon was read again");
    std::puts("PASS icons are read on their own thread by the list's ids, once");

    // A list is not held back by an icon being read, and gets ids for the same files.
    icon_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    icon_release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    list_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    list_release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Require(icon_entered && icon_release && list_entered && list_release, "fixture events unavailable");
    pause_next_icon = true;
    Reply slow, second;
    lookup->Icons({EncodableValue(other_icon)}, slow.Result());
    Require(WaitForSingleObject(icon_entered, 10000) == WAIT_OBJECT_0, "the icon reader did not reach pause");
    lookup->Load({}, second.Result());
    PumpUntil(second.complete);
    Require(second.complete && !second.failed && !slow.complete, "a list waited for an icon");
    SetEvent(icon_release);
    PumpUntil(slow.complete);
    const auto* slow_pngs = std::get_if<flutter::EncodableMap>(&slow.value);
    // The previous list's ids still get their icons while the new list travels.
    Reply previous;
    lookup->Icons({EncodableValue(self_icon)}, previous.Result());
    PumpUntil(previous.complete);
    const auto* previous_pngs = std::get_if<flutter::EncodableMap>(&previous.value);
    Require(slow.complete && slow_pngs && slow_pngs->size() == 1 && previous_pngs && previous_pngs->size() == 1,
        "an icon of the previous list was lost");
    std::puts("PASS a list is not held back by an icon being read");
    ResetEvent(icon_entered); ResetEvent(icon_release);

    // A request that waits longer than its limit gets the icons read by then and the ids not begun;
    // the reader skips the rest of it, and a request that expired in the queue is never read.
    // A short limit stands in for the 15 seconds.
    {
      auto hasty = std::make_shared<RoutingApplicationLookup>(std::chrono::milliseconds{1000});
      Reply hasty_list;
      hasty->Load({}, hasty_list.Result());
      PumpUntil(hasty_list.complete);
      std::vector<int64_t> ids;
      for (const auto& app : std::get<flutter::EncodableList>(hasty_list.value)) {
        const auto& map = std::get<flutter::EncodableMap>(app);
        const auto icon = map.find(EncodableValue("iconId"));
        if (icon != map.end() && ids.size() < 3) ids.push_back(std::get<int64_t>(icon->second));
      }
      Require(ids.size() == 3, "the list has fewer than three programs with icons");
      const int before = icon_calls;
      pause_icon_call = before + 2;
      Reply partial, queued;
      hasty->Icons({EncodableValue(ids[0]), EncodableValue(ids[1]), EncodableValue(ids[2])}, partial.Result());
      Require(WaitForSingleObject(icon_entered, 10000) == WAIT_OBJECT_0, "the second icon did not reach pause");
      hasty->Icons({EncodableValue(ids[2])}, queued.Result());
      PumpUntil(partial.complete, 5000);
      PumpUntil(queued.complete, 5000);
      // The first icon was read; the second was begun and is left out; the third was not begun.
      const bool early = partial.complete && IconIds(partial.value) == std::set<int64_t>{ids[0]} &&
          Unread(partial.value) == std::set<int64_t>{ids[2]};
      const bool waited = queued.complete && IconIds(queued.value).empty() &&
          Unread(queued.value) == std::set<int64_t>{ids[2]};
      // Even while the hung icon handler has NOT returned yet, a fresh reader reads later icons
      // and reuses the shared cache for the icon already read.
      Reply unstranded, after;
      hasty->Icons({EncodableValue(ids[2])}, unstranded.Result());
      PumpUntil(unstranded.complete);
      hasty->Icons({EncodableValue(ids[0])}, after.Result());
      PumpUntil(after.complete);
      const int read = icon_calls - before;
      SetEvent(icon_release);
      hasty->Stop();
      Require(early, "a request past its limit did not get the icon read by then and the ids not begun");
      Require(waited, "a request that expired in the queue did not list its ids as not begun");
      Require(unstranded.complete && IconIds(unstranded.value) == std::set<int64_t>{ids[2]} && Unread(unstranded.value).empty(),
          "a hung icon handler stranded later icons");
      Require(after.complete && IconIds(after.value) == std::set<int64_t>{ids[0]} && Unread(after.value).empty(),
          "a read icon did not come from the cache after a timeout");
      Require(read == 3, "the reader read an abandoned request or re-read a cached icon");
      std::puts("PASS a request past its limit retires a hung reader, unstranding later icons while keeping cached ones");
    }
    ResetEvent(icon_entered); ResetEvent(icon_release);

    pause_next_list = true;
    auto closing = std::make_shared<RoutingApplicationLookup>();
    bool released = false, busy_replied = false, failed = false;
    int late_replies = 0;
    std::string late_code;
    struct Receipt {
      bool& released;
      explicit Receipt(bool& value) : released(value) {}
      ~Receipt() { released = true; }
    };
    auto receipt = std::make_shared<Receipt>(released);
    auto late = std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
      [&, receipt](const EncodableValue*) { ++late_replies; },
      [&, receipt](const std::string& code, const std::string&, const EncodableValue*) { ++late_replies; late_code = code; },
      [&, receipt] { ++late_replies; });
    receipt.reset();
    closing->Load({}, std::move(late));
    Require(WaitForSingleObject(list_entered, 10000) == WAIT_OBJECT_0, "worker did not reach pause");
    auto duplicate = std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
      [&](const EncodableValue*) { failed = true; },
      [&](const std::string& code, const std::string&, const EncodableValue*) { busy_replied = code == "busy"; },
      [&] { failed = true; });
    closing->Load({}, std::move(duplicate));
    Require(busy_replied && !failed, "overlapping lookup was not bounded");
    std::puts("PASS overlapping metadata requests do not start unbounded workers");
    // One program's rule does not wait for a list being read.
    Reply held_rule;
    closing->Rule(L"\\\\server.invalid\\share\\app.exe", held_rule.Result());
    PumpUntil(held_rule.complete);
    Require(held_rule.complete && !held_rule.failed && held_rule.value.IsNull(), "a program's rule waited for the list");
    std::puts("PASS a program's rule is answered while a list is read");
    // Closing answers the open request at once, while the engine can take it, and never again.
    closing->Stop();
    const bool answered = late_replies == 1 && late_code == "closed" && released;
    const std::weak_ptr<RoutingApplicationLookup> closed = closing;
    closing.reset();
    SetEvent(list_release);
    // The list's work has ended: it held the lookup until then.
    Require(PumpUntilGone(closed), "the list's work did not end after the window closed");
    Require(answered && late_replies == 1, "closing the window did not answer an open list request exactly once");
    std::puts("PASS closing the window answers an open list request once and releases worker ownership");

    // Closing the window while an icon is read answers that request too, once.
    bool icon_released = false;
    int icon_replies = 0;
    std::string icon_code;
    auto icon_receipt = std::make_shared<Receipt>(icon_released);
    auto late_icon = std::make_unique<flutter::MethodResultFunctions<EncodableValue>>(
      [&, icon_receipt](const EncodableValue*) { ++icon_replies; },
      [&, icon_receipt](const std::string& code, const std::string&, const EncodableValue*) { ++icon_replies; icon_code = code; },
      [&, icon_receipt] { ++icon_replies; });
    icon_receipt.reset();
    Reply third;
    lookup->Load({}, third.Result());
    PumpUntil(third.complete);
    int64_t unread = -1;
    for (const auto& app : std::get<flutter::EncodableList>(third.value)) {
      const auto& map = std::get<flutter::EncodableMap>(app);
      const auto icon = map.find(EncodableValue("iconId"));
      if (icon == map.end()) continue;
      const auto& process = std::get<std::string>(map.at(EncodableValue("process")));
      // A file not read yet: neither this program nor the one read above.
      if (_stricmp(process.c_str(), self_rule.c_str()) != 0 && process != other_process) {
        unread = std::get<int64_t>(icon->second);
      }
    }
    pause_next_icon = true;
    const int before = icon_calls;
    lookup->Icons({EncodableValue(unread)}, std::move(late_icon));
    const bool paused = WaitForSingleObject(icon_entered, 10000) == WAIT_OBJECT_0;
    lookup->Stop();
    const bool icon_answered = icon_replies == 1 && icon_code == "closed" && icon_released;
    const std::weak_ptr<RoutingApplicationLookup> closed_icons = lookup;
    lookup.reset();
    SetEvent(icon_release);
    Require(PumpUntilGone(closed_icons), "the icon request did not end after the window closed");
    Require(unread > 0 && paused && icon_calls == before + 1, "the icon reader did not reach pause");
    Require(icon_answered && icon_replies == 1, "closing the window did not answer an open icon request exactly once");
    for (auto* event : {icon_entered, icon_release, list_entered, list_release}) CloseHandle(event);
    std::puts("PASS closing the window while an icon is read answers that request once");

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
    std::puts("24 native routing metadata checks passed");
  } catch (const std::exception& error) {
    std::fprintf(stderr, "FAIL %s\n", error.what()); return 1;
  } catch (...) { std::fputs("FAIL native routing metadata check\n", stderr); return 1; }
  winrt::uninit_apartment();
}
