#ifndef RUNNER_ROUTING_APPLICATIONS_H_
#define RUNNER_ROUTING_APPLICATIONS_H_

#include <flutter/encodable_value.h>
#include <flutter/method_result.h>
#include <chrono>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>
#include <winrt/base.h>

// The key of a listed local program's icon file in its entry. RoutingApplicationLookup::Load
// replaces it with an "iconId" before the list leaves; nothing reads the file before Icons.
inline constexpr char kRoutingIconSource[] = "iconSource";
// The key of the icon ids in an icon reply that were not read in time: ids the reader had not begun.
inline constexpr char kRoutingIconsUnread[] = "unread";
// Imported match strings get names without accessing their filesystem targets.
// `rule` replaces `path` as the match string; a running or listed local program's icon
// comes from `path` (kRoutingIconSource).
flutter::EncodableMap RoutingApplication(const std::wstring& path, bool running = false,
    const std::wstring& rule = {});
// The PNG of a local executable's icon, or none.
std::vector<uint8_t> ApplicationIcon(const std::wstring& path);
// The match string for a running or chosen local executable. Squirrel apps such as
// Discord run from <root>\app-<version>\, which each update replaces, and start
// through <root>\Update.exe or a stub, so they match their whole <root>\ folder.
std::wstring ExecutableRule(const std::wstring& path);
// For a saved rule or a program's path, the rule the app list gives that program, when it is
// another: the install folder of a Squirrel app, a folder of versions, a Store app's package.
// "Add to list" saves it. The saved rule matches every version too: the core compares paths
// without version numbers.
std::wstring UpdateProofRule(const std::wstring& path);
// Running programs by their rules; svchost processes also by the services they run
// ("service:<name>", named by the service's display name).
flutter::EncodableList RunningApplications();
// Apps the shortcuts in folders (searched four levels deep) start, by their executables' rules
// and the shortcuts' names, leaving out uninstallers, setups and rules in seen, which it extends.
flutter::EncodableList ShortcutApplications(const std::vector<std::wstring>& folders, std::set<std::wstring>& seen);
// The Start menu's apps: the shortcuts of this user and of all users.
flutter::EncodableList StartMenuApplications(std::set<std::wstring>& seen);
// Installed Microsoft Store apps by their package family rules (WindowsApps\<name>_<publisher>\).
flutter::EncodableList PackagedApplications(std::set<std::wstring>& seen);

struct RoutingIconCache;
class RoutingIconReader;

class RoutingApplicationLookup : public std::enable_shared_from_this<RoutingApplicationLookup> {
 public:
  // icon_wait bounds how long an icon request waits for the reader; checks pass a short one.
  explicit RoutingApplicationLookup(std::chrono::milliseconds icon_wait = std::chrono::seconds{15})
      : icon_wait_(icon_wait) {}
  ~RoutingApplicationLookup();
  // The app list, without the programs' icons, which take most of its time: an entry whose
  // program has an icon carries an "iconId" for Icons. Store apps carry their logos.
  winrt::fire_and_forget Load(flutter::EncodableList selected,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  // The PNGs of the given icon ids of the last two lists, by id; other ids get none. One thread
  // of their own reads them, in order, so a list never waits for an icon. A request that waits
  // longer than icon_wait gets the icons read by then, and under kRoutingIconsUnread the ids the
  // reader had not begun; an id it began and did not finish in time is left out like a failed one.
  winrt::fire_and_forget Icons(flutter::EncodableList ids,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  // UpdateProofRule of a program's path, or null when the path is its rule.
  winrt::fire_and_forget Rule(std::wstring path,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  // Answers every request still open, while the engine can take the answers, and ends the reader.
  void Stop();
 private:
  using Result = std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>;
  // A request's result while it waits off the window thread; Stop answers it if it still waits.
  struct OpenReply {
    explicit OpenReply(Result value) : result(std::move(value)) {}
    Result result;
  };
  std::shared_ptr<OpenReply> Hold(Result result);
  // Accessed only on the originating window apartment.
  std::vector<std::weak_ptr<OpenReply>> open_;
  std::chrono::milliseconds icon_wait_;
  bool shutdown_ = false;
  bool busy_ = false;
  int64_t next_icon_ = 1;
  // The icon files of the last two lists: each list's first id and its files in id order.
  std::pair<int64_t, std::vector<std::wstring>> icon_files_[2];
  std::shared_ptr<RoutingIconCache> icon_cache_;
  std::shared_ptr<RoutingIconReader> reader_;
};
#endif
