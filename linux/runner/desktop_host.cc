#include "desktop_host.h"
#include "elarni_camera.h"
#include "../../native/shared/version_folder.h"
#include "open_url_guard.h"

#include <libayatana-appindicator/app-indicator.h>
#include <gmodule.h>
#include <gio/gdesktopappinfo.h>
#include <glib/gstdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#ifndef ELARNI_BUILD
#error "ELARNI_BUILD names the app build (linux/runner/CMakeLists.txt)."
#endif

// A start hidden in the tray waits for a status-notifier host to take the indicator's icon
// (tray_wait_start).
struct TrayWait {
  gpointer indicator = nullptr;
  guint timer = 0;
  gulong handler = 0;
  void (*show)(gpointer) = nullptr;
  gpointer data = nullptr;
};

struct DesktopHost {
  GtkApplication* app;
  GtkWindow* window;
  FlBinaryMessenger* messenger = nullptr;
  FlMethodChannel* desktop;
  FlMethodChannel* platform;
  AppIndicator* indicator = nullptr;
  GtkWidget* menu = nullptr;
  GtkWidget* state = nullptr;
  GtkWidget* connect = nullptr;
  GtkWidget* disconnect = nullptr;
  GDBusConnection* system_bus = nullptr;
  guint sleep_subscription = 0;
  ElarniCamera* camera = nullptr;
  GCancellable* host_cancellable = nullptr;
  GCancellable* apps_cancellable = nullptr;
  gpointer apps_job = nullptr;
  guint apps_idle = 0;
  std::string icon;
  // The tray icon's look Dart chose; busy alternates the off and connected icons every 600 ms.
  std::string tray_look;
  guint tray_blink = 0;
  bool tray_blink_on = false;
  std::vector<std::string> links;
  // A quit request has been sent to Dart (from the tray's Quit, Ctrl+Q, or a close without a tray)
  // and has not been cancelled yet; extra closes while Dart is confirming are ignored.
  bool quitting = false;
  // One programmatic gtk_window_close is queued for the quit above and must pass through to Flutter.
  bool quit_pending = false;
  // A start hidden in the tray waits for a tray host to take the icon.
  TrayWait tray_wait;
};

namespace {
// Whether the runner speaks Russian. As Flutter resolves the app's language from
// the same list, the first English or Russian entry decides, until the app reports
// the language it resolved, which Settings can choose.
int chosen_russian = -1;
bool russian_interface() {
  if (chosen_russian >= 0) return chosen_russian == 1;
  static const bool russian = [] {
    for (const gchar* const* name = g_get_language_names(); *name; ++name) {
      auto is = [&](const char* code) { return strncmp(*name, code, 2) == 0 && ((*name)[2] == '\0' || strchr("_.@", (*name)[2])); };
      if (is("ru") || is("en")) return is("ru");
    }
    return false;
  }();
  return russian;
}
const char* localized(const char* english, const char* russian) { return russian_interface() ? russian : english; }
// The tray actions, in menu order after the state line and its separator.
const char* tray_label(int index) {
  static const char* const labels[][2] = {{"Show Elarni", "Показать Elarni"}, {"Connect", "Подключить"},
      {"Disconnect", "Отключить"}, {"Quit Elarni", "Выйти из Elarni"}};
  return localized(labels[index][0], labels[index][1]);
}
// The Russian form for a count: 0 for one (1, 21), 1 for few (2-4, 22-24), 2 for many.
constexpr int russian_plural_form(int count) {
  return count % 10 == 1 && count % 100 != 11 ? 0
      : count % 10 >= 2 && count % 10 <= 4 && (count % 100 < 12 || count % 100 > 14) ? 1 : 2;
}
static_assert(russian_plural_form(1) == 0 && russian_plural_form(21) == 0 && russian_plural_form(11) == 2 &&
    russian_plural_form(3) == 1 && russian_plural_form(13) == 2 && russian_plural_form(1024) == 1 && russian_plural_form(5) == 2,
    "Russian plural forms");
// The tray line names the tunnel state Dart sends as a code.
const char* tray_state(const char* state) {
  static const std::map<std::string, const char*> russian = {
      {"disconnected", "отключено"}, {"preparing", "подготовка"}, {"prepared", "подготовлено"},
      {"connecting", "подключение"}, {"connected", "подключено"}, {"disconnecting", "отключение"},
      {"reasserting", "восстановление связи"}, {"reconnecting", "переподключение"},
      {"invalid", "требуется настройка"}, {"failed", "ошибка подключения"},
      {"connected, no traffic", "подключено, нет трафика"},
      {"connected, transfers cut off", "подключено, передача обрывается"},
      {"server not used", "сервер не используется"}};
  const auto found = russian.find(state);
  return russian_interface() && found != russian.end() ? found->second : state;
}
// The tray icon file, beside elarni.png, for a look Dart sends; nullptr for an unknown one. Busy starts on off.
const char* tray_icon_file(const char* look) {
  static const std::map<std::string, const char*> files = {{"on", "elarni.png"}, {"off", "elarni-tray-off.png"},
      {"busy", "elarni-tray-off.png"}, {"warning", "elarni-tray-warning.png"}, {"failed", "elarni-tray-failed.png"}};
  const auto found = files.find(look);
  return found == files.end() ? nullptr : found->second;
}
void show_tray_icon(DesktopHost* host, const char* look, const char* description) {
  g_autofree char* directory = g_path_get_dirname(host->icon.c_str());
  g_autofree char* path = g_build_filename(directory, tray_icon_file(look), nullptr);
  app_indicator_set_icon_full(host->indicator, path, description);
}
gboolean blink_tray(gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  host->tray_blink_on = !host->tray_blink_on;
  g_autofree char* description = g_strdup(app_indicator_get_icon_desc(host->indicator));
  show_tray_icon(host, host->tray_blink_on ? "on" : "off", description);
  return G_SOURCE_CONTINUE;
}
void fail(FlMethodCall* call, const char* code) {
  fl_method_call_respond_error(call, code, nullptr, nullptr, nullptr);
}
void success(FlMethodCall* call, FlValue* value = nullptr) {
  fl_method_call_respond_success(call, value, nullptr);
}
FlValue* field(FlValue* args, const char* name, FlValueType type) {
  if (!args || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) return nullptr;
  auto* value = fl_value_lookup_string(args, name);
  return value && fl_value_get_type(value) == type ? value : nullptr;
}
const char* text_field(FlValue* args, const char* name, size_t limit) {
  auto* value = field(args, name, FL_VALUE_TYPE_STRING);
  if (!value) return nullptr;
  const char* text = fl_value_get_string(value);
  return strlen(text) <= limit ? text : nullptr;
}
const char* localized_text_field(FlValue* args, const char* name, size_t limit) {
  const char* text = text_field(args, name, limit);
  if (!text || !*text || !g_utf8_validate(text, -1, nullptr)) return nullptr;
  for (const unsigned char* p = reinterpret_cast<const unsigned char*>(text); *p; ++p) {
    if (*p < 0x20 || *p == 0x7f) return nullptr;
  }
  return text;
}
void notify(FlMethodChannel* channel, const char* method, FlValue* value) {
  fl_method_channel_invoke_method(channel, method, value, nullptr, nullptr, nullptr);
}
std::string config_path(const char* leaf) {
  return std::string(g_get_user_config_dir()) + "/" + leaf;
}
bool write_private(const std::string& path, const char* text, size_t length) {
  g_autofree char* directory = g_path_get_dirname(path.c_str());
  if (g_mkdir_with_parents(directory, 0700) != 0) return false;
  // GLib's own temporary file is "<name>.XXXXXX", which passes NAME_MAX for a long save name.
  g_autofree char* temporary = g_build_filename(directory, ".elarni-XXXXXX", nullptr);
  const int file = g_mkstemp_full(temporary, O_WRONLY, 0600);
  if (file < 0) return false;
  bool written = true;
  for (size_t done = 0; written && done < length;) {
    const ssize_t count = write(file, text + done, length - done);
    if (count < 0 && errno == EINTR) continue;
    written = count > 0;
    if (written) done += count;
  }
  written = fsync(file) == 0 && written;
  written = close(file) == 0 && written;
  if (written && g_rename(temporary, path.c_str()) == 0) return true;
  g_unlink(temporary);
  return false;
}
std::string executable() {
  g_autofree char* path = g_file_read_link("/proc/self/exe", nullptr);
  std::string result = path ? path : "";
  // An upgrade renames the next release over the running binary; the kernel then
  // reports "<path> (deleted)", while the installed path is what later runs need.
  const std::string deleted = " (deleted)";
  if (result.size() > deleted.size() &&
      result.compare(result.size() - deleted.size(), deleted.size(), deleted) == 0 &&
      !g_file_test(result.c_str(), G_FILE_TEST_EXISTS))
    result.resize(result.size() - deleted.size());
  return result;
}
// What a later login starts. An AppImage runs from a mount that is gone after exit, so
// that is the image file; APPDIR must hold this binary, so an AppImage that merely
// launched Elarni is not taken.
std::string launcher() {
  std::string binary = executable();
  const char* image = g_getenv("APPIMAGE");
  const char* mount = g_getenv("APPDIR");
  if (image && mount && g_path_is_absolute(image) && g_file_test(image, G_FILE_TEST_IS_REGULAR) &&
      g_str_has_prefix(binary.c_str(), (std::string(mount) + "/").c_str()))
    return image;
  return binary;
}
std::string desktop_exec(const std::string& path) {
  std::string quoted = "\"";
  for (char ch : path) {
    if (ch == '"' || ch == '\\' || ch == '`' || ch == '$') quoted += '\\';
    if (ch == '%') quoted += '%';
    quoted += ch;
  }
  return quoted + "\"";
}
// The autostart entry's Exec: the launcher, with --hidden for the start hidden in the tray.
std::string login_exec(const std::string& path, bool hidden) {
  return desktop_exec(path) + (hidden ? " --hidden" : "");
}
// How long a start hidden in the tray waits for a status-notifier host to take the icon. At login
// the watcher (KDE, GNOME's AppIndicator extension, waybar) may come up after the autostart
// entries, and its registration can take seconds on a loaded session.
constexpr guint kTrayHostWaitMs = 20000;
// Whether the autostart entry starts this copy, and whether hidden in the tray. As on Windows, an
// entry for a moved or replaced copy, or with another argument, does not start this one. The entry
// is the only store of the hidden start too.
struct LoginEntry {
  bool enabled = false;
  bool hidden = false;
};
LoginEntry login_entry() {
  g_autoptr(GKeyFile) entry = g_key_file_new();
  if (!g_key_file_load_from_file(entry, config_path("autostart/com.elarni.Elarni.desktop").c_str(), G_KEY_FILE_NONE, nullptr) ||
      g_key_file_get_boolean(entry, "Desktop Entry", "Hidden", nullptr))
    return {};
  g_autofree char* exec = g_key_file_get_string(entry, "Desktop Entry", "Exec", nullptr);
  if (!exec) return {};
  const std::string base = desktop_exec(launcher());
  const bool hidden = base + " --hidden" == exec;
  return {hidden || base == exec, hidden};
}
// The Exec a registration writes. Without a "hidden" argument, as from elarni-cli, the current
// choice of the hidden start stays.
std::string registered_exec(const std::string& binary, FlValue* hidden) {
  return login_exec(binary, hidden ? fl_value_get_bool(hidden) : login_entry().hidden);
}
FlValue* system_info() {
  auto* value = fl_value_new_map();
  struct utsname name{};
  uname(&name);
  struct sysinfo info{};
  sysinfo(&info);
  fl_value_set_string_take(value, "os", fl_value_new_string("Linux"));
  fl_value_set_string_take(value, "architecture", fl_value_new_string(name.machine));
  fl_value_set_string_take(value, "processorCount", fl_value_new_int(sysconf(_SC_NPROCESSORS_CONF)));
  fl_value_set_string_take(value, "activeProcessorCount", fl_value_new_int(sysconf(_SC_NPROCESSORS_ONLN)));
  fl_value_set_string_take(value, "physicalMemoryBytes", fl_value_new_int(static_cast<int64_t>(info.totalram) * info.mem_unit));
  const LoginEntry login = login_entry();
  fl_value_set_string_take(value, "launchAtLoginStatus", fl_value_new_string(login.enabled ? "enabled" : "notRegistered"));
  fl_value_set_string_take(value, "launchHidden", fl_value_new_bool(login.hidden));
  return value;
}
// The entry points of the camera module (elarni_camera.h).
struct CameraModule {
  decltype(&elarni_camera_open) open = nullptr;
  decltype(&elarni_camera_frame) frame = nullptr;
  decltype(&elarni_camera_close) close = nullptr;
};
// Whether the camera module at path loads and comes from this runner's build. It does not where
// GStreamer, or a symbol of it the module uses, is missing, nor after an upgrade replaced it under
// this runner.
bool load_camera_module(const char* path, CameraModule& module, const char* build = ELARNI_BUILD) {
  // Eager binding: a GStreamer that lacks a symbol fails here, not at the first frame.
  GModule* library = g_module_open(path, G_MODULE_BIND_LOCAL);
  if (!library) { g_debug("No camera: %s", g_module_error()); return false; }
  CameraModule found;
  decltype(&elarni_camera_build) module_build = nullptr;
  if (!g_module_symbol(library, "elarni_camera_build", reinterpret_cast<gpointer*>(&module_build)) ||
      !g_module_symbol(library, "elarni_camera_open", reinterpret_cast<gpointer*>(&found.open)) ||
      !g_module_symbol(library, "elarni_camera_frame", reinterpret_cast<gpointer*>(&found.frame)) ||
      !g_module_symbol(library, "elarni_camera_close", reinterpret_cast<gpointer*>(&found.close))) {
    g_debug("No camera: %s", g_module_error());
    g_module_close(library);
    return false;
  }
  if (strcmp(module_build(), build) != 0) {
    g_debug("No camera: %s is from build %s, this runner from %s", path, module_build(), build);
    g_module_close(library);
    return false;
  }
  g_module_make_resident(library);
  g_debug("Camera module loaded from %s", path);
  module = found;
  return true;
}
// The camera module beside the runner at program; empty when that path is unknown or relative,
// as a module found from the working directory could be anyone's.
std::string camera_module_path(const std::string& program) {
  if (!g_path_is_absolute(program.c_str())) return "";
  g_autofree char* directory = g_path_get_dirname(program.c_str());
  g_autofree char* path = g_build_filename(directory, "lib", "libelarni_camera.so", nullptr);
  return path;
}
// The camera module beside the runner's libraries, opened at the first camera call and kept.
const CameraModule* camera_module() {
  static CameraModule module;
  static const bool loaded = [] {
    const std::string path = camera_module_path(executable());
    if (path.empty()) { g_debug("No camera: the runner's own path is unknown"); return false; }
    return load_camera_module(path.c_str(), module);
  }();
  return loaded ? &module : nullptr;
}
void stop_camera(DesktopHost* host) {
  if (host->camera) camera_module()->close(host->camera);
  host->camera = nullptr;
}
void camera_frame(DesktopHost* host, FlMethodCall* call) {
  // Without the module, as without GStreamer, the answer is the one for a system without a camera.
  const CameraModule* camera = camera_module();
  if (!camera) { fail(call, "camera_unavailable"); return; }
  if (!host->camera) {
    host->camera = camera->open();
    if (!host->camera) { fail(call, "camera_unavailable"); return; }
  }
  gboolean failed = FALSE;
  g_autoptr(GBytes) frame = camera->frame(host->camera, &failed);
  if (failed) { stop_camera(host); fail(call, "camera_unavailable"); return; }
  if (!frame) { success(call); return; }
  gsize size = 0;
  const auto* data = static_cast<const uint8_t*>(g_bytes_get_data(frame, &size));
  if (size == 0 || size > 8 * 1024 * 1024) { fail(call, "camera_unavailable"); return; }
  g_autoptr(FlValue) value = fl_value_new_uint8_list(data, size);
  success(call, value);
}
// The rule for a running or listed executable, and the app's name when the rule is a folder. Snap
// apps run from /snap/<name>/<revision>/, which each refresh replaces, so they match /snap/<name>/.
// Apps that keep each version beside the previous one, such as Claude Code
// (~/.local/share/claude/versions/<version>), match that folder of versions when it holds nothing
// else: the nearest version among the file and its four parents.
std::string application_rule(const std::string& path, std::string& name) {
  if (path.compare(0, 6, "/snap/") == 0) {
    const auto snap = path.find('/', 6);
    const auto revision_end = snap == std::string::npos ? snap : path.find('/', snap + 1);
    if (snap == std::string::npos || snap == 6 || revision_end == std::string::npos) return path;
    auto revision = path.substr(snap + 1, revision_end - snap - 1);
    if (!revision.empty() && revision[0] == 'x') revision.erase(0, 1);
    if (revision.empty() || revision.find_first_not_of("0123456789") != std::string::npos) return path;
    name = path.substr(6, snap - 6);
    return path.substr(0, snap + 1);
  }
  const std::string folder = elarni::version_folder::VersionFolderRule(
      path, elarni::version_folder::LinuxOptions(),
      [](const std::string& root, auto&& on_entry) {
        GDir* dir = g_dir_open(root.c_str(), 0, nullptr);
        if (!dir) return false;
        while (const char* entry = g_dir_read_name(dir)) {
          if (!on_entry(std::string(entry))) break;
        }
        g_dir_close(dir);
        return true;
      });
  if (folder.empty()) return path;
  const std::string root = folder.substr(0, folder.size() - 1);
  g_autofree char* base = g_path_get_basename(root.c_str());
  g_autofree char* owner = g_path_get_dirname(root.c_str());
  g_autofree char* owner_name = g_path_get_basename(owner);
  name = strcmp(base, "versions") == 0 ? owner_name : base;
  return folder;
}
// A small regular file, read without following a final link or waiting on a pipe: a process
// controls what its root holds.
std::string read_small(const std::string& path, size_t limit) {
  const int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return "";
  std::string data;
  struct stat info{};
  if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode)) {
    char buffer[4096];
    ssize_t count;
    while (data.size() < limit && (count = read(fd, buffer, sizeof(buffer))) > 0) data.append(buffer, count);
    if (data.size() > limit) data.resize(limit);
  }
  close(fd);
  return data;
}
// Reverse-DNS names of letters, digits, "_" and "-", as Vendor/Xray-core/common/net checks them.
bool flatpak_id(const std::string& id) {
  if (id.empty() || id.size() > 255 || id.front() == '.' || id.back() == '.' || id.find("..") != std::string::npos ||
      id.find('.') == std::string::npos)
    return false;
  return id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == std::string::npos;
}
// /proc; the host test uses a fake tree.
std::string proc_root = "/proc";
// A Flatpak app's processes run in its sandbox, from /app paths the host does not have. The core
// names them as xdg-desktop-portal does: the [Application] name in the sandbox's /.flatpak-info.
std::string flatpak_app(const char* pid) {
  const auto info = read_small(proc_root + "/" + pid + "/root/.flatpak-info", 65536);
  if (info.empty()) return "";
  g_autoptr(GKeyFile) file = g_key_file_new();
  if (!g_key_file_load_from_data(file, info.data(), info.size(), G_KEY_FILE_NONE, nullptr)) return "";
  g_autofree char* id = g_key_file_get_string(file, "Application", "name", nullptr);
  return id && flatpak_id(id) ? id : "";
}
// An AppImage runs from a mount that changes each start; its runtime sets APPIMAGE to the image
// file and APPDIR to the mount, which must hold the program.
std::string running_appimage(const char* pid, const std::string& program) {
  const auto environment = read_small(proc_root + "/" + pid + "/environ", 1 << 20);
  std::string image, mount;
  for (size_t start = 0; start < environment.size();) {
    auto end = environment.find('\0', start);
    if (end == std::string::npos) end = environment.size();
    const auto entry = environment.substr(start, end - start);
    if (entry.compare(0, 9, "APPIMAGE=") == 0) image = entry.substr(9);
    else if (entry.compare(0, 7, "APPDIR=") == 0) mount = entry.substr(7);
    start = end + 1;
  }
  while (!mount.empty() && mount.back() == '/') mount.pop_back();
  if (image.empty() || image[0] != '/' || mount.empty() || mount[0] != '/' ||
      program.compare(0, mount.size() + 1, mount + "/") != 0)
    return "";
  return image;
}
// An AppImage file carries "AI" and its type, 1 or 2, at byte 8.
bool appimage_file(const char* path) {
  const auto head = read_small(path, 11);
  return head.size() == 11 && head.compare(8, 2, "AI") == 0 && (head[10] == 1 || head[10] == 2);
}
// PNGs by icon, on the main thread. Every program without artwork has the same generic icon, and the
// tab asks for the whole list each time it opens. A new icon theme starts over.
std::map<std::string, std::string>& icon_pngs() {
  static std::map<std::string, std::string> pngs;
  static bool watching = false;
  if (!watching && gdk_screen_get_default()) {
    watching = true;
    g_signal_connect(gtk_icon_theme_get_default(), "changed",
        G_CALLBACK(+[](GtkIconTheme*, gpointer) { icon_pngs().clear(); }), nullptr);
  }
  return pngs;
}
void set_icon(FlValue* item, GIcon* icon, const char* path) {
  // Installed desktop entries provide their own artwork. For custom binaries,
  // use the file's native icon; failure simply leaves Flutter's app fallback.
  g_autoptr(GFile) file = path ? g_file_new_for_path(path) : nullptr;
  g_autoptr(GFileInfo) file_info = icon || !file ? nullptr : g_file_query_info(file,
      G_FILE_ATTRIBUTE_STANDARD_ICON, G_FILE_QUERY_INFO_NONE, nullptr, nullptr);
  if (!icon && file_info) icon = g_file_info_get_icon(file_info);
  if (!icon || !gdk_screen_get_default()) return;
  auto& pngs = icon_pngs();
  g_autofree gchar* key = g_icon_to_string(icon);
  auto kept = key ? pngs.find(key) : pngs.end();
  if (kept == pngs.end()) {
    std::string encoded;
    g_autoptr(GtkIconInfo) icon_info = gtk_icon_theme_lookup_by_gicon(
        gtk_icon_theme_get_default(), icon, 64, GTK_ICON_LOOKUP_FORCE_SIZE);
    g_autoptr(GdkPixbuf) pixbuf = icon_info ? gtk_icon_info_load_icon(icon_info, nullptr) : nullptr;
    g_autofree gchar* png = nullptr;
    gsize length = 0;
    if (pixbuf && gdk_pixbuf_save_to_buffer(pixbuf, &png, &length, "png", nullptr, nullptr) && length <= 65536) {
      encoded.assign(png, length);
    }
    if (!key) {
      if (!encoded.empty()) fl_value_set_string_take(item, "iconPng", fl_value_new_uint8_list(
          reinterpret_cast<const uint8_t*>(encoded.data()), encoded.size()));
      return;
    }
    if (pngs.size() >= 4096) pngs.clear();
    // An icon that could not be drawn is kept too, as empty, and not tried again.
    kept = pngs.emplace(key, std::move(encoded)).first;
  }
  if (!kept->second.empty()) {
    fl_value_set_string_take(item, "iconPng", fl_value_new_uint8_list(
        reinterpret_cast<const uint8_t*>(kept->second.data()), kept->second.size()));
  }
}
// An app for the list. The list is gathered off the main thread; its icons are made on it, as
// GTK's icon theme needs.
struct ListedApp {
  std::string name, process, suggested, icon_path;
  std::shared_ptr<GIcon> icon;
  // Found only among the running programs: no desktop entry names it.
  bool running = false;
};
using AppList = std::vector<ListedApp>;
std::shared_ptr<GIcon> icon_ref(GIcon* icon) {
  return {icon ? G_ICON(g_object_ref(icon)) : nullptr, [](GIcon* value) { if (value) g_object_unref(value); }};
}
// On the main thread.
FlValue* app_value(const ListedApp& app) {
  auto* item = fl_value_new_map();
  fl_value_set_string_take(item, "name", fl_value_new_string(app.name.c_str()));
  fl_value_set_string_take(item, "process", fl_value_new_string(app.process.c_str()));
  if (!app.suggested.empty()) fl_value_set_string_take(item, "suggested", fl_value_new_string(app.suggested.c_str()));
  if (app.suggested.empty()) set_icon(item, app.icon.get(), app.icon_path.empty() ? nullptr : app.icon_path.c_str());
  if (app.running) fl_value_set_string_take(item, "running", fl_value_new_bool(true));
  return item;
}
// An app the core names by more than a path: "flatpak:<app id>" or "appimage:<file>".
void add_rule(AppList& list, std::set<std::string>& seen, const char* name, const std::string& rule, GIcon* icon,
              const char* icon_path = nullptr) {
  if (rule.size() > 1024 || !g_utf8_validate(rule.c_str(), -1, nullptr) || !seen.insert(rule).second ||
      seen.size() > 4096)
    return;
  list.push_back({name, rule, {}, icon_path ? icon_path : "", icon_ref(icon)});
}
// An AppImage is named after its file, without the extension.
std::string appimage_name(const std::string& image) {
  g_autofree char* base = g_path_get_basename(image.c_str());
  std::string name = base;
  const auto dot = name.rfind('.');
  if (dot != std::string::npos && dot > 0 && g_ascii_strcasecmp(name.c_str() + dot, ".AppImage") == 0) name.resize(dot);
  return name;
}
// A Flatpak app is named by its exported desktop entry, if it has one.
void add_flatpak(AppList& list, std::set<std::string>& seen, const std::string& id) {
  g_autoptr(GDesktopAppInfo) entry = g_desktop_app_info_new((id + ".desktop").c_str());
  add_rule(list, seen, entry ? g_app_info_get_display_name(G_APP_INFO(entry)) : id.c_str(), "flatpak:" + id,
           entry ? g_app_info_get_icon(G_APP_INFO(entry)) : nullptr);
}
// Running and listed apps get a rule that follows updates; a saved rule is listed as saved.
void add_app(AppList& list, std::set<std::string>& seen, const char* name, const char* process, GIcon* icon = nullptr,
             bool follow_updates = false) {
  g_autofree char* canonical = process ? realpath(process, nullptr) : nullptr;
  if (!canonical || !*canonical || strlen(canonical) > 1024 || !g_utf8_validate(canonical, -1, nullptr)) return;
  if (follow_updates && appimage_file(canonical)) {
    const std::string image = canonical;
    add_rule(list, seen, name && *name ? name : appimage_name(image).c_str(), "appimage:" + image, icon, canonical);
    return;
  }
  std::string rule_name;
  const std::string rule = follow_updates ? application_rule(canonical, rule_name) : canonical;
  if (!seen.insert(rule).second || seen.size() > 4096) return;
  g_autofree char* base = g_path_get_basename(canonical);
  list.push_back({name && *name ? name : !rule_name.empty() ? rule_name.c_str() : base, rule, {}, canonical, icon_ref(icon)});
}
// Snap, Flatpak, env and script entries name a launcher that is never the
// running process image, so a rule for them would silently match nothing.
// Running instances of those apps are still listed from /proc below.
bool launcher(const char* path) {
  g_autofree char* real = path ? realpath(path, nullptr) : nullptr;
  if (!real) return false;
  g_autofree char* name = g_path_get_basename(real);
  for (const char* known : {"env", "flatpak", "snap"}) if (strcmp(name, known) == 0) return true;
  char head[2] = {};
  FILE* file = fopen(real, "rb");
  if (!file) return false;
  bool script = fread(head, 1, 2, file) == 2 && head[0] == '#' && head[1] == '!';
  fclose(file);
  return script;
}
// A file chosen in the picker must be the image the app runs as.
const char* chosen_application_error(const char* path) {
  if (strlen(path) > 1024 || !g_file_test(path, G_FILE_TEST_IS_REGULAR) || !g_file_test(path, G_FILE_TEST_IS_EXECUTABLE))
    return "invalid_applications";
  return launcher(path) ? "launcher_application" : nullptr;
}
// Runs off the main thread: desktop entries, running processes, then the saved rules.
AppList applications(const std::vector<std::string>& selected, GCancellable* cancellable = nullptr) {
  AppList list;
  std::set<std::string> seen;
  GList* apps = g_app_info_get_all();
  for (GList* item = apps; item; item = item->next) {
    if (cancellable && g_cancellable_is_cancelled(cancellable)) break;
    auto* app = G_APP_INFO(item->data);
    if (!g_app_info_should_show(app)) continue;
    // Flatpak exports name their app; their Exec is the flatpak launcher.
    g_autofree char* flatpak = G_IS_DESKTOP_APP_INFO(app)
        ? g_desktop_app_info_get_string(G_DESKTOP_APP_INFO(app), "X-Flatpak") : nullptr;
    if (flatpak) {
      if (flatpak_id(flatpak))
        add_rule(list, seen, g_app_info_get_display_name(app), std::string("flatpak:") + flatpak, g_app_info_get_icon(app));
      continue;
    }
    const char* command = g_app_info_get_executable(app);
    g_autofree char* resolved = command ? g_find_program_in_path(command) : nullptr;
    // "Exec=sh -c ..." and "Exec=firejail app" name a wrapper, not the app.
    g_autofree char* real = resolved ? realpath(resolved, nullptr) : nullptr;
    g_autofree char* base = real ? g_path_get_basename(real) : nullptr;
    bool wrapper = false;
    for (const char* known : {"sh", "bash", "dash", "zsh", "firejail"}) wrapper = wrapper || (base && strcmp(base, known) == 0);
    if (wrapper || launcher(resolved)) continue;
    add_app(list, seen, g_app_info_get_display_name(app), resolved, g_app_info_get_icon(app), true);
  }
  g_list_free_full(apps, g_object_unref);
  g_autoptr(GDir) proc = g_dir_open("/proc", 0, nullptr);
  if (proc) while (const char* pid = g_dir_read_name(proc)) {
    if (cancellable && g_cancellable_is_cancelled(cancellable)) break;
    if (strspn(pid, "0123456789") != strlen(pid)) continue;
    std::string path = std::string("/proc/") + pid + "/exe";
    g_autofree char* binary = g_file_read_link(path.c_str(), nullptr);
    if (!binary) continue;
    const auto id = flatpak_app(pid);
    if (!id.empty()) { add_flatpak(list, seen, id); continue; }
    if (!g_file_test(binary, G_FILE_TEST_IS_EXECUTABLE)) continue;
    const auto image = running_appimage(pid, binary);
    if (!image.empty()) {
      add_rule(list, seen, appimage_name(image).c_str(), "appimage:" + image, nullptr,
               g_file_test(image.c_str(), G_FILE_TEST_IS_REGULAR) ? image.c_str() : nullptr);
      continue;
    }
    // A program no desktop entry names is marked, so the app list shows it apart; an AppImage
    // file is an app of its own.
    const auto listed = list.size();
    add_app(list, seen, nullptr, binary, nullptr, true);
    if (list.size() > listed && list.back().process.compare(0, 9, "appimage:") != 0) list.back().running = true;
  }
  for (const auto& saved : selected) {
    if (cancellable && g_cancellable_is_cancelled(cancellable)) break;
    const char* path = saved.c_str();
    if (!g_path_is_absolute(path) || strlen(path) > 1024 || !g_utf8_validate(path, -1, nullptr)) continue;
    g_autofree char* name = g_path_get_basename(path);
    // A rule saved for one version, even one an update removed, is offered the rule that
    // follows updates.
    std::string rule_name;
    const auto suggested = application_rule(path, rule_name);
    if (suggested != path && seen.insert(path).second) {
      list.push_back({rule_name.empty() ? name : rule_name, path, suggested, {}, nullptr});
      continue;
    }
    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) || !g_file_test(path, G_FILE_TEST_IS_EXECUTABLE)) continue;
    add_app(list, seen, name, path);
  }
  return list;
}
// The app list is gathered on a worker thread, and its icons are made a few at a time on the main
// thread, so the window keeps drawing while hundreds of apps load.
struct ApplicationsJob {
  DesktopHost* host = nullptr;
  FlMethodCall* call = nullptr;
  GCancellable* cancellable = nullptr;
  std::vector<std::string> selected;
  AppList apps;
  size_t next = 0;
  FlValue* list = nullptr;
};
void cancel_applications(DesktopHost* host, const char* code) {
  if (!host) return;
  if (host->apps_cancellable) {
    g_cancellable_cancel(host->apps_cancellable);
    g_clear_object(&host->apps_cancellable);
  }
  if (host->apps_idle) {
    g_source_remove(host->apps_idle);
    host->apps_idle = 0;
    if (auto* job = static_cast<ApplicationsJob*>(host->apps_job)) {
      host->apps_job = nullptr;
      job->host = nullptr;
      if (job->call) {
        fail(job->call, code);
        g_clear_object(&job->call);
      }
      if (job->list) fl_value_unref(job->list);
      g_clear_object(&job->cancellable);
      delete job;
    }
    return;
  }
  if (auto* job = static_cast<ApplicationsJob*>(host->apps_job)) {
    host->apps_job = nullptr;
    job->host = nullptr;
    if (job->call) {
      fail(job->call, code);
      g_clear_object(&job->call);
    }
  }
}
gboolean add_application_icons(gpointer data) {
  auto* job = static_cast<ApplicationsJob*>(data);
  if (g_cancellable_is_cancelled(job->cancellable) || !job->host) {
    if (job->call) {
      fail(job->call, "closed");
      g_clear_object(&job->call);
    }
    if (job->list) fl_value_unref(job->list);
    g_clear_object(&job->cancellable);
    delete job;
    return G_SOURCE_REMOVE;
  }
  for (int step = 0; step < 8 && job->next < job->apps.size(); ++step) {
    fl_value_append_take(job->list, app_value(job->apps[job->next++]));
  }
  if (job->next < job->apps.size()) return G_SOURCE_CONTINUE;
  DesktopHost* host = job->host;
  host->apps_idle = 0;
  host->apps_job = nullptr;
  g_clear_object(&host->apps_cancellable);
  success(job->call, job->list);
  fl_value_unref(job->list);
  g_clear_object(&job->call);
  g_clear_object(&job->cancellable);
  delete job;
  return G_SOURCE_REMOVE;
}
void list_applications(DesktopHost* host, FlMethodCall* call, FlValue* args) {
  cancel_applications(host, "cancelled");
  GCancellable* cancellable = g_cancellable_new();
  auto* job = new ApplicationsJob{};
  job->host = host;
  job->call = FL_METHOD_CALL(g_object_ref(call));
  job->cancellable = G_CANCELLABLE(g_object_ref(cancellable));
  host->apps_cancellable = cancellable;
  host->apps_job = job;
  auto* selected = field(args, "processes", FL_VALUE_TYPE_LIST);
  if (selected && fl_value_get_length(selected) <= 256) {
    for (size_t index = 0; index < fl_value_get_length(selected); ++index) {
      auto* value = fl_value_get_list_value(selected, index);
      if (fl_value_get_type(value) == FL_VALUE_TYPE_STRING) job->selected.emplace_back(fl_value_get_string(value));
    }
  }
  GTask* task = g_task_new(nullptr, cancellable, [](GObject*, GAsyncResult*, gpointer data) {
    auto* job = static_cast<ApplicationsJob*>(data);
    if (g_cancellable_is_cancelled(job->cancellable) || !job->host) {
      if (job->call) {
        fail(job->call, "closed");
        g_clear_object(&job->call);
      }
      g_clear_object(&job->cancellable);
      delete job;
      return;
    }
    job->list = fl_value_new_list();
    job->host->apps_idle = g_idle_add(add_application_icons, job);
  }, job);
  g_task_set_task_data(task, job, nullptr);
  g_task_run_in_thread(task, [](GTask* task, gpointer, gpointer data, GCancellable* cancellable) {
    auto* job = static_cast<ApplicationsJob*>(data);
    if (!g_cancellable_is_cancelled(cancellable)) {
      job->apps = applications(job->selected, cancellable);
    }
    g_task_return_boolean(task, TRUE);
  });
  g_object_unref(task);
}
// The rule the app list gives one program's path when it is another, such as its folder of versions,
// or null: "Add to list" saves it. Read on a worker, as the list is: it may list a folder.
struct ApplicationRuleJob {
  FlMethodCall* call;
  GCancellable* cancellable;
  std::string path, suggested;
};
void application_rule_reply(DesktopHost* host, FlMethodCall* call, const char* path) {
  GCancellable* cancellable = host && host->host_cancellable ? G_CANCELLABLE(g_object_ref(host->host_cancellable)) : nullptr;
  auto* job = new ApplicationRuleJob{FL_METHOD_CALL(g_object_ref(call)), cancellable, path, {}};
  GTask* task = g_task_new(nullptr, cancellable, [](GObject*, GAsyncResult*, gpointer data) {
    auto* job = static_cast<ApplicationRuleJob*>(data);
    if (job->cancellable && g_cancellable_is_cancelled(job->cancellable)) {
      fail(job->call, "closed");
    } else if (job->suggested.empty() || job->suggested == job->path) {
      success(job->call);
    } else {
      g_autoptr(FlValue) value = fl_value_new_string(job->suggested.c_str());
      success(job->call, value);
    }
    g_clear_object(&job->cancellable);
    g_object_unref(job->call);
    delete job;
  }, job);
  g_task_set_task_data(task, job, nullptr);
  g_task_run_in_thread(task, [](GTask* task, gpointer, gpointer data, GCancellable* cancellable) {
    auto* job = static_cast<ApplicationRuleJob*>(data);
    if (!cancellable || !g_cancellable_is_cancelled(cancellable)) {
      std::string name;
      job->suggested = application_rule(job->path, name);
    }
    g_task_return_boolean(task, TRUE);
  });
  g_object_unref(task);
}
void picker(DesktopHost* host, FlMethodCall* call, bool apps) {
  auto* args = fl_method_call_get_args(call);
  bool save_backup = strcmp(fl_method_call_get_name(call), "saveBackup") == 0;
  bool save_evidence = strcmp(fl_method_call_get_name(call), "saveEvidence") == 0;
  bool save_logs = strcmp(fl_method_call_get_name(call), "saveLogs") == 0;
  // The recording ZIP can be large, so Dart copies it to the chosen path.
  bool save_recording = strcmp(fl_method_call_get_name(call), "pickRecordingPath") == 0;
  // Share text, QR images and routing JSON: Dart writes the bytes to the chosen path.
  const char* save_name = nullptr;
  if (strcmp(fl_method_call_get_name(call), "pickSavePath") == 0) {
    const char* kind = text_field(args, "kind", 16);
    save_name = !kind ? nullptr : strcmp(kind, "text") == 0 ? "elarni-share.txt" : strcmp(kind, "png") == 0 ? "elarni-qr.png"
        : strcmp(kind, "json") == 0 ? "elarni-routing.json" : nullptr;
    if (!save_name) { fail(call, "invalid_request"); return; }
  }
  bool pick_path = save_recording || save_name != nullptr;
  bool save = save_backup || save_evidence || save_logs || pick_path;
  const char* content = save && !pick_path ? text_field(args, "content", save_backup ? 12 * 1024 * 1024 : save_logs ? 4 * 1024 * 1024 : 512 * 1024) : nullptr;
  if (save && !pick_path && (!content || !*content)) { fail(call, save_backup ? "backup_failed" : "diagnostics_failed"); return; }
  GtkWidget* dialog = gtk_file_chooser_dialog_new(save ? localized("Save Elarni file", "Сохранить файл Elarni")
      : apps ? localized("Select applications", "Выберите приложения") : localized("Import file", "Импорт файла"),
      host->window, save ? GTK_FILE_CHOOSER_ACTION_SAVE : GTK_FILE_CHOOSER_ACTION_OPEN,
      localized("_Cancel", "_Отмена"), GTK_RESPONSE_CANCEL,
      save ? localized("_Save", "_Сохранить") : localized("_Open", "_Открыть"), GTK_RESPONSE_ACCEPT, nullptr);
  gtk_dialog_set_default_response(GTK_DIALOG(dialog), GTK_RESPONSE_ACCEPT);
  auto* chooser = GTK_FILE_CHOOSER(dialog);
  gtk_file_chooser_set_local_only(chooser, TRUE);
  gtk_file_chooser_set_select_multiple(chooser, apps);
  if (save) {
    gtk_file_chooser_set_do_overwrite_confirmation(chooser, TRUE);
    gtk_file_chooser_set_current_name(chooser, save_name ? save_name : save_backup ? "elarni-backup.json" : save_logs ? "elarni-log.txt" : save_recording ? "elarni-recording.zip" : "elarni-diagnostics.json");
  } else if (!apps) {
    auto* image = field(args, "image", FL_VALUE_TYPE_BOOL);
    auto* backup = field(args, "backup", FL_VALUE_TYPE_BOOL);
    auto* filter = gtk_file_filter_new();
    if (image && fl_value_get_bool(image)) {
      gtk_file_filter_set_name(filter, localized("QR images", "Изображения QR"));
      for (const char* mime : {"image/png", "image/jpeg", "image/gif"}) gtk_file_filter_add_mime_type(filter, mime);
    } else {
      gtk_file_filter_set_name(filter, localized("Elarni profiles", "Профили Elarni"));
      gtk_file_filter_add_pattern(filter, "*.json");
      if (!backup || !fl_value_get_bool(backup))
        for (const char* pattern : {"*.yaml", "*.yml", "*.txt", "*.conf"}) gtk_file_filter_add_pattern(filter, pattern);
    }
    gtk_file_chooser_add_filter(chooser, filter);
    auto* all = gtk_file_filter_new();
    gtk_file_filter_set_name(all, localized("All files", "Все файлы"));
    gtk_file_filter_add_pattern(all, "*");
    gtk_file_chooser_add_filter(chooser, all);
  }
  int response = gtk_dialog_run(GTK_DIALOG(dialog));
  g_autoptr(FlValue) result = apps ? fl_value_new_list() : fl_value_new_map();
  const char* error = nullptr;
  if (response == GTK_RESPONSE_ACCEPT) {
    if (apps) {
      GSList* files = gtk_file_chooser_get_filenames(chooser);
      std::set<std::string> seen;
      AppList chosen;
      if (g_slist_length(files) > 256) error = "invalid_applications";
      for (GSList* item = files; item && !error; item = item->next) {
        const char* path = static_cast<char*>(item->data);
        if ((error = chosen_application_error(path))) break;
        add_app(chosen, seen, nullptr, path, nullptr, true);
      }
      g_slist_free_full(files, g_free);
      for (const auto& app : chosen) fl_value_append_take(result, app_value(app));
    } else {
      g_autofree char* path = gtk_file_chooser_get_filename(chooser);
      if (!path) error = "picker_failed";
      else if (pick_path) fl_value_set_string_take(result, "path", fl_value_new_string(path));
      else if (save) {
        if (!write_private(path, content, strlen(content))) error = save_backup ? "backup_failed" : "diagnostics_failed";
      } else fl_value_set_string_take(result, "path", fl_value_new_string(path));
    }
  } else if (save) error = "cancelled";
  gtk_widget_destroy(dialog);
  if (error) fail(call, error); else success(call, result);
}
void request_quit(DesktopHost* host) {
  if (host->quitting) {
    gtk_window_present(host->window);
    return;
  }
  // Closing the window sends Dart the exit request, which restores the system proxy and disconnects.
  // A quit Dart cancels clears the flag again (quitCancelled), so a later close hides to the tray.
  host->quitting = true;
  host->quit_pending = true;
  gtk_window_close(host->window);
}
void tray_action(GtkMenuItem* item, gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  if (GTK_WIDGET(item) == host->connect || GTK_WIDGET(item) == host->disconnect) {
    g_autoptr(FlValue) action = fl_value_new_string(GTK_WIDGET(item) == host->connect ? "connect" : "disconnect");
    notify(host->desktop, "action", action);
  } else if (g_object_get_data(G_OBJECT(item), "quit")) {
    request_quit(host);
  } else gtk_window_present(host->window);
}
// Copies a secret for the user to paste, as gtk_clipboard_set_text() would, with the mark that keeps
// it out of the history of clipboard managers: KDE's Klipper defined it and others follow it.
bool copy_secret(const char* text) {
  static constexpr guint kMark = 1;
  g_autoptr(GtkTargetList) list = gtk_target_list_new(nullptr, 0);
  gtk_target_list_add_text_targets(list, 0);
  gtk_target_list_add(list, gdk_atom_intern_static_string("x-kde-passwordManagerHint"), 0, kMark);
  gint count = 0;
  GtkTargetEntry* targets = gtk_target_table_new_from_list(list, &count);
  GtkClipboard* clipboard = gtk_clipboard_get_default(gdk_display_get_default());
  char* copy = g_strdup(text);
  const bool copied = gtk_clipboard_set_with_data(clipboard, targets, count,
      [](GtkClipboard*, GtkSelectionData* selection, guint info, gpointer data) {
        if (info == kMark) {
          gtk_selection_data_set(selection, gtk_selection_data_get_target(selection), 8,
              reinterpret_cast<const guchar*>("secret"), 6);
        } else gtk_selection_data_set_text(selection, static_cast<const char*>(data), -1);
      },
      [](GtkClipboard*, gpointer data) { g_free(data); }, copy);
  if (copied) gtk_clipboard_set_can_store(clipboard, nullptr, 0);
  else g_free(copy);
  gtk_target_table_free(targets, count);
  return copied;
}
void desktop_call(FlMethodChannel*, FlMethodCall* call, gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  const std::string method = fl_method_call_get_name(call);
  auto* args = fl_method_call_get_args(call);
  if (method == "routingApplications") {
    list_applications(host, call, args);
  } else if (method == "routingApplicationRule") {
    const char* path = text_field(args, "path", 1024);
    if (!path || !g_path_is_absolute(path) || !g_utf8_validate(path, -1, nullptr)) success(call);
    else application_rule_reply(host, call, path);
  } else if (method == "pickRoutingApplications") picker(host, call, true);
  else if (method == "getPreferences") {
    std::string path = config_path("Elarni/preferences.json");
    GStatBuf file_stat{};
    if (g_stat(path.c_str(), &file_stat) != 0 && errno == ENOENT) {
      g_autoptr(FlValue) empty = fl_value_new_string("{}"); success(call, empty); return;
    }
    g_autofree char* contents = nullptr;
    gsize length = 0;
    if (file_stat.st_size > 32768 || !g_file_get_contents(path.c_str(), &contents, &length, nullptr)
        || length > 32768 || !g_utf8_validate(contents, length, nullptr)) { fail(call, "preferences_failed"); return; }
    g_autoptr(FlValue) value = fl_value_new_string(contents); success(call, value);
  } else if (method == "setPreferences") {
    const char* json = text_field(args, "json", 32768);
    if (!json || !write_private(config_path("Elarni/preferences.json"), json, strlen(json))) fail(call, "preferences_failed");
    else success(call);
  } else if (method == "copySecret") {
    auto* text = field(args, "text", FL_VALUE_TYPE_STRING);
    if (!text || !copy_secret(fl_value_get_string(text))) { fail(call, "copy_failed"); return; }
    g_autoptr(FlValue) value = fl_value_new_bool(true); success(call, value);
  } else if (method == "requestNotifications") {
    g_autoptr(FlValue) value = fl_value_new_bool(true); success(call, value);
  } else if (method == "showWindow") {
    // Present the hidden tray window before awaiting a quit-time confirmation dialog, keeping host->quitting intact.
    gtk_window_present(host->window);
    success(call);
  } else if (method == "quitCancelled") {
    // Dart kept the app for edits it could not save: the window shows why, and its close hides it again.
    host->quitting = false;
    host->quit_pending = false;
    gtk_window_present(host->window);
    success(call);
  } else if (method == "showTrayHint") {
    // Shown once, when a close first hid the window to the tray.
    g_autoptr(GNotification) notification = g_notification_new("Elarni");
    g_notification_set_body(notification, localized("Elarni keeps running in the tray. Use Quit in the tray menu to stop it.",
        "Elarni продолжает работать в трее. Чтобы закрыть приложение, выберите «Выйти» в меню трея."));
    g_application_send_notification(G_APPLICATION(host->app), "tray-hint", notification);
    success(call);
  } else if (method == "showExpiryReminder") {
    auto* count = field(args, "count", FL_VALUE_TYPE_INT);
    if (!count || fl_value_get_int(count) < 1 || fl_value_get_int(count) > 1024) { fail(call, "invalid_request"); return; }
    const char* custom_title = localized_text_field(args, "title", 128);
    const char* custom_body = localized_text_field(args, "body", 512);
    g_autoptr(GNotification) notification = g_notification_new(
        custom_title ? custom_title : localized("Elarni subscription expiry", "Срок подписок Elarni"));
    const char* russian[] = {" подписка скоро закончится. Откройте Elarni, чтобы проверить.",
        " подписки скоро закончатся. Откройте Elarni, чтобы проверить.", " подписок скоро закончатся. Откройте Elarni, чтобы проверить."};
    std::string fallback_body = std::to_string(fl_value_get_int(count)) +
        localized(" subscriptions expire soon. Open Elarni to review them.", russian[russian_plural_form(fl_value_get_int(count))]);
    g_notification_set_body(notification, custom_body ? custom_body : fallback_body.c_str());
    g_application_send_notification(G_APPLICATION(host->app), "subscription-expiry", notification);
    success(call);
  } else if (method == "setStatus") {
    const char* state = text_field(args, "state", 32);
    const char* look = text_field(args, "icon", 8);
    if (!state || !*state || strspn(state, "abcdefghijklmnopqrstuvwxyz, ") != strlen(state) || !look || !tray_icon_file(look)) {
      fail(call, "invalid_request"); return;
    }
    if (host->tray_look != look) {
      host->tray_look = look;
      host->tray_blink_on = false;
      if (host->tray_blink) g_source_remove(host->tray_blink);
      host->tray_blink = strcmp(look, "busy") == 0 ? g_timeout_add(600, blink_tray, host) : 0;
    }
    auto* connect = field(args, "canConnect", FL_VALUE_TYPE_BOOL);
    auto* disconnect = field(args, "canDisconnect", FL_VALUE_TYPE_BOOL);
    gtk_widget_set_sensitive(host->connect, connect && fl_value_get_bool(connect));
    gtk_widget_set_sensitive(host->disconnect, disconnect && fl_value_get_bool(disconnect));
    const char* language = text_field(args, "language", 8);
    if (language) chosen_russian = strcmp(language, "ru") == 0;
    auto* labels = field(args, "labels", FL_VALUE_TYPE_MAP);
    static const char* const keys[] = {"open", "connect", "disconnect", "quit"};
    g_autoptr(GList) items = gtk_container_get_children(GTK_CONTAINER(host->menu));
    for (int index = 0; index < 4; ++index) {
      if (gpointer entry = g_list_nth_data(items, index + 2)) {
        const char* custom = labels ? localized_text_field(labels, keys[index], 64) : nullptr;
        gtk_menu_item_set_label(GTK_MENU_ITEM(entry), custom ? custom : tray_label(index));
      }
    }
    const char* custom_state = localized_text_field(args, "stateLabel", 128);
    std::string title = std::string("Elarni - ") + (custom_state ? custom_state : tray_state(state));
    app_indicator_set_title(host->indicator, title.c_str());
    show_tray_icon(host, host->tray_blink_on ? "on" : look, title.c_str());
    // Most status-icon hosts show neither title; the menu's first line does, as on Windows.
    gtk_menu_item_set_label(GTK_MENU_ITEM(host->state), title.c_str());
    success(call);
  } else fl_method_call_respond_not_implemented(call, nullptr);
}
void platform_call(FlMethodChannel*, FlMethodCall* call, gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  const std::string method = fl_method_call_get_name(call);
  auto* args = fl_method_call_get_args(call);
  if (!args || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) { fail(call, "invalid_request"); return; }
  if (method == "takeLinks") {
    g_autoptr(FlValue) result = fl_value_new_map();
    auto* links = fl_value_new_list();
    for (const auto& link : host->links) fl_value_append_take(links, fl_value_new_string(link.c_str()));
    host->links.clear();
    fl_value_set_string_take(result, "links", links); success(call, result);
  } else if (method == "cameraFrame") camera_frame(host, call);
  else if (method == "cameraStop") { stop_camera(host); success(call); }
  else if (method == "pickFile" || method == "saveBackup" || method == "saveEvidence" || method == "saveLogs" || method == "pickRecordingPath" ||
           method == "pickSavePath") picker(host, call, false);
  else if (method == "systemInfo") { g_autoptr(FlValue) info = system_info(); success(call, info); }
  else if (method == "setLaunchAtLogin") {
    auto* enabled = field(args, "enabled", FL_VALUE_TYPE_BOOL);
    if (!enabled) { fail(call, "invalid_settings"); return; }
    auto* hidden = field(args, "hidden", FL_VALUE_TYPE_BOOL);
    std::string path = config_path("autostart/com.elarni.Elarni.desktop");
    if (fl_value_get_bool(enabled)) {
      std::string binary = launcher();
      if (binary.empty() || binary.find_first_of("\r\n") != std::string::npos) { fail(call, "login_registration_failed"); return; }
      g_autoptr(GKeyFile) entry = g_key_file_new();
      g_key_file_set_string(entry, "Desktop Entry", "Type", "Application");
      g_key_file_set_string(entry, "Desktop Entry", "Name", "Elarni");
      g_key_file_set_string(entry, "Desktop Entry", "Exec", registered_exec(binary, hidden).c_str());
      g_key_file_set_string(entry, "Desktop Entry", "Icon", APPLICATION_ID);
      g_autofree char* contents = g_key_file_to_data(entry, nullptr, nullptr);
      if (!write_private(path, contents, strlen(contents))) { fail(call, "login_registration_failed"); return; }
    } else if (g_unlink(path.c_str()) != 0 && errno != ENOENT) { fail(call, "login_registration_failed"); return; }
    g_autoptr(FlValue) info = system_info(); success(call, info);
  } else if (method == "openURL") {
    const char* url = text_field(args, "url", 16384);
    if (!url || !desktop_host_valid_open_url(url)) { fail(call, "invalid_url"); return; }
    if (!gtk_show_uri_on_window(host->window, url, GDK_CURRENT_TIME, nullptr)) fail(call, "open_failed");
    else { g_autoptr(FlValue) result = fl_value_new_map(); success(call, result); }
  } else fl_method_call_respond_not_implemented(call, nullptr);
}
void sleep_changed(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar*, GVariant* parameters, gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  gboolean sleeping = false;
  g_variant_get(parameters, "(b)", &sleeping);
  if (sleeping) stop_camera(host);
  g_autoptr(FlValue) value = fl_value_new_bool(sleeping);
  notify(host->platform, "sleepChanged", value);
}
void quit_action(GSimpleAction*, GVariant*, gpointer data) {
  request_quit(static_cast<DesktopHost*>(data));
}
void settings_action(GSimpleAction*, GVariant*, gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  gtk_window_present(host->window);
  g_autoptr(FlValue) action = fl_value_new_string("settings");
  notify(host->desktop, "action", action);
}
// Sends Dart a window state, as the engine does when GTK changes the window's.
void send_lifecycle(FlBinaryMessenger* messenger, const char* state) {
  g_autoptr(FlValue) value = fl_value_new_string(state);
  g_autoptr(FlStringCodec) codec = fl_string_codec_new();
  g_autoptr(GError) error = nullptr;
  g_autoptr(GBytes) message = fl_message_codec_encode_message(FL_MESSAGE_CODEC(codec), value, &error);
  if (!message) { g_warning("Lifecycle state not sent: %s", error->message); return; }
  fl_binary_messenger_send_on_channel(messenger, "flutter/lifecycle", message, nullptr, nullptr, nullptr);
}
void tray_wait_stop(TrayWait& wait) {
  if (wait.timer) g_source_remove(wait.timer);
  if (wait.handler) g_signal_handler_disconnect(wait.indicator, wait.handler);
  wait.timer = 0;
  wait.handler = 0;
}
void tray_connection_changed(gpointer, gboolean connected, gpointer data) {
  if (connected) tray_wait_stop(*static_cast<TrayWait*>(data));
}
gboolean tray_wait_over(gpointer data) {
  auto& wait = *static_cast<TrayWait*>(data);
  // The source ends as this returns.
  wait.timer = 0;
  tray_wait_stop(wait);
  gboolean connected = FALSE;
  if (wait.indicator) g_object_get(wait.indicator, "connected", &connected, nullptr);
  if (!connected) wait.show(wait.data);
  return G_SOURCE_REMOVE;
}
// Calls show(data) once after wait_ms unless a status-notifier host takes the indicator's icon
// first; nothing when one already has. A host that comes up later at login ends the wait as it
// connects.
void tray_wait_start(TrayWait& wait, gpointer indicator, guint wait_ms, void (*show)(gpointer), gpointer data) {
  if (wait.timer) return;
  gboolean connected = FALSE;
  if (indicator) g_object_get(indicator, "connected", &connected, nullptr);
  if (connected) return;
  wait.indicator = indicator;
  wait.show = show;
  wait.data = data;
  if (indicator)
    wait.handler = g_signal_connect(indicator, APP_INDICATOR_SIGNAL_CONNECTION_CHANGED, G_CALLBACK(tray_connection_changed), &wait);
  wait.timer = g_timeout_add(wait_ms, tray_wait_over, &wait);
}
// Without a tray host nothing else could show a window started hidden: it comes up minimized. One
// already shown is left as it is.
void show_minimized(gpointer data) {
  auto* host = static_cast<DesktopHost*>(data);
  if (gtk_widget_get_visible(GTK_WIDGET(host->window))) return;
  gtk_window_iconify(host->window);
  gtk_window_present(host->window);
}
}  // namespace

DesktopHost* desktop_host_new(GtkApplication* app, GtkWindow* window, FlView* view) {
  auto* host = new DesktopHost{};
  host->app = app;
  host->window = window;
  host->host_cancellable = g_cancellable_new();
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  auto* messenger = fl_engine_get_binary_messenger(fl_view_get_engine(view));
  host->messenger = FL_BINARY_MESSENGER(g_object_ref(messenger));
  host->desktop =fl_method_channel_new(messenger, "com.elarni/desktop", FL_METHOD_CODEC(codec));
  host->platform = fl_method_channel_new(messenger, "com.elarni/linux", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(host->desktop, desktop_call, host, nullptr);
  fl_method_channel_set_method_call_handler(host->platform, platform_call, host, nullptr);
  g_autofree char* directory = g_path_get_dirname(executable().c_str());
  host->icon = std::string(directory) + "/data/elarni.png";
  gtk_window_set_icon_from_file(window, host->icon.c_str(), nullptr);
  host->indicator = app_indicator_new(APPLICATION_ID, host->icon.c_str(), APP_INDICATOR_CATEGORY_APPLICATION_STATUS);
  host->menu = gtk_menu_new();
  g_object_ref_sink(host->menu);
  host->state = gtk_menu_item_new_with_label("Elarni");
  gtk_widget_set_sensitive(host->state, FALSE);
  gtk_menu_shell_append(GTK_MENU_SHELL(host->menu), host->state);
  gtk_menu_shell_append(GTK_MENU_SHELL(host->menu), gtk_separator_menu_item_new());
  for (int index = 0; index < 4; ++index) {
    auto* item = gtk_menu_item_new_with_label(tray_label(index));
    gtk_menu_shell_append(GTK_MENU_SHELL(host->menu), item);
    if (index == 1) host->connect = item;
    if (index == 2) host->disconnect = item;
    if (index == 3) g_object_set_data(G_OBJECT(item), "quit", GINT_TO_POINTER(1));
    g_signal_connect(item, "activate", G_CALLBACK(tray_action), host);
  }
  gtk_widget_set_sensitive(host->connect, FALSE);
  gtk_widget_set_sensitive(host->disconnect, FALSE);
  gtk_widget_show_all(host->menu);
  app_indicator_set_menu(host->indicator, GTK_MENU(host->menu));
  app_indicator_set_status(host->indicator, APP_INDICATOR_STATUS_ACTIVE);
  // Ctrl+Q and Ctrl+, as macOS has Quit and Settings in its app menu.
  for (auto entry : {std::make_pair("quit", G_CALLBACK(quit_action)), std::make_pair("preferences", G_CALLBACK(settings_action))}) {
    g_autoptr(GSimpleAction) action = g_simple_action_new(entry.first, nullptr);
    g_signal_connect(action, "activate", entry.second, host);
    g_action_map_add_action(G_ACTION_MAP(app), G_ACTION(action));
  }
  const char* quit[] = {"<Primary>q", nullptr};
  const char* preferences[] = {"<Primary>comma", nullptr};
  gtk_application_set_accels_for_action(app, "app.quit", quit);
  gtk_application_set_accels_for_action(app, "app.preferences", preferences);
  host->system_bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, nullptr);
  if (host->system_bus) host->sleep_subscription = g_dbus_connection_signal_subscribe(host->system_bus,
      "org.freedesktop.login1", "org.freedesktop.login1.Manager", "PrepareForSleep", "/org/freedesktop/login1",
      nullptr, G_DBUS_SIGNAL_FLAGS_NONE, sleep_changed, host, nullptr);
  return host;
}
void desktop_host_links(DesktopHost* host, char** arguments) {
  if (!host) return;
  for (char** item = arguments; item && *item; ++item) {
    size_t length = strlen(*item);
    if (length == 0 || length > 4 * 1024 * 1024 || !g_utf8_validate(*item, length, nullptr)) continue;
    if (host->links.size() == 16) host->links.erase(host->links.begin());
    host->links.emplace_back(*item);
  }
  if (!host->links.empty()) notify(host->platform, "linksAvailable", nullptr);
}
DesktopHostClose desktop_host_on_close(DesktopHost* host) {
  if (!host) return DesktopHostClose::kQuit;
  if (host->quit_pending) {
    host->quit_pending = false;
    return DesktopHostClose::kQuit;
  }
  if (host->quitting) {
    // Ignore additional close clicks while Dart is confirming a quit so no
    // second exit request or duplicate Discard dialog is opened.
    return DesktopHostClose::kIgnore;
  }
  if (desktop_host_hides_on_close(host)) return DesktopHostClose::kHideToTray;
  // Without a tray host, closing the window starts a quit.
  host->quitting = true;
  return DesktopHostClose::kQuit;
}
bool desktop_host_hides_on_close(DesktopHost* host) {
  if (!host || host->quitting || !host->indicator) return false;
  // Without a status-notifier host (stock GNOME) nothing could show the window again.
  gboolean connected = FALSE;
  g_object_get(host->indicator, "connected", &connected, nullptr);
  return connected;
}
void desktop_host_closed_to_tray(DesktopHost* host) {
  if (!host) return;
  g_autoptr(FlValue) action = fl_value_new_string("closedToTray");
  notify(host->desktop, "action", action);
}
bool desktop_host_hidden_start(const char* const* arguments) {
  return arguments && arguments[0] && strcmp(arguments[0], "--hidden") == 0 && !arguments[1];
}
void desktop_host_start_hidden(DesktopHost* host) {
  if (!host) return;
  // GTK sends no state for a window it never maps, and Dart would take the app as shown: it would
  // poll traffic rates for nobody. Showing the window later sends its state.
  send_lifecycle(host->messenger, "AppLifecycleState.hidden");
  tray_wait_start(host->tray_wait, host->indicator, kTrayHostWaitMs, show_minimized, host);
}
void desktop_host_free(DesktopHost* host) {
  if (!host) return;
  if (host->host_cancellable) {
    g_cancellable_cancel(host->host_cancellable);
    g_clear_object(&host->host_cancellable);
  }
  cancel_applications(host, "closed");
  tray_wait_stop(host->tray_wait);
  stop_camera(host);
  g_action_map_remove_action(G_ACTION_MAP(host->app), "quit");
  g_action_map_remove_action(G_ACTION_MAP(host->app), "preferences");
  if (host->sleep_subscription) g_dbus_connection_signal_unsubscribe(host->system_bus, host->sleep_subscription);
  g_clear_object(&host->system_bus);
  if (host->tray_blink) g_source_remove(host->tray_blink);
  app_indicator_set_status(host->indicator, APP_INDICATOR_STATUS_PASSIVE);
  g_clear_object(&host->indicator);
  gtk_widget_destroy(host->menu);
  g_clear_object(&host->menu);
  fl_method_channel_set_method_call_handler(host->desktop, nullptr, nullptr, nullptr);
  fl_method_channel_set_method_call_handler(host->platform, nullptr, nullptr, nullptr);
  g_clear_object(&host->desktop);
  g_clear_object(&host->platform);
  g_clear_object(&host->messenger);
  delete host;
}
