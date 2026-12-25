#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <flutter/method_channel.h>
#include <flutter/encodable_value.h>

#include <array>
#include <memory>
#include <shellapi.h>

#include "win32_window.h"
#include "camera_capture.h"
#include "routing_applications.h"

// A window that does nothing but host a Flutter view.
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|. A start
  // hidden in the tray leaves the window to the tray icon, another launch or a link.
  explicit FlutterWindow(const flutter::DartProject& project, bool start_hidden = false);
  virtual ~FlutterWindow();

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  flutter::DartProject project_;

  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> platform_channel_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> desktop_channel_;
  // Tells Dart to disconnect and exit, without a question.
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> session_channel_;
  NOTIFYICONDATAW tray_{};
  bool tray_added_ = false, can_connect_ = false, can_disconnect_ = false;
  // The tray icon's look Dart chose; busy alternates the off and connected icons.
  std::string tray_look_;
  bool tray_blink_ = false;
  // The tray menu's labels in the app's language (open, connect, disconnect, quit); an empty one falls
  // back to the runner's own, as before Dart starts.
  std::array<std::wstring, 4> tray_labels_;
  bool headless_ = false;
  bool start_hidden_ = false;
  // Dart was told the window is hidden at a start hidden in the tray; showing it tells Dart again.
  bool lifecycle_hidden_ = false;
  // Open file dialogs; Quit waits, or the nested loop destroys their owner.
  int modal_ = 0;
  void AddTray();
  // Sends Dart a window state, as the engine does when the window's changes.
  void SendLifecycle(const std::string& state);
  void TrayMenu();
  std::shared_ptr<CameraCapture> camera_;
  std::shared_ptr<RoutingApplicationLookup> routing_applications_;
  std::vector<std::string> pending_links_;
};

// Portable installs have no uninstaller: `elarni.exe --unregister` removes the
// link handlers and launch-at-login entry this app wrote under HKCU.
bool UnregisterProfileLinks();

// Brings Elarni's window to the front as the user left it, also when a close
// hid it to the tray; another instance calls it with the running window.
void ShowAppWindow(HWND window);

// Lets the daemon behind [window] disconnect when its console closes or gets
// Ctrl+Break, which would otherwise end it at once. Dart watches Ctrl+C itself.
void EndWithConsole(HWND window);

#endif  // RUNNER_FLUTTER_WINDOW_H_
