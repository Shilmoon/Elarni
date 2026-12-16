#ifndef ELARNI_WINDOWS_OPEN_URL_GUARD_H_
#define ELARNI_WINDOWS_OPEN_URL_GUARD_H_

#include <string_view>

namespace elarni {

inline bool IsValidWindowsOpenURL(std::string_view url) {
  if (url.empty() || url.size() > 16384) return false;
  const bool allowed_scheme =
      url.rfind("https://", 0) == 0 ||
      url.rfind("http://", 0) == 0 ||
      url.rfind("tg://proxy?", 0) == 0;
  if (!allowed_scheme) return false;
  return url.find_first_of(std::string_view("\r\n\t\0", 4)) == std::string_view::npos;
}

}  // namespace elarni

#endif  // ELARNI_WINDOWS_OPEN_URL_GUARD_H_
