#ifndef ELARNI_WINDOWS_OPEN_URL_GUARD_H_
#define ELARNI_WINDOWS_OPEN_URL_GUARD_H_

#include <string>

namespace elarni {

inline bool IsValidWindowsOpenURL(const std::string& url) {
  if (url.empty() || url.size() > 16384) return false;
  const bool allowed_scheme =
      url.rfind("https://", 0) == 0 ||
      url.rfind("http://", 0) == 0 ||
      url.rfind("tg://proxy?", 0) == 0;
  if (!allowed_scheme) return false;
  return url.find_first_of("\r\n\t\0", 0, 4) == std::string::npos;
}

}  // namespace elarni

#endif  // ELARNI_WINDOWS_OPEN_URL_GUARD_H_
