#ifndef ELARNI_LINUX_OPEN_URL_GUARD_H_
#define ELARNI_LINUX_OPEN_URL_GUARD_H_

#include <string_view>

inline bool desktop_host_valid_open_url(std::string_view url) {
  if (url.empty() || url.size() > 16384) return false;
  if (url.find_first_of(std::string_view("\r\n\t\0", 4)) != std::string_view::npos) {
    return false;
  }
  return url.rfind("http://", 0) == 0 ||
         url.rfind("https://", 0) == 0 ||
         url.rfind("tg://proxy?", 0) == 0;
}

#endif  // ELARNI_LINUX_OPEN_URL_GUARD_H_
