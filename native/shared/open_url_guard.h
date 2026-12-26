#ifndef ELARNI_SHARED_OPEN_URL_GUARD_H_
#define ELARNI_SHARED_OPEN_URL_GUARD_H_

#include <string>

namespace elarni {

// Whether a desktop host opens this link in the browser or Telegram.
inline bool IsValidOpenURL(const std::string& url) {
  if (url.empty() || url.size() > 16384 || url.find_first_of("\r\n\t\0", 0, 4) != std::string::npos) return false;
  return url.rfind("https://", 0) == 0 || url.rfind("http://", 0) == 0 || url.rfind("tg://proxy?", 0) == 0;
}

}  // namespace elarni

#endif  // ELARNI_SHARED_OPEN_URL_GUARD_H_
