#ifndef ELARNI_NATIVE_SHARED_VERSION_FOLDER_FIXTURE_JSON_H_
#define ELARNI_NATIVE_SHARED_VERSION_FOLDER_FIXTURE_JSON_H_

// Minimal header-only C++14 JSON parser shared by the Linux and Windows version-folder fixture checks.
#include <cstddef>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace elarni {
namespace test_fixture {

struct FixtureJson {
  enum class Kind { kNull, kBool, kNumber, kString, kArray, kObject };
  Kind kind = Kind::kNull;
  bool flag = false;
  std::string text;
  std::vector<FixtureJson> items;
  std::map<std::string, FixtureJson> fields;
};

inline void SkipSpace(const std::string& s, std::size_t& i) {
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

inline bool ParseString(const std::string& s, std::size_t& i, std::string& out) {
  if (i >= s.size() || s[i] != '"') return false;
  ++i;
  out.clear();
  while (i < s.size()) {
    const char c = s[i++];
    if (c == '"') return true;
    if (c != '\\') { out.push_back(c); continue; }
    if (i >= s.size()) return false;
    const char esc = s[i++];
    if (esc == '"' || esc == '\\' || esc == '/') out.push_back(esc);
    else if (esc == 'b') out.push_back('\b');
    else if (esc == 'f') out.push_back('\f');
    else if (esc == 'n') out.push_back('\n');
    else if (esc == 'r') out.push_back('\r');
    else if (esc == 't') out.push_back('\t');
    else if (esc == 'u' && i + 4 <= s.size()) {
      unsigned cp = 0;
      for (int k = 0; k < 4; ++k) {
        const char h = s[i++];
        cp <<= 4;
        if (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
        else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
        else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
        else return false;
      }
      if (cp < 0x80) out.push_back(static_cast<char>(cp));
      else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      } else {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      }
    } else return false;
  }
  return false;
}

inline bool Parse(const std::string& s, std::size_t& i, FixtureJson& out) {
  SkipSpace(s, i);
  if (i >= s.size()) return false;
  out = FixtureJson{};
  if (s[i] == '"') { out.kind = FixtureJson::Kind::kString; return ParseString(s, i, out.text); }
  if (s[i] == '[') {
    out.kind = FixtureJson::Kind::kArray;
    ++i;
    SkipSpace(s, i);
    if (i < s.size() && s[i] == ']') { ++i; return true; }
    for (;;) {
      FixtureJson item;
      if (!Parse(s, i, item)) return false;
      out.items.push_back(std::move(item));
      SkipSpace(s, i);
      if (i < s.size() && s[i] == ']') { ++i; return true; }
      if (i >= s.size() || s[i++] != ',') return false;
    }
  }
  if (s[i] == '{') {
    out.kind = FixtureJson::Kind::kObject;
    ++i;
    SkipSpace(s, i);
    if (i < s.size() && s[i] == '}') { ++i; return true; }
    for (;;) {
      SkipSpace(s, i);
      std::string key;
      if (!ParseString(s, i, key)) return false;
      SkipSpace(s, i);
      if (i >= s.size() || s[i++] != ':') return false;
      FixtureJson value;
      if (!Parse(s, i, value)) return false;
      out.fields[std::move(key)] = std::move(value);
      SkipSpace(s, i);
      if (i < s.size() && s[i] == '}') { ++i; return true; }
      if (i >= s.size() || s[i++] != ',') return false;
    }
  }
  if (s.compare(i, 4, "true") == 0) { out.kind = FixtureJson::Kind::kBool; out.flag = true; i += 4; return true; }
  if (s.compare(i, 5, "false") == 0) { out.kind = FixtureJson::Kind::kBool; out.flag = false; i += 5; return true; }
  if (s.compare(i, 4, "null") == 0) { out.kind = FixtureJson::Kind::kNull; i += 4; return true; }
  if (s[i] == '-' || (s[i] >= '0' && s[i] <= '9')) {
    out.kind = FixtureJson::Kind::kNumber;
    const std::size_t start = i;
    while (i < s.size() && (s[i] == '-' || s[i] == '+' || s[i] == '.' || s[i] == 'e' || s[i] == 'E' ||
           (s[i] >= '0' && s[i] <= '9'))) ++i;
    out.text = s.substr(start, i - start);
    return true;
  }
  return false;
}

}  // namespace test_fixture
}  // namespace elarni

#endif  // ELARNI_NATIVE_SHARED_VERSION_FOLDER_FIXTURE_JSON_H_
