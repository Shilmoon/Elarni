#ifndef ELARNI_SHARED_VERSION_FOLDER_H_
#define ELARNI_SHARED_VERSION_FOLDER_H_

#include <cstddef>
#include <string>

namespace elarni {
namespace version_folder {

// Platform path options for CandidateRoot and VersionFolderRule.
// Kept as a plain aggregate for C++14 compatibility.
struct Options {
  bool windows_style;
  bool include_leaf;
  int max_parents;
};

// Windows: drive-rooted paths (\ or / separators), up to 4 parents above the executable.
inline Options WindowsOptions() { return Options{true, false, 4}; }

// Linux: /-rooted paths, checks the file itself plus its 4 parents (e.g. Claude Code
// ~/.local/share/claude/versions/<version>).
inline Options LinuxOptions() { return Options{false, true, 4}; }

// macOS: /-rooted paths, up to 4 parents above the app or executable.
inline Options MacOSOptions() { return Options{false, false, 4}; }

template <typename Char>
bool IsSeparator(Char c, bool windows_style) {
  return c == static_cast<Char>('/') || (windows_style && c == static_cast<Char>('\\'));
}

template <typename Char>
bool IsAsciiLetter(Char c) {
  return (c >= static_cast<Char>('A') && c <= static_cast<Char>('Z')) ||
         (c >= static_cast<Char>('a') && c <= static_cast<Char>('z'));
}

template <typename Char>
bool IsAsciiDigit(Char c) {
  return c >= static_cast<Char>('0') && c <= static_cast<Char>('9');
}

// True when `name` is a dotted ASCII numeric version (e.g. "1.0", "2.1.314"):
// non-empty, ASCII digits '0'-'9' and '.' only, at least one '.', no leading/trailing '.', no "..".
template <typename Char>
bool IsVersionName(const std::basic_string<Char>& name) {
  if (name.empty()) return false;
  const Char dot = static_cast<Char>('.');
  if (name.front() == dot || name.back() == dot) return false;
  bool has_dot = false;
  bool prev_dot = false;
  for (const Char c : name) {
    if (c == dot) {
      if (prev_dot) return false;
      has_dot = true;
      prev_dot = true;
    } else if (IsAsciiDigit(c)) {
      prev_dot = false;
    } else {
      return false;
    }
  }
  return has_dot;
}

template <typename Char>
bool IsVersionOrHiddenEntry(const std::basic_string<Char>& entry) {
  return !entry.empty() && (entry.front() == static_cast<Char>('.') || IsVersionName(entry));
}

// Finds the unique candidate version-folder root (without trailing separator) for `path`,
// or an empty string if no version segment qualifies within the allowed parent depth or if
// the candidate root is fewer than two folders below the drive / filesystem root.
template <typename Char>
std::basic_string<Char> CandidateRoot(const std::basic_string<Char>& path, const Options& options) {
  std::size_t prefix_len = 0;
  if (options.windows_style) {
    if (path.size() < 3 || !IsAsciiLetter(path[0]) || path[1] != static_cast<Char>(':') ||
        !IsSeparator(path[2], true)) {
      return {};
    }
    prefix_len = 2;
  } else {
    if (path.empty() || path[0] != static_cast<Char>('/')) return {};
    prefix_len = 0;
  }

  std::size_t end = path.size();
  while (end > prefix_len && IsSeparator(path[end - 1], options.windows_style)) --end;
  if (end <= prefix_len) return {};

  // A Windows saved folder rule ending in a separator (for example C:\a\b\1.0\2.0\) already
  // names a directory rather than an executable file, so its last folder must be checked first.
  const bool ended_with_sep = end < path.size();
  if (!options.include_leaf && !(options.windows_style && ended_with_sep)) {
    while (end > prefix_len && !IsSeparator(path[end - 1], options.windows_style)) --end;
    while (end > prefix_len && IsSeparator(path[end - 1], options.windows_style)) --end;
    if (end <= prefix_len) return {};
  }

  const int levels = options.max_parents + (options.include_leaf ? 1 : 0);
  const Char dot = static_cast<Char>('.');
  for (int level = 0; level < levels && end > prefix_len; ++level) {
    std::size_t comp_start = end;
    while (comp_start > prefix_len && !IsSeparator(path[comp_start - 1], options.windows_style)) {
      --comp_start;
    }
    std::size_t root_end = comp_start;
    while (root_end > prefix_len && IsSeparator(path[root_end - 1], options.windows_style)) {
      --root_end;
    }
    if (IsVersionName(path.substr(comp_start, end - comp_start))) {
      // At least two non-empty, non-dot folder components below the drive or filesystem root,
      // so a version folder never widens to C:\Tools\ or /opt/.
      std::size_t depth = 0;
      std::size_t index = prefix_len;
      while (index < root_end) {
        while (index < root_end && IsSeparator(path[index], options.windows_style)) ++index;
        const std::size_t seg_start = index;
        while (index < root_end && !IsSeparator(path[index], options.windows_style)) ++index;
        const std::size_t seg_len = index - seg_start;
        if (seg_len > 0) {
          if ((seg_len == 1 && path[seg_start] == dot) ||
              (seg_len == 2 && path[seg_start] == dot && path[seg_start + 1] == dot)) {
            return {};
          }
          ++depth;
        }
      }
      if (depth < 2) return {};
      return path.substr(0, root_end);
    }
    end = root_end;
  }
  return {};
}

// Resolves the folder-of-versions rule (with trailing platform separator) for `path`, or an empty
// string if `path` does not qualify. `visit_entries(root, on_entry)` supplies local filesystem
// entries for `root` (without trailing separator), returning false if `root` cannot be listed.
template <typename Char, typename VisitEntries>
std::basic_string<Char> VersionFolderRule(
    const std::basic_string<Char>& path,
    const Options& options,
    VisitEntries&& visit_entries) {
  const std::basic_string<Char> root = CandidateRoot(path, options);
  if (root.empty()) return {};
  bool all_versions = true;
  const bool listed = visit_entries(root, [&all_versions](const std::basic_string<Char>& entry) -> bool {
    if (!IsVersionOrHiddenEntry(entry)) {
      all_versions = false;
      return false;
    }
    return true;
  });
  if (!listed || !all_versions) return {};
  return root + static_cast<Char>(options.windows_style ? '\\' : '/');
}

}  // namespace version_folder
}  // namespace elarni

#endif  // ELARNI_SHARED_VERSION_FOLDER_H_
