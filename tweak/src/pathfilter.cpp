#include "pathfilter.hpp"

#include <mutex>
#include <string>
#include <vector>

namespace veil::pathfilter {

namespace {

// Prefix rules: anything below these locations answers ENOENT to Talsec's
// raw open() probes and to the fopen()/realpath() imports.
constexpr std::string_view kPathPrefixes[] = {
    // rootless jailbreaks (Dopamine / Procursus) — the exact corpus decoded
    // from the sample's XOR blobs:
    "/var/jb",
    "/private/var/jb",
    "/basebin",
    // legacy rootful locations:
    "/var/binpack",
    "/var/stash",
    "/private/var/stash",
    "/var/lib/dpkg",
    "/private/var/lib/dpkg",
    "/var/lib/apt",
    "/etc/apt",
    "/private/etc/apt",
    "/etc/dpkg",
    "/private/etc/dpkg",
    // package managers / file browsers:
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Applications/Installer.app",
    "/Applications/Filza.app",
    "/Applications/TrollStore.app",
    // injection runtimes:
    "/Library/MobileSubstrate",
    "/usr/lib/TweakInject",
    "/usr/lib/substrate",
    "/usr/lib/substitute",
    "/usr/lib/libhooker",
    "/usr/lib/ellekit",
    "/usr/lib/elleKit",
    "/usr/lib/cydia",
    "/usr/libexec/cydia",
    // remote-login tooling:
    "/usr/bin/sshd",
    "/usr/sbin/sshd",
    "/usr/libexec/sftp-server",
    // sample-specific indicator:
    "/var/mobile/Serotonin.jp2",
};

// Substring rules: marker substrings that never appear in legitimate
// container-internal paths but do appear in tooling paths.
constexpr std::string_view kPathSubstrings[] = {
    "frida",
    "Frida",
    "MobileSubstrate",
    "libhooker",
    "TweakInject",
    "ellekit",
    "elleKit",
    "cynject",
    "FlyJB",
    "0Shadow",
    "Serotonin.jp2",
    "systemhook.dylib",
    ".installed_dopamine",
    ".procursus_strapped",
};

// The tag-3 detector scans loaded-image names for "Frida" and "FlyJB"
// (scalar-built in sub_B418). Hide a few more names so the same tweak keeps
// working against updated marker lists.
constexpr std::string_view kImageNames[] = {
    "TalsecVeil",
    "Substrate",
    "substrate",
    "Substitute",
    "substitute",
    "TweakInject",
    "TweakLoader",
    "libhooker",
    "ellekit",
    "elleKit",
    "Frida",
    "frida",
    "FlyJB",
    "Needle",
    "cynject",
    "libblackjack",
    "MSHook",
};


std::vector<std::string> &extra_hidden_names() {
  static std::vector<std::string> names;
  return names;
}

std::mutex &names_mutex() {
  static std::mutex m;
  return m;
}

} // namespace

bool path_is_hidden(std::string_view path) {
  for (const auto prefix : kPathPrefixes) {
    if (path.starts_with(prefix)) {
      return true;
    }
  }
  for (const auto needle : kPathSubstrings) {
    if (path.find(needle) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

bool image_name_is_hidden(std::string_view name) {
  for (const auto marker : kImageNames) {
    if (name.find(marker) != std::string_view::npos) {
      return true;
    }
  }
  std::lock_guard<std::mutex> lock(names_mutex());
  for (const auto &extra : extra_hidden_names()) {
    if (name.find(extra) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

bool port_is_probed(uint16_t port) {
  // sub_4B08 is called with 0x69A2 (27042, frida-server) and 0x115C (4444,
  // Needle / gadget listeners) and connect()s to 127.0.0.1.
  return port == 27042 || port == 4444;
}

void add_hidden_image_name(const char *name) {
  if (name == nullptr || name[0] == '\0') {
    return;
  }
  std::lock_guard<std::mutex> lock(names_mutex());
  extra_hidden_names().emplace_back(name);
}

} // namespace veil::pathfilter
