// TalsecVeil — path / port / image-name decision tables.
//
// Everything in this file is derived from the decoded indicator corpus in
// strings/decoded-xor-corpus.md and the detector map in
// docs/import-to-detector-map.md (TalsecRuntime 6.14.1, e5d412ae...).

#pragma once

#include <cstdint>
#include <string_view>

namespace veil::pathfilter {

// True when the given filesystem path must behave as "not found" for a
// TalsecRuntime probe. Rules are deliberately conservative: the prefix list
// covers well-known jailbreak roots, the substring list only matches names
// that have no legitimate meaning inside an application container.
bool path_is_hidden(std::string_view path);

// True when a dyld image name must disappear from TalsecRuntime's
// loaded-image enumeration (the tag-3 "hooks" detector).
bool image_name_is_hidden(std::string_view name);

// True when a loopback connect() target is one of the TalsecRuntime
// tool-detection ports (Frida server 27042, Needle 4444).
bool port_is_probed(uint16_t port);

// Registers an extra image name to hide (used for the tweak's own dylib so a
// renamed install still disappears from the loaded-image scan).
void add_hidden_image_name(const char *name);

} // namespace veil::pathfilter
