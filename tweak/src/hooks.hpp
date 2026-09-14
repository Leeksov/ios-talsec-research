// TalsecVeil — GOT-level rebinding of TalsecRuntime's libc imports.
//
// All rebindings are scoped to the TalsecRuntime image only
// (fishhook's rebind_symbols_image), so the host application and the rest
// of the system keep their unmodified imports.

#pragma once

#include <cstddef>
#include <cstdint>

struct mach_header;

namespace veil::hooks {

size_t install(const struct mach_header *image, intptr_t slide);

} // namespace veil::hooks
