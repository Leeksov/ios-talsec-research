// TalsecVeil — raw syscall trampolines.
//
// TalsecRuntime executes its thirteen filesystem probes with inline
// `svc #0x2a` instructions (x16=5, i.e. open(path, O_RDONLY)) instead of the
// libc wrappers, so GOT-level hooks never see them. This module rewrites
// every `svc` instruction inside the framework's __TEXT with a near branch
// into a per-site generated stub. Each stub saves x0–x30 and NZCV, consults
// a C++ dispatcher, then either runs the original syscall (restoring
// registers first, x16 last-touch-safe) or fabricates the Darwin return
// convention: result in x0, error signalled through the carry flag.

#pragma once

#include <cstddef>
#include <cstdint>

namespace veil::tramp {

// Result codes produced by the dispatcher.
enum class Action : int {
  kRunReal = 0,     // execute the original svc
  kFakeSuccess = 1, // x0 = out, NZCV.C = 0
  kFakeError = 2,   // x0 = out (errno), NZCV.C = 1
};

// Called with the saved register frame: ctx[0..30] = x0..x30, ctx[31] = NZCV
// at svc entry. *out receives the fabricated return value for fake results.
using Dispatcher = Action (*)(int site_id, const uint64_t *ctx, int64_t *out);

// The bundled dispatcher: filters open()/fork()/waitpid()/getppid()/
// posix_spawn() and sanitizes sysctl KERN_PROC_PID for the current process.
Action default_dispatcher(int site_id, const uint64_t *ctx, int64_t *out);

// Scans [text_runtime, text_runtime + text_size) for svc instructions and
// redirects each through a generated stub calling `dispatcher`.
// Returns the number of patched sites (0 when nothing was patched).
size_t install(void *text_runtime, size_t text_size, Dispatcher dispatcher);

} // namespace veil::tramp
