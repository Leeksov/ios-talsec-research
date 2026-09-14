#include "svc_trampoline.hpp"

#include "pathfilter.hpp"

#include <dlfcn.h>
#include <errno.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <os/log.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

namespace veil::tramp {

namespace {

constexpr uint32_t kSvcMask = 0xFFE0001Fu; // svc #imm16: 1101 0100 00 imm 00001
constexpr uint32_t kSvcBase = 0xD4000001u;

// Saved-register frame laid out by every generated stub:
//   [0,   8)   x0        ...  [224, 232) x28
//   [8,   16)  x1        ...  [232, 240) x29
//   [128, 136) x16       ...  [240, 248) x30
//   [136, 144) x17       ...  [248, 256) NZCV at entry
//   [256, 264) dispatcher output; frame total 288, keeps SP 16-aligned.
constexpr uint32_t kFrameSize = 288;
constexpr uint32_t kSlotNzcv = 248;
constexpr uint32_t kSlotOut = 256;

// Kernel-side p_flag offset inside struct kinfo_proc, read by Talsec's 0x5C60.
constexpr size_t kKinfoProcFlag = 32;
constexpr uint32_t kPTraced = 0x800; // P_TRACED

// ---------------------------------------------------------------- encoders

constexpr uint32_t enc_stp(int rt, int rt2, int rn, int off) {
  return 0xA9000000u | (uint32_t)((off >> 3) & 0x7F) << 15 |
         (uint32_t)rt2 << 10 | (uint32_t)rn << 5 | (uint32_t)rt;
}

constexpr uint32_t enc_ldp(int rt, int rt2, int rn, int off) {
  return 0xA9400000u | (uint32_t)((off >> 3) & 0x7F) << 15 |
         (uint32_t)rt2 << 10 | (uint32_t)rn << 5 | (uint32_t)rt;
}

constexpr uint32_t enc_str64(int rt, int rn, int off) {
  return 0xF9000000u | (uint32_t)((off >> 3) & 0xFFF) << 10 |
         (uint32_t)rn << 5 | (uint32_t)rt;
}

constexpr uint32_t enc_ldr64(int rt, int rn, int off) {
  return 0xF9400000u | (uint32_t)((off >> 3) & 0xFFF) << 10 |
         (uint32_t)rn << 5 | (uint32_t)rt;
}

constexpr uint32_t enc_add64(int rd, int rn, int imm12) {
  return 0x91000000u | (uint32_t)imm12 << 10 | (uint32_t)rn << 5 |
         (uint32_t)rd;
}

constexpr uint32_t enc_sub64(int rd, int rn, int imm12) {
  return 0xD1000000u | (uint32_t)imm12 << 10 | (uint32_t)rn << 5 |
         (uint32_t)rd;
}

constexpr uint32_t enc_movz_w(int rd, int imm16) {
  return 0x52800000u | (uint32_t)imm16 << 5 | (uint32_t)rd;
}

constexpr uint32_t enc_cbz_w(int rt, int32_t rel_bytes) {
  return 0x34000000u | (uint32_t)((rel_bytes >> 2) & 0x7FFFF) << 5 |
         (uint32_t)rt;
}

constexpr uint32_t enc_b_cond(int32_t rel_bytes, int cond) {
  return 0x54000000u | (uint32_t)((rel_bytes >> 2) & 0x7FFFF) << 5 |
         (uint32_t)cond;
}

constexpr uint32_t enc_cmp_w_imm(int rn, int imm12) {
  return 0x71000000u | (uint32_t)imm12 << 10 | (uint32_t)rn << 5 | 0x1Fu;
}

constexpr uint32_t enc_cmp_w_w(int rn, int rm) {
  return 0x6B000000u | (uint32_t)rm << 16 | (uint32_t)rn << 5 | 0x1Fu;
}

// adds xzr, xzr, xzr — NZCV := 0 1 0 0 without touching registers.
constexpr uint32_t kAddsZz = 0xAB00001Fu; // adds xzr, xzr, xzr — C=0 Z=1

constexpr uint32_t enc_mrs_nzcv(int rd) { return 0xD53B4200u | (uint32_t)rd; }

constexpr uint32_t enc_svc(int imm16) {
  return 0xD4000001u | (uint32_t)imm16 << 5;
}

constexpr uint32_t enc_br(int rn) { return 0xD61F0000u | (uint32_t)rn << 5; }

constexpr uint32_t enc_blr(int rn) { return 0xD63F0000u | (uint32_t)rn << 5; }

constexpr uint32_t enc_ldr_lit(int rt, int32_t rel_bytes) {
  return 0x58000000u | (uint32_t)((rel_bytes >> 2) & 0x7FFFF) << 5 |
         (uint32_t)rt;
}

constexpr uint32_t enc_b(int32_t rel_bytes) {
  return 0x14000000u | (uint32_t)((rel_bytes >> 2) & 0x3FFFFFFu);
}

// -------------------------------------------------------------- utilities

using JitWriteProtectFn = void (*)(int);

JitWriteProtectFn jit_write_protect() {
  return reinterpret_cast<JitWriteProtectFn>(
      dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_np"));
}

uint8_t *alloc_rwx_near(uintptr_t anchor, size_t size) {
  constexpr size_t kStep = 0x200000;       // 2 MiB
  constexpr int64_t kMaxDelta = 0x7000000; // comfortably inside ±128 MiB

  for (size_t d = kStep; d <= 0x6000000; d += kStep) {
    for (int side = 0; side < 2; ++side) {
      const uintptr_t hint = side ? anchor - d : anchor + d;
      if (hint < 0x100000000ULL) {
        continue; // keep clear of the low 4 GiB
      }
      void *p = mmap(reinterpret_cast<void *>(hint), size,
                     PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
      if (p == MAP_FAILED) {
        p = mmap(reinterpret_cast<void *>(hint), size,
                 PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE,
                 -1, 0);
      }
      if (p == MAP_FAILED) {
        continue;
      }
      const uintptr_t up = reinterpret_cast<uintptr_t>(p);
      const int64_t delta =
          up > anchor ? (int64_t)(up - anchor) : (int64_t)(anchor - up);
      if (delta + static_cast<int64_t>(size) < kMaxDelta) {
        return static_cast<uint8_t *>(p);
      }
      munmap(p, size);
    }
  }
  return nullptr;
}

bool make_text_writable(uintptr_t page) {
  if (vm_protect(mach_task_self(), page, 0x4000, false,
                 VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS) {
    return true;
  }
  return mprotect(reinterpret_cast<void *>(page), 0x4000,
                  PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

void restore_text_protection(uintptr_t page) {
  vm_protect(mach_task_self(), page, 0x4000, false,
             VM_PROT_READ | VM_PROT_EXECUTE);
  mprotect(reinterpret_cast<void *>(page), 0x4000, PROT_READ | PROT_EXEC);
}

// -------------------------------------------------------------- dispatcher

// Runs the real sysctl from this module (the tweak's own libc calls are not
// redirected) and scrubs P_TRACED from the current process's kinfo_proc.
Action dispatch_sysctl(const uint64_t *ctx, int64_t *out) {
  int *mib = reinterpret_cast<int *>(ctx[0]);
  const u_int n = static_cast<u_int>(ctx[1]);
  void *oldp = reinterpret_cast<void *>(ctx[2]);
  size_t *oldlenp = reinterpret_cast<size_t *>(ctx[3]);

  if (mib == nullptr || n < 4 || oldp == nullptr || oldlenp == nullptr) {
    return Action::kRunReal;
  }
  const bool self_probe = mib[0] == 1 && mib[1] == 14 && mib[2] == 1 &&
                          static_cast<pid_t>(mib[3]) == getpid();
  if (!self_probe) {
    return Action::kRunReal;
  }

  // The tweak's own libc calls are not redirected, so calling sysctl()
  // directly is recursion-free.
  int rc = sysctl(mib, n, oldp, oldlenp,
                  reinterpret_cast<void *>(ctx[4]),
                  static_cast<size_t>(ctx[5]));
  if (rc != 0) {
    *out = static_cast<int64_t>(errno); // Darwin convention: x0 = errno, CF set
    return Action::kFakeError;
  }
  if (*oldlenp >= kKinfoProcFlag + sizeof(uint32_t)) {
    uint32_t flags;
    memcpy(&flags, reinterpret_cast<char *>(oldp) + kKinfoProcFlag,
           sizeof(flags));
    flags &= ~kPTraced;
    memcpy(reinterpret_cast<char *>(oldp) + kKinfoProcFlag, &flags,
           sizeof(flags));
  }
  *out = 0;
  return Action::kFakeSuccess;
}

Action syscall_dispatcher(int site_id, const uint64_t *ctx, int64_t *out) {
  (void)site_id;
  const uint64_t x16 = ctx[16];
  if ((x16 >> 24) != 0) {
    return Action::kRunReal; // not a plain Unix-class syscall number
  }
  switch (static_cast<int>(x16)) {
  case 5: { // open(path, flags, ...)
    const char *path = reinterpret_cast<const char *>(ctx[0]);
    if (path != nullptr && pathfilter::path_is_hidden(path)) {
      *out = ENOENT;
      return Action::kFakeError;
    }
    return Action::kRunReal;
  }
  case 2: // fork
    *out = EPERM;
    return Action::kFakeError;
  case 7: // waitpid
    *out = ECHILD;
    return Action::kFakeError;
  case 39: // getppid → launchd
    *out = 1;
    return Action::kFakeSuccess;
  case 444: // posix_spawn
    *out = EPERM;
    return Action::kFakeError;
  case 202: // sysctl
    return dispatch_sysctl(ctx, out);
  default:
    return Action::kRunReal;
  }
}

// -------------------------------------------------------------- generator

class Emitter {
public:
  explicit Emitter(std::vector<uint32_t> &out) : out_(out) {}

  void put(uint32_t word) { out_.push_back(word); }
  size_t offset() const { return out_.size(); }
  void fix(size_t word_index, uint32_t replacement) {
    out_.at(word_index) = replacement;
  }
  void put64(uint64_t value) {
    out_.push_back(static_cast<uint32_t>(value));
    out_.push_back(static_cast<uint32_t>(value >> 32));
  }

private:
  std::vector<uint32_t> &out_;
};

// Restores the save set except x0 (fabricated result) and NZCV (set by the
// flag-producing instruction that follows); x17 is loaded afterwards from
// the literal pool. 13 ldp + ldr x30 = 14 words.
void emit_restore_fake(Emitter &e) {
  for (int r : {2, 4, 6, 8, 10, 12, 14, 18, 20, 22, 24, 26, 28}) {
    e.put(enc_ldp(r, r + 1, 31, r * 8));
  }
  e.put(enc_ldr64(30, 31, 240));
}

// Restores the full save set — 15 ldp (covers the x16/x17 pair) + ldr x30.
// NZCV is intentionally left to the real svc.
void emit_restore_real(Emitter &e) {
  for (int r = 0; r <= 28; r += 2) {
    e.put(enc_ldp(r, r + 1, 31, r * 8));
  }
  e.put(enc_ldr64(30, 31, 240));
}

// Appends one site stub to `code` and returns its size in bytes. Every
// branch and literal is stub-relative, so fixups are applied immediately.
// Control flow: the patched site branches here with x16 holding the syscall
// number; the stub returns to `ret_addr` (original site + 4) via x17.
size_t emit_stub(std::vector<uint32_t> &code, int site_id, void *dispatcher,
                 uintptr_t ret_addr) {
  const size_t start = code.size();
  Emitter e(code);

  // Prologue: save x0–x30 and NZCV.
  e.put(enc_sub64(31, 31, kFrameSize));
  for (int r = 0; r <= 28; r += 2) {
    e.put(enc_stp(r, r + 1, 31, r * 8));
  }
  e.put(enc_str64(30, 31, 240));
  e.put(enc_mrs_nzcv(17));
  e.put(enc_str64(17, 31, kSlotNzcv));

  // Call the C++ dispatcher: x0 = site id, x1 = saved-frame pointer,
  // x2 = output slot for the fabricated return value.
  e.put(enc_movz_w(0, site_id & 0xFFFF));
  e.put(enc_add64(1, 31, 0));
  e.put(enc_add64(2, 31, kSlotOut));
  const size_t ldr_handler = e.offset();
  e.put(0); // ldr x17, =dispatcher (literal)
  e.put(enc_blr(17));

  const size_t cbz_real = e.offset();
  e.put(0); // cbz w0, Lreal
  e.put(enc_cmp_w_imm(0, 2));
  const size_t beq_errno = e.offset();
  e.put(0); // b.eq Lerrno

  // Lfake_success:
  e.put(enc_ldr64(0, 31, kSlotOut));
  emit_restore_fake(e);
  e.put(enc_add64(31, 31, kFrameSize));
  e.put(kAddsZz); // C = 0 → success
  const size_t ldr_ret_1 = e.offset();
  e.put(0); // ldr x17, =ret (literal)
  e.put(enc_br(17));

  // Lerrno:
  e.put(enc_ldr64(0, 31, kSlotOut));
  emit_restore_fake(e);
  e.put(enc_add64(31, 31, kFrameSize));
  e.put(enc_cmp_w_w(0, 0)); // C = 1 → error
  const size_t ldr_ret_2 = e.offset();
  e.put(0);
  e.put(enc_br(17));

  // Lreal:
  const size_t lreal = e.offset();
  emit_restore_real(e);
  e.put(enc_svc(0x80));
  e.put(enc_add64(31, 31, kFrameSize));
  const size_t ldr_ret_3 = e.offset();
  e.put(0);
  e.put(enc_br(17));

  const size_t lit_handler = e.offset();
  e.put64(reinterpret_cast<uintptr_t>(dispatcher));
  const size_t lit_ret = e.offset();
  e.put64(ret_addr);

  // Lerrno begins 17 words before its literal fixup slot:
  // ldr x0 (1) + restore (14) + add (1) + cmp (1).
  const size_t lerrno = ldr_ret_2 - 17;

  e.fix(ldr_handler, enc_ldr_lit(
                         17, static_cast<int32_t>((lit_handler - ldr_handler) *
                                                  4)));
  e.fix(cbz_real, enc_cbz_w(0, static_cast<int32_t>((lreal - cbz_real) * 4)));
  e.fix(beq_errno,
        enc_b_cond(static_cast<int32_t>((lerrno - beq_errno) * 4), 0 /*EQ*/));
  e.fix(ldr_ret_1,
        enc_ldr_lit(17, static_cast<int32_t>((lit_ret - ldr_ret_1) * 4)));
  e.fix(ldr_ret_2,
        enc_ldr_lit(17, static_cast<int32_t>((lit_ret - ldr_ret_2) * 4)));
  e.fix(ldr_ret_3,
        enc_ldr_lit(17, static_cast<int32_t>((lit_ret - ldr_ret_3) * 4)));

  return (code.size() - start) * 4;
}

} // namespace

Action default_dispatcher(int site_id, const uint64_t *ctx, int64_t *out) {
  return syscall_dispatcher(site_id, ctx, out);
}

size_t install(void *text_runtime, size_t text_size, Dispatcher dispatcher) {
  if (text_runtime == nullptr || text_size < 4 || dispatcher == nullptr) {
    return 0;
  }

  std::vector<uintptr_t> sites;
  const auto *words = static_cast<const uint32_t *>(text_runtime);
  for (size_t i = 0; i + 1 < text_size / 4; ++i) {
    if ((words[i] & kSvcMask) == kSvcBase) {
      sites.push_back(reinterpret_cast<uintptr_t>(&words[i]));
    }
  }
  if (sites.empty()) {
    return 0;
  }

  std::vector<uint32_t> code;
  std::vector<size_t> stub_starts;
  code.reserve(sites.size() * 96 + 16);
  stub_starts.reserve(sites.size() + 1);
  for (size_t i = 0; i < sites.size(); ++i) {
    stub_starts.push_back(code.size());
    emit_stub(code, static_cast<int>(i), reinterpret_cast<void *>(dispatcher),
              sites[i] + 4);
  }
  stub_starts.push_back(code.size());

  const size_t total_bytes = code.size() * 4;
  uint8_t *rwx =
      alloc_rwx_near(reinterpret_cast<uintptr_t>(text_runtime), total_bytes);
  if (rwx == nullptr) {
    os_log(OS_LOG_DEFAULT,
           "TalsecVeil: no RWX region within branch range of __TEXT");
    return 0;
  }

  const JitWriteProtectFn jwp = jit_write_protect();
  if (jwp != nullptr) {
    jwp(0);
  }
  memcpy(rwx, code.data(), total_bytes);
  sys_icache_invalidate(rwx, total_bytes);
  if (jwp != nullptr) {
    jwp(1);
  }

  size_t patched = 0;
  for (size_t i = 0; i < sites.size(); ++i) {
    const uintptr_t entry =
        reinterpret_cast<uintptr_t>(rwx) + stub_starts[i] * 4;
    const int64_t delta =
        static_cast<int64_t>(entry) - static_cast<int64_t>(sites[i]);
    if (delta % 4 != 0 || delta > 0x7800000LL || delta < -0x7800000LL) {
      continue;
    }
    const uintptr_t page = sites[i] & ~0xFFFULL;
    if (!make_text_writable(page)) {
      continue;
    }
    *reinterpret_cast<volatile uint32_t *>(sites[i]) =
        enc_b(static_cast<int32_t>(delta));
    sys_icache_invalidate(reinterpret_cast<void *>(sites[i]), 4);
    restore_text_protection(page);
    ++patched;
  }

  os_log(OS_LOG_DEFAULT,
         "TalsecVeil: trampolined %zu of %zu raw svc sites in TalsecRuntime",
         patched, sites.size());
  return patched;
}

} // namespace veil::tramp
