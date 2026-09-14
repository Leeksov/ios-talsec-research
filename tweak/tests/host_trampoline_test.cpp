// Host-side execution test for the TalsecVeil svc trampoline generator.
// macOS arm64 uses the same user->kernel syscall convention as iOS
// (x16 = syscall number, result/errno in x0, error signalled via NZCV.C).
//
// macOS refuses in-process writes to signed __TEXT pages (iOS jailbreaks do
// not), so the probe function is copied into an RWX MAP_JIT page and the
// scanner runs against the copy.
#include "svc_trampoline.hpp"
#include "pathfilter.hpp"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSCacheControl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int failures = 0;

static void check(const char *what, bool ok) {
  printf("%-58s %s\n", what, ok ? "OK" : "FAIL");
  if (!ok) {
    ++failures;
  }
}

// Raw Unix-class syscall with the exact register convention TalsecRuntime
// uses inline (svc #0x2a in the sample; the patcher matches any immediate).
// Returns x0; -errno when the carry flag signals an error.
__attribute__((noinline)) static long raw_syscall(int nr, long a0 = 0,
                                                  long a1 = 0, long a2 = 0,
                                                  long a3 = 0, long a4 = 0,
                                                  long a5 = 0) {
  long ret;
  long flags;
  register long r0 __asm__("x0") = a0;
  register long r1 __asm__("x1") = a1;
  register long r2 __asm__("x2") = a2;
  register long r3 __asm__("x3") = a3;
  register long r4 __asm__("x4") = a4;
  register long r5 __asm__("x5") = a5;
  register long r16 __asm__("x16") = nr;
  __asm__ volatile("svc #0x2a\n\tmrs %0, NZCV\n\tmov %1, x0"
                   : "=&r"(flags), "=&r"(ret)
                   : "r"(r0), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5),
                     "r"(r16)
                   : "memory");
  const long carry = (flags >> 29) & 1;
  return carry ? -ret : ret;
}

using RawSyscallFn = long (*)(int, long, long, long, long, long, long);

int main() {
  using JwpFn = void (*)(int);
  const auto jwp = reinterpret_cast<JwpFn>(
      dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_np"));

  uint8_t *code = static_cast<uint8_t *>(
      mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0));
  if (code == MAP_FAILED) {
    perror("mmap");
    return 2;
  }
  if (jwp != nullptr) {
    jwp(0);
  }
  memcpy(code, reinterpret_cast<void *>(&raw_syscall), 1024);
  sys_icache_invalidate(code, 1024);
  if (jwp != nullptr) {
    jwp(1);
  }
  const auto raw = reinterpret_cast<RawSyscallFn>(code);

  const size_t patched =
      veil::tramp::install(code, 256, veil::tramp::default_dispatcher);
  printf("code page: %p\npatched sites: %zu\n", (void*)code, patched);
  check("at least one svc site patched", patched >= 1);

  // 1. Real syscall still works after patching.
  const long fd = raw(5, (long)"/etc/hosts", 0, 0666, 0, 0, 0);
  check("real open(/etc/hosts) succeeds", fd >= 0);
  if (fd >= 0) {
    raw(6, fd, 0, 0, 0, 0, 0); // close
  }

  // 2. Blacklisted path fabricates ENOENT with the carry flag set.
  const long jb = raw(5, (long)"/var/jb/basebin", 0, 0, 0, 0, 0);
  printf("  jb=%ld\n", jb);
  check("fake open(/var/jb/basebin) -> ENOENT(2)", jb == -ENOENT);

  // 3. fork is denied with EPERM.
  { long f = raw(2, 0, 0, 0, 0, 0, 0); printf("  fork=%ld\n", f);
  check("fake fork -> EPERM(1)", f == -EPERM); }

  // 4. getppid is forced to 1 (launchd).
  { long p = raw(39, 0, 0, 0, 0, 0, 0); printf("  ppid=%ld\n", p);
  check("getppid forced to 1", p == 1); }

  // 5. sysctl KERN_PROC_PID: real call runs, P_TRACED must never appear.
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  char buf[648];
  memset(buf, 0, sizeof(buf));
  size_t len = sizeof(buf);
  const long rc = raw(202, (long)mib, 4, (long)buf, (long)&len, 0, 0);
  printf("  sysctl rc=%ld errno_hint=%ld\n", rc, -rc);
  check("raw sysctl KERN_PROC_PID succeeds", rc == 0);
  uint32_t flag = 0;
  memcpy(&flag, buf + 32, sizeof(flag)); // kinfo_proc.kp_proc.p_flag
  check("P_TRACED scrubbed from kinfo_proc", (flag & 0x800u) == 0);

  printf("\n%s\n", failures == 0 ? "ALL TESTS PASSED" : "FAILURES PRESENT");
  return failures == 0 ? 0 : 1;
}
