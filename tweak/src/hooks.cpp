#include "hooks.hpp"

#include "pathfilter.hpp"
#include "../fishhook/fishhook.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <os/log.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <spawn.h>
#include <unistd.h>

namespace veil::hooks {

namespace {

// ------------------------------------------------------------------ saved

int (*real_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
pid_t (*real_getppid)();
int (*real_fork)();
int (*real_posix_spawn)(pid_t *, const char *,
                        const posix_spawn_file_actions_t *,
                        const posix_spawnattr_t *, char *const *,
                        char *const *);
pid_t (*real_waitpid)(pid_t, int *, int);
int (*real_fcntl)(int, int, ...);
int (*real_ioctl)(int, unsigned long, ...);
FILE *(*real_fopen)(const char *, const char *);
char *(*real_realpath)(const char *, char *);
int (*real_stat)(const char *, struct stat *);
int (*real_lstat)(const char *, struct stat *);
int (*real_access)(const char *, int);
int (*real_connect)(int, const struct sockaddr *, socklen_t);
const char *(*real_dyld_get_image_name)(uint32_t);
const void *(*real_dyld_get_image_header)(uint32_t);

// ----------------------------------------------------------- file filters

constexpr unsigned long kTalsecIoctlRequest = 0x4004667Au; // TTY heuristic
constexpr size_t kKinfoProcFlag = 32;
constexpr uint32_t kPTraced = 0x800;

// ------------------------------------------------------------- hook impls

int hook_sysctl(int *mib, u_int n, void *oldp, size_t *oldlenp, void *newp,
                size_t newlen) {
  const int rc = real_sysctl(mib, n, oldp, oldlenp, newp, newlen);
  if (rc == 0 && mib != nullptr && n >= 4 && mib[0] == 1 && mib[1] == 14 &&
      mib[2] == 1 && static_cast<pid_t>(mib[3]) == getpid() &&
      oldp != nullptr && oldlenp != nullptr &&
      *oldlenp >= kKinfoProcFlag + sizeof(uint32_t)) {
    uint32_t flags;
    memcpy(&flags, static_cast<char *>(oldp) + kKinfoProcFlag, sizeof(flags));
    flags &= ~kPTraced;
    memcpy(static_cast<char *>(oldp) + kKinfoProcFlag, &flags, sizeof(flags));
  }
  return rc;
}

pid_t hook_getppid() { return 1; } // launchd

int hook_fork() {
  errno = EPERM;
  return -1;
}

int hook_posix_spawn(pid_t *pid, const char *path,
                     const posix_spawn_file_actions_t *actions,
                     const posix_spawnattr_t *attrs, char *const argv[],
                     char *const envp[]) {
  (void)pid;
  (void)path;
  (void)actions;
  (void)attrs;
  (void)argv;
  (void)envp;
  errno = EPERM; // TalsecRuntime spawns only for privileged-access probing
  return -1;
}

pid_t hook_waitpid(pid_t pid, int *status, int options) {
  (void)pid;
  (void)status;
  (void)options;
  errno = ECHILD;
  return -1;
}

int hook_fcntl(int fd, int cmd, ...) {
  va_list ap;
  va_start(ap, cmd);
  void *arg = va_arg(ap, void *);
  va_end(ap);

  // 0x5D4C resolves fd 0/1/2 with F_GETPATH and flags a "/dev/tty" prefix as
  // an attached debugger. Reporting /dev/null matches its benign branch.
  if (cmd == F_GETPATH && arg != nullptr && fd >= 0 && fd <= 2) {
    strlcpy(static_cast<char *>(arg), "/dev/null", 1024);
    return 0;
  }
  return real_fcntl(fd, cmd, arg);
}

int hook_ioctl(int fd, unsigned long request, ...) {
  va_list ap;
  va_start(ap, request);
  void *arg = va_arg(ap, void *);
  va_end(ap);

  if (request == kTalsecIoctlRequest) {
    errno = ENOTTY;
    return -1;
  }
  return real_ioctl(fd, request, arg);
}

FILE *hook_fopen(const char *path, const char *mode) {
  if (pathfilter::path_is_hidden(path)) {
    errno = ENOENT;
    return nullptr;
  }
  return real_fopen(path, mode);
}

char *hook_realpath(const char *path, char *resolved) {
  if (pathfilter::path_is_hidden(path)) {
    errno = ENOENT;
    return nullptr;
  }
  return real_realpath(path, resolved);
}

int hook_stat(const char *path, struct stat *buf) {
  if (pathfilter::path_is_hidden(path)) {
    errno = ENOENT;
    return -1;
  }
  return real_stat(path, buf);
}

int hook_lstat(const char *path, struct stat *buf) {
  if (pathfilter::path_is_hidden(path)) {
    errno = ENOENT;
    return -1;
  }
  return real_lstat(path, buf);
}

int hook_access(const char *path, int mode) {
  if (pathfilter::path_is_hidden(path)) {
    errno = ENOENT;
    return -1;
  }
  return real_access(path, mode);
}

int hook_connect(int fd, const struct sockaddr *addr, socklen_t len) {
  if (addr != nullptr && addr->sa_family == AF_INET &&
      len >= sizeof(struct sockaddr_in)) {
    const auto *in4 = reinterpret_cast<const struct sockaddr_in *>(addr);
    const uint32_t ip = ntohl(in4->sin_addr.s_addr);
    const uint16_t port = ntohs(in4->sin_port);
    if ((ip >> 24) == 127 && pathfilter::port_is_probed(port)) {
      errno = ECONNREFUSED; // 0x4B08 treats a failed loopback connect as clean
      return -1;
    }
  }
  return real_connect(fd, addr, len);
}

// The tag-3 detector walks _dyld_get_image_name(i) until it returns NULL and
// matches each path against its marker set. Returning the unhidden sequence
// keeps the walk consistent while removing every image we care about.
uint32_t shift_for(uint32_t index) {
  uint32_t hidden = 0;
  for (uint32_t i = 0; i <= index + hidden; ++i) {
    const char *name = real_dyld_get_image_name(i);
    if (name == nullptr) {
      break;
    }
    if (i == index + hidden) {
      break;
    }
    if (pathfilter::image_name_is_hidden(name)) {
      ++hidden;
    }
  }
  return hidden;
}

const char *hook_dyld_get_image_name(uint32_t index) {
  for (;;) {
    const char *name = real_dyld_get_image_name(index + shift_for(index));
    if (name == nullptr || !pathfilter::image_name_is_hidden(name)) {
      return name;
    }
    ++index;
  }
}

const void *hook_dyld_get_image_header(uint32_t index) {
  for (;;) {
    const uint32_t shifted = index + shift_for(index);
    const char *name = real_dyld_get_image_name(shifted);
    if (name == nullptr || !pathfilter::image_name_is_hidden(name)) {
      return real_dyld_get_image_header(shifted);
    }
    ++index;
  }
}

} // namespace

size_t install(const struct mach_header *image, intptr_t slide) {
  rebinding rebindings[] = {
      {"sysctl", reinterpret_cast<void *>(hook_sysctl),
       reinterpret_cast<void **>(&real_sysctl)},
      {"getppid", reinterpret_cast<void *>(hook_getppid),
       reinterpret_cast<void **>(&real_getppid)},
      {"fork", reinterpret_cast<void *>(hook_fork),
       reinterpret_cast<void **>(&real_fork)},
      {"posix_spawn", reinterpret_cast<void *>(hook_posix_spawn),
       reinterpret_cast<void **>(&real_posix_spawn)},
      {"waitpid", reinterpret_cast<void *>(hook_waitpid),
       reinterpret_cast<void **>(&real_waitpid)},
      {"fcntl", reinterpret_cast<void *>(hook_fcntl),
       reinterpret_cast<void **>(&real_fcntl)},
      {"ioctl", reinterpret_cast<void *>(hook_ioctl),
       reinterpret_cast<void **>(&real_ioctl)},
      {"fopen", reinterpret_cast<void *>(hook_fopen),
       reinterpret_cast<void **>(&real_fopen)},
      {reinterpret_cast<const char *>("realpath$DARWIN_EXTSN"),
       reinterpret_cast<void *>(hook_realpath),
       reinterpret_cast<void **>(&real_realpath)},
      {"stat", reinterpret_cast<void *>(hook_stat),
       reinterpret_cast<void **>(&real_stat)},
      {"lstat", reinterpret_cast<void *>(hook_lstat),
       reinterpret_cast<void **>(&real_lstat)},
      {"access", reinterpret_cast<void *>(hook_access),
       reinterpret_cast<void **>(&real_access)},
      {"connect", reinterpret_cast<void *>(hook_connect),
       reinterpret_cast<void **>(&real_connect)},
      {"_dyld_get_image_name", reinterpret_cast<void *>(hook_dyld_get_image_name),
       reinterpret_cast<void **>(&real_dyld_get_image_name)},
      {"_dyld_get_image_header",
       reinterpret_cast<void *>(hook_dyld_get_image_header),
       reinterpret_cast<void **>(&real_dyld_get_image_header)},
  };

  rebind_symbols_image(const_cast<mach_header *>(image), slide, rebindings,
                       sizeof(rebindings) / sizeof(rebindings[0]));
  os_log(OS_LOG_DEFAULT, "TalsecVeil: GOT rebindings installed for image %p",
         image);
  return sizeof(rebindings) / sizeof(rebindings[0]);
}

} // namespace veil::hooks
