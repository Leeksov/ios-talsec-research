// TalsecVeil — entry point.
//
// Pure C++ (no Logos): a plain constructor locates the TalsecRuntime image
// and installs both layers — GOT-level rebindings for the libc imports and
// trampolines for the raw `svc` filesystem probes.

#include "hooks.hpp"
#include "pathfilter.hpp"
#include "svc_trampoline.hpp"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mutex>
#include <os/log.h>
#include <string.h>

namespace veil {

void install_for_image(const struct mach_header *mh, intptr_t slide);

namespace {

std::once_flag install_once;

bool name_is_talsec(const char *name) {
  return name != nullptr && strstr(name, "TalsecRuntime.framework/") != nullptr;
}

void add_image_callback(const struct mach_header *mh, intptr_t slide) {
  Dl_info info{};
  if (dladdr(mh, &info) != 0 && name_is_talsec(info.dli_fname)) {
    install_for_image(mh, slide);
  }
}

} // namespace

void install_for_image(const struct mach_header *mh, intptr_t slide) {
  std::call_once(install_once, [mh, slide] {
    const auto *cmd = reinterpret_cast<const load_command *>(
        reinterpret_cast<const char *>(mh) + sizeof(mach_header_64));
    const segment_command_64 *text = nullptr;
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
      if (cmd->cmd == LC_SEGMENT_64 &&
          strcmp(reinterpret_cast<const segment_command_64 *>(cmd)->segname,
                 "__TEXT") == 0) {
        text = reinterpret_cast<const segment_command_64 *>(cmd);
        break;
      }
      cmd = reinterpret_cast<const load_command *>(
          reinterpret_cast<const char *>(cmd) + cmd->cmdsize);
    }
    if (text == nullptr) {
      os_log(OS_LOG_DEFAULT, "TalsecVeil: no __TEXT segment in target image");
      return;
    }

    hooks::install(mh, slide);
    void *text_runtime = reinterpret_cast<void *>(slide + text->vmaddr);
    const size_t patched = tramp::install(text_runtime, text->filesize,
                                          tramp::default_dispatcher);
    os_log(OS_LOG_DEFAULT,
           "TalsecVeil: installed; %zu raw svc sites trampolined", patched);
  });
}

} // namespace veil

__attribute__((constructor)) static void veil_ctor() {
  // Hide this dylib from the tag-3 loaded-image scan even when renamed.
  Dl_info self{};
  if (dladdr(reinterpret_cast<void *>(&veil_ctor), &self) != 0 &&
      self.dli_fname != nullptr) {
    const char *slash = strrchr(self.dli_fname, '/');
    veil::pathfilter::add_hidden_image_name(slash != nullptr ? slash + 1
                                                            : self.dli_fname);
  }

  const uint32_t count = _dyld_image_count();
  for (uint32_t i = 0; i < count; ++i) {
    if (veil::name_is_talsec(_dyld_get_image_name(i))) {
      veil::install_for_image(_dyld_get_image_header(i),
                              _dyld_get_image_vmaddr_slide(i));
      return;
    }
  }
  // Framework not mapped yet — fall back to the load notification.
  _dyld_register_func_for_add_image(veil::add_image_callback);
}
