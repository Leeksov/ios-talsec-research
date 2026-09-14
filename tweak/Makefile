THEOS ?= $(HOME)/theos

TARGET := iphone:clang:16.5:14.0
ARCHS := arm64
THEOS_PACKAGE_SCHEME := rootless

TWEAK_NAME := TalsecVeil
TalsecVeil_FILES := src/main.cpp src/hooks.cpp src/svc_trampoline.cpp src/pathfilter.cpp fishhook/fishhook.c
TalsecVeil_CFLAGS := -O2 -Wall -Wextra -Wno-unused-parameter
TalsecVeil_CCFLAGS := -std=gnu++20
TalsecVeil_FRAMEWORKS :=

include $(THEOS)/makefiles/common.mk

# libc++ in the iPhoneOS16.5.sdk cannot be built as a clang module by the
# current Xcode toolchain — use textual includes instead.
MODULESFLAGS :=

include $(THEOS_MAKE_PATH)/tweak.mk
