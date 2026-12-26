obj-m := madeinheaven.o

KDIR := $(KDIR)
MDIR := $(realpath $(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
ODIR := $(MDIR)/out/$(if $(VER),$(VER),unknown)

DEPS := KallRecon Type_info HooKern KernCall
include $(MDIR)/mk/deps.mk

madeinheaven-y := src/guard.o src/main.o src/sym.o src/layout.o src/compat.o \
		  src/hook.o src/math.o src/exempt.o src/clock.o src/vdso.o \
		  src/posix.o src/timerfd.o src/display.o src/handoff.o \
		  src/control.o src/devnode.o src/channel.o \
		  $(filter-out deps/HooKern/lib/hk_lsm.o,$(DEPS_OBJS_ALL))

CFLAGS_REMOVE_src/guard.o := -fstack-protector -fstack-protector-strong
CFLAGS_src/guard.o := -fno-stack-protector

ifeq ($(CONFIG_ARM64),y)
ifeq ($(CONFIG_ARM64_BTI_KERNEL),)
ifeq ($(CONFIG_ARM64_PTR_AUTH_KERNEL),y)
ccflags-y += $(call cc-option,-mbranch-protection=pac-ret+bti)
else
ccflags-y += $(call cc-option,-mbranch-protection=bti)
endif
endif
ifneq ($(wildcard $(srctree)/arch/arm64/include/asm/current.h),)
ifneq ($(shell grep -qs 'tpidrro_el0' $(srctree)/arch/arm64/include/asm/current.h && echo 1),)
ccflags-y += -DMIH_CURRENT_TPIDRRO_EL0
endif
endif
endif

ccflags-y += -std=gnu11
ccflags-y += -Wno-declaration-after-statement
ccflags-y += -Wno-unused-variable
ccflags-y += -Wno-unused-function
ccflags-y += -Wno-strict-prototypes
ccflags-y += -DHK_NO_LSM
ccflags-y += -DCONFIG_KERNSC_DISCOVER -DCONFIG_KERNSC_PATCH \
	     -DCONFIG_KERNSC_REDIR
ccflags-y += -I$(src)/src
ccflags-y += $(addprefix -I$(src)/,$(DEPS_INCS_ALL))

$(info -- KDIR: $(KDIR))
$(info -- MDIR: $(MDIR))
$(info -- ODIR: $(ODIR))

all:
	mkdir -p $(ODIR)
	make -C $(KDIR) M=$(ODIR) src=$(MDIR) srcroot=$(MDIR) modules
clean:
	make -C $(KDIR) M=$(ODIR) src=$(MDIR) srcroot=$(MDIR) clean

$(obj)/%.o: $(src)/%.c $(recordmcount_source) FORCE
	$(call if_changed_rule,cc_o_c)
	$(call cmd,force_checksrc)

$(obj)/%.o: $(src)/%.S FORCE
	$(call if_changed_rule,as_o_S)
