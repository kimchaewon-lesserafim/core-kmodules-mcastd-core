ifneq ($(KERNELRELEASE),)
    obj-m := mcastd_core.o mcastd_pc.o

    ccflags-y := -I$(src)/../include

    mcastd_core-y := main.o kvariant.o netlink.o kamx.o debug.o daemon.o mdb.o mdb_amx.o \
                     snooper.o snooper_amx.o snooper_igmp.o snooper_mld.o snooper_ebt.o \
                     bwctrl.o bwctrl_amx.o whitelist.o whitelist_amx.o rate_limiting.o

    mcastd_pc-y := proxyc.o proxyc_amx.o
else
    KERNELDIR ?= /lib/modules/$(shell uname -r)/build
    PWD  := $(shell pwd)
    COMPONENT_MK := $(shell if [ -e $(KERNELDIR)/Component.mk ] ; then echo "-f Component.mk"; fi)

modules::
	$(MAKE) -C $(KERNELDIR) $(COMPONENT_MK) M=`pwd` modules
modules_install::
	$(MAKE) -C $(KERNELDIR) $(COMPONENT_MK) M=`pwd` modules_install
clean::
	$(MAKE) -C $(KERNELDIR) $(COMPONENT_MK) M=`pwd` clean
default::
	$(MAKE) -C $(KERNELDIR) $(COMPONENT_MK) M=`pwd` modules
.PHONY: modules modules_install clean default
endif

