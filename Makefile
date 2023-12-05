-include $(CONFIGDIR)/components.config

export INSTALL ?= install
export PKG_CONFIG_LIBDIR ?= /usr/lib/pkgconfig
export BINDIR ?= /usr/bin
export LIBDIR ?= /usr/lib
export SLIBDIR ?= /usr/lib
export LUALIBDIR ?= /usr/lib/lua
export INCLUDEDIR ?= /usr/include
export INITDIR ?= /etc/init.d
export ACLDIR ?= /etc/acl
export DOCDIR ?= $(D)/usr/share/doc/mcastd-core
export PROCMONDIR ?= /usr/lib/processmonitor/scripts
export RESETDIR ?= /etc/reset
export MACHINE ?= $(shell $(CC) -dumpmachine)

export COMPONENT = mcastd-core

compile:
	# kernel module is compiled from feed's makefile?
	$(MAKE) -C user all

clean:
	$(MAKE) -C user clean

install:
	# kernel module is installed from feed's makefile?
	$(INSTALL) -d -m 0755 $(D)/$(INCLUDEDIR)/mcastd
	$(INSTALL) -D -p -m 0644 include/mcastd/*.h $(D)$(INCLUDEDIR)/mcastd/
	$(INSTALL) -d -m 0755 $(D)/$(INCLUDEDIR)/mcastd/kernel
	$(INSTALL) -D -p -m 0644 include/mcastd/kernel/*.h $(D)$(INCLUDEDIR)/mcastd/kernel/
	$(INSTALL) -D -p -m 0755 user/libxt_SNOOP.so $(D)/usr/lib/iptables/libxt_SNOOP.so

.PHONY: compile clean install
