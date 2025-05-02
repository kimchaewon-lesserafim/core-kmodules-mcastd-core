include makefile.inc

NOW = $(shell date +"%Y-%m-%d(%H:%M:%S %z)")

# Extra destination directories
PKGDIR = ./output/$(MACHINE)/pkg/

define create_changelog
	@$(ECHO) "Update changelog"
	mv CHANGELOG.md CHANGELOG.md.bak
	head -n 9 CHANGELOG.md.bak > CHANGELOG.md
	$(ECHO) "" >> CHANGELOG.md
	$(ECHO) "## Release $(VERSION) - $(NOW)" >> CHANGELOG.md
	$(ECHO) "" >> CHANGELOG.md
	$(GIT) log --pretty=format:"- %s" $$($(GIT) describe --tags | grep -v "merge" | cut -d'-' -f1)..HEAD  >> CHANGELOG.md
	$(ECHO) "" >> CHANGELOG.md
	tail -n +10 CHANGELOG.md.bak >> CHANGELOG.md
	rm CHANGELOG.md.bak
endef

# targets
all:
	$(MAKE) -C src/kernel_core all
	$(MAKE) -C src/kernel_proxy all

clean:
	$(MAKE) -C src/kernel_core clean
	$(MAKE) -C src/kernel_proxy clean

install: all
	$(INSTALL) -d -m 0755 $(DEST)/$(INCLUDEDIR)/mcastd/common
	$(INSTALL) -D -p -m 0644 include/mcastd/common/*.h $(DEST)$(INCLUDEDIR)/mcastd/common/
	$(INSTALL) -d -m 0755 $(DEST)/$(INCLUDEDIR)/mcastd/kernel
	$(INSTALL) -D -p -m 0644 include/mcastd/kernel/*.h $(DEST)$(INCLUDEDIR)/mcastd/kernel/
	$(INSTALL) -D -p -m 0644 include/mcastd/kernel.h $(DEST)$(INCLUDEDIR)/mcastd/kernel.h

package: all
	$(INSTALL) -d -m 0755 $(PKGDIR)/$(INCLUDEDIR)/mcastd/common
	$(INSTALL) -D -p -m 0644 include/mcastd/common/*.h $(PKGDIR)$(INCLUDEDIR)/mcastd/common/
	$(INSTALL) -d -m 0755 $(PKGDIR)/$(INCLUDEDIR)/mcastd/kernel
	$(INSTALL) -D -p -m 0644 include/mcastd/kernel/*.h $(PKGDIR)$(INCLUDEDIR)/mcastd/kernel/
	$(INSTALL) -D -p -m 0644 include/mcastd/kernel.h $(PKGDIR)$(INCLUDEDIR)/mcastd/kernel.h
	cd $(PKGDIR) && $(TAR) -czvf ../$(COMPONENT)-$(VERSION).tar.gz .
	cp $(PKGDIR)../$(COMPONENT)-$(VERSION).tar.gz .
	make -C packages

changelog:
	$(call create_changelog)

.PHONY: all clean changelog install package