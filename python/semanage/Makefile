PYTHON ?= python3

# Installation directories.
LINGUAS ?=
PREFIX ?= /usr
SBINDIR ?= $(PREFIX)/sbin
MANDIR = $(PREFIX)/share/man
PYTHONLIBDIR ?= $(shell $(PYTHON) -c "import sysconfig; print(sysconfig.get_path('purelib', vars={'platbase': '$(PREFIX)', 'base': '$(PREFIX)'}))")
PACKAGEDIR ?= $(PYTHONLIBDIR)
BASHCOMPLETIONDIR ?= $(PREFIX)/share/bash-completion/completions

TARGETS=semanage

BASHCOMPLETIONS=semanage-bash-completion.sh 

all: $(TARGETS)

install: all
	[ -d $(DESTDIR)$(MANDIR)/man8 ] || mkdir -p $(DESTDIR)$(MANDIR)/man8
	-mkdir -p $(DESTDIR)$(SBINDIR)
	install -m 755 semanage $(DESTDIR)$(SBINDIR)
	install -m 644 *.8 $(DESTDIR)$(MANDIR)/man8
	for lang in $(LINGUAS) ; do \
		if [ -e $${lang} ] ; then \
			[ -d $(DESTDIR)$(MANDIR)/$${lang}/man8 ] || mkdir -p $(DESTDIR)$(MANDIR)/$${lang}/man8 ; \
			install -m 644 $${lang}/*.8 $(DESTDIR)$(MANDIR)/$${lang}/man8/ ; \
		fi ; \
	done
	test -d $(DESTDIR)/$(PACKAGEDIR) || install -m 755 -d $(DESTDIR)/$(PACKAGEDIR)
	install -m 644 seobject.py $(DESTDIR)/$(PACKAGEDIR)
	-mkdir -p $(DESTDIR)$(BASHCOMPLETIONDIR)
	install -m 644 $(BASHCOMPLETIONS) $(DESTDIR)$(BASHCOMPLETIONDIR)/semanage

test:
	@$(PYTHON) test-permissive-store.py
	@$(PYTHON) test-import-audit.py
	@$(PYTHON) test-ibendport-store.py
	@$(PYTHON) test-login-import.py
	@$(PYTHON) test-boolean-import.py
	@$(PYTHON) test-boolean-delete.py
	@$(PYTHON) test-export-login.py
	@$(PYTHON) test-boolean-store.py
	@$(PYTHON) test-modify-without-type.py
	@$(PYTHON) test-user-modify.py
	@$(PYTHON) test-fcontext-export.py
	@$(PYTHON) test-import-deletions.py
	@$(PYTHON) test-fcontext-equiv.py
	@$(PYTHON) test-fcontext-equiv-lock.py
	@$(PYTHON) test-fcontext-equiv-transaction.py
	@$(PYTHON) test-fcontext-equal-space.py
	@$(PYTHON) test-fcontext-no-audit.py
	@$(PYTHON) test-port-zero.py
	@$(PYTHON) test-audit-records.py
	@$(PYTHON) test-login-list.py
	@$(PYTHON) test-semanage.py -a
clean:
	rm -rf __pycache__

relabel:
