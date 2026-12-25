PYTHON ?= python3

# Installation directories.
LINGUAS ?=
PREFIX ?= /usr
SYSCONFDIR ?= /etc/sysconfig
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
MANDIR ?= $(PREFIX)/share/man
SHAREDIR ?= $(PREFIX)/share/sandbox
CFLAGS ?= -Werror -Wall -Wextra
override CFLAGS += -DPACKAGE="\"policycoreutils\""
override LDLIBS += -lselinux -lcap-ng
SEUNSHARE_OBJS = seunshare.o

all: sandbox seunshare sandboxX.sh start
	(cd po && $(MAKE) $@)

seunshare: $(SEUNSHARE_OBJS)

install: all
	-mkdir -p $(DESTDIR)$(BINDIR)
	install -m 755 sandbox $(DESTDIR)$(BINDIR)
	-mkdir -p $(DESTDIR)$(MANDIR)/man8
	install -m 644 sandbox.8 $(DESTDIR)$(MANDIR)/man8/
	install -m 644 seunshare.8 $(DESTDIR)$(MANDIR)/man8/
	-mkdir -p $(DESTDIR)$(MANDIR)/man5
	install -m 644 sandbox.5 $(DESTDIR)$(MANDIR)/man5/
	for lang in $(LINGUAS) ; do \
		if [ -e $${lang} ] ; then \
			mkdir -p $(DESTDIR)$(MANDIR)/$${lang}/man5 ; \
			mkdir -p $(DESTDIR)$(MANDIR)/$${lang}/man8 ; \
			install -m 644 $${lang}/*.5 $(DESTDIR)$(MANDIR)/$${lang}/man5/ ; \
			install -m 644 $${lang}/*.8 $(DESTDIR)$(MANDIR)/$${lang}/man8/ ; \
		fi ; \
	done
	-mkdir -p $(DESTDIR)$(SBINDIR)
	install -m 4755 seunshare $(DESTDIR)$(SBINDIR)/
	-mkdir -p $(DESTDIR)$(SHAREDIR)
	install -m 755 sandboxX.sh $(DESTDIR)$(SHAREDIR)
	install -m 755 start $(DESTDIR)$(SHAREDIR)
	-mkdir -p $(DESTDIR)$(SYSCONFDIR)
	install -m 644 sandbox.conf $(DESTDIR)$(SYSCONFDIR)/sandbox
	(cd po && $(MAKE) $@)

test: seunshare
	@$(PYTHON) test_sandbox.py -v
	@$(PYTHON) tests/test_seunshare_sockets.py -v
	@$(PYTHON) tests/test_seunshare_tmpdir.py -v
	@$(PYTHON) tests/test_copyfile.py -v
	@$(PYTHON) tests/test_o_path.py -v
	@$(PYTHON) tests/test_savefile.py -v
	@$(PYTHON) tests/test_exit_status.py -v
	sh ./tests/test_seunshare_var_tmp.sh

clean:
	-rm -f seunshare *.o *~
	(cd po && $(MAKE) $@)

relabel:
