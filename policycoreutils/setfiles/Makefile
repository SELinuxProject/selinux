# Installation directories.
LINGUAS ?=
PREFIX ?= /usr
SBINDIR ?= /sbin
MANDIR = $(PREFIX)/share/man
AUDITH ?= $(shell test -f /usr/include/libaudit.h && echo y)

CFLAGS ?= -g -Werror -Wall -W
override CFLAGS += -I../../libselinux/include
override LDFLAGS+= -L../../libselinux/src
override LDLIBS += $(LIBSELINUX_LDLIBS) -lsepol -lpthread

ifeq ($(AUDITH), y)
	override CFLAGS += -DUSE_AUDIT
	override LDLIBS += -laudit
endif

all: setfiles restorecon restorecon_xattr

setfiles: setfiles.o restore.o

restorecon: setfiles
	ln -sf setfiles restorecon

restorecon_xattr: restorecon_xattr.o restore.o

TEST_WRAPS = main is_selinux_enabled selabel_open selabel_close \
	selinux_restorecon_set_sehandle selinux_restorecon_parallel \
	selinux_restorecon_get_relabeled_files
COMMA := ,

tests/test-restorecon-count: tests/test_restorecon_count.c setfiles.c restore.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(TEST_WRAPS)) $(LDLIBS)

tests/test-glob-dots: tests/test_glob_dots.c restore.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=selinux_restorecon_parallel $(LDLIBS)

tests/test-literal-links: tests/test_literal_links.c restore.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=selinux_restorecon_parallel $(LDLIBS)

XATTR_TEST_WRAPS = main is_selinux_enabled selabel_open selabel_close \
	selinux_restorecon_set_sehandle selinux_restorecon_set_exclude_list \
	selinux_restorecon_xattr

tests/test-xattr-exclude: tests/test_xattr_exclude.c restorecon_xattr.c restore.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(XATTR_TEST_WRAPS)) $(LDLIBS)

AUDIT_TEST_WRAPS = main is_selinux_enabled selabel_open selabel_close \
	selinux_restorecon_set_sehandle selinux_restorecon_parallel \
	selinux_restorecon_get_skipped_errors \
	audit_open audit_close audit_log_user_message

tests/test-setfiles-audit: tests/test_setfiles_audit.c setfiles.c restore.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(AUDIT_TEST_WRAPS)) $(LDLIBS)

test: tests/test-restorecon-count tests/test-glob-dots tests/test-xattr-exclude
test: tests/test-literal-links
	./tests/test-restorecon-count
	./tests/test-glob-dots
	./tests/test-xattr-exclude
	./tests/test-literal-links

# The audit record is only sent in a build with libaudit.
ifeq ($(AUDITH), y)
test: test-setfiles-audit
.PHONY: test-setfiles-audit
test-setfiles-audit: tests/test-setfiles-audit
	./tests/test-setfiles-audit
endif

install: all
	[ -d $(DESTDIR)$(MANDIR)/man8 ] || mkdir -p $(DESTDIR)$(MANDIR)/man8
	-mkdir -p $(DESTDIR)$(SBINDIR)
	install -m 755 setfiles $(DESTDIR)$(SBINDIR)
	(cd $(DESTDIR)$(SBINDIR) && ln -sf setfiles restorecon)
	install -m 755 restorecon_xattr $(DESTDIR)$(SBINDIR)
	install -m 644 setfiles.8 $(DESTDIR)$(MANDIR)/man8/setfiles.8
	install -m 644 restorecon.8 $(DESTDIR)$(MANDIR)/man8/restorecon.8
	install -m 644 restorecon_xattr.8 $(DESTDIR)$(MANDIR)/man8/restorecon_xattr.8
	for lang in $(LINGUAS) ; do \
		if [ -e $${lang} ] ; then \
			[ -d $(DESTDIR)$(MANDIR)/$${lang}/man8 ] || mkdir -p $(DESTDIR)$(MANDIR)/$${lang}/man8 ; \
			install -m 644 $${lang}/*.8 $(DESTDIR)$(MANDIR)/$${lang}/man8/ ; \
		fi ; \
	done

clean:
	rm -f setfiles restorecon restorecon_xattr *.o tests/test-restorecon-count tests/test-glob-dots tests/test-xattr-exclude tests/test-setfiles-audit tests/test-literal-links

relabel: install
	$(DESTDIR)$(SBINDIR)/restorecon $(DESTDIR)$(SBINDIR)/setfiles $(DESTDIR)$(SBINDIR)/restorecon_xattr
