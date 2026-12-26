# Installation directories.
LINGUAS ?=
PREFIX ?= /usr
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
ETCDIR ?= /etc
LOCALEDIR = $(PREFIX)/share/locale
INCLUDEDIR ?= $(PREFIX)/include
PAMH ?= $(shell test -f $(INCLUDEDIR)/security/pam_appl.h && echo y)
AUDITH ?= $(shell test -f $(INCLUDEDIR)/libaudit.h && echo y)
# Enable capabilities to permit newrole to generate audit records.
# This will make newrole a setuid root program.
# The capabilities used are: CAP_AUDIT_WRITE.
AUDIT_LOG_PRIV ?= n
# Enable capabilities to permit newrole to utilize the pam_namespace module.
# This will make newrole a setuid root program.
# The capabilities used are: CAP_SYS_ADMIN, CAP_CHOWN, CAP_FOWNER and
# CAP_DAC_OVERRIDE. 
NAMESPACE_PRIV ?= n
# If LSPP_PRIV is y, then newrole will be made into setuid root program.
# Enabling this option will force AUDIT_LOG_PRIV and NAMESPACE_PRIV to be y.
LSPP_PRIV ?= n
VERSION = $(shell cat ../VERSION)

CFLAGS ?= -Werror -Wall -W
EXTRA_OBJS =
override CFLAGS += -I../../libselinux/include -DVERSION=\"$(VERSION)\" -DUSE_NLS -DLOCALEDIR="\"$(LOCALEDIR)\"" -DPACKAGE="\"policycoreutils\""
override LDFLAGS+= -L../../libselinux/src
override LDLIBS += $(LIBSELINUX_LDLIBS)
ifeq ($(PAMH), y)
	override CFLAGS += -DUSE_PAM
	EXTRA_OBJS += hashtab.o
	override LDLIBS += -lpam -lpam_misc
else
	override CFLAGS += -D_XOPEN_SOURCE=500
	override LDLIBS += -lcrypt
endif
ifeq ($(AUDITH), y)
	override CFLAGS += -DUSE_AUDIT
	override LDLIBS += -laudit
endif
ifeq ($(LSPP_PRIV),y)
	override AUDIT_LOG_PRIV=y
	override NAMESPACE_PRIV=y
endif
ifeq ($(AUDIT_LOG_PRIV),y)
	override CFLAGS += -DAUDIT_LOG_PRIV
	IS_SUID=y
endif
ifeq ($(NAMESPACE_PRIV),y)
	override CFLAGS += -DNAMESPACE_PRIV
	IS_SUID=y
endif
ifeq ($(IS_SUID),y)
	MODE := 4555
	override LDLIBS += -lcap-ng
else
	MODE := 0555
endif

all: newrole

newrole: newrole.o $(EXTRA_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

install: all
	test -d $(DESTDIR)$(BINDIR)      || install -m 755 -d $(DESTDIR)$(BINDIR)
	test -d $(DESTDIR)$(ETCDIR)/pam.d || install -m 755 -d $(DESTDIR)$(ETCDIR)/pam.d
	test -d $(DESTDIR)$(MANDIR)/man1 || install -m 755 -d $(DESTDIR)$(MANDIR)/man1
	install -m $(MODE) newrole $(DESTDIR)$(BINDIR)
	install -m 644 newrole.1 $(DESTDIR)$(MANDIR)/man1/
	for lang in $(LINGUAS) ; do \
		if [ -e $${lang} ] ; then \
			test -d $(DESTDIR)$(MANDIR)/$${lang}/man1 || install -m 755 -d $(DESTDIR)$(MANDIR)/$${lang}/man1 ; \
			install -m 644 $${lang}/*.1 $(DESTDIR)$(MANDIR)/$${lang}/man1/ ; \
		fi ; \
	done
ifeq ($(PAMH), y)
	test -d $(DESTDIR)$(ETCDIR)/pam.d || install -m 755 -d $(DESTDIR)$(ETCDIR)/pam.d
ifeq ($(LSPP_PRIV),y)
	install -m 644 newrole-lspp.pamd $(DESTDIR)$(ETCDIR)/pam.d/newrole
else
	install -m 644 newrole.pamd $(DESTDIR)$(ETCDIR)/pam.d/newrole
endif
endif

tests/test_tty_label: tests/test_tty_label.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

tests/test_audit_context: tests/test_audit_context.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

tests/test_tty_access: tests/test_tty_access.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

tests/test_securetty_audit: tests/test_securetty_audit.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

# This one runs main(): build newrole.c for it without PAM, audit and
# capabilities, whatever newrole itself is built with.
TTY_RESTORE_CFLAGS = $(filter-out -DUSE_PAM -DUSE_AUDIT -DAUDIT_LOG_PRIV -DNAMESPACE_PRIV,$(CFLAGS))
tests/test_tty_restore: tests/test_tty_restore.c newrole.c
	$(CC) $(CPPFLAGS) $(TTY_RESTORE_CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSELINUX_LDLIBS)

# This one runs main() too, as AUDIT_LOG_PRIV=y builds it without PAM,
# with the audit, capability and password calls replaced.
CAPNGH ?= $(shell test -f $(INCLUDEDIR)/cap-ng.h && echo y)
EXEC_AUDIT_CFLAGS = $(filter-out -DUSE_PAM -DNAMESPACE_PRIV,$(CFLAGS)) -DUSE_AUDIT -DAUDIT_LOG_PRIV
EXEC_AUDIT_WRAPS = is_selinux_enabled security_getenforce getprevcon security_check_context setexeccon
EXEC_AUDIT_WRAPS += audit_getloginuid audit_open audit_log_user_message
EXEC_AUDIT_WRAPS += capng_setpid capng_clear capng_update capng_apply
EXEC_AUDIT_WRAPS += getpwuid getusershell endusershell getspnam getpass crypt
COMMA := ,
tests/test_exec_audit: tests/test_exec_audit.c newrole.c
	$(CC) $(CPPFLAGS) $(EXEC_AUDIT_CFLAGS) $(LDFLAGS) -o $@ $< $(addprefix -Wl$(COMMA)--wrap=,$(EXEC_AUDIT_WRAPS)) $(LIBSELINUX_LDLIBS)

# The same build, with the uids and capabilities of a setuid program
# simulated by the test.
tests/test_shadow_order: tests/test_shadow_order.c newrole.c
	$(CC) $(CPPFLAGS) $(EXEC_AUDIT_CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSELINUX_LDLIBS)

# Without PAM, auditing and namespaces: the shell is started as it is
SIGCHLD_WRAPS = is_selinux_enabled security_getenforce getprevcon security_check_context setexeccon
SIGCHLD_WRAPS += getpwuid getusershell getspnam getpass crypt
tests/test_sigchld: tests/test_sigchld.c newrole.c
	$(CC) $(CPPFLAGS) $(TTY_RESTORE_CFLAGS) $(LDFLAGS) -o $@ $< $(addprefix -Wl$(COMMA)--wrap=,$(SIGCHLD_WRAPS)) $(LIBSELINUX_LDLIBS) -lcrypt

tests/test_tty_class: tests/test_tty_class.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

tests/test_relabel_tty: tests/test_relabel_tty.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

tests/test_controlling_tty: tests/test_controlling_tty.c newrole.c $(EXTRA_OBJS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(EXTRA_OBJS) $(LDLIBS)

TESTS = tests/test_tty_label tests/test_tty_access tests/test_tty_restore tests/test_controlling_tty
TESTS += tests/test_sigchld
ifeq ($(AUDIT_LOG_PRIV),y)
	TESTS += tests/test_audit_context
	TESTS += tests/test_securetty_audit
endif
TESTS += tests/test_tty_class tests/test_relabel_tty
ifeq ($(AUDITH)$(CAPNGH),yy)
	TESTS += tests/test_exec_audit tests/test_shadow_order
endif

test: $(TESTS)
	for t in $(TESTS) ; do ./$$t || exit 1 ; done

clean:
	rm -f newrole *.o tests/test_tty_label tests/test_audit_context \
		tests/test_tty_access tests/test_securetty_audit \
		tests/test_tty_restore tests/test_tty_class \
		tests/test_relabel_tty tests/test_exec_audit \
		tests/test_shadow_order tests/test_sigchld tests/test_controlling_tty

relabel: install
	/sbin/restorecon $(DESTDIR)$(BINDIR)/newrole

test-build-options:
	$(MAKE) PAMH=y AUDITH=y AUDIT_LOG_PRIV=y NAMESPACE_PRIV=y clean newrole
	$(MAKE) PAMH=y AUDITH=y AUDIT_LOG_PRIV=y NAMESPACE_PRIV=n clean newrole
	$(MAKE) PAMH=y AUDITH=y AUDIT_LOG_PRIV=n NAMESPACE_PRIV=y clean newrole
	$(MAKE) PAMH=y AUDITH=y AUDIT_LOG_PRIV=n NAMESPACE_PRIV=n clean newrole
	$(MAKE) PAMH=y AUDITH=y AUDIT_LOG_PRIV=y NAMESPACE_PRIV=y clean newrole
	$(MAKE) PAMH=y AUDITH=n AUDIT_LOG_PRIV=n NAMESPACE_PRIV=y clean newrole
	$(MAKE) PAMH=y AUDITH=n AUDIT_LOG_PRIV=n NAMESPACE_PRIV=n clean newrole
	$(MAKE) PAMH=n AUDITH=y AUDIT_LOG_PRIV=y NAMESPACE_PRIV=n clean newrole
	$(MAKE) PAMH=n AUDITH=y AUDIT_LOG_PRIV=n NAMESPACE_PRIV=n clean newrole
	$(MAKE) PAMH=n AUDITH=n AUDIT_LOG_PRIV=n NAMESPACE_PRIV=n clean newrole
	$(MAKE) clean
