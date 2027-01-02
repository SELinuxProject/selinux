# Add your test source files here:
SOURCES = $(sort $(wildcard *.c))
CILS = $(sort $(wildcard *.cil))

###########################################################################

EXECUTABLE = libsemanage-tests
CFLAGS += -g -O0 -Wall -W -Wundef -Wmissing-noreturn -Wmissing-format-attribute
PKG_CONFIG ?= pkg-config
PCRE2_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libpcre2-8)
PCRE2_LDLIBS ?= $(shell $(PKG_CONFIG) --libs libpcre2-8)
override CFLAGS += -I../src -I../include $(PCRE2_CFLAGS)
override LDLIBS += -lcunit -lbz2 -laudit -lselinux -lsepol $(PCRE2_LDLIBS)

OBJECTS = $(SOURCES:.c=.o)
POLICIES = $(CILS:.cil=.policy)

# With link time optimization a test cannot rely on -Wl,--wrap.  A call from
# one object of the link to a function that another of them defines is settled
# before the linker can wrap it.  And where the compiler sees a test and the
# library as one, it takes the wrapper of a C library function for that
# function.  Whether a test then fails depends on the compiler and on the
# host, so every test that wraps a function is left out of a build with -flto.
# It is not built then either: it is a prerequisite of $(TEST_THAT_WRAPS),
# which is the target test without -flto and a target that nothing asks for
# with it.
ifeq (,$(findstring -flto,$(CFLAGS) $(LDFLAGS)))
NOT_WITH_LTO =
TEST_THAT_WRAPS = test
else
NOT_WITH_LTO = @echo "left out with -flto:"
TEST_THAT_WRAPS = not-with-lto
endif
.PHONY: not-with-lto

all: $(EXECUTABLE) $(POLICIES) test-ro-store-self
$(TEST_THAT_WRAPS): test-config-empty

$(EXECUTABLE): $(OBJECTS) ../src/libsemanage.a
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.policy: %.cil
	../../secilc/secilc $*.cil -o $*.policy -f /dev/null

clean distclean:
	rm -rf $(OBJECTS) $(POLICIES) $(EXECUTABLE) test-config-empty
	rm -f test-genhomedircon-parent test-ro-store-policydb
	rm -f test-ro-store-self
	rm -f test-active-modules-error
	rm -f test-genhomedircon-libuser
	rm -f test-genhomedircon-slashes
	rm -f test-commit-last-module
	rm -f test-parse-optional-str
	rm -f test-parse-fetch-int
	rm -f test-split-args-oom
	rm -f test-read-lock-release
	rm -f test-install-stale-disabled
	rm -f test-ro-store-clear
	rm -f test-stale-linked
	rm -f test-genhomedircon-user-home
	rm -f test-genhomedircon-default-root
	rm -f test-genhomedircon-conflict
	rm -f test-failed-install
	rm -f test-ro-store-unreadable
	rm -f test-ro-store-cil-cache
	rm -f test-genhomedircon-minuid
	rm -f test-ro-store-records
	rm -f test-verify-kernel
	rm -f test-verify-linked
	rm -f test-genhomedircon-shells
	rm -f test-genhomedircon-nested
	rm -f test-stale-kernel-policy
	rm -f test-port-legacy-range
	rm -f test-hll-filter
	rm -f test-ro-store-commit-num
	rm -f test-genhomedircon-ignoredirs
	rm -f test-check-ext-changes
	rm -f test-activedb-flush
	rm -f test-genhomedircon-login-defs
	rm -f test-record-read-error
	rm -f test-setfiles-link
	rm -f test-refresh-cil-checksum
	rm -f test-genhomedircon-group
	rm -f test-seuser-duplicate test-seuser-audit
	rm -f test-final-stat-error
	rm -f test-split-fc
	rm -f test-findval-indent
	rm -f test-cache-serial-error
	rm -f test-install-file-ext
	rm -f test-genhomedircon-null-user
	rm -f test-genhomedircon-member-name
	rm -f test-genhomedircon-blank
	rm -f test-genhomedircon-messages
	rm -f test-genhomedircon-replace
	rm -f test-genhomedircon-context
	rm -f test-copy-file-tmp
	rm -f test-genhomedircon-fcontext-pcre
	rm -f test-genhomedircon-mapped-homes
	rm -f test-genhomedircon-shell
	rm -f test-pending-user
	rm -f test-failed-commit

$(TEST_THAT_WRAPS): test-genhomedircon-parent test-genhomedircon-user-home test-genhomedircon-default-root test-genhomedircon-minuid
test: all test-ro-store-policydb test-read-lock-release test-install-stale-disabled test-ro-store-clear test-pending-user test-genhomedircon-conflict
	./$(EXECUTABLE)
	$(NOT_WITH_LTO) ./test-config-empty
	$(NOT_WITH_LTO) ./test-genhomedircon-parent
	./test-ro-store-policydb
	./test-ro-store-self
	./test-read-lock-release
	./test-install-stale-disabled
	./test-ro-store-clear
	./test-stale-linked
	$(NOT_WITH_LTO) ./test-genhomedircon-user-home
	$(NOT_WITH_LTO) ./test-genhomedircon-default-root
	./test-genhomedircon-conflict
	./test-pending-user
	./test-failed-commit
	$(NOT_WITH_LTO) ./test-failed-install
	./test-ro-store-unreadable
	./test-ro-store-cil-cache
	$(NOT_WITH_LTO) ./test-genhomedircon-minuid
	./test-ro-store-records
	./test-verify-kernel
	./test-verify-linked
	$(NOT_WITH_LTO) ./test-genhomedircon-shells
	$(NOT_WITH_LTO) ./test-genhomedircon-nested
	./test-stale-kernel-policy
	$(NOT_WITH_LTO) ./test-genhomedircon-libuser
	$(NOT_WITH_LTO) ./test-genhomedircon-slashes
	./test-ro-store-commit-num
	./test-genhomedircon-ignoredirs
	./test-check-ext-changes
	./test-activedb-flush
	$(NOT_WITH_LTO) ./test-genhomedircon-login-defs
	./test-record-read-error
	$(NOT_WITH_LTO) ./test-active-modules-error
	./test-commit-last-module
	./test-parse-optional-str
	./test-parse-fetch-int
	$(NOT_WITH_LTO) ./test-split-args-oom
	./test-port-legacy-range
	$(NOT_WITH_LTO) ./test-setfiles-link
	./test-refresh-cil-checksum
	$(NOT_WITH_LTO) ./test-genhomedircon-group
	$(NOT_WITH_LTO) ./test-seuser-duplicate
	$(NOT_WITH_LTO) ./test-seuser-audit
	./test-final-stat-error
	./test-split-fc
	./test-findval-indent
	$(NOT_WITH_LTO) ./test-cache-serial-error
	./test-install-file-ext
	$(NOT_WITH_LTO) ./test-genhomedircon-null-user
	$(NOT_WITH_LTO) ./test-genhomedircon-member-name
	$(NOT_WITH_LTO) ./test-genhomedircon-blank
	$(NOT_WITH_LTO) ./test-genhomedircon-messages
	$(NOT_WITH_LTO) ./test-genhomedircon-replace
	$(NOT_WITH_LTO) ./test-genhomedircon-context
	./test-copy-file-tmp
	./test-hll-filter
	$(NOT_WITH_LTO) ./test-genhomedircon-fcontext-pcre
	$(NOT_WITH_LTO) ./test-genhomedircon-mapped-homes
	$(NOT_WITH_LTO) ./test-genhomedircon-shell

test-config-empty: regression/test_config_empty.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=strdup $(LDLIBS)

test-ro-store-self: regression/test_ro_store_self.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-read-lock-release: regression/test_read_lock_release.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-pending-user: regression/test_pending_user.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-failed-commit
test-failed-commit: regression/test_failed_commit.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-failed-install

$(TEST_THAT_WRAPS): test-genhomedircon-libuser
test-genhomedircon-libuser: regression/test_genhomedircon_libuser.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $< ../src/libsemanage.a -Wl,--wrap=fopen -Wl,--wrap=stat $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-slashes
SLASHES_WRAPS = semanage_findval semanage_findval_last sepol_context_check getpwent setpwent endpwent getpwnam_r fopen stat semanage_fcontext_iterate
test-genhomedircon-slashes: regression/test_genhomedircon_slashes.c ../src/genhomedircon.c ../src/path_subs.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/path_subs.c ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(SLASHES_WRAPS)) $(LDLIBS)
test-failed-install: regression/test_failed_install.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -Wl,--wrap=rename -Wl,--wrap=is_selinux_enabled -o $@ $^ $(LDLIBS)

PARENT_WRAPS = semanage_findval semanage_findval_last sepol_context_check getpwent setpwent endpwent fopen stat semanage_fcontext_iterate asprintf
COMMA := ,
test-genhomedircon-parent: regression/test_genhomedircon_parent.c ../src/genhomedircon.c ../src/path_subs.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/path_subs.c ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(PARENT_WRAPS)) $(LDLIBS)

test: test-stale-kernel-policy
test-stale-kernel-policy: regression/test_stale_kernel_policy.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-nested
test-genhomedircon-nested: regression/test_genhomedircon_nested.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(SHELLS_WRAPS)) $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-shells
SHELLS_WRAPS = semanage_findval semanage_findval_last getpwent setpwent endpwent fopen stat semanage_fcontext_iterate
test-genhomedircon-shells: regression/test_genhomedircon_shells.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(SHELLS_WRAPS)) $(LDLIBS)

test: test-check-ext-changes

test: test-verify-kernel
test-verify-kernel: regression/test_verify_kernel.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-verify-linked
test-verify-linked: regression/test_verify_linked.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)
test-check-ext-changes: regression/test_check_ext_changes.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-activedb-flush

test: test-genhomedircon-ignoredirs
test-genhomedircon-ignoredirs: regression/test_genhomedircon_ignoredirs.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(LDLIBS)
test-activedb-flush: regression/test_activedb_flush.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-login-defs
LOGIN_DEFS_WRAPS = getpwent setpwent endpwent fopen stat semanage_fcontext_iterate
test-genhomedircon-login-defs: regression/test_genhomedircon_login_defs.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(LOGIN_DEFS_WRAPS)) $(LDLIBS)

test-ro-store-policydb: regression/test_ro_store_policydb.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-install-stale-disabled: regression/test_install_stale_disabled.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-ro-store-clear: regression/test_ro_store_clear.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-ro-store-cil-cache
test-ro-store-cil-cache: regression/test_ro_store_cil_cache.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-ro-store-commit-num
test-ro-store-commit-num: regression/test_ro_store_commit_num.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-ro-store-records
test-ro-store-records: regression/test_ro_store_records.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-ro-store-unreadable
test-ro-store-unreadable: regression/test_ro_store_unreadable.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-stale-linked
test-stale-linked: regression/test_stale_linked.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-genhomedircon-user-home: regression/test_genhomedircon_user_home.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/libsemanage.a -Wl,--wrap=getpwnam_r,--wrap=semanage_fcontext_iterate $(LDLIBS)

test-genhomedircon-conflict: regression/test_genhomedircon_conflict.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/libsemanage.a $(LDLIBS)

DEFAULT_ROOT_WRAPS = semanage_findval semanage_findval_last sepol_context_check stat asprintf
test-genhomedircon-default-root: regression/test_genhomedircon_default_root.c ../src/genhomedircon.c ../src/path_subs.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/path_subs.c ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(DEFAULT_ROOT_WRAPS)) $(LDLIBS)

MINUID_WRAPS = getpwent setpwent endpwent fopen stat semanage_fcontext_iterate
test-genhomedircon-minuid: regression/test_genhomedircon_minuid.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(MINUID_WRAPS)) $(LDLIBS)

# Requires SWIG, Python development headers and the built shared library.
PYTHON ?= python3
.PHONY: test-python-module-buffer test-python-module-strings test-python-compare
test-python-module-buffer:
	$(PYTHON) regression/test_module_buffer.py

test: test-record-read-error
test-record-read-error: regression/test_record_read_error.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-python-module-strings:
	$(PYTHON) regression/test_module_strings.py

test-python-compare:
	$(PYTHON) regression/test_compare.py

# Needs the same, and the Ruby development headers when a ruby is present.
.PHONY: test-swig-node-bytes
test-swig-node-bytes:
	$(PYTHON) regression/test_node_bytes.py

test: test-parse-optional-str
test-parse-optional-str: regression/test_parse_optional_str.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-parse-fetch-int
test-parse-fetch-int: regression/test_parse_fetch_int.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-split-args-oom
test-split-args-oom: regression/test_split_args_oom.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=malloc -Wl,--wrap=realloc -Wl,--wrap=free $(LDLIBS)

test: test-commit-last-module
test-commit-last-module: regression/test_commit_last_module.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

ALLOC_WRAPS = malloc calloc realloc strdup
$(TEST_THAT_WRAPS): test-active-modules-error
test-active-modules-error: regression/test_active_modules_error.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ALLOC_WRAPS)) $(LDLIBS)

test: test-port-legacy-range
test-port-legacy-range: regression/test_port_legacy_range.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-setfiles-link
test-setfiles-link: regression/test_setfiles_link.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -Wl,--wrap=selinux_restorecon -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-cache-serial-error
test-cache-serial-error: regression/test_cache_serial_error.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=semanage_direct_get_serial $(LDLIBS)

test: test-findval-indent
test-findval-indent: regression/test_findval_indent.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-split-fc
test-split-fc: regression/test_split_fc.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-final-stat-error
test-final-stat-error: regression/test_final_stat_error.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-seuser-duplicate
test-seuser-duplicate: regression/test_seuser_duplicate.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=audit_open $(LDLIBS)

$(TEST_THAT_WRAPS): test-seuser-audit
SEUSER_AUDIT_WRAPS = audit_open audit_close audit_log_semanage_message
test-seuser-audit: regression/test_seuser_audit.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(SEUSER_AUDIT_WRAPS)) $(LDLIBS)

test: test-install-file-ext
test-install-file-ext: regression/test_install_file_ext.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-group
GROUP_WRAPS = getgrnam_r getpwnam_r getpwent setpwent endpwent semanage_path_subs_canonicalize semanage_fcontext_iterate malloc
test-genhomedircon-group: regression/test_genhomedircon_group.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(GROUP_WRAPS)) $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-null-user
NULL_USER_WRAPS = semanage_seuser_list semanage_user_list semanage_user_query semanage_fcontext_iterate getpwnam_r getgrnam_r getpwent setpwent endpwent
test-genhomedircon-null-user: regression/test_genhomedircon_null_user.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(NULL_USER_WRAPS)) $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-member-name
MEMBER_NAME_WRAPS = semanage_seuser_list semanage_user_list semanage_fcontext_iterate sepol_context_check getpwnam_r getgrnam_r getpwent setpwent endpwent
test-genhomedircon-member-name: regression/test_genhomedircon_member_name.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(MEMBER_NAME_WRAPS)) $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-blank
test-genhomedircon-blank: regression/test_genhomedircon_blank.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(MEMBER_NAME_WRAPS)) $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-messages
MESSAGES_WRAPS = $(MEMBER_NAME_WRAPS) semanage_findval semanage_findval_last fopen stat
test-genhomedircon-messages: regression/test_genhomedircon_messages.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(MESSAGES_WRAPS)) $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-replace
test-genhomedircon-replace: regression/test_genhomedircon_replace.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a -Wl,--wrap=sepol_context_check $(LDLIBS)

$(TEST_THAT_WRAPS): test-genhomedircon-context
CONTEXT_WRAPS = sepol_context_check sepol_policydb_mls_enabled
test-genhomedircon-context: regression/test_genhomedircon_context.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(CONTEXT_WRAPS)) $(LDLIBS)

test: test-copy-file-tmp
test-copy-file-tmp: regression/test_copy_file_tmp.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-refresh-cil-checksum
test-refresh-cil-checksum: regression/test_refresh_cil_checksum.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: test-hll-filter
test-hll-filter: regression/test_hll_filter.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

FCONTEXT_PCRE_WRAPS = semanage_findval semanage_findval_last getpwent setpwent endpwent fopen stat semanage_fcontext_iterate
MAPPED_HOMES_WRAPS = semanage_seuser_list semanage_user_list semanage_user_query getpwnam_r getpwent setpwent endpwent semanage_findval semanage_findval_last sepol_policydb_mls_enabled sepol_context_check
$(TEST_THAT_WRAPS): test-genhomedircon-mapped-homes
test-genhomedircon-mapped-homes: regression/test_genhomedircon_mapped_homes.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -ffunction-sections -fdata-sections $(LDFLAGS) -Wl,--gc-sections -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(MAPPED_HOMES_WRAPS)) $(LDLIBS)

SHELL_WRAPS = semanage_findval semanage_findval_last getpwent setpwent endpwent fopen stat semanage_fcontext_iterate
$(TEST_THAT_WRAPS): test-genhomedircon-shell
test-genhomedircon-shell: regression/test_genhomedircon_shell.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(SHELL_WRAPS)) $(LDLIBS)
$(TEST_THAT_WRAPS): test-genhomedircon-fcontext-pcre
test-genhomedircon-fcontext-pcre: regression/test_genhomedircon_fcontext_pcre.c ../src/genhomedircon.c ../src/libsemanage.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $< ../src/libsemanage.a $(addprefix -Wl$(COMMA)--wrap=,$(FCONTEXT_PCRE_WRAPS)) $(LDLIBS)
