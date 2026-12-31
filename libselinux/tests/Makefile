PCRE_LDLIBS ?= -lpcre2-8
CFLAGS ?= -O2 -g -Wall -Wextra -Werror
override CFLAGS += -I../include -I../src -pthread -Wno-deprecated-declarations
PYTHON ?= python3
INIT_OOM_WRAPS = asprintf __asprintf_chk __asprintfieee128 __asprintf_chkieee128 strdup calloc free
XDEV_WRAPS = getfilecon_raw lgetfilecon_raw openat openat64 fstat fstat64 __fstat64_time64
EXCLUDE_WRAPS = getfilecon_raw lgetfilecon_raw openat openat64
WRAPS = getfilecon_raw setfilecon_raw getxattr fsetxattr pthread_cond_wait fstatfs fstatfs64
ERROR_WRAPS = getfilecon_raw setfilecon_raw lgetfilecon_raw lsetfilecon_raw
ERRNO_WRAPS = $(ERROR_WRAPS) close closedir fdopendir readdir readdir64 fstatfs fstatfs64 openat openat64 fstat fstat64 __fstat64_time64 reallocarray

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

test-restorecon-digest: test_restorecon_digest.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

COMMA := ,

test-restorecon-errors: test_restorecon_errors.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ERROR_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

test-restorecon-errno: test_restorecon_errno.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ERRNO_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

.PHONY: test clean
$(TEST_THAT_WRAPS): test-context-level

test-context-level: test_context_level.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=getcon,--wrap=security_check_context,--wrap=context_new,--wrap=context_range_set,--wrap=context_to_str $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-restorecon-digest test-restorecon-errors test-restorecon-errno test-restorecon-exclude test-restorecon-xdev test-label-init-oom test-label-merge test-substitution-restorecon test-digest-inputs test-load-policy-version test-android-specfiles test-regex-tls test-match-limit test-avc-lock-failure test-descendant-oom test-avc-stale-locks test-check-access-unknown test-regex-context-exit test-class-lookup-failure test-restorecon-customizable test-seuser-group-lookup test-label-read-error test-restorecon-openat2 test-mutex-init-missing test-restorecon-relabeled test-restorecon-xdev-overlay test-avc-netlink-handover
test: test-substitution-hash test-readable-fallback test-auxiliary-duplicates test-policy-root-boundary test-regex-context-lifetime test-precompiled-regex-anchoring test-none-precedence test-regex-stems test-label-cmp test-literal-order test-literal-duplicates
	$(NOT_WITH_LTO) ./test-restorecon-digest
	$(NOT_WITH_LTO) ./test-restorecon-stale-digest
	$(NOT_WITH_LTO) ./test-restorecon-errors
	$(NOT_WITH_LTO) ./test-restorecon-errno
	$(NOT_WITH_LTO) ./test-restorecon-exclude
	$(NOT_WITH_LTO) ./test-restorecon-xdev
	$(NOT_WITH_LTO) ./test-label-init-oom
	$(NOT_WITH_LTO) ./test-label-merge ../utils/sefcontext_compile
	./test-label-fallback ../utils/sefcontext_compile
	$(NOT_WITH_LTO) LD_LIBRARY_PATH=../src ./test-optional-files ../utils/sefcontext_compile
	./test-substitution-hash
	$(NOT_WITH_LTO) ./test-substitution-restorecon
	LD_LIBRARY_PATH=../src ./test-readable-fallback ../utils/sefcontext_compile
	$(NOT_WITH_LTO) ./test-digest-inputs
	$(NOT_WITH_LTO) ./test-load-policy-version
	./test-auxiliary-duplicates ../utils/sefcontext_compile
	$(NOT_WITH_LTO) ./test-android-specfiles
	$(PYTHON) test_policy_open.py
	$(PYTHON) test_chcon_recursive.py
	$(PYTHON) test_install.py
	$(NOT_WITH_LTO) ./test-regex-tls
	./test-policy-root-boundary
	$(NOT_WITH_LTO) ./test-match-limit
	$(NOT_WITH_LTO) ./test-avc-lock-failure
	$(NOT_WITH_LTO) ./test-descendant-oom
	./test-regex-context-lifetime ../src/libselinux.so.1
	$(NOT_WITH_LTO) ./test-regex-context-exit
	./test-precompiled-regex-anchoring
	$(NOT_WITH_LTO) ./test-context-level
	$(NOT_WITH_LTO) ./test-avc-stale-locks
	$(NOT_WITH_LTO) ./test-avc-audit-fields
	$(NOT_WITH_LTO) ./test-check-access-unknown
	$(NOT_WITH_LTO) ./test-class-lookup-failure
	$(NOT_WITH_LTO) ./test-restorecon-customizable
	$(NOT_WITH_LTO) ./test-customizable-load
	$(NOT_WITH_LTO) ./test-seuser-group-lookup
	./test-none-precedence ../utils/sefcontext_compile
	./test-regex-stems ../utils/sefcontext_compile
	$(NOT_WITH_LTO) ./test-label-read-error ../utils/sefcontext_compile
	$(NOT_WITH_LTO) ./test-default-lookup-error ../utils/sefcontext_compile
	./test-label-cmp ../utils/sefcontext_compile
	./test-literal-order ../utils/sefcontext_compile
	$(NOT_WITH_LTO) ./test-restorecon-openat2
	$(NOT_WITH_LTO) ./test-mutex-init-missing
	$(NOT_WITH_LTO) ./test-restorecon-relabeled
	$(NOT_WITH_LTO) ./test-restorecon-xdev-overlay
	./test-literal-duplicates ../utils/sefcontext_compile
	$(NOT_WITH_LTO) ./test-avc-netlink-handover
	$(NOT_WITH_LTO) ./test-lsetfilecon-default
	$(NOT_WITH_LTO) ./test-getdefaultcon-status
	$(NOT_WITH_LTO) ./test-raw-context-to-color
	$(NOT_WITH_LTO) ./test-digest-none
	./test-digest-rule-order
	$(NOT_WITH_LTO) ./test-restorecon-alt-rootpath
	$(NOT_WITH_LTO) ./test-restorecon-foreign-proc
	./test-matchpathcon-realpath
	./test-avcstat
	$(NOT_WITH_LTO) ./test-setrans-cache
	$(NOT_WITH_LTO) ./test-restorecon-syslog
	$(NOT_WITH_LTO) ./test-query-user-context
	$(NOT_WITH_LTO) ./test-manual-context
	$(NOT_WITH_LTO) ./test-audit2why-reason-buf
	$(NOT_WITH_LTO) ./test-avc-open-setenforce
	$(NOT_WITH_LTO) ./test-context-check-failure
	$(NOT_WITH_LTO) ./test-restorecon-xattr-symlink
	$(NOT_WITH_LTO) ./test-setexecfilecon
	$(NOT_WITH_LTO) ./test-selinuxmnt-heap
	$(NOT_WITH_LTO) ./test-substitution-oom
	$(NOT_WITH_LTO) ./test-netlink-overrun
	./test-config-mode
	$(NOT_WITH_LTO) ./test-label-init-failure
	$(NOT_WITH_LTO) ./test-context-new
	./test-boolean-sub
	$(NOT_WITH_LTO) ./test-matchpathcon-fini
	$(NOT_WITH_LTO) ./test-avc-create-reload
	$(NOT_WITH_LTO) ./test-label-parse-oom
	$(NOT_WITH_LTO) ./test-compare-order ../utils/sefcontext_compile
	./test-validate-lifetime
	$(NOT_WITH_LTO) ./test-matchpathcon-verify
	$(NOT_WITH_LTO) ./test-restorecon-mounts
	$(NOT_WITH_LTO) ./test-class-cache-flush
	./test-context-bytes

clean:
	rm -f test-config-mode
	rm -f test-netlink-overrun
	rm -f test-substitution-oom
	rm -f test-selinuxmnt-heap
	rm -f test-setexecfilecon
	rm -f test-restorecon-xattr-symlink
	rm -f test-avc-open-setenforce
	rm -f test-context-check-failure
	rm -f test-context-level
	rm -f test-restorecon-digest test-restorecon-errors test-restorecon-errno test-restorecon-exclude test-restorecon-xdev test-label-init-oom test-label-merge test-substitution-hash test-substitution-restorecon test-readable-fallback test-digest-inputs
	rm -f test-restorecon-stale-digest
	rm -f test-label-fallback
	rm -f test-optional-files
	rm -f test-default-lookup-error
	rm -f test-label-cmp
	rm -f test-load-policy-version
	rm -f test-auxiliary-duplicates
	rm -f test-android-specfiles android-label.o android-backend.o
	rm -f test-regex-tls
	rm -f test-policy-root-boundary
	rm -f test-match-limit
	rm -f test-avc-lock-failure
	rm -f test-descendant-oom
	rm -f test-regex-context-lifetime
	rm -f test-avc-stale-locks
	rm -f test-avc-audit-fields
	rm -f test-check-access-unknown
	rm -f test-regex-context-exit
	rm -f test-precompiled-regex-anchoring
	rm -f test-class-lookup-failure
	rm -f test-restorecon-customizable
	rm -f test-customizable-load
	rm -f test-seuser-group-lookup
	rm -f test-none-precedence
	rm -f test-regex-stems
	rm -f test-label-read-error
	rm -f test-literal-order
	rm -f test-restorecon-openat2
	rm -f test-mutex-init-missing
	rm -f test-restorecon-relabeled
	rm -f test-restorecon-xdev-overlay
	rm -f test-literal-duplicates
	rm -f test-avc-netlink-handover
	rm -f test-lsetfilecon-default
	rm -f test-getdefaultcon-status
	rm -f test-digest-none
	rm -f test-raw-context-to-color
	rm -f test-digest-rule-order
	rm -f test-restorecon-alt-rootpath
	rm -f test-restorecon-foreign-proc
	rm -f test-compare-order
	rm -f test-validate-lifetime
	rm -f test-context-bytes
	rm -f test-matchpathcon-verify
	rm -f test-matchpathcon-realpath
	rm -f test-restorecon-mounts
	rm -f test-avcstat
	rm -f test-setrans-cache
	rm -f test-restorecon-syslog
	rm -f test-query-user-context
	rm -f test-manual-context
	rm -f test-audit2why-reason-buf
	rm -f test-class-cache-flush
	rm -f test-label-init-failure
	rm -f test-context-new
	rm -f test-boolean-sub
	rm -f test-matchpathcon-fini
	rm -f test-avc-create-reload
	rm -f test-label-parse-oom

test-restorecon-exclude: test_restorecon_exclude.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(EXCLUDE_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread
test-restorecon-xdev: test_restorecon_xdev.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(XDEV_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread
test-label-init-oom: test_label_init_oom.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(INIT_OOM_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread
test-label-merge: test_label_merge.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -I../src -DUSE_PCRE2 -DPCRE2_CODE_UNIT_WIDTH=8 $(LDFLAGS) -o $@ $^ -Wl,--wrap=reallocarray $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-avc-audit-fields
test-avc-audit-fields: test_avc_audit_fields.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=security_getenforce,--wrap=selinux_status_open,--wrap=selinux_status_close,--wrap=security_class_to_string,--wrap=security_av_perm_to_string $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-restorecon-stale-digest
test-restorecon-stale-digest: test_restorecon_stale_digest.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=getfilecon_raw,--wrap=setfilecon_raw,--wrap=getxattr,--wrap=fsetxattr,--wrap=fremovexattr,--wrap=fstatfs,--wrap=fstatfs64 $(PCRE_LDLIBS) -ldl -pthread

test: test-label-fallback
test-label-fallback: test_label_fallback.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-optional-files
test-optional-files: test_optional_files.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=mmap,--wrap=mmap64,--wrap=fopen,--wrap=fopen64,--wrap=fread,--wrap=__fread_chk,--wrap=realloc,--wrap=digest_add_specfile,--wrap=stat,--wrap=stat64,--wrap=__stat64_time64 $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-default-lookup-error
test-default-lookup-error: test_default_lookup_error.c ../src/selinux_config.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ test_default_lookup_error.c ../src/libselinux.a -Wl,--wrap=faccessat $(PCRE_LDLIBS) -pthread

test-substitution-hash: test_substitution_hash.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -pthread
test-substitution-restorecon: test_substitution_restorecon.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=getfilecon_raw,--wrap=setfilecon_raw,--wrap=getxattr,--wrap=fsetxattr,--wrap=fremovexattr,--wrap=fstatfs,--wrap=fstatfs64 $(PCRE_LDLIBS) -pthread

test-readable-fallback: test_readable_fallback.c ../src/selinux_config.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ test_readable_fallback.c ../src/libselinux.a $(PCRE_LDLIBS) -pthread

test-digest-inputs: test_digest_inputs.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=realloc,--wrap=strdup $(PCRE_LDLIBS) -pthread

test-load-policy-version: test_load_policy_version.c ../src/libselinux.a ../../libsepol/src/libsepol.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=security_policyvers,--wrap=write,--wrap=sepol_policydb_to_image,--wrap=selinux_policy_roots,--wrap=selinux_binary_policy_path $(PCRE_LDLIBS) -ldl -pthread

test-auxiliary-duplicates: test_auxiliary_duplicates.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

android-label.o: ../src/label.c ../src/label_internal.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -UNO_ANDROID_BACKEND -c -o $@ $<

android-backend.o: ../src/label_backends_android.c ../src/label_internal.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE -c -o $@ $<

test-android-specfiles: test_android_specfiles.c android-label.o android-backend.o ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=calloc,--wrap=strdup,--wrap=free,--wrap=fclose $(PCRE_LDLIBS) -ldl -pthread

test-regex-tls: test_regex_tls.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=pthread_setspecific,--wrap=pthread_key_create,--wrap=pcre2_match_data_create_8,--wrap=pcre2_match_data_create_from_pattern_8,--wrap=pcre2_match_data_free_8 $(PCRE_LDLIBS) -ldl -pthread

test-policy-root-boundary: test_policy_root_boundary.c ../src/selinux_config.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libselinux.a $(PCRE_LDLIBS) -ldl -pthread

test-match-limit: test_match_limit.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=pcre2_match_8,--wrap=getfilecon_raw,--wrap=setfilecon_raw,--wrap=getxattr,--wrap=fsetxattr,--wrap=fremovexattr,--wrap=fstatfs,--wrap=fstatfs64 $(PCRE_LDLIBS) -ldl -pthread

test-avc-lock-failure: test_avc_lock_failure.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=malloc,--wrap=free,--wrap=security_getenforce,--wrap=selinux_status_open,--wrap=selinux_status_close $(PCRE_LDLIBS) -ldl -pthread

test-avc-stale-locks: test_avc_stale_locks.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=malloc,--wrap=pthread_mutex_init,--wrap=pthread_mutex_destroy,--wrap=pthread_mutex_lock $(PCRE_LDLIBS) -ldl -pthread

test-check-access-unknown: test_check_access_unknown.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_enabled,--wrap=getprevcon_raw,--wrap=avc_netlink_open,--wrap=avc_netlink_check_nb,--wrap=security_compute_av_flags_raw $(PCRE_LDLIBS) -ldl -pthread

test-descendant-oom: test_descendant_oom.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=malloc,--wrap=calloc,--wrap=free,--wrap=getxattr $(PCRE_LDLIBS) -ldl -pthread

test-regex-context-lifetime: test_regex_context_lifetime.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< -Wl,--export-dynamic,--no-as-needed $(PCRE_LDLIBS) -ldl -pthread

test-regex-context-exit: test_regex_context_exit.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=pcre2_compile_8,--wrap=pcre2_match_8,--wrap=pcre2_compile_context_free_8,--wrap=pcre2_match_context_free_8 $(PCRE_LDLIBS) -ldl -pthread

test-precompiled-regex-anchoring: test_precompiled_regex_anchoring.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -DUSE_PCRE2 -DPCRE2_CODE_UNIT_WIDTH=8 $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test-class-lookup-failure: test_class_lookup_failure.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_enabled,--wrap=security_getenforce,--wrap=selinux_status_open,--wrap=selinux_status_close,--wrap=selinux_status_updated,--wrap=getprevcon_raw,--wrap=security_compute_av_flags_raw,--wrap=readdir,--wrap=readdir64,--wrap=openat,--wrap=openat64 $(PCRE_LDLIBS) -ldl -pthread

test-restorecon-customizable: test_restorecon_customizable.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=getfilecon_raw,--wrap=lgetfilecon_raw,--wrap=setfilecon_raw,--wrap=lsetfilecon_raw,--wrap=fopen,--wrap=fopen64 $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-customizable-load
# as for is_customizable_type.c
test-customizable-load: override CFLAGS += -fexceptions
test-customizable-load: test_customizable_load.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=fopen,--wrap=fopen64 $(PCRE_LDLIBS) -ldl -pthread

test-seuser-group-lookup: test_seuser_group_lookup.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_mls_enabled,--wrap=getpwnam_r,--wrap=getgrnam_r,--wrap=getgrouplist,--wrap=malloc,--wrap=calloc,--wrap=getline,--wrap=__getdelim,--wrap=strdup,--wrap=fopen,--wrap=fopen64 $(PCRE_LDLIBS) -ldl -pthread

test-none-precedence: test_none_precedence.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test-regex-stems: test_regex_stems.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test-label-read-error: test_label_read_error.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=getline,--wrap=__getdelim $(PCRE_LDLIBS) -ldl -pthread

test-label-cmp: test_label_cmp.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test-literal-order: test_literal_order.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test-restorecon-openat2: test_restorecon_openat2.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ERROR_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

test-mutex-init-missing: test_mutex_init_missing.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=malloc,--wrap=pthread_mutex_init,--wrap=pthread_mutex_lock,--wrap=security_getenforce,--wrap=selinux_status_open,--wrap=selinux_status_close,--wrap=getfilecon_raw,--wrap=lgetfilecon_raw $(PCRE_LDLIBS) -ldl -pthread

test-restorecon-relabeled: test_restorecon_relabeled.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ERROR_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

XDEV_OVERLAY_WRAPS = getfilecon_raw lgetfilecon_raw fstat fstat64 statx
test-restorecon-xdev-overlay: test_restorecon_xdev_overlay.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(XDEV_OVERLAY_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

test-literal-duplicates: test_literal_duplicates.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test-avc-netlink-handover: test_avc_netlink_handover.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=socket,--wrap=bind,--wrap=security_compute_av_flags_raw $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-lsetfilecon-default
test-lsetfilecon-default: test_lsetfilecon_default.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=lsetfilecon_raw $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-getdefaultcon-status
test-getdefaultcon-status: test_getdefaultcon_status.c ../utils/getdefaultcon.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libselinux.a -Wl,--wrap=is_selinux_enabled,--wrap=security_check_context,--wrap=getseuser $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-digest-none
test-digest-none: test_digest_none.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=getfilecon_raw,--wrap=setfilecon_raw,--wrap=getxattr,--wrap=fsetxattr,--wrap=fremovexattr,--wrap=fstatfs,--wrap=fstatfs64 $(PCRE_LDLIBS) -ldl -pthread

test: test-digest-rule-order
test-digest-rule-order: test_digest_rule_order.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

ALT_ROOTPATH_WRAPS = $(ERROR_WRAPS) getxattr fgetxattr fsetxattr fremovexattr statfs statfs64 fstatfs fstatfs64
$(TEST_THAT_WRAPS): test-restorecon-alt-rootpath

$(TEST_THAT_WRAPS): test-raw-context-to-color
test-raw-context-to-color: test_raw_context_to_color.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=access,--wrap=connect,--wrap=clock_gettime $(PCRE_LDLIBS) -ldl -pthread
test-restorecon-alt-rootpath: test_restorecon_alt_rootpath.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ALT_ROOTPATH_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-avc-open-setenforce
test-avc-open-setenforce: test_avc_open_setenforce.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=security_getenforce,--wrap=security_compute_av_flags_raw $(PCRE_LDLIBS) -ldl -pthread

SETEXECFILECON_WRAPS = is_selinux_enabled security_getenforce string_to_security_class getcon getcon_raw getfilecon getfilecon_raw security_compute_create security_compute_create_raw setexeccon setexeccon_raw
$(TEST_THAT_WRAPS): test-setexecfilecon
test-setexecfilecon: test_setexecfilecon.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(SETEXECFILECON_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

# The wrappers of strdup() and free() change variables of the test, which
# the compiler does not expect of the C library's functions: -fno-builtin.
SELINUXMNT_WRAPS = strdup free
$(TEST_THAT_WRAPS): test-selinuxmnt-heap
test-selinuxmnt-heap: test_selinuxmnt_heap.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -fno-builtin $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(SELINUXMNT_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

test: test-config-mode
test-config-mode: test_config_mode.c ../src/selinux_config.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libselinux.a $(PCRE_LDLIBS) -ldl -pthread

NETLINK_WRAPS = socket bind poll __poll_chk recv recvfrom __recvfrom_chk security_getenforce security_compute_av_flags_raw
$(TEST_THAT_WRAPS): test-netlink-overrun
test-netlink-overrun: test_netlink_overrun.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(NETLINK_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-substitution-oom
test-substitution-oom: test_substitution_oom.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=malloc,--wrap=free $(PCRE_LDLIBS) -ldl -pthread

XATTR_WRAPS = getxattr fgetxattr removexattr fremovexattr statfs statfs64
$(TEST_THAT_WRAPS): test-restorecon-xattr-symlink
test-restorecon-xattr-symlink: test_restorecon_xattr_symlink.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(XATTR_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-context-check-failure
test-context-check-failure: test_context_check_failure.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=security_check_context $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-label-init-failure
test-label-init-failure: test_label_init_failure.c android-label.o android-backend.o ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=calloc $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-context-new
test-context-new: test_context_new.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ERROR_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

test: test-boolean-sub
test-boolean-sub: test_boolean_sub.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

AVC_RELOAD_WRAPS = security_getenforce security_compute_av_flags_raw security_compute_create_raw security_compute_member_raw
$(TEST_THAT_WRAPS): test-avc-create-reload
test-avc-create-reload: test_avc_create_reload.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(AVC_RELOAD_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

PARSE_OOM_WRAPS = malloc calloc strdup getline __getdelim sscanf __isoc99_sscanf __isoc23_sscanf
$(TEST_THAT_WRAPS): test-label-parse-oom
test-label-parse-oom: test_label_parse_oom.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(PARSE_OOM_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-matchpathcon-fini
test-matchpathcon-fini: test_matchpathcon_fini.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=reallocarray $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-restorecon-foreign-proc
test-restorecon-foreign-proc: test_restorecon_foreign_proc.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(ERROR_WRAPS) statfs statfs64) $(PCRE_LDLIBS) -ldl -pthread

# Not run by "make test": needs SWIG, the Python headers and ../src/libselinux.so.1.
.PHONY: test-python-realpath-not-final
test-python-realpath-not-final:
	$(PYTHON) test_realpath_not_final.py

$(TEST_THAT_WRAPS): test-compare-order
test-compare-order: test_compare_order.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -DUSE_PCRE2 -DPCRE2_CODE_UNIT_WIDTH=8 $(LDFLAGS) -o $@ $^ -Wl,--wrap=calloc $(PCRE_LDLIBS) -ldl -pthread

test: test-validate-lifetime
test-validate-lifetime: test_validate_lifetime.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

test: test-context-bytes
test-context-bytes: test_context_bytes.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-class-cache-flush
test-class-cache-flush: test_class_cache_flush.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=security_compute_av_flags_raw $(PCRE_LDLIBS) -ldl -pthread

test: test-matchpathcon-realpath
test-matchpathcon-realpath: test_matchpathcon_realpath.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(PCRE_LDLIBS) -ldl -pthread

MOUNTS_WRAPS = getfilecon_raw lgetfilecon_raw is_selinux_enabled fopen fopen64 poll
$(TEST_THAT_WRAPS): test-restorecon-mounts
test-restorecon-mounts: test_restorecon_mounts.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(MOUNTS_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

# avcstat.c is compiled as a part of test_avcstat.c
test: test-avcstat
test-avcstat: test_avcstat.c ../utils/avcstat.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $<

$(TEST_THAT_WRAPS): test-setrans-cache
test-setrans-cache: test_setrans_cache.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=access,--wrap=connect,--wrap=clock_gettime $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-query-user-context
test-query-user-context: test_query_user_context.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_mls_enabled,--wrap=security_check_context $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-manual-context
test-manual-context: test_manual_context.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_mls_enabled,--wrap=security_check_context $(PCRE_LDLIBS) -ldl -pthread

SYSLOG_WRAPS = $(ERROR_WRAPS) syslog __syslog_chk __vsyslog_chk __syslogieee128 __syslog_chkieee128 __vsyslog_chkieee128
$(TEST_THAT_WRAPS): test-restorecon-syslog
test-restorecon-syslog: test_restorecon_syslog.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(SYSLOG_WRAPS)) $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-audit2why-reason-buf
test-audit2why-reason-buf: test_audit2why_reason_buf.c python-stub/Python.h ../src/audit2why.c ../src/libselinux.a ../../libsepol/src/libsepol.a
	$(CC) -Ipython-stub $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libselinux.a ../../libsepol/src/libsepol.a -Wl,--wrap=sepol_compute_av_reason_buffer,--wrap=free $(PCRE_LDLIBS) -ldl -pthread

$(TEST_THAT_WRAPS): test-matchpathcon-verify
test-matchpathcon-verify: test_matchpathcon_verify.c ../utils/matchpathcon.c ../src/libselinux.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< ../src/libselinux.a -Wl,--wrap=lgetxattr,--wrap=security_canonicalize_context_raw $(PCRE_LDLIBS) -ldl -pthread
