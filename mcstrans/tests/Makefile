CFLAGS ?= -Wall -W -Wundef -Wmissing-noreturn -Wmissing-format-attribute
override CFLAGS += -I../src -I../../libselinux/include
override LDFLAGS += -L../../libselinux/src

COMMA := ,
COLOR_WRAPS = getcon selinux_colors_path selinux_policy_open string_to_security_class string_to_av_perm security_compute_av_raw

# If no specific libsepol.a is specified, fall back on LDFLAGS search path
# Otherwise, as $(LIBSEPOLA) already appears in the dependencies, there
# is no need to define a value for LDLIBS_LIBSEPOLA
ifeq ($(LIBSEPOLA),)
        LDLIBS_LIBSEPOLA := -l:libsepol.a
endif

.PHONY: test clean
test: test-color-range-error test-include test-read-back test-client-table test-suffix-regexp test-send-response
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-color-range-error
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-include
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-read-back
	./test-client-table
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-suffix-regexp
	./test-send-response
	./test-exit-status
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-s0-modifiers
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-affix-order
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-classification-boundary
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-whitespace
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-domains-range
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-stray-separators
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-trans-cache-canonical

test-color-range-error: test_color_range_error.c ../src/mcscolor.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(COLOR_WRAPS)) -lselinux

test-include: test_include.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_mls_enabled -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

test-read-back: test_read_back.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ -Wl,--wrap=is_selinux_mls_enabled -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

SUFFIX_REGEXP_WRAPS = is_selinux_mls_enabled selinux_translations_path pcre2_compile_8 pcre2_match_8
test-suffix-regexp: test_suffix_regexp.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(SUFFIX_REGEXP_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

# reads affix_order.conf of this directory
test: test-affix-order
test-affix-order: test_affix_order.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(S0_MODIFIERS_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

test: test-classification-boundary
test-classification-boundary: test_classification_boundary.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(S0_MODIFIERS_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

# mcstrans.c is compiled as a part of test_whitespace.c; reads the pipes example
test: test-whitespace
test-whitespace: test_whitespace.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $(filter-out ../src/mcstrans.c,$^) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

test: test-stray-separators
test-stray-separators: test_stray_separators.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(S0_MODIFIERS_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

test: test-domains-range
test-domains-range: test_domains_range.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(S0_MODIFIERS_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

# mls_level_to_string() is wrapped.  mls_level.c, which defines it, and
# mcstrans.c, which calls it, are both parts of the test, and with link time
# optimization the linker does not get to wrap such a call: compile the
# parts without it.  The link keeps the given flags, as libsepol.a may hold
# objects that need them.
TRANS_CACHE_WRAPS = is_selinux_mls_enabled selinux_translations_path mls_level_to_string
TRANS_CACHE_OBJS = trans-cache-test.o trans-cache-mcstrans.o trans-cache-mls_level.o
TRANS_CACHE_COMPILE = $(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) -fno-lto -c -o $@ $<
trans-cache-test.o: test_trans_cache_canonical.c
	$(TRANS_CACHE_COMPILE)
trans-cache-mcstrans.o: ../src/mcstrans.c
	$(TRANS_CACHE_COMPILE)
trans-cache-mls_level.o: ../src/mls_level.c
	$(TRANS_CACHE_COMPILE)

test: test-trans-cache-canonical
test-trans-cache-canonical: $(TRANS_CACHE_OBJS) $(LIBSEPOLA)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(TRANS_CACHE_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

S0_MODIFIERS_WRAPS = is_selinux_mls_enabled selinux_translations_path
test: test-s0-modifiers
test-s0-modifiers: test_s0_modifiers.c ../src/mcstrans.c ../src/mls_level.c $(LIBSEPOLA)
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(PCRE_CFLAGS) $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(S0_MODIFIERS_WRAPS)) -lselinux $(PCRE_LDLIBS) $(LDLIBS_LIBSEPOLA)

# mcstransd.c is compiled as a part of test_exit_status.c
test: test-exit-status
test-exit-status: test_exit_status.c ../src/mcstransd.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $<

# mcstransd.c is compiled as a part of test_client_table.c
test-client-table: test_client_table.c ../src/mcstransd.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $< -lcap

# mcstransd.c is compiled as a part of test_send_response.c
test-send-response: test_send_response.c ../src/mcstransd.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $< -lcap

clean:
	rm -f test-color-range-error test-include test-read-back test-client-table test-suffix-regexp test-send-response
	rm -f test-exit-status
	rm -f test-s0-modifiers
	rm -f test-affix-order
	rm -f test-classification-boundary
	rm -f test-whitespace
	rm -f test-domains-range
	rm -f test-stray-separators
	rm -f test-trans-cache-canonical $(TRANS_CACHE_OBJS)
