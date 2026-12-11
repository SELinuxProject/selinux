CFLAGS ?= -Wall -W -Wundef -Wmissing-noreturn -Wmissing-format-attribute
override CFLAGS += -I../src -I../../libselinux/include
override LDFLAGS += -L../../libselinux/src

COMMA := ,
COLOR_WRAPS = getcon selinux_colors_path selinux_policy_open string_to_security_class string_to_av_perm security_compute_av_raw

.PHONY: test clean
test: test-color-range-error
	LD_LIBRARY_PATH="$(CURDIR)/../../libselinux/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}" ./test-color-range-error

test-color-range-error: test_color_range_error.c ../src/mcscolor.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -D_GNU_SOURCE $(LDFLAGS) -o $@ $^ $(addprefix -Wl$(COMMA)--wrap=,$(COLOR_WRAPS)) -lselinux

clean:
	rm -f test-color-range-error
