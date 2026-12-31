PREFIX ?= /usr
OPT_SUBDIRS ?= dbus gui mcstrans python restorecond sandbox semodule-utils
SUBDIRS=libsepol libselinux libsemanage checkpolicy secilc policycoreutils $(OPT_SUBDIRS)
PYSUBDIRS=libselinux libsemanage
DISTCLEANSUBDIRS=libselinux libsemanage

CLANG_FORMAT ?= clang-format

# With COMPONENT_CFLAGS=1 no CFLAGS are set here, and each component is
# built with the default flags of its own Makefile, as it is when it is
# built by itself.
ifeq ($(DEBUG),1)
	export CFLAGS = -g3 -O0 -gdwarf-2 -fno-strict-aliasing -Wall -Wshadow -Werror
	export LDFLAGS = -g
else ifneq ($(COMPONENT_CFLAGS),1)
	export CFLAGS ?= -O2 -Werror -Wall -Wextra \
		-Wfloat-equal \
		-Wformat=2 \
		-Winit-self \
		-Wmissing-format-attribute \
		-Wmissing-noreturn \
		-Wmissing-prototypes \
		-Wnull-dereference \
		-Wpointer-arith \
		-Wshadow \
		-Wstrict-prototypes \
		-Wundef \
		-Wunused \
		-Wwrite-strings \
		-fno-common
endif

# check for fts_* availability
H := \#
ifneq (yes,$(shell printf '${H}include <fts.h>\nint main(void){return fts_close((void*)0);}' | $(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -Werror=implicit-function-declaration -x c -o /dev/null - >/dev/null 2>&1 && echo yes))
export FTS_LDLIBS := -lfts
endif

ifneq ($(DESTDIR),)
	LIBDIR ?= $(DESTDIR)$(PREFIX)/lib
	LIBSEPOLA ?= $(LIBDIR)/libsepol.a

# CFLAGS set here would replace those of the components
ifeq ($(COMPONENT_CFLAGS),1)
	CPPFLAGS += -I$(DESTDIR)$(PREFIX)/include
	export CPPFLAGS
else
	CFLAGS += -I$(DESTDIR)$(PREFIX)/include
	export CFLAGS
endif
	LDFLAGS += -L$(DESTDIR)$(PREFIX)/lib -L$(LIBDIR)
	export LDFLAGS
	export LIBSEPOLA
endif

all install relabel clean test:
	@for subdir in $(SUBDIRS); do \
		(cd $$subdir && $(MAKE) $@) || exit 1; \
	done

install-pywrap install-rubywrap swigify:
	@for subdir in $(PYSUBDIRS); do \
		(cd $$subdir && $(MAKE) $@) || exit 1; \
	done

distclean:
	@for subdir in $(DISTCLEANSUBDIRS); do \
		(cd $$subdir && $(MAKE) $@) || exit 1; \
	done

# We shouldn't have any unformatted files in the repo without an explicit exception.
FORMAT_SOURCE_FILES := $(shell find $(SUBDIRS) -type f \( -name '*.c' -o -name '*.h' \))

format:
	$(CLANG_FORMAT) -i $(FORMAT_SOURCE_FILES)

check-format:
	$(CLANG_FORMAT) --dry-run -Werror $(FORMAT_SOURCE_FILES)
