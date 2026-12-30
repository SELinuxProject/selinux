SUBDIRS = setfiles load_policy newrole run_init secon sestatus semodule setsebool scripts po man hll unsetfiles

PKG_CONFIG ?= pkg-config
PYTHON ?= python3

LIBSELINUX_LDLIBS := $(shell PKG_CONFIG_PATH="$(PKG_CONFIG_PATH):../libselinux/src" $(PKG_CONFIG) --libs libselinux)
LIBSEMANAGE_LDLIBS := $(shell PKG_CONFIG_PATH="$(PKG_CONFIG_PATH):../libsemanage/src" $(PKG_CONFIG) --libs libsemanage)
export LIBSELINUX_LDLIBS LIBSEMANAGE_LDLIBS

all install relabel clean:
	@for subdir in $(SUBDIRS); do \
		(cd $$subdir && $(MAKE) $@) || exit 1; \
	done

# for tests/test_semodule_noreload.sh
tests/loaded_store.so: tests/loaded_store.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -shared -fPIC -o $@ $< $(LIBSELINUX_LDLIBS)

clean: clean-tests
clean-tests:
	rm -f tests/loaded_store.so

TEST_LD_LIBRARY_PATH = $(CURDIR)/../libselinux/src:$(CURDIR)/../libsepol/src$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}

test:
	(cd setfiles && $(MAKE) setfiles)
	LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" bash ./tests/test_fixfiles_exclude.sh
	LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" sh ./tests/test_setfiles_alt_root.sh
	LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" sh ./tests/test_setfiles_escape.sh
	(cd setfiles && LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" $(MAKE) test)
	(cd sestatus && $(MAKE) test)
	(cd newrole && LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" $(MAKE) test)
	LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" bash ./tests/test_fixfiles_bind_mount_exclude.sh
	sh ./tests/test_fixfiles_onboot.sh
	LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" bash ./tests/test_fixfiles_spec_file.sh
	sh ./tests/test_fixfiles_exit_status.sh
	(cd semodule && $(MAKE) semodule)
	LD_LIBRARY_PATH="$(CURDIR)/../libsemanage/src:$(TEST_LD_LIBRARY_PATH)" sh ./tests/test_semodule_lock_wait.sh
	LD_LIBRARY_PATH="$(CURDIR)/../libsemanage/src:$(TEST_LD_LIBRARY_PATH)" sh ./tests/test_semodule_priority.sh
	$(MAKE) tests/loaded_store.so
	LD_LIBRARY_PATH="$(CURDIR)/../libsemanage/src:$(TEST_LD_LIBRARY_PATH)" sh ./tests/test_semodule_noreload.sh
	(cd run_init && $(MAKE) open_init_pty)
	sh ./tests/test_open_init_pty_eof.sh
	sh ./tests/test_open_init_pty_echo.sh
	$(PYTHON) ./tests/test_open_init_pty_signals.py
	$(PYTHON) ./tests/test_open_init_pty_stdout.py
	(cd run_init && $(MAKE) test)
	(cd unsetfiles && $(MAKE) unsetfiles)
	LD_LIBRARY_PATH="$(TEST_LD_LIBRARY_PATH)" $(PYTHON) ./tests/test_unsetfiles_swap.py
	MAKE="$(MAKE)" sh ./tests/test_localedir.sh
