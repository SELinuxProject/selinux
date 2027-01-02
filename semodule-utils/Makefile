SUBDIRS = semodule_package semodule_link semodule_expand

all install relabel clean:
	@for subdir in $(SUBDIRS); do \
		(cd $$subdir && $(MAKE) $@) || exit 1; \
	done

test: all
	./tests/bad-data/run.sh
	sh ./tests/test_package_unsized_input.sh
	sh ./tests/test_unpackage_fc.sh
