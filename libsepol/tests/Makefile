ENV ?= env
M4 ?= m4 -E -E
MKDIR ?= mkdir
EXE ?= libsepol-tests

CFLAGS += -g3 -gdwarf-2 -O0 \
	-Werror -Wall -Wextra \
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

# Statically link libsepol on the assumption that we are going to
# be testing internal functions.
LIBSEPOL := ../src/libsepol.a

# In order to load source policies we need to link in the checkpolicy/checkmodule parser and util code.
# This is less than ideal, but it makes the tests easier to maintain by allowing source policies
# to be loaded directly.
CHECKPOLICY := ../../checkpolicy/
override CPPFLAGS += -I../include/ -I$(CHECKPOLICY)

# test program object files
objs := $(patsubst %.c,%.o,$(sort $(wildcard *.c)))
parserobjs := $(CHECKPOLICY)queue.o $(CHECKPOLICY)y.tab.o \
	$(CHECKPOLICY)parse_util.o $(CHECKPOLICY)lex.yy.o \
	$(CHECKPOLICY)policy_define.o $(CHECKPOLICY)module_compiler.o

# test policy pieces
m4support := $(wildcard policies/support/*.spt)
testsuites := $(wildcard policies/test-*)
policysrc := $(foreach path,$(testsuites),$(wildcard $(path)/*.conf))
stdpol := $(addsuffix .std,$(policysrc))
mlspol := $(addsuffix .mls,$(policysrc))
policies := $(stdpol) $(mlspol)

all: $(EXE) $(policies)
policies: $(policies)

$(EXE): $(objs) $(parserobjs) $(LIBSEPOL)
	$(CC) $(LDFLAGS) $(objs) $(parserobjs) -lcunit $(LIBSEPOL) -o $@

%.conf.std: $(m4support) %.conf
	$(M4) $(M4PARAMS) $^ > $@

%.conf.mls: $(m4support) %.conf
	$(M4) $(M4PARAMS) -D enable_mls $^ > $@

clean: 
	rm -f $(objs) $(EXE) regression/test_conditional_count
	rm -f regression/test_conditional_order
	rm -f regression/test_typebounds_depth
	rm -f regression/test_neverallowxperm_cond
	rm -f regression/test_load_policy_error
	rm -f regression/test_cil_deny_tail
	rm -f regression/test_policydb_destroy_twice
	rm -f regression/test_xen_ocontext
	rm -f regression/test_cil_typeattr_oom
	rm -f regression/test_policydb_init_oom
	rm -f regression/test_symtab_insert
	rm -f regression/test_cil_context_cats
	rm -f regression/test_cil_empty_allowx
	rm -f regression/test_cil_permissionx_range
	rm -f regression/test_netifcon_order
	rm -f regression/test_cil_hashtab_failure
	rm -f regression/test_cil_rangetransition
	rm -f $(policies)
	rm -f policies/test-downgrade/policy.hi policies/test-downgrade/policy.lo

# mkdir is run in a clean environment created by env -i to avoid failing under ASan with:
#
#   ASan runtime does not come first in initial library list;
#   you should either link runtime to your application or manually preload it with LD_PRELOAD
#
# when the source code is built with ASan
test: $(EXE) $(policies) test-conditional-count test-conditional-order test-cil-context-cats test-cil-empty-allowx test-cil-permissionx-range test-netifcon-order
	$(ENV) -i $(MKDIR) -p policies/test-downgrade
	../../checkpolicy/checkpolicy -M policies/test-cond/refpolicy-base.conf -o policies/test-downgrade/policy.hi	
	./$(EXE)

regression/test_conditional_count: regression/test_conditional_count.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-conditional-count: regression/test_conditional_count
	./regression/test_conditional_count

regression/test_typebounds_depth: regression/test_typebounds_depth.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test: test-typebounds-depth
test-typebounds-depth: regression/test_typebounds_depth
	./regression/test_typebounds_depth

regression/test_neverallowxperm_cond: regression/test_neverallowxperm_cond.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test: test-neverallowxperm-cond
test-neverallowxperm-cond: regression/test_neverallowxperm_cond
	./regression/test_neverallowxperm_cond

regression/test_load_policy_error: regression/test_load_policy_error.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test: test-load-policy-error
test-load-policy-error: regression/test_load_policy_error
	./regression/test_load_policy_error

regression/test_cil_deny_tail: regression/test_cil_deny_tail.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) -I../cil/include $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test: test-cil-deny-tail

regression/test_policydb_destroy_twice: regression/test_policydb_destroy_twice.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test: test-policydb-destroy-twice
test-policydb-destroy-twice: regression/test_policydb_destroy_twice
	./regression/test_policydb_destroy_twice

regression/test_xen_ocontext: regression/test_xen_ocontext.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test: test-xen-ocontext
test-xen-ocontext: regression/test_xen_ocontext
	./regression/test_xen_ocontext
test-cil-deny-tail: regression/test_cil_deny_tail
	./regression/test_cil_deny_tail

regression/test_cil_typeattr_oom: regression/test_cil_typeattr_oom.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) -I../cil/include $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL) -Wl,--wrap=malloc

test: test-cil-typeattr-oom
test-cil-typeattr-oom: regression/test_cil_typeattr_oom
	./regression/test_cil_typeattr_oom

regression/test_policydb_init_oom: regression/test_policydb_init_oom.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL) -Wl,--wrap=malloc,--wrap=calloc

test: test-policydb-init-oom
test-policydb-init-oom: regression/test_policydb_init_oom
	./regression/test_policydb_init_oom

regression/test_symtab_insert: regression/test_symtab_insert.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL) -Wl,--wrap=malloc -Wl,--wrap=strdup

test: test-symtab-insert
test-symtab-insert: regression/test_symtab_insert
	./regression/test_symtab_insert

regression/test_conditional_order: regression/test_conditional_order.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-conditional-order: regression/test_conditional_order
	./regression/test_conditional_order

regression/test_cil_context_cats: regression/test_cil_context_cats.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-cil-context-cats: regression/test_cil_context_cats
	./regression/test_cil_context_cats

regression/test_cil_empty_allowx: regression/test_cil_empty_allowx.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-cil-empty-allowx: regression/test_cil_empty_allowx
	./regression/test_cil_empty_allowx

regression/test_cil_permissionx_range: regression/test_cil_permissionx_range.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-cil-permissionx-range: regression/test_cil_permissionx_range
	./regression/test_cil_permissionx_range

regression/test_netifcon_order: regression/test_netifcon_order.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-netifcon-order: regression/test_netifcon_order
	./regression/test_netifcon_order

regression/test_cil_hashtab_failure: regression/test_cil_hashtab_failure.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< -Wl,--wrap=hashtab_create $(LIBSEPOL)

test-cil-hashtab-failure: regression/test_cil_hashtab_failure
	./regression/test_cil_hashtab_failure

regression/test_cil_rangetransition: regression/test_cil_rangetransition.c $(LIBSEPOL)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIBSEPOL)

test-cil-rangetransition: regression/test_cil_rangetransition
	./regression/test_cil_rangetransition

test: test-cil-rangetransition

# With link time optimization the calls inside libsepol.a are not wrapped.
ifeq (,$(findstring -flto,$(CFLAGS) $(LDFLAGS)))
test: test-cil-hashtab-failure
endif

.PHONY: all policies clean test test-conditional-count test-symtab-insert test-policydb-init-oom test-xen-ocontext test-load-policy-error test-policydb-destroy-twice test-cil-typeattr-oom test-typebounds-depth test-cil-deny-tail test-neverallowxperm-cond test-conditional-order test-cil-context-cats test-cil-empty-allowx test-cil-permissionx-range test-netifcon-order test-cil-hashtab-failure test-cil-rangetransition
