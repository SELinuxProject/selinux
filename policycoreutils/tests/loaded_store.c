/*
 * Preloaded into semodule by a test.  libsemanage runs load_policy only for
 * the store whose policy libselinux takes for the loaded one, and by default
 * only where SELinux is enabled: make both so for the store of the test,
 * which is in a directory of its own.
 *
 *   LOADED_STORE=<root>/etc/selinux/<store>
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <selinux/selinux.h>

int is_selinux_enabled(void)
{
	return 1;
}

static void __attribute__((constructor)) loaded_store(void)
{
	const char *store = getenv("LOADED_STORE");

	if (store && selinux_set_policy_root(store) < 0) {
		perror("selinux_set_policy_root");
		_exit(125);
	}
}
