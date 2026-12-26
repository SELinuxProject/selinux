#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <selinux/avc.h>
#include <selinux/selinux.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SUBJECT "system_u:system_r:editor_t:s0"
#define PARENT "system_u:object_r:spool_t:s0"
#define OLD_LABEL "system_u:object_r:public_t:s0"
#define NEW_LABEL "system_u:object_r:secret_t:s0"

/* The kernel status page, see struct selinux_status_t in ../src/sestatus.c. */
struct status_page {
	uint32_t version;
	uint32_t sequence;
	uint32_t enforcing;
	uint32_t policyload;
	uint32_t deny_unknown;
};

static int status_fd;
static uint32_t policy_seqno;
static const char *policy_label;
static unsigned create_queries, member_queries, resets;

int __wrap_security_getenforce(void);
int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd);
int __wrap_security_compute_create_raw(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon);

int __wrap_security_compute_member_raw(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon);

int __wrap_security_getenforce(void)
{
	return 1;
}

int __wrap_security_compute_av_flags_raw(const char *scon, const char *tcon,
					 security_class_t tclass,
					 access_vector_t requested,
					 struct av_decision *avd)
{
	(void)scon;
	(void)tcon;
	(void)tclass;
	(void)requested;
	memset(avd, 0, sizeof(*avd));
	avd->decided = ~0U;
	avd->auditdeny = ~0U;
	avd->seqno = policy_seqno;
	return 0;
}

int __wrap_security_compute_create_raw(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon)
{
	assert(!strcmp(scon, SUBJECT) && !strcmp(tcon, PARENT) && tclass == 1);
	create_queries++;
	*newcon = strdup(policy_label);
	return *newcon ? 0 : -1;
}

/*
 * The application has seen every policy load by the time the kernel is
 * asked: a load may change the number that its class has in the policy.
 */
int __wrap_security_compute_member_raw(const char *scon, const char *tcon,
				       security_class_t tclass, char **newcon)
{
	assert(!strcmp(scon, SUBJECT) && !strcmp(tcon, PARENT) && tclass == 1);
	assert(resets + 1 == policy_seqno);
	member_queries++;
	*newcon = strdup(policy_label);
	return *newcon ? 0 : -1;
}

/* What the kernel does on a policy load, as far as the AVC can see it. */
static void load_policy(uint32_t seqno, const char *label)
{
	struct status_page page = {
		.version = 1,
		.sequence = 2 * seqno,
		.enforcing = 1,
		.policyload = seqno,
	};

	policy_seqno = seqno;
	policy_label = label;
	assert(pwrite(status_fd, &page, sizeof(page), 0) == sizeof(page));
}

static int reset_callback(uint32_t event, security_id_t ssid,
			  security_id_t tsid, security_class_t tclass,
			  access_vector_t perms, access_vector_t *out_retained)
{
	(void)ssid;
	(void)tsid;
	(void)tclass;
	(void)perms;
	(void)out_retained;
	assert(event == AVC_CALLBACK_RESET);
	resets++;
	return 0;
}

static int quiet_log(int type, const char *fmt, ...)
{
	(void)type;
	(void)fmt;
	return 0;
}

/* Twice: the first answer comes from the policy, the second from the cache. */
static void check_label(security_id_t ssid, security_id_t tsid,
			const char *label, unsigned queries)
{
	for (unsigned i = 0; i < 2; i++) {
		security_id_t newsid = NULL;

		assert(avc_compute_create(ssid, tsid, 1, &newsid) == 0);
		assert(newsid && !strcmp(newsid->ctx, label));
		assert(create_queries == queries);
	}
}

/* The member label is not saved: each answer comes from the policy. */
static void check_member(security_id_t ssid, security_id_t tsid,
			 const char *label)
{
	unsigned queries = member_queries;
	security_id_t newsid = NULL;

	assert(avc_compute_member(ssid, tsid, 1, &newsid) == 0);
	assert(newsid && !strcmp(newsid->ctx, label));
	assert(member_queries == queries + 1);
}

int main(void)
{
	char dir[] = "/tmp/test-avc-create-reload-XXXXXX";
	char path[PATH_MAX];
	security_id_t ssid, tsid;

	/* A private selinuxfs with only the status page; the rest is wrapped */
	assert(mkdtemp(dir));
	snprintf(path, sizeof(path), "%s/status", dir);
	status_fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	assert(status_fd >= 0);
	assert(ftruncate(status_fd, sysconf(_SC_PAGESIZE)) == 0);
	load_policy(1, OLD_LABEL);
	set_selinuxmnt(dir);
	selinux_set_callback(SELINUX_CB_LOG,
			     (union selinux_callback){ .func_log = quiet_log });

	assert(avc_open(NULL, 0) == 0);
	assert(avc_add_callback(reset_callback, AVC_CALLBACK_RESET, NULL, NULL,
				0, 0) == 0);
	assert(avc_context_to_sid_raw(SUBJECT, &ssid) == 0);
	assert(avc_context_to_sid_raw(PARENT, &tsid) == 0);

	check_label(ssid, tsid, OLD_LABEL, 1);
	check_member(ssid, tsid, OLD_LABEL);
	assert(resets == 0);

	/* No permission check in between: the label must follow the policy. */
	load_policy(2, NEW_LABEL);
	check_label(ssid, tsid, NEW_LABEL, 2);
	assert(resets == 1);

	/* Nor here: the load is seen before the kernel is asked. */
	load_policy(3, OLD_LABEL);
	check_member(ssid, tsid, OLD_LABEL);
	assert(resets == 2);
	check_label(ssid, tsid, OLD_LABEL, 3);

	avc_destroy();
	close(status_fd);
	assert(unlink(path) == 0 && rmdir(dir) == 0);
	puts("AVC compute_create, compute_member: policy load seen first");
	return 0;
}
