#define _GNU_SOURCE
#include <assert.h>
#include <stdarg.h>
#include <sepol/cil/cil.h>

#include "../src/audit2why.c"

/* One analyze() call: its arguments, the one permission, the answer code. */
struct PyObject {
	const char *scon, *tcon, *tclass, *perm;
	int answer;
};

static int answer;
static unsigned buffers;
static char *pending;

int PyList_Type;

int PyArg_ParseTuple(PyObject *args, const char *format, ...)
{
	va_list ap;

	if (strcmp(format, ":finish") == 0)
		return 1;
	va_start(ap, format);
	*va_arg(ap, const char **) = args->scon;
	*va_arg(ap, const char **) = args->tcon;
	*va_arg(ap, const char **) = args->tclass;
	(void)va_arg(ap, int *);
	*va_arg(ap, PyObject **) = args;
	va_end(ap);
	return 1;
}

PyObject *Py_BuildValue(const char *format, ...)
{
	va_list ap;

	assert(format[0] == 'i');
	va_start(ap, format);
	answer = va_arg(ap, int);
	va_end(ap);
	return Py_None;
}

const char *PyUnicode_AsUTF8(PyObject *unicode)
{
	return unicode->perm;
}

int __real_sepol_compute_av_reason_buffer(
	sepol_security_id_t ssid, sepol_security_id_t tsid,
	sepol_security_class_t tclass, sepol_access_vector_t requested,
	struct sepol_av_decision *avd, unsigned int *reason, char **reason_buf,
	unsigned int flags);
int __wrap_sepol_compute_av_reason_buffer(
	sepol_security_id_t ssid, sepol_security_id_t tsid,
	sepol_security_class_t tclass, sepol_access_vector_t requested,
	struct sepol_av_decision *avd, unsigned int *reason, char **reason_buf,
	unsigned int flags);
int __wrap_sepol_compute_av_reason_buffer(sepol_security_id_t ssid,
					  sepol_security_id_t tsid,
					  sepol_security_class_t tclass,
					  sepol_access_vector_t requested,
					  struct sepol_av_decision *avd,
					  unsigned int *reason,
					  char **reason_buf, unsigned int flags)
{
	int rc = __real_sepol_compute_av_reason_buffer(
		ssid, tsid, tclass, requested, avd, reason, reason_buf, flags);

	pending = *reason_buf;
	if (pending)
		buffers++;
	return rc;
}

void __real_free(void *ptr);
void __wrap_free(void *ptr);
void __wrap_free(void *ptr)
{
	if (ptr == pending)
		pending = NULL;
	__real_free(ptr);
}

int main(void)
{
	/* Writing a file and signalling a process both need the same user. */
	const char cil[] =
		"(class file (read write getattr unlink)) "
		"(class process (transition signal)) "
		"(classorder (file process)) (sid kernel) (sidorder (kernel)) "
		"(type app_t) (type child_t) (type etc_t) "
		"(typebounds app_t child_t) "
		"(role r1) (role r2) (roletype r1 app_t) (roletype r1 child_t) "
		"(roletype r1 etc_t) (roletype r2 app_t) "
		"(user u1) (userrole u1 r1) (user u2) (userrole u2 r1) "
		"(userrole u2 r2) (sensitivity s0) (sensitivityorder (s0)) "
		"(userlevel u1 (s0)) (userrange u1 ((s0)(s0))) "
		"(userlevel u2 (s0)) (userrange u2 ((s0)(s0))) "
		"(sidcontext kernel (u1 r1 app_t ((s0)(s0)))) "
		"(allow app_t etc_t (file (read write getattr))) "
		"(allow child_t etc_t (file (read write getattr))) "
		"(allow app_t self (process (transition signal))) "
		"(constrain (file (write)) (eq u1 u2)) "
		"(constrain (process (signal)) (eq u1 u2)) "
		"(constrain (file (getattr)) (neq t1 app_t))";
	PyObject cases[] = {
		{ "u1:r1:app_t", "u2:r1:etc_t", "file", "read", ALLOW },
		{ "u1:r1:app_t", "u2:r1:etc_t", "file", "unlink", TERULE },
		{ "u1:r1:app_t", "u2:r1:etc_t", "file", "write", CONSTRAINT },
		{ "u1:r1:app_t", "u2:r2:app_t", "process", "transition", RBAC },
		{ "u1:r1:child_t", "u2:r1:etc_t", "file", "getattr", BOUNDS },
	};
	const unsigned count = sizeof(cases) / sizeof(cases[0]);
	unsigned leaks = 0;
	cil_db_t *db;
	sepol_policydb_t *p;
	void *image;
	size_t size;

	cil_db_init(&db);
	assert(db);
	assert(cil_add_file(db, "test.cil", cil, sizeof(cil) - 1) == 0);
	assert(cil_compile(db) == 0);
	assert(cil_build_policydb(db, &p) == 0);
	cil_db_destroy(&db);
	assert(sepol_policydb_to_image(NULL, p, &image, &size) == 0);
	sepol_policydb_free(p);

	avc = calloc(1, sizeof(*avc));
	assert(avc);
	avc->handle = sepol_handle_create();
	assert(avc->handle);
	assert(sepol_policydb_create(&avc->policydb) == 0);
	assert(sepol_policydb_from_image(avc->handle, image, size,
					 avc->policydb) == 0);
	free(image);
	sepol_set_policydb(&avc->policydb->p);
	assert(sepol_sidtab_init(&sidtab) == 0);
	sepol_set_sidtab(&sidtab);

	for (unsigned i = 0; i < count; i++) {
		answer = UNKNOWN;
		analyze(NULL, &cases[i]);
		assert(answer == cases[i].answer);
		/* A constraint is violated each time, asked about or not. */
		assert(buffers == i + 1);
		if (pending) {
			fprintf(stderr, "reason buffer leaked for answer %d\n",
				answer);
			leaks++;
		}
	}

	finish(NULL, NULL);
	assert(leaks == 0);
	printf("audit2why-reason-buf: %u cases passed\n", count);
	return 0;
}
