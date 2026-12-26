#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

static ssize_t test_read(int fd, void *data, size_t count);
static unsigned int test_sleep(unsigned int seconds);
int avcstat_main(int argc, char **argv);

/* Build avcstat's own main() here, with read() and sleep() under test. */
#define main avcstat_main
#define read test_read
#define sleep test_sleep
#include "../utils/avcstat.c"
#undef main
#undef read
#undef sleep

#define SAMPLES 3

static char mnt[] = "/nonexistent";
char *selinux_mnt = mnt;

static char path[] = "/tmp/selinux-avcstat-XXXXXX";
static unsigned int cpus, sample;
static size_t read_limit;

static unsigned long long counter(unsigned int column, unsigned int when)
{
	return (column < 2 ? 1234567890 : 123456) + column + when;
}

static void put(void)
{
	/* Rewrite the same inode: avcstat holds it open across samples. */
	FILE *fp = fopen(path, "we");
	assert(fp && fputs(HEADERS "\n", fp) >= 0);
	for (unsigned int cpu = 0; cpu < cpus; cpu++) {
		for (unsigned int i = 0; i < 6; i++)
			fprintf(fp, "%llu%c", counter(i, sample),
				i < 5 ? ' ' : '\n');
	}
	assert(fclose(fp) == 0);
}

/* Hand out complete lines only, read_limit bytes at most, as seq_file does. */
static ssize_t test_read(int fd, void *data, size_t count)
{
	char page[4096];
	if (!read_limit || count <= read_limit)
		return read(fd, data, count);
	ssize_t n = read(fd, page, read_limit);
	if (n <= 0)
		return n;
	char *end = memrchr(page, '\n', n);
	assert(end);
	ssize_t keep = end + 1 - page;
	memcpy(data, page, keep);
	assert(lseek(fd, keep - n, SEEK_CUR) >= 0);
	return keep;
}

static unsigned int test_sleep(unsigned int seconds)
{
	assert(seconds == 1);
	if (++sample == SAMPLES)
		exit(EXIT_SUCCESS);
	put();
	return 0;
}

static void check(int cumulative, int loop)
{
	char name[] = "avcstat", c[] = "-c", f[] = "-f", one[] = "1";
	char *args[6] = { name }, text[128];
	int argc = 1, status;
	FILE *out = tmpfile();
	assert(out);
	if (cumulative)
		args[argc++] = c;
	args[argc++] = f;
	args[argc++] = path;
	if (loop)
		args[argc++] = one;
	put();
	pid_t pid = fork();
	assert(pid >= 0);
	if (!pid) {
		assert(dup2(fileno(out), STDOUT_FILENO) == STDOUT_FILENO);
		exit(avcstat_main(argc, args));
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	rewind(out);
	assert(fgets(text, sizeof(text), out) && strstr(text, "lookups"));
	for (unsigned int s = 0; s < (loop ? SAMPLES : 1); s++) {
		for (unsigned int i = 0; i < 6; i++) {
			unsigned long long value, each = 1;
			if (cumulative || !s)
				each = counter(i, s);
			assert(fscanf(out, "%llu", &value) == 1);
			assert(value == each * cpus);
		}
	}
	assert(fscanf(out, "%127s", text) == EOF && fclose(out) == 0);
}

int main(void)
{
	const unsigned int counts[] = { 1, 64, 128, 162, 163, 256, 8192 };
	/* A page at a time, plain file reads, a single line at a time. */
	const size_t limits[] = { 4096, 0, 64 };
	unsigned int cases = 0;
	int fd = mkstemp(path);
	assert(fd >= 0 && close(fd) == 0);
	for (unsigned int i = 0; i < 3; i++) {
		for (unsigned int j = 0; j < 7; j++) {
			read_limit = limits[i];
			cpus = counts[j];
			check(1, 0);
			check(1, 1);
			check(0, 1);
			cases += 3;
		}
	}
	assert(unlink(path) == 0);
	printf("avcstat: %u scenarios passed\n", cases);
	return 0;
}
