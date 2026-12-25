/*
 * Runs process_events() of mcstransd the way process_connections() does, on
 * a listening socket of its own and with a client table of four entries.
 */
#include <assert.h>

#define MAX_CLIENTS 4

int mcstransd_main(int argc, char *argv[]);
#define main mcstransd_main
#include "../src/mcstransd.c"
#undef main

#define RAW "u:r:t:s0"
#define TRANS "u:r:t:Low"

enum { IDLE, ANSWERED, DROPPED };

static char root[] = "/tmp/mcstrans-clients-XXXXXX";
static struct pollfd *table;
static int ntable = 1;

/* The daemon proper is not linked in. */
int init_translations(void)
{
	return 0;
}

void finish_context_translations(void)
{
}

int trans_context(const char *incon, char **rcon)
{
	assert(!strcmp(incon, RAW));
	*rcon = strdup(TRANS);
	return *rcon ? 0 : -1;
}

int untrans_context(const char *incon, char **rcon)
{
	(void)incon;
	*rcon = NULL;
	return -1;
}

int init_colors(void)
{
	return 0;
}

void finish_context_colors(void)
{
}

int raw_color(const char *raw, char **color_str)
{
	(void)raw;
	*color_str = NULL;
	return -1;
}

static int client_connect(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX,
				    .sun_path = "socket" };
	int fd = socket(PF_UNIX, SOCK_STREAM, 0);

	assert(fd >= 0);
	assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	return fd;
}

/* What libselinux sends for selinux_raw_to_trans_context(). */
static void client_request(int fd)
{
	uint32_t hdr[3] = { RAW_TO_TRANS_CONTEXT, sizeof(RAW), 1 };
	struct iovec req[3] = { { hdr, sizeof(hdr) },
				{ (char *)RAW, sizeof(RAW) },
				{ (char *)"", 1 } };

	assert(writev(fd, req, 3) == (ssize_t)(sizeof(hdr) + sizeof(RAW) + 1));
}

/* What the daemon has done with this client since the last call. */
static int client_state(int fd)
{
	uint32_t hdr[3];
	char data[sizeof(TRANS)];
	struct iovec resp[2] = { { hdr, sizeof(hdr) }, { data, sizeof(data) } };
	struct msghdr msg = { .msg_iov = resp, .msg_iovlen = 2 };
	ssize_t count = recvmsg(fd, &msg, MSG_DONTWAIT);

	if (count < 0 && errno == EAGAIN)
		return IDLE;
	if (count <= 0)
		return DROPPED;
	assert(count == (ssize_t)(sizeof(hdr) + sizeof(data)));
	assert(hdr[0] == RAW_TO_TRANS_CONTEXT);
	assert(hdr[1] == sizeof(TRANS) && hdr[2] == 0);
	assert(!memcmp(data, TRANS, sizeof(TRANS)));
	return ANSWERED;
}

/* One turn of the loop in process_connections(): at most one accept(). */
static void daemon_turn(void)
{
	assert(poll(table, ntable, 0) >= 0);
	assert(process_events(&table, &ntable) == 0);
}

int main(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX,
				    .sun_path = "socket" };
	static int clients[MAX_CLIENTS];
	int i, newer, newest;

	assert(mkdtemp(root));
	assert(chdir(root) == 0);
	sockfd = socket(PF_UNIX, SOCK_STREAM, 0);
	assert(sockfd >= 0);
	assert(bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	assert(listen(sockfd, SOMAXCONN) == 0);

	table = malloc(sizeof(struct pollfd));
	assert(table);
	table[0].fd = sockfd;
	table[0].events = POLLIN | POLLPRI;
	table[0].revents = 0;

	/* Fill the table with clients that connect and send nothing. */
	for (i = 0; i < MAX_CLIENTS; i++) {
		clients[i] = client_connect();
		daemon_turn();
	}
	assert(ntable == MAX_CLIENTS + 1);
	for (i = 0; i < MAX_CLIENTS; i++)
		assert(client_state(clients[i]) == IDLE);

	/* One more client is answered; the oldest one has made room. */
	newer = client_connect();
	client_request(newer);
	daemon_turn();
	daemon_turn();
	assert(client_state(newer) == ANSWERED);
	assert(client_state(clients[0]) == DROPPED);
	assert(client_state(clients[1]) == IDLE);
	assert(ntable == MAX_CLIENTS + 1);

	/* Nobody is dropped for a client that fits. */
	close(newer);
	daemon_turn();
	assert(ntable == MAX_CLIENTS);
	newer = client_connect();
	daemon_turn();
	assert(ntable == MAX_CLIENTS + 1);
	assert(client_state(clients[1]) == IDLE);

	/*
	 * It is the oldest client that goes, whatever the clients are doing:
	 * the last one that came in is still about to send its request, the
	 * others have theirs waiting.
	 */
	for (i = 1; i < MAX_CLIENTS; i++)
		client_request(clients[i]);
	newest = client_connect();
	daemon_turn();
	assert(client_state(clients[1]) == DROPPED);
	for (i = 2; i < MAX_CLIENTS; i++)
		assert(client_state(clients[i]) == ANSWERED);
	assert(client_state(newer) == IDLE);
	client_request(newer);
	client_request(newest);
	daemon_turn();
	assert(client_state(newer) == ANSWERED);
	assert(client_state(newest) == ANSWERED);
	assert(ntable == MAX_CLIENTS + 1);

	for (i = 0; i < MAX_CLIENTS; i++)
		close(clients[i]);
	close(newer);
	close(newest);
	daemon_turn();
	assert(ntable == 1);
	free(table);
	close(sockfd);
	assert(unlink("socket") == 0);
	assert(rmdir(root) == 0);
	printf("PASS client table cases\n");
	return 0;
}
