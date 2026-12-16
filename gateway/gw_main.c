#define _POSIX_C_SOURCE 200809L

#include "gw_http.h"
#include "gw_routes.h"
#include "sock_wrap.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEFAULT_GATEWAY_PORT 8080
#define DEFAULT_SERVER_HOST  "127.0.0.1"
#define DEFAULT_SERVER_PORT  9090
#define DEFAULT_TIMEOUT_SEC  30

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int env_int_or_default(const char *key, int fallback)
{
    const char *v = getenv(key);
    if (!v || !*v) return fallback;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v || *end != '\0' || n <= 0) return fallback;
    return (int)n;
}

typedef struct {
    int              client_fd;
    gw_backend_cfg_t backend;
} conn_task_t;

static void *handle_client_thread(void *arg)
{
    conn_task_t *task = (conn_task_t *)arg;
    int fd = task->client_fd;
    gw_backend_cfg_t backend = task->backend;
    free(task);

    sock_set_timeouts(fd, backend.timeout_sec, backend.timeout_sec);

    gw_request_t req;
    int rc = gw_http_read_request(fd, &req);
    if (rc == 0) {
        gw_route_dispatch(fd, &req, &backend);
        gw_request_free(&req);
    } else if (rc == -2) {
        gw_http_send_json_envelope(fd, 413, 413, "payload too large", NULL);
    } else {
        gw_http_send_json_envelope(fd, 400, 400, "bad request", NULL);
    }

    sock_close(fd);
    return NULL;
}

int main(void)
{
    struct sigaction sa;
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int gw_port = env_int_or_default("OMNILINK_GATEWAY_PORT", DEFAULT_GATEWAY_PORT);
    int srv_port = env_int_or_default("OMNILINK_SERVER_PORT", DEFAULT_SERVER_PORT);
    const char *srv_host = getenv("OMNILINK_SERVER_HOST");
    if (!srv_host || !*srv_host)
        srv_host = DEFAULT_SERVER_HOST;

    gw_backend_cfg_t backend;
    memset(&backend, 0, sizeof(backend));
    snprintf(backend.server_host, sizeof(backend.server_host), "%s", srv_host);
    backend.server_port = (uint16_t)srv_port;
    backend.timeout_sec = DEFAULT_TIMEOUT_SEC;

    int listen_fd = sock_listen(NULL, (uint16_t)gw_port, 128);
    if (listen_fd < 0) {
        fprintf(stderr, "[gateway] 無法監聽 HTTP Port %d\n", gw_port);
        return 1;
    }

    printf("=== OmniLink API Gateway 啟動 ===\n");
    printf("HTTP Listen  : http://0.0.0.0:%d\n", gw_port);
    printf("Core Backend : %s:%u (Custom Binary Protocol)\n",
           backend.server_host, (unsigned)backend.server_port);
    printf("CORS Origin  : %s\n", gw_cors_origin());
    fflush(stdout);

    while (!g_stop) {
        struct pollfd pfd = { .fd = listen_fd, .events = POLLIN };
        int ready = poll(&pfd, 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("[gateway] poll");
            break;
        }
        if (ready == 0 || !(pfd.revents & POLLIN))
            continue;

        int cfd = sock_accept(listen_fd, NULL, 0);
        if (cfd < 0)
            continue;

        conn_task_t *task = malloc(sizeof(*task));
        if (!task) {
            sock_close(cfd);
            continue;
        }
        task->client_fd = cfd;
        task->backend = backend;

        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_client_thread, task) != 0) {
            free(task);
            sock_close(cfd);
            continue;
        }
        pthread_detach(tid);
    }

    printf("\n[gateway] 收到停止訊號，關閉 Gateway。\n");
    sock_close(listen_fd);
    return 0;
}

