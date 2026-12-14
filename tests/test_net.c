/*
 * 透過真實 TCP 測試 protocol + worker + 登入流程
 *
 * 子行程執行 worker_run()（單一 Worker + 行程內假 session 表），
 * 父行程當 Client。
 *
 * 在 repo 根目錄執行：
 *   gcc -Wall -Wextra -Ilib -Iserver -Iserver/handlers tests/test_net.c \
 *       server/worker.c server/handlers/h_auth.c server/authz.c \
 *       server/auth_crypto.c server/db.c lib/protocol.c lib/sock_wrap.c \
 *       lib/crc32.c -lsqlite3 -lcrypt -o /tmp/test_net && /tmp/test_net
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "crc32.h"
#include "handlers/h_auth.h"
#include "protocol.h"
#include "sock_wrap.h"
#include "worker.h"

static int failures = 0;

#define CHECK(cond) do {                                             \
    if (!(cond)) {                                                   \
        printf("FAIL line %d: %s\n", __LINE__, #cond);               \
        failures++;                                                  \
    }                                                                \
} while (0)

/* ---- 假 session 表（只在 Worker 行程內） ---- */
#define SLOTS 64
static session_entry_t table[SLOTS];

static int s_add(void *ctx, const session_entry_t *e)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++)
        if (!table[i].token[0]) {
            table[i] = *e;
            return 0;
        }
    return -1;
}

static int s_find(void *ctx, const char *token, session_entry_t *out)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++)
        if (table[i].token[0] && auth_secure_equal(table[i].token, token)) {
            *out = table[i];
            return 0;
        }
    return -1;
}

static void s_remove(void *ctx, const char *token)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++)
        if (strcmp(table[i].token, token) == 0)
            memset(&table[i], 0, sizeof(table[i]));
}

static void s_remove_user(void *ctx, int64_t id)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++)
        if (table[i].user_id == id)
            memset(&table[i], 0, sizeof(table[i]));
}

static const session_store_t store = { NULL, s_add, s_find, s_remove, s_remove_user };

static volatile sig_atomic_t stop_flag = 0;

static void on_term(int sig)
{
    (void)sig;
    stop_flag = 1;
}

/* ---- Client ---- */
static int port;
static char body[2048];

static int dial(void)
{
    int fd = sock_connect("127.0.0.1", (uint16_t)port);
    if (fd >= 0)
        sock_set_timeouts(fd, 10, 10);
    return fd;
}

/* 送出請求並讀回應；回傳 status，通訊失敗回 -1 */
static int rpc(int fd, uint16_t op, const char *payload)
{
    ol_header_t h;
    uint8_t *data = NULL;

    body[0] = '\0';
    if (proto_send(fd, op, 0, 0, payload, payload ? strlen(payload) : 0) != PROTO_OK ||
        proto_recv(fd, &h, &data) != PROTO_OK)
        return -1;
    if (data)
        snprintf(body, sizeof(body), "%s", (char *)data);
    free(data);
    CHECK(h.opcode == op);
    return h.status;
}

/* 送出自訂 bytes 後讀回應 status */
static int raw_status(const uint8_t *bytes, size_t len)
{
    ol_header_t h;
    uint8_t *data = NULL;
    int fd = dial(), status = -1;

    if (sock_write_n(fd, bytes, len) == 0 && proto_recv(fd, &h, &data) == PROTO_OK) {
        status = h.status;
        free(data);
        CHECK(proto_recv(fd, &h, &data) != PROTO_OK);   /* Server 應已斷線 */
    }
    sock_close(fd);
    return status;
}

#define CRED "{\"username\":\"bob\",\"password\":\"password1\"}"

static void client_tests(void)
{
    char token[AUTH_TOKEN_SIZE] = "";
    char anon_big[WORKER_ANON_MAX_PAYLOAD + 2];
    uint8_t pkt[OL_HEADER_SIZE + 8];
    int fd = dial(), many[50], i;
    char *p;

    CHECK(fd >= 0);
    CHECK(rpc(fd, OP_PING, "hello") == STATUS_OK && strcmp(body, "hello") == 0);
    CHECK(rpc(fd, OP_AUTH_REGISTER, CRED) == STATUS_OK);
    CHECK(rpc(fd, OP_AUTH_REGISTER, CRED) == STATUS_ERR_CONFLICT);
    CHECK(rpc(fd, OP_AUTH_LOGIN, CRED) == STATUS_OK);
    p = strstr(body, "\"session_token\":\"");
    CHECK(p != NULL);
    if (p)
        snprintf(token, sizeof(token), "%.64s", p + strlen("\"session_token\":\""));

    /* 同一連線、另一連線都能用 token */
    CHECK(rpc(fd, OP_AUTH_ME, token) == STATUS_OK && strstr(body, "\"bob\""));
    CHECK(rpc(fd, OP_ADMIN_USERS_LIST, token) == STATUS_ERR_FORBIDDEN);
    CHECK(rpc(fd, OP_FILE_TREE, token) == STATUS_ERR_INTERNAL);   /* 尚未接上 */
    CHECK(rpc(fd, OP_AUTH_LOGOUT, token) == STATUS_OK);
    CHECK(rpc(fd, OP_AUTH_ME, token) == STATUS_ERR_UNAUTHORIZED);
    CHECK(rpc(fd, 0x0999, NULL) == STATUS_ERR_INVALID_PACKET);

    /* 封包分多次到達 */
    CHECK(proto_encode_header(pkt, OP_PING, 0, 0, "abc", 3) == PROTO_OK);
    memcpy(pkt + OL_HEADER_SIZE, "abc", 3);
    for (i = 0; i < OL_HEADER_SIZE + 3; i++) {
        CHECK(sock_write_n(fd, pkt + i, 1) == 0);
        usleep(2000);
    }
    {
        ol_header_t h;
        uint8_t *data = NULL;
        CHECK(proto_recv(fd, &h, &data) == PROTO_OK && h.status == STATUS_OK &&
              h.length == 3);
        free(data);
    }

    /* 多條連線同時開著，閒置連線不可擋住其他人 */
    for (i = 0; i < 50; i++)
        CHECK((many[i] = dial()) >= 0);
    for (i = 49; i >= 0; i--)
        CHECK(rpc(many[i], OP_PING, NULL) == STATUS_OK);
    for (i = 0; i < 50; i++)
        sock_close(many[i]);

    /* 竄改 payload -> checksum 錯誤 */
    CHECK(proto_encode_header(pkt, OP_PING, 0, 0, "abc", 3) == PROTO_OK);
    memcpy(pkt + OL_HEADER_SIZE, "abX", 3);
    CHECK(raw_status(pkt, OL_HEADER_SIZE + 3) == STATUS_ERR_CHECKSUM);

    /* 錯誤 magic */
    CHECK(proto_encode_header(pkt, OP_PING, 0, 0, NULL, 0) == PROTO_OK);
    pkt[0] = 'X';
    CHECK(raw_status(pkt, OL_HEADER_SIZE) == STATUS_ERR_INVALID_PACKET);

    /* 未登入請求超過大小上限（header 階段即拒絕） */
    memset(anon_big, 'a', sizeof(anon_big) - 1);
    anon_big[sizeof(anon_big) - 1] = '\0';
    CHECK(proto_encode_header(pkt, OP_AUTH_LOGIN, 0, 0, anon_big,
                              strlen(anon_big)) == PROTO_OK);
    CHECK(raw_status(pkt, OL_HEADER_SIZE) == STATUS_ERR_INVALID_PACKET);

    CHECK(rpc(fd, OP_PING, NULL) == STATUS_OK);      /* Worker 仍正常 */
    sock_close(fd);
}

int main(void)
{
    char db_path[64];
    char extra[80];
    int listen_fd, status = 0;
    pid_t pid;

    CHECK(ol_crc32_update(0, "123456789", 9) == 0xCBF43926u);

    snprintf(db_path, sizeof(db_path), "/tmp/ol_test_%d.db", (int)getpid());
    setenv(AUTH_ADMIN_PASSWORD_ENV, "test-admin-pass", 1);
    CHECK(auth_bootstrap(db_path) == 0);

    listen_fd = sock_listen("127.0.0.1", 0, 128);
    CHECK(listen_fd >= 0);
    port = sock_local_port(listen_fd);

    pid = fork();
    if (pid == 0) {
        worker_config_t cfg = { db_path, &store, &stop_flag };
        signal(SIGTERM, on_term);
        _exit(worker_run(listen_fd, &cfg) == 0 ? 0 : 1);
    }
    CHECK(pid > 0);

    client_tests();

    kill(pid, SIGTERM);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);   /* 正常收尾 */

    sock_close(listen_fd);
    unlink(db_path);
    snprintf(extra, sizeof(extra), "%s-wal", db_path);
    unlink(extra);
    snprintf(extra, sizeof(extra), "%s-shm", db_path);
    unlink(extra);

    printf(failures ? "%d check(s) failed\n" : "all network tests passed\n", failures);
    return failures != 0;
}
