/*
 * 透過真實 TCP 測試 protocol + worker + 登入流程
 *
 * 子行程執行 worker_run()（單一 Worker + 行程內假 session 表），
 * 父行程當 Client。最後一段測試會實際等待約 6 秒。
 *
 * 在 repo 根目錄執行：
 *   gcc -Wall -Wextra -Ilib -Iserver -Iserver/handlers tests/test_net.c \
 *       server/worker.c server/handlers/h_auth.c server/authz.c \
 *       server/auth_crypto.c server/db.c lib/protocol.c lib/sock_wrap.c \
 *       lib/crc32.c -lsqlite3 -lcrypt -o /tmp/test_net && /tmp/test_net
 */
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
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

/* ---- 測試用 handler（掛在 OL_CAT_SHARE）與連線結束通知 ---- */
static int closed_pipe[2];   /* Worker 把結束的 conn_id 寫回給 Client 端檢查 */

/* 回應 "<conn_id> <body_len>"，並確認 body 有 '\0' 結尾 */
static ol_status_t echo_info(const auth_env_t *env, int fd,
                             const ol_header_t *hdr, const request_ctx_t *req,
                             worker_reply_t *reply)
{
    (void)env;
    (void)fd;
    (void)hdr;
    if (req->body[req->body_len] != '\0')
        return STATUS_ERR_INTERNAL;
    reply->data = malloc(64);
    if (!reply->data)
        return STATUS_ERR_INTERNAL;
    reply->len = (size_t)snprintf((char *)reply->data, 64, "%llu %zu",
                                  (unsigned long long)req->conn_id,
                                  req->body_len);
    return STATUS_OK;
}

static void report_close(const auth_env_t *env, uint64_t conn_id)
{
    (void)env;
    if (write(closed_pipe[1], &conn_id, sizeof(conn_id)) < 0)
        perror("write");
}

/* 等 Worker 回報指定連線已結束（最多 5 秒） */
static int saw_close(uint64_t wanted)
{
    struct pollfd p = { .fd = closed_pipe[0], .events = POLLIN };
    uint64_t id;

    while (poll(&p, 1, 5000) > 0 &&
           read(closed_pipe[0], &id, sizeof(id)) == (ssize_t)sizeof(id))
        if (id == wanted)
            return 1;
    return 0;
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

/* 讀一個回應；回傳 status，通訊失敗回 -1 */
static int read_reply(int fd, uint16_t op)
{
    ol_header_t h;
    uint8_t *data = NULL;

    body[0] = '\0';
    if (proto_recv(fd, &h, &data) != PROTO_OK)
        return -1;
    if (data)
        snprintf(body, sizeof(body), "%s", (char *)data);
    free(data);
    CHECK(h.opcode == op);
    return h.status;
}

/* 送出請求並讀回應 */
static int rpc(int fd, uint16_t op, const char *payload)
{
    if (proto_send(fd, op, 0, 0, payload, payload ? strlen(payload) : 0) != PROTO_OK)
        return -1;
    return read_reply(fd, op);
}

/* Server 是否已關閉連線（單純逾時不算） */
static int peer_closed(int fd)
{
    char c;
    ssize_t n = recv(fd, &c, 1, 0);

    return n == 0 || (n < 0 && errno == ECONNRESET);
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
        CHECK(peer_closed(fd));
    }
    sock_close(fd);
    return status;
}

static long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

#define CRED "{\"username\":\"bob\",\"password\":\"password1\"}"
#define BIG_BODY  (1024 * 1024)

/* 超過 4096 bytes 的請求：token 通過驗證才收下，否則回錯誤並丟棄資料 */
static void large_request_tests(int fd, const char *token)
{
    size_t total = AUTHZ_TOKEN_LEN + BIG_BODY;
    char *big = malloc(total + 1);
    uint8_t header[OL_HEADER_SIZE];
    unsigned long long id = 0;
    size_t len = 0;

    CHECK(big != NULL);
    if (!big)
        return;
    memset(big, 'z', total);
    big[total] = '\0';

    /* 沒有 token：只送前 64 bytes 就收到拒絕，代表 Server 沒有等著緩衝整包 */
    CHECK(proto_encode_header(header, OP_FILE_UPLOAD_CHUNK, 0, 0, big, total) == PROTO_OK);
    CHECK(sock_write_n(fd, header, sizeof(header)) == 0);
    CHECK(sock_write_n(fd, big, AUTHZ_TOKEN_LEN) == 0);
    CHECK(read_reply(fd, OP_FILE_UPLOAD_CHUNK) == STATUS_ERR_UNAUTHORIZED);
    CHECK(sock_write_n(fd, big + AUTHZ_TOKEN_LEN, total - AUTHZ_TOKEN_LEN) == 0);
    CHECK(rpc(fd, OP_PING, NULL) == STATUS_OK);          /* 串流仍同步 */

    CHECK(rpc(fd, 0x0999, big) == STATUS_ERR_INVALID_PACKET);
    CHECK(rpc(fd, OP_PING, NULL) == STATUS_OK);

    memcpy(big, token, AUTHZ_TOKEN_LEN);
    CHECK(rpc(fd, OP_ADMIN_USERS_LIST, big) == STATUS_ERR_FORBIDDEN);

    /* 有效 token：完整收下並交給 handler */
    CHECK(rpc(fd, OP_SHARE_GRANT, big) == STATUS_OK);
    CHECK(sscanf(body, "%llu %zu", &id, &len) == 2 && len == BIG_BODY);
    free(big);
}

/* 連線結束時通知 handler，且編號不重複使用 */
static void close_hook_tests(const char *token)
{
    unsigned long long first = 0, second = 0;
    size_t len = 1;
    int fd = dial();

    CHECK(rpc(fd, OP_SHARE_GRANT, token) == STATUS_OK &&
          sscanf(body, "%llu %zu", &first, &len) == 2 && len == 0);
    sock_close(fd);
    CHECK(saw_close(first));

    fd = dial();
    CHECK(rpc(fd, OP_SHARE_GRANT, token) == STATUS_OK &&
          sscanf(body, "%llu", &second) == 1);
    CHECK(second != first);
    sock_close(fd);
}

static void client_tests(void)
{
    char token[AUTH_TOKEN_SIZE] = "";
    char anon_big[WORKER_ANON_MAX_PAYLOAD + 2];
    uint8_t pkt[OL_HEADER_SIZE + 8];
    int fd = dial(), many[50], i;
    long start;
    char *p;

    CHECK(fd >= 0);
    CHECK(rpc(fd, OP_PING, "hello") == STATUS_OK && strcmp(body, "hello") == 0);

    /* 帶 payload 的往返不可被 Nagle + delayed ACK 拖慢（修正前每次約 88 ms） */
    start = now_ms();
    for (i = 0; i < 50; i++)
        CHECK(rpc(fd, OP_PING, "0123456789abcdef") == STATUS_OK);
    CHECK(now_ms() - start < 1000);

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
    large_request_tests(fd, token);
    close_hook_tests(token);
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

#define SHORT_IDLE_SEC  4

/* 對象是 idle_timeout_sec = SHORT_IDLE_SEC 的 Worker */
static void idle_tests(void)
{
    uint8_t ping[OL_HEADER_SIZE];
    int quiet = dial(), slow = dial();

    CHECK(proto_encode_header(ping, OP_PING, 0, 0, NULL, 0) == PROTO_OK);
    sleep(SHORT_IDLE_SEC / 2);                      /* 閒置一陣子後才開始傳 */
    CHECK(sock_write_n(slow, ping, 4) == 0);
    sleep(SHORT_IDLE_SEC);                          /* 傳到一半超過閒置上限 */
    CHECK(sock_write_n(slow, ping + 4, sizeof(ping) - 4) == 0);
    CHECK(read_reply(slow, OP_PING) == STATUS_OK);  /* 不可當成閒置斷線 */
    CHECK(peer_closed(quiet));                      /* 沒動靜的連線照常斷線 */
    sock_close(slow);
    sock_close(quiet);
}

static pid_t start_worker(int listen_fd, const char *db_path, int idle_sec)
{
    pid_t pid = fork();

    if (pid == 0) {
        worker_config_t cfg = { .db_path = db_path, .sessions = &store,
                                .stop = &stop_flag,
                                .idle_timeout_sec = idle_sec };
        signal(SIGTERM, on_term);
        _exit(worker_run(listen_fd, &cfg) == 0 ? 0 : 1);
    }
    CHECK(pid > 0);
    return pid;
}

static void stop_worker(pid_t pid)
{
    int status = 0;

    kill(pid, SIGTERM);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);   /* 正常收尾 */
}

int main(void)
{
    char db_path[64];
    char extra[80];
    int listen_fd;
    pid_t pid;

    CHECK(ol_crc32_update(0, "123456789", 9) == 0xCBF43926u);

    snprintf(db_path, sizeof(db_path), "/tmp/ol_test_%d.db", (int)getpid());
    setenv(AUTH_ADMIN_PASSWORD_ENV, "test-admin-pass", 1);
    CHECK(auth_bootstrap(db_path) == 0);

    listen_fd = sock_listen("127.0.0.1", 0, 128);
    CHECK(listen_fd >= 0);
    port = sock_local_port(listen_fd);

    CHECK(pipe(closed_pipe) == 0);
    CHECK(worker_register(OL_CAT_SHARE, echo_info) == 0);
    CHECK(worker_on_close(report_close) == 0);

    pid = start_worker(listen_fd, db_path, 0);
    client_tests();
    stop_worker(pid);

    pid = start_worker(listen_fd, db_path, SHORT_IDLE_SEC);
    idle_tests();
    stop_worker(pid);

    sock_close(listen_fd);
    unlink(db_path);
    snprintf(extra, sizeof(extra), "%s-wal", db_path);
    unlink(extra);
    snprintf(extra, sizeof(extra), "%s-shm", db_path);
    unlink(extra);

    printf(failures ? "%d check(s) failed\n" : "all network tests passed\n", failures);
    return failures != 0;
}
