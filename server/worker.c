#include "worker.h"
#include "ipc.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "audit.h"
#include "handlers/h_auth.h"
#include "protocol.h"
#include "sock_wrap.h"

#define CATEGORY_COUNT  (OL_CAT_ADMIN + 1)
#define CLOSE_HOOK_MAX  8
#define DISCARD_CHUNK   (16 * 1024)

/* 一條連線的接收狀態：先收滿 header，再收滿 payload */
typedef struct {
    int         fd;
    uint64_t    id;              /* 交給 handler 辨識連線，不重複使用 */
    char        ip[46];
    uint8_t     raw[OL_HEADER_SIZE];
    ol_header_t hdr;
    uint8_t    *payload;         /* 配置 cap + 1 bytes，多的 1 byte 放 '\0' */
    size_t      cap;             /* payload 緩衝區可收的大小 */
    size_t      got;             /* 目前階段已收到的 bytes */
    int         in_payload;
    int         discard;         /* 已拒絕，剩下的 payload 讀了就丟 */
    time_t      last_packet;     /* 上一個完整封包（或連線建立） */
    time_t      packet_start;    /* 目前封包第一個 byte，0 表示尚未開始 */
} conn_t;

static worker_handler_fn handlers[CATEGORY_COUNT];
static worker_close_fn   close_hooks[CLOSE_HOOK_MAX];
static int               close_hook_count;
static uint64_t          last_conn_id;

int worker_register(uint8_t category, worker_handler_fn fn)
{
    if (category >= CATEGORY_COUNT || category == OL_CAT_CONTROL ||
        category == OL_CAT_AUTH)
        return -1;
    handlers[category] = fn;
    return 0;
}

int worker_on_close(worker_close_fn fn)
{
    if (!fn || close_hook_count >= CLOSE_HOOK_MAX)
        return -1;
    close_hooks[close_hook_count++] = fn;
    return 0;
}

static time_t now_sec(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);    /* 不受系統改時間影響 */
    return ts.tv_sec;
}

/* payload 可能含密碼或 token，釋放前抹除 */
static void free_payload(conn_t *c)
{
    if (c->payload) {
        explicit_bzero(c->payload, c->cap);
        free(c->payload);
        c->payload = NULL;
    }
    c->cap = 0;
}

static void conn_close(auth_env_t *env, conn_t *c)
{
    int i;

    env->client_ip = c->ip;
    for (i = 0; i < close_hook_count; i++)
        close_hooks[i](env, c->id);
    free_payload(c);
    sock_close(c->fd);
    ipc_stats_add(env->sessions, -1, 0, 0);  // 斷線、逾時和正常停機都從這裡扣一次。
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static void conn_reset_packet(conn_t *c)
{
    free_payload(c);
    c->got = 0;
    c->in_payload = 0;
    c->discard = 0;
    c->packet_start = 0;
}

static int reply_status(conn_t *c, uint16_t opcode, ol_status_t status)
{
    return proto_send(c->fd, opcode, (uint16_t)status, 0, NULL, 0);
}

/* 處理一個收齊的封包；回 -1 表示應關閉連線 */
static int dispatch(auth_env_t *env, conn_t *c)
{
    const ol_header_t *h = &c->hdr;
    request_ctx_t req;
    worker_reply_t reply = { 0 };
    char auth_out[AUTH_REPLY_MAX];
    size_t auth_len = 0;
    ol_status_t status;
    uint8_t category;
    int rc;

    env->client_ip = c->ip;
    c->payload[h->length] = '\0';       /* handler 可把文字 body 當字串用 */

    if (proto_check_crc(c->raw, c->payload, h->length) != PROTO_OK) {
        db_audit_t entry = {
            .action = "PKT_CHECKSUM_ERR", .ip_addr = c->ip,
            .detail = ol_opcode_name(h->opcode), .status = "FAILURE",
        };
        (void)db_audit_log(env->db, &entry);
        reply_status(c, h->opcode, STATUS_ERR_CHECKSUM);
        return -1;      /* length 本身可能已損毀，串流不可信 */
    }

    /* 目前尚未實作 payload 解密 */
    if (h->flags & OL_FLAG_ENCRYPTED)
        return reply_status(c, h->opcode, STATUS_ERR_INVALID_PACKET) ? -1 : 0;

    status = authz_check(env, h->opcode, c->payload, h->length, &req);
    if (status != STATUS_OK)
        return reply_status(c, h->opcode, status) ? -1 : 0;
    req.conn_id = c->id;

    category = (uint8_t)OL_OP_CATEGORY(h->opcode);
    if (h->opcode == OP_PING) {
        rc = proto_send(c->fd, OP_PONG, STATUS_OK, 0, req.body, req.body_len);
    } else if (category == OL_CAT_AUTH) {
        status = h_auth_handle(env, h->opcode, &req,
                               auth_out, sizeof(auth_out), &auth_len);
        rc = proto_send(c->fd, h->opcode, (uint16_t)status, 0, auth_out,
                        status == STATUS_OK ? auth_len : 0);
        explicit_bzero(auth_out, sizeof(auth_out));   /* 含 session token */
    } else if (handlers[category]) {
        status = handlers[category](env, c->fd, h, &req, &reply);
        rc = proto_send(c->fd, h->opcode, (uint16_t)status, reply.flags,
                        reply.data, status == STATUS_OK ? reply.len : 0);
        free(reply.data);
    } else {
        /* 合法 OpCode 但模組尚未接上 */
        rc = reply_status(c, h->opcode, STATUS_ERR_INTERNAL);
    }

    explicit_bzero(req.token, sizeof(req.token));
    return rc == PROTO_OK ? 0 : -1;
}

/* header 收齊後檢查並配置 payload；回 -1 表示應關閉連線 */
static int accept_header(conn_t *c)
{
    int rc = proto_decode_header(c->raw, &c->hdr);
    size_t cap;

    if (rc != PROTO_OK) {
        reply_status(c, c->hdr.opcode, STATUS_ERR_INVALID_PACKET);
        return -1;
    }
    cap = c->hdr.length;
    if (cap > WORKER_ANON_MAX_PAYLOAD) {
        if (!ol_opcode_requires_auth(c->hdr.opcode)) {
            reply_status(c, c->hdr.opcode, STATUS_ERR_INVALID_PACKET);
            return -1;
        }
        cap = AUTHZ_TOKEN_LEN;      /* 先只收 token，驗證通過才收其餘部分 */
    }
    c->payload = malloc(cap + 1);
    if (!c->payload)
        return -1;
    c->cap = cap;
    c->in_payload = 1;
    c->got = 0;
    return 0;
}

/*
 * 超過 WORKER_ANON_MAX_PAYLOAD 的請求在收到 token 時呼叫：通過驗證才配置
 * 完整緩衝區；否則立刻回覆，剩下的資料讀了就丟，連線仍可繼續使用。
 */
static int precheck(auth_env_t *env, conn_t *c)
{
    ol_status_t status = STATUS_ERR_INVALID_PACKET;     /* 尚未支援加密 */
    request_ctx_t req;
    uint8_t *full;

    if (!(c->hdr.flags & OL_FLAG_ENCRYPTED)) {
        env->client_ip = c->ip;
        status = authz_check(env, c->hdr.opcode, c->payload, c->got, &req);
        explicit_bzero(req.token, sizeof(req.token));
    }
    if (status != STATUS_OK) {
        free_payload(c);
        c->discard = 1;
        return reply_status(c, c->hdr.opcode, status) == PROTO_OK ? 0 : -1;
    }

    full = malloc((size_t)c->hdr.length + 1);
    if (!full)
        return -1;
    memcpy(full, c->payload, c->got);
    free_payload(c);
    c->payload = full;
    c->cap = c->hdr.length;
    return 0;
}

/* socket 可讀時呼叫；只讀一次，避免單一連線霸佔 Worker。回 -1 表示關閉 */
static int conn_read(auth_env_t *env, conn_t *c)
{
    static uint8_t scratch[DISCARD_CHUNK];
    uint8_t *dst;
    size_t want;
    ssize_t n;

    if (!c->in_payload) {
        dst = c->raw + c->got;
        want = OL_HEADER_SIZE - c->got;
    } else if (!c->discard) {
        dst = c->payload + c->got;
        want = c->cap - c->got;
    } else {
        dst = scratch;
        want = c->hdr.length - c->got;
        if (want > sizeof(scratch))
            want = sizeof(scratch);
    }

    n = recv(c->fd, dst, want, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return 0;
    if (n <= 0)
        return -1;

    ipc_stats_add(env->sessions, 0, 0, (uint64_t)n);  // 即使中途斷線，已收到的資料仍算流量。
    if (!c->packet_start)
        c->packet_start = now_sec();
    c->got += (size_t)n;

    if (!c->in_payload) {
        if (c->got < OL_HEADER_SIZE)
            return 0;
        if (accept_header(c) != 0)
            return -1;
        if (c->hdr.length > 0)
            return 0;            /* payload 等下一次 poll */
    } else if (!c->discard && c->got == c->cap && c->cap < c->hdr.length) {
        return precheck(env, c);
    }
    if (c->got < c->hdr.length)
        return 0;

    // 標頭和內容都收齊才算一次請求，分段接收或回覆不重複計數。
    ipc_stats_add(env->sessions, 0, 1, 0);
    if (!c->discard && dispatch(env, c) != 0)
        return -1;
    conn_reset_packet(c);
    c->last_packet = now_sec();
    return 0;
}

static void accept_one(int listen_fd, conn_t *conns, const session_store_t *sessions)
{
    // listen_fd（int）父行程建立的監聽 Socket。
    // conns（conn_t *）目前 Worker 用來保存每條連線狀態的陣列。
    // sessions（const session_store_t *）Worker 設定中用來更新統計的共享介面。
    char ip[46] = "";
    int fd = sock_accept(listen_fd, ip, sizeof(ip));
    int i;

    if (fd < 0)
        return;                  /* 已被其他 Worker 接走 */

    for (i = 0; i < WORKER_MAX_CONNS; i++) {
        if (conns[i].fd < 0) {
            sock_set_timeouts(fd, 0, WORKER_SEND_TIMEOUT_SEC);
            conns[i].fd = fd;
            ipc_stats_add(sessions, 1, 0, 0);  // 有空位並接管連線後才增加計數。
            conns[i].id = ++last_conn_id;
            memcpy(conns[i].ip, ip, sizeof(ip));
            conns[i].last_packet = now_sec();
            return;
        }
    }
    sock_close(fd);
}

static int expired(const conn_t *c, time_t now, int idle_timeout)
{
    /* 收到一半的封包只看封包逾時；閒置逾時只計算兩個封包之間 */
    if (c->packet_start)
        return now - c->packet_start >= WORKER_PACKET_TIMEOUT_SEC;
    return now - c->last_packet >= idle_timeout;
}

int worker_run(int listen_fd, const worker_config_t *cfg)
{
    static conn_t conns[WORKER_MAX_CONNS];
    static struct pollfd fds[WORKER_MAX_CONNS + 1];
    static int slot[WORKER_MAX_CONNS + 1];
    auth_env_t env = { 0 };
    int i, idle_timeout, result = 0;

    if (!cfg || !cfg->db_path || !cfg->sessions)
        return -1;
    idle_timeout = cfg->idle_timeout_sec > 0 ? cfg->idle_timeout_sec
                                             : WORKER_IDLE_TIMEOUT_SEC;
    env.sessions = cfg->sessions;
    if (db_open(cfg->db_path, &env.db) != DB_OK)     /* fork 之後才開 */
        return -1;
    audit_bind_db(env.db);

    for (i = 0; i < WORKER_MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].fd = -1;
    }

    while (!cfg->stop || !*cfg->stop) {
        int count = 1, ready;
        time_t now;

        fds[0].fd = listen_fd;
        fds[0].events = POLLIN;
        for (i = 0; i < WORKER_MAX_CONNS; i++) {
            if (conns[i].fd >= 0) {
                fds[count].fd = conns[i].fd;
                fds[count].events = POLLIN;
                slot[count++] = i;
            }
        }

        /* 每秒醒來一次檢查 stop 與逾時 */
        ready = poll(fds, (nfds_t)count, 1000);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("[worker] poll");
            result = -1;
            break;
        }

        for (i = 1; i < count; i++) {
            conn_t *c = &conns[slot[i]];

            // 沒有讀取事件或斷線通知時，跳過這條連線。
            if (!fds[i].revents)
                continue;
            uint64_t before = sock_bytes_written();  // 開始處理前的累計送出量。
            int rc = conn_read(&env, c);  // 收包並處理請求，下載時可能連續回傳多包。
            uint64_t sent = sock_bytes_written() - before;  // 包含 Handler 和 Worker 寫出的資料。
            // 即使中途出錯，仍須記錄已成功送出的部分。
            if (sent)
                ipc_stats_add(env.sessions, 0, 0, sent);
            // 讀取或回覆失敗時，統一關閉連線並扣除計數。
            if (rc != 0)
                conn_close(&env, c);
        }
        if (fds[0].revents & POLLIN)
            accept_one(listen_fd, conns, env.sessions);

        now = now_sec();
        for (i = 0; i < WORKER_MAX_CONNS; i++)
            if (conns[i].fd >= 0 && expired(&conns[i], now, idle_timeout))
                conn_close(&env, &conns[i]);
    }

    for (i = 0; i < WORKER_MAX_CONNS; i++)
        if (conns[i].fd >= 0)
            conn_close(&env, &conns[i]);
    audit_unbind_db();
    db_close(env.db);
    return result;
}
