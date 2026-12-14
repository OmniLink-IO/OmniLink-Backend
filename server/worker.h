/*
 * worker.h - Worker 行程：accept、收封包、授權、OpCode 路由、逾時
 *
 * Master 用法：
 *   auth_bootstrap(db_path);
 *   fd = sock_listen(NULL, 9090, backlog);
 *   fork 出 N 個子行程，各自呼叫 worker_run(fd, &cfg);
 *
 * 一個 Worker 以 poll() 同時服務多條連線（單執行緒）。
 *
 * 其他模組接上 handler：在 fork 前呼叫 worker_register()，不需修改 worker.c。
 *   worker_register(OL_CAT_FILE, h_files_handle);
 * 認證類（OL_CAT_AUTH）與 OP_PING 已內建。
 */
#ifndef OMNILINK_WORKER_H
#define OMNILINK_WORKER_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "authz.h"

#define WORKER_MAX_CONNS          256
#define WORKER_IDLE_TIMEOUT_SEC   60    /* 無完整封包即斷線，Client 以 PING 保活 */
#define WORKER_PACKET_TIMEOUT_SEC 30    /* 單一封包須在時間內收完 */
#define WORKER_SEND_TIMEOUT_SEC   10
#define WORKER_ANON_MAX_PAYLOAD   4096  /* 不需登入的請求上限 */

/* handler 的回應；data 以 malloc 配置，由 Worker 送出後 free */
typedef struct {
    uint8_t *data;
    size_t   len;
    uint8_t  flags;                     /* OL_FLAG_* */
} worker_reply_t;

/*
 * req 已通過 authz_check()。回傳值寫入回應 header 的 status；
 * 非 STATUS_OK 時不送 body。需要多個回應封包（下載串流）時，
 * handler 可先用 proto_send(fd, ...) 送出前面的分塊。
 */
typedef ol_status_t (*worker_handler_fn)(const auth_env_t *env, int fd,
                                         const ol_header_t *hdr,
                                         const request_ctx_t *req,
                                         worker_reply_t *reply);

/* category 為 OL_CAT_*；成功回 0 */
int worker_register(uint8_t category, worker_handler_fn fn);

typedef struct {
    const char            *db_path;
    const session_store_t *sessions;
    volatile sig_atomic_t *stop;        /* 非 0 時結束迴圈；可為 NULL */
} worker_config_t;

/* 阻塞執行直到 *stop。正常結束回 0，初始化或 poll 失敗回 -1 */
int worker_run(int listen_fd, const worker_config_t *cfg);

#endif /* OMNILINK_WORKER_H */
