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
 *
 * 需要跨封包保存狀態的模組（例如分塊上傳）：以 req->conn_id 當鍵保存，
 * 並在 fork 前用 worker_on_close() 註冊清理函式。連線因任何原因結束
 * （對方斷線、逾時、Worker 停止）都會呼叫。
 */
#ifndef OMNILINK_WORKER_H
#define OMNILINK_WORKER_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "authz.h"

#define WORKER_MAX_CONNS          256
#define WORKER_IDLE_TIMEOUT_SEC   60    /* 兩個封包之間閒置即斷線，Client 以 PING 保活 */
#define WORKER_PACKET_TIMEOUT_SEC 30    /* 單一封包須在時間內收完 */
#define WORKER_SEND_TIMEOUT_SEC   10
/* 超過此大小的請求必須帶有效 token，驗證通過才配置緩衝區 */
#define WORKER_ANON_MAX_PAYLOAD   4096

/* handler 的回應；data 以 malloc 配置，由 Worker 送出後 free */
typedef struct {
    uint8_t *data;
    size_t   len;
    uint8_t  flags;                     /* OL_FLAG_* */
} worker_reply_t;

/*
 * req 已通過 authz_check()，且 req->body[req->body_len] 保證是 '\0'
 * （body 可能含二進位資料，長度一律以 body_len 為準）。
 * 回傳值寫入回應 header 的 status；非 STATUS_OK 時不送 body。
 * 需要多個回應封包（下載串流）時，handler 可先用 proto_send(fd, ...)
 * 送出前面的分塊。
 */
typedef ol_status_t (*worker_handler_fn)(const auth_env_t *env, int fd,
                                         const ol_header_t *hdr,
                                         const request_ctx_t *req,
                                         worker_reply_t *reply);

/* category 為 OL_CAT_*；成功回 0 */
int worker_register(uint8_t category, worker_handler_fn fn);

/*
 * 連線結束時呼叫。每條連線都會通知，不認得的 conn_id 直接忽略即可。
 * conn_id 只在同一個 Worker 行程內不重複。最多註冊 8 個；成功回 0。
 */
typedef void (*worker_close_fn)(const auth_env_t *env, uint64_t conn_id);
int worker_on_close(worker_close_fn fn);

typedef struct {
    const char            *db_path;
    const session_store_t *sessions;
    volatile sig_atomic_t *stop;        /* 非 0 時結束迴圈；可為 NULL */
    int                    idle_timeout_sec;    /* 0 = WORKER_IDLE_TIMEOUT_SEC */
} worker_config_t;

/* 阻塞執行直到 *stop。正常結束回 0，初始化或 poll 失敗回 -1 */
int worker_run(int listen_fd, const worker_config_t *cfg);

#endif /* OMNILINK_WORKER_H */
