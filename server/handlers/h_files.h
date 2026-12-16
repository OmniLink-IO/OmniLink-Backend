#ifndef OMNILINK_H_FILES_H
#define OMNILINK_H_FILES_H

#include "worker.h"

// Worker 驗證登入後，透過此入口分派檔案操作（上傳、下載、更新、刪除）。
ol_status_t h_files_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                           const request_ctx_t *req, worker_reply_t *reply);

// 連線中斷或逾時時清理尚未完成的分塊上傳暫存檔（透過 worker_on_close 註冊）。
void h_files_on_close(const auth_env_t *env, uint64_t conn_id);

#endif
