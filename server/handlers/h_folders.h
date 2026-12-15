#ifndef OMNILINK_H_FOLDERS_H
#define OMNILINK_H_FOLDERS_H

#include "worker.h"

// Worker 驗證登入身分後，將資料夾請求交給這個函式。
ol_status_t h_folders_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                             const request_ctx_t *req, worker_reply_t *reply);

#endif
