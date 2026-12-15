#ifndef OMNILINK_H_FILES_H
#define OMNILINK_H_FILES_H

#include "worker.h"

// Worker 驗證登入後，透過此入口分派檔案操作。
ol_status_t h_files_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                           const request_ctx_t *req, worker_reply_t *reply);

#endif
