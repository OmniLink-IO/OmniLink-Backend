/*
 * h_shares.h - 檔案分享與存取權限控制（ACL）Handler
 *
 * 支援 OpCode（OL_CAT_SHARE, 0x04xx）：
 *   - OP_SHARE_GRANT          (0x0401) 授予使用者 viewer 權限並設為 shared
 *   - OP_SHARE_REVOKE         (0x0402) 撤銷權限；無授權紀錄時自動恢復 private
 *   - OP_SHARE_LIST_PERMS     (0x0403) 查詢單一檔案已開放的權限清單
 *   - OP_SHARE_SET_VISIBILITY (0x0404) 切換檔案可見性（private/shared/public_members）
 *   - OP_SHARE_WITH_ME        (0x0405) 查詢其他使用者授權給自己的檔案清單
 */
#ifndef OMNILINK_H_SHARES_H
#define OMNILINK_H_SHARES_H

#include "worker.h"

/* Worker 驗證登入身分後，透過此入口分派分享與權限相關請求 */
ol_status_t h_shares_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                            const request_ctx_t *req, worker_reply_t *reply);

#endif /* OMNILINK_H_SHARES_H */
