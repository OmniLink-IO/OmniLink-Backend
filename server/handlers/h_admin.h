/*
 * h_admin.h - Admin 監控面板與稽核日誌查詢 Handler
 *
 * 支援 OpCode（OL_CAT_ADMIN, 0x05xx）：
 *   - OP_ADMIN_STORAGE_STATS (0x0501) 全站儲存統計與即時上線人數 (online_users)
 *   - OP_ADMIN_AUDIT_LOGS    (0x0505) 分頁與條件篩選查詢 audit_logs
 */
#ifndef OMNILINK_H_ADMIN_H
#define OMNILINK_H_ADMIN_H

#include "worker.h"

// 管理員功能的共同入口，參數格式與 worker_handler_fn 相同。
ol_status_t h_admin_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                           const request_ctx_t *req, worker_reply_t *reply);

#endif /* OMNILINK_H_ADMIN_H */
