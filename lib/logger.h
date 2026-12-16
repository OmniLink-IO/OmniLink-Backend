/*
 * logger.h - 系統日誌（stderr）與 Audit Log 介面（Server / Client / Gateway 共用）
 *
 * 範圍：
 *   1. 多行程／多執行緒安全系統啟動與除錯日誌（輸出至 stderr）。
 *   2. 統一的 Audit Log 事件常數、資料結構與寫入分派介面；不直接相依 SQLite3，
 *      由 Server 端透過 logger_set_audit_sink() 綁定各 Worker 的資料庫連線。
 */
#ifndef OMNILINK_LOGGER_H
#define OMNILINK_LOGGER_H

#include <stdint.h>

/* ------------------------------------------------------------------ */
/* 系統日誌等級（輸出至 stderr）                                        */
/* ------------------------------------------------------------------ */
typedef enum {
    OL_LOG_DEBUG = 0,
    OL_LOG_INFO  = 1,
    OL_LOG_WARN  = 2,
    OL_LOG_ERROR = 3
} ol_log_level_t;

/* 初始化日誌系統；若環境變數 OMNILINK_LOG_LEVEL 已設定則優先採用 */
void           logger_init(ol_log_level_t default_level);
void           logger_set_level(ol_log_level_t level);
ol_log_level_t logger_get_level(void);
const char    *logger_level_name(ol_log_level_t level);

#ifdef __GNUC__
__attribute__((format(printf, 3, 4)))
#endif
void logger_log(ol_log_level_t level, const char *tag, const char *fmt, ...);

#define LOG_DEBUG(tag, ...) logger_log(OL_LOG_DEBUG, (tag), __VA_ARGS__)
#define LOG_INFO(tag, ...)  logger_log(OL_LOG_INFO,  (tag), __VA_ARGS__)
#define LOG_WARN(tag, ...)  logger_log(OL_LOG_WARN,  (tag), __VA_ARGS__)
#define LOG_ERROR(tag, ...) logger_log(OL_LOG_ERROR, (tag), __VA_ARGS__)

/* ------------------------------------------------------------------ */
/* Audit Log 事件定義與寫入分派介面                                     */
/* ------------------------------------------------------------------ */
#define AUDIT_ACTION_AUTH_LOGIN           "AUTH_LOGIN"
#define AUDIT_ACTION_AUTH_LOGOUT          "AUTH_LOGOUT"
#define AUDIT_ACTION_FILE_UPLOAD          "FILE_UPLOAD"
#define AUDIT_ACTION_FILE_UPLOAD_REJECTED "FILE_UPLOAD_REJECTED"
#define AUDIT_ACTION_FILE_DOWNLOAD        "FILE_DOWNLOAD"
#define AUDIT_ACTION_FILE_DELETE          "FILE_DELETE"
#define AUDIT_ACTION_SHARE_GRANT          "SHARE_GRANT"
#define AUDIT_ACTION_SHARE_REVOKE         "SHARE_REVOKE"
#define AUDIT_ACTION_ADMIN_QUOTA_UPDATE   "ADMIN_QUOTA_UPDATE"
#define AUDIT_ACTION_ADMIN_USER_DELETE    "ADMIN_USER_DELETE"
#define AUDIT_ACTION_PKT_CHECKSUM_ERR     "PKT_CHECKSUM_ERR"

#define AUDIT_STATUS_SUCCESS "SUCCESS"
#define AUDIT_STATUS_FAILURE "FAILURE"

#define AUDIT_TARGET_USER    "user"
#define AUDIT_TARGET_FILE    "file"
#define AUDIT_TARGET_FOLDER  "folder"
#define AUDIT_TARGET_SHARE   "share"
#define AUDIT_TARGET_PACKET  "packet"

typedef struct {
    int64_t     user_id;       /* <= 0 表示 NULL（例如登入失敗或封包異常） */
    const char *username;      /* 以下字串欄位可為 NULL */
    const char *action;        /* 必填，建議使用 AUDIT_ACTION_* 常數 */
    const char *target_type;
    int64_t     target_id;     /* <= 0 表示 NULL */
    const char *detail;        /* 不可放密碼或 session token */
    const char *ip_addr;
    const char *status;        /* NULL 表示 AUDIT_STATUS_SUCCESS */
} audit_log_entry_t;

/* 驗證 action / status 是否為已定義的標準值（1 = 合法，0 = 不合法） */
int audit_action_is_valid(const char *action);
int audit_status_is_valid(const char *status);

typedef int (*logger_audit_sink_fn)(void *ctx, const audit_log_entry_t *entry);

/* 設定／清除目前行程的 Audit Log 寫入後端 */
void logger_set_audit_sink(logger_audit_sink_fn fn, void *ctx);

/* 透過已註冊的後端寫入一筆 Audit Log；成功回 0，失敗或未註冊回 -1 */
int  logger_audit_write(const audit_log_entry_t *entry);

#endif /* OMNILINK_LOGGER_H */
