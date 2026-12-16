/*
 * audit.h - Server 端稽核日誌（Audit Log）寫入模組與查詢模組
 *
 * 範圍：
 *   - 銜接 lib/logger.h 的標準事件常數與 server/db.h 的 db_audit_log()。
 *   - 供 Worker 綁定單一行程專用的 sqlite3 * 連線，以及各 Handler 寫入操作紀錄。
 *   - 提供分頁與條件篩選查詢（audit_query_json），供 Admin 監控面板使用。
 *
 * 多行程用法：
 *   Worker 在 fork() 且 db_open() 後呼叫 audit_bind_db(db)；
 *   結束前呼叫 audit_unbind_db() 再 db_close(db)。
 */
#ifndef OMNILINK_AUDIT_H
#define OMNILINK_AUDIT_H

#include <stddef.h>
#include <stdint.h>

#include "db.h"
#include "logger.h"

#define AUDIT_QUERY_DEFAULT_PAGE  1
#define AUDIT_QUERY_DEFAULT_LIMIT 50
#define AUDIT_QUERY_MAX_LIMIT     200

typedef struct {
    int         page;        /* <= 0 表示使用預設值 1 */
    int         limit;       /* <= 0 表示 50，上限為 AUDIT_QUERY_MAX_LIMIT */
    const char *action;      /* NULL 或 "" 表示不篩選 */
    int64_t     user_id;     /* <= 0 表示不篩選 */
    const char *status;      /* NULL 或 "" 表示不篩選 */
    const char *start_time;  /* NULL 或 "" 表示不篩選（"YYYY-MM-DD[ HH:MM:SS]"） */
    const char *end_time;    /* NULL 或 "" 表示不篩選（"YYYY-MM-DD[ HH:MM:SS]"） */
} audit_query_filter_t;

/* 綁定／解除綁定目前 Worker 行程的 SQLite3 連線至 logger_audit_write() */
void audit_bind_db(sqlite3 *db);
void audit_unbind_db(void);

/*
 * 透過指定的 sqlite3 連線寫入一筆紀錄至 audit_logs 資料表。
 * 回傳 DB_OK (0)、DB_ERR_INVALID 或 DB_ERR_INTERNAL。
 */
int audit_write(sqlite3 *db, const audit_log_entry_t *entry);

/*
 * 便捷寫入介面：依參數建立 audit_log_entry_t 並寫入 audit_logs 資料表。
 */
int audit_log_event(sqlite3 *db, int64_t user_id, const char *username,
                    const char *action, const char *target_type,
                    int64_t target_id, const char *detail,
                    const char *ip_addr, const char *status);

/*
 * 依條件分頁查詢 audit_logs，回傳 JSON 字串（由呼叫端 free(*out_json)）：
 *   {"logs":[...],"total":N,"page":P,"limit":L}
 * 成功回傳 DB_OK，參數不合法回 DB_ERR_INVALID，錯誤回 DB_ERR_INTERNAL。
 */
int audit_query_json(sqlite3 *db, const audit_query_filter_t *filter,
                     char **out_json, size_t *out_len);

#endif /* OMNILINK_AUDIT_H */
