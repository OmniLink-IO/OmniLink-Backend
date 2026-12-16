#define _POSIX_C_SOURCE 200809L

#include "audit.h"
#include <stddef.h> 
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int sqlite_audit_sink(void *ctx, const audit_log_entry_t *entry)
{
    return audit_write((sqlite3 *)ctx, entry);
}

void audit_bind_db(sqlite3 *db)
{
    if (db)
        logger_set_audit_sink(sqlite_audit_sink, db);
    else
        logger_set_audit_sink(NULL, NULL);
}

void audit_unbind_db(void)
{
    logger_set_audit_sink(NULL, NULL);
}

int audit_write(sqlite3 *db, const audit_log_entry_t *entry)
{
    const char *status;
    db_audit_t db_entry;
    int rc;

    if (!db || !entry || !entry->action || !entry->action[0]) {
        LOG_WARN("audit", "invalid audit_write arguments");
        return DB_ERR_INVALID;
    }

    status = (entry->status && entry->status[0]) ? entry->status
                                                 : AUDIT_STATUS_SUCCESS;
    if (!audit_status_is_valid(status)) {
        LOG_WARN("audit", "invalid audit status '%s' for action=%s",
                 status, entry->action);
        return DB_ERR_INVALID;
    }

    if (!audit_action_is_valid(entry->action)) {
        LOG_DEBUG("audit", "recording non-standard audit action=%s",
                  entry->action);
    }

    db_entry = (db_audit_t){
        .user_id     = entry->user_id,
        .username    = entry->username,
        .action      = entry->action,
        .target_type = entry->target_type,
        .target_id   = entry->target_id,
        .detail      = entry->detail,
        .ip_addr     = entry->ip_addr,
        .status      = status,
    };

    rc = db_audit_log(db, &db_entry);
    if (rc != DB_OK)
        LOG_ERROR("audit", "db_audit_log failed (rc=%d, action=%s)",
                  rc, entry->action);
    return rc;
}

int audit_log_event(sqlite3 *db, int64_t user_id, const char *username,
                    const char *action, const char *target_type,
                    int64_t target_id, const char *detail,
                    const char *ip_addr, const char *status)
{
    audit_log_entry_t entry = {
        .user_id     = user_id,
        .username    = username,
        .action      = action,
        .target_type = target_type,
        .target_id   = target_id,
        .detail      = detail,
        .ip_addr     = ip_addr,
        .status      = status,
    };
    return audit_write(db, &entry);
}

static void bind_optional_str(sqlite3_stmt *st, int idx, const char *s)
{
    if (s && s[0])
        sqlite3_bind_text(st, idx, s, -1, SQLITE_TRANSIENT);
    else
        sqlite3_bind_null(st, idx);
}

static void bind_filter_params(sqlite3_stmt *st, const audit_query_filter_t *f,
                               const char *end_buf)
{
    bind_optional_str(st, 1, f->action);
    if (f->user_id > 0)
        sqlite3_bind_int64(st, 2, f->user_id);
    else
        sqlite3_bind_null(st, 2);
    bind_optional_str(st, 3, f->status);
    bind_optional_str(st, 4, f->start_time);
    bind_optional_str(st, 5, end_buf);
}

int audit_query_json(sqlite3 *db, const audit_query_filter_t *filter,
                     char **out_json, size_t *out_len)
{
    audit_query_filter_t f = { 0 };
    char end_buf[32] = "";
    const char *end_ptr = NULL;
    sqlite3_stmt *st = NULL;
    int page, limit;
    int64_t offset;
    const char *json;
    size_t len;
    char *copy;

    if (!db || !out_json || !out_len)
        return DB_ERR_INVALID;
    *out_json = NULL;
    *out_len = 0;

    if (filter)
        f = *filter;

    if (f.status && f.status[0] && !audit_status_is_valid(f.status))
        return DB_ERR_INVALID;

    page  = f.page > 0 ? f.page : AUDIT_QUERY_DEFAULT_PAGE;
    limit = f.limit > 0 ? f.limit : AUDIT_QUERY_DEFAULT_LIMIT;
    if (limit > AUDIT_QUERY_MAX_LIMIT)
        limit = AUDIT_QUERY_MAX_LIMIT;
    offset = (int64_t)(page - 1) * (int64_t)limit;

    /* 僅傳日期 YYYY-MM-DD 時自動補上當日結束時間，避免漏掉當天紀錄 */
    if (f.end_time && f.end_time[0]) {
        if (strlen(f.end_time) == 10) {
            snprintf(end_buf, sizeof(end_buf), "%s 23:59:59", f.end_time);
            end_ptr = end_buf;
        } else {
            end_ptr = f.end_time;
        }
    }

    const char *sql =
        "SELECT json_object("
        " 'logs', COALESCE(("
        "   SELECT json_group_array(json_object("
        "     'id', sub.id,"
        "     'user_id', sub.user_id,"
        "     'username', sub.username,"
        "     'action', sub.action,"
        "     'target_type', sub.target_type,"
        "     'target_id', sub.target_id,"
        "     'detail', sub.detail,"
        "     'ip_addr', sub.ip_addr,"
        "     'status', sub.status,"
        "     'created_at', sub.created_at))"
        "   FROM ("
        "     SELECT id, user_id, username, action, target_type,"
        "            target_id, detail, ip_addr, status, created_at"
        "     FROM audit_logs"
        "     WHERE (?1 IS NULL OR action = ?1)"
        "       AND (?2 IS NULL OR user_id = ?2)"
        "       AND (?3 IS NULL OR status = ?3)"
        "       AND (?4 IS NULL OR created_at >= ?4)"
        "       AND (?5 IS NULL OR created_at <= ?5)"
        "     ORDER BY created_at DESC, id DESC"
        "     LIMIT ?6 OFFSET ?7"
        "   ) sub"
        " ), json('[]')),"
        " 'total', ("
        "   SELECT COUNT(*) FROM audit_logs"
        "   WHERE (?1 IS NULL OR action = ?1)"
        "     AND (?2 IS NULL OR user_id = ?2)"
        "     AND (?3 IS NULL OR status = ?3)"
        "     AND (?4 IS NULL OR created_at >= ?4)"
        "     AND (?5 IS NULL OR created_at <= ?5)"
        " ),"
        " 'page', ?8,"
        " 'limit', ?9"
        ");";

    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        LOG_ERROR("audit", "prepare audit_query_json failed: %s", sqlite3_errmsg(db));
        return DB_ERR_INTERNAL;
    }

    bind_filter_params(st, &f, end_ptr);
    sqlite3_bind_int(st, 6, limit);
    sqlite3_bind_int64(st, 7, offset);
    sqlite3_bind_int(st, 8, page);
    sqlite3_bind_int(st, 9, limit);

    if (sqlite3_step(st) != SQLITE_ROW) {
        LOG_ERROR("audit", "step audit_query_json failed: %s", sqlite3_errmsg(db));
        sqlite3_finalize(st);
        return DB_ERR_INTERNAL;
    }

    json = (const char *)sqlite3_column_text(st, 0);
    len  = (size_t)sqlite3_column_bytes(st, 0);
    copy = json ? strdup(json) : NULL;
    sqlite3_finalize(st);

    if (!copy)
        return DB_ERR_INTERNAL;

    *out_json = copy;
    *out_len  = len;
    return DB_OK;
}
