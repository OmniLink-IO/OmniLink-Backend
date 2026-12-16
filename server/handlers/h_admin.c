#define _POSIX_C_SOURCE 200809L

#include "h_admin.h"

#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "authz.h"
#include "db.h"
#include "ipc.h"
#include "logger.h"

#define ADMIN_BODY_MAX 4096

static int check_json_object(sqlite3 *db, const char *json, int len)
{
    sqlite3_stmt *st = NULL;
    int ok = 0;

    if (!json || len <= 0 || len > ADMIN_BODY_MAX)
        return 0;

    if (sqlite3_prepare_v2(db,
            "SELECT json_valid(?1) AND json_type(?1) = 'object';",
            -1, &st, NULL) != SQLITE_OK)
        return 0;

    sqlite3_bind_text(st, 1, json, len, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW)
        ok = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return ok;
}

/* 讀取可選的正整數欄位；缺漏或 null 時 *out_val = 0 並回 0，型別或值不合法回 -1 */
static int read_opt_pos_int64(sqlite3 *db, const char *json, int len,
                              const char *path, int64_t *out_val)
{
    sqlite3_stmt *st = NULL;
    int rc, present, is_int;
    int64_t val;

    *out_val = 0;
    if (sqlite3_prepare_v2(db,
            "SELECT json_type(?1, ?2) IS NOT NULL AND json_type(?1, ?2) <> 'null',"
            " json_type(?1, ?2) = 'integer',"
            " json_extract(?1, ?2);",
            -1, &st, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(st, 1, json, len, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, path, -1, SQLITE_STATIC);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return -1;
    }

    present = sqlite3_column_int(st, 0);
    is_int  = sqlite3_column_int(st, 1);
    val     = sqlite3_column_int64(st, 2);
    sqlite3_finalize(st);

    if (!present)
        return 0;
    if (!is_int || val <= 0)
        return -1;

    *out_val = val;
    return 0;
}

/* 讀取可選字串欄位；缺漏或 null 時 out[0] = '\0' 並回 0，非字串或過長回 -1 */
static int read_opt_string(sqlite3 *db, const char *json, int len,
                           const char *path, char *out, size_t out_size)
{
    sqlite3_stmt *st = NULL;
    int rc, present;

    out[0] = '\0';
    if (sqlite3_prepare_v2(db,
            "SELECT json_type(?1, ?2) IS NOT NULL AND json_type(?1, ?2) <> 'null';",
            -1, &st, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(st, 1, json, len, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, path, -1, SQLITE_STATIC);
    rc = sqlite3_step(st);
    present = (rc == SQLITE_ROW) ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);

    if (present < 0)
        return -1;
    if (!present)
        return 0;

    return db_json_get_string(db, json, len, path, out, out_size) == DB_OK ? 0 : -1;
}

/* OP_ADMIN_STORAGE_STATS: 全站儲存統計 + 即時上線人數 (online_users) */
static ol_status_t admin_storage_stats(const auth_env_t *env,
                                       const request_ctx_t *req,
                                       worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    sqlite3_stmt *st = NULL;
    int online_users;
    const char *json;
    size_t len;
    char *copy;

    if (req->body_len > 0 &&
        !check_json_object(db, (const char *)req->body, (int)req->body_len))
        return STATUS_ERR_INVALID_PACKET;

    online_users = env->sessions ? ipc_online_users(env->sessions) : 0;

    const char *sql =
        "SELECT json_object("
        " 'online_users', ?1,"
        " 'total_users', (SELECT COUNT(*) FROM users),"
        " 'total_files', (SELECT COUNT(*) FROM files),"
        " 'total_used_bytes', (SELECT COALESCE(SUM(used_bytes), 0) FROM users),"
        " 'total_quota_bytes', ("
        "   SELECT COALESCE(SUM(CASE WHEN quota_bytes >= 0 THEN quota_bytes ELSE 0 END), 0)"
        "   FROM users),"
        " 'users', COALESCE(("
        "   SELECT json_group_array(json_object("
        "     'id', sub.id,"
        "     'username', sub.username,"
        "     'role', sub.role,"
        "     'used_bytes', sub.used_bytes,"
        "     'quota_bytes', sub.quota_bytes))"
        "   FROM ("
        "     SELECT id, username, role, used_bytes, quota_bytes"
        "     FROM users ORDER BY id ASC"
        "   ) sub"
        " ), json('[]')));";

    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;

    sqlite3_bind_int(st, 1, online_users);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return STATUS_ERR_INTERNAL;
    }

    json = (const char *)sqlite3_column_text(st, 0);
    len  = (size_t)sqlite3_column_bytes(st, 0);
    copy = json ? strdup(json) : NULL;
    sqlite3_finalize(st);

    if (!copy || len > OL_MAX_PAYLOAD) {
        free(copy);
        return STATUS_ERR_INTERNAL;
    }

    reply->data = (uint8_t *)copy;
    reply->len  = len;
    return STATUS_OK;
}

/* OP_ADMIN_AUDIT_LOGS: 分頁與條件篩選查詢 audit_logs */
static ol_status_t admin_audit_logs(const auth_env_t *env,
                                    const request_ctx_t *req,
                                    worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    audit_query_filter_t filter = { 0 };
    char action[64]     = "";
    char status[16]     = "";
    char start_time[32] = "";
    char end_time[32]   = "";
    char *json_out = NULL;
    size_t json_len = 0;
    int rc;

    if (req->body_len > 0) {
        const char *json = (const char *)req->body;
        int len = (int)req->body_len;
        int64_t page = 0, limit = 0, uid = 0;

        if (!check_json_object(db, json, len))
            return STATUS_ERR_INVALID_PACKET;

        if (read_opt_pos_int64(db, json, len, "$.page", &page) != 0 ||
            read_opt_pos_int64(db, json, len, "$.limit", &limit) != 0 ||
            read_opt_pos_int64(db, json, len, "$.user_id", &uid) != 0 ||
            read_opt_string(db, json, len, "$.action", action, sizeof(action)) != 0 ||
            read_opt_string(db, json, len, "$.status", status, sizeof(status)) != 0 ||
            read_opt_string(db, json, len, "$.start_time", start_time, sizeof(start_time)) != 0 ||
            read_opt_string(db, json, len, "$.end_time", end_time, sizeof(end_time)) != 0)
            return STATUS_ERR_INVALID_PACKET;

        if (status[0] && !audit_status_is_valid(status))
            return STATUS_ERR_INVALID_PACKET;

        filter.page       = (int)page;
        filter.limit      = (int)limit;
        filter.user_id    = uid;
        filter.action     = action;
        filter.status     = status;
        filter.start_time = start_time;
        filter.end_time   = end_time;
    }

    rc = audit_query_json(db, &filter, &json_out, &json_len);
    if (rc == DB_ERR_INVALID) {
        free(json_out);
        return STATUS_ERR_INVALID_PACKET;
    }
    if (rc != DB_OK || !json_out || json_len > OL_MAX_PAYLOAD) {
        free(json_out);
        return STATUS_ERR_INTERNAL;
    }

    reply->data = (uint8_t *)json_out;
    reply->len  = json_len;
    return STATUS_OK;
}

ol_status_t h_admin_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                           const request_ctx_t *req, worker_reply_t *reply)
{
    (void)fd;

    if (!env || !env->db || !hdr || !req || !reply)
        return STATUS_ERR_INTERNAL;
    if (req->user_id <= 0)
        return STATUS_ERR_UNAUTHORIZED;
    if (!authz_is_admin(req))
        return STATUS_ERR_FORBIDDEN;

    memset(reply, 0, sizeof(*reply));

    switch (hdr->opcode) {
    case OP_ADMIN_STORAGE_STATS:
        return admin_storage_stats(env, req, reply);
    case OP_ADMIN_AUDIT_LOGS:
        return admin_audit_logs(env, req, reply);
    case OP_ADMIN_USERS_LIST:
    case OP_ADMIN_USER_QUOTA:
    case OP_ADMIN_USER_DELETE:
        LOG_WARN("admin", "opcode 0x%04x not implemented yet", hdr->opcode);
        return STATUS_ERR_INTERNAL;
    default:
        LOG_WARN("admin", "unsupported opcode 0x%04x", hdr->opcode);
        return STATUS_ERR_INVALID_PACKET;
    }
}
