#define _POSIX_C_SOURCE 200809L

#include "h_shares.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "audit.h"
#include "authz.h"
#include "db.h"
#include "logger.h"

#define SHARE_BODY_MAX 4096

/* 從 JSON 讀取可選的正整數欄位；不存在時 *out_present = 0，型別錯誤或 <= 0 回 -1 */
static int read_optional_pos_id(sqlite3 *db, const char *json, int len,
                                const char *path, int *out_present, int64_t *out_val)
{
    sqlite3_stmt *stmt = NULL;
    int rc;

    *out_present = 0;
    *out_val = 0;

    if (!json || len <= 0 || len > SHARE_BODY_MAX)
        return -1;

    const char *sql =
        "SELECT CASE WHEN json_valid(?1) AND json_type(?1) = 'object' THEN 1 ELSE 0 END,"
        " json_type(?1, ?2) IS NOT NULL,"
        " json_type(?1, ?2) = 'integer',"
        " json_extract(?1, ?2);";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(stmt, 1, json, len, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, path, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW || sqlite3_column_int(stmt, 0) != 1) {
        sqlite3_finalize(stmt);
        return -1;
    }

    int present = sqlite3_column_int(stmt, 1);
    int is_int  = sqlite3_column_int(stmt, 2);
    int64_t val = sqlite3_column_int64(stmt, 3);
    sqlite3_finalize(stmt);

    if (!present)
        return 0;
    if (!is_int || val <= 0)
        return -1;

    *out_present = 1;
    *out_val = val;
    return 0;
}

/* 檢查指定 JSON 欄位是否存在（存在時回 1，缺少回 0，JSON 非物件回 -1） */
static int json_field_present(sqlite3 *db, const char *json, int len, const char *path)
{
    sqlite3_stmt *stmt = NULL;
    int result = -1;

    if (!json || len <= 0 || len > SHARE_BODY_MAX)
        return -1;

    const char *sql =
        "SELECT CASE WHEN json_valid(?1) AND json_type(?1) = 'object' "
        "THEN (json_type(?1, ?2) IS NOT NULL) END;";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;

    sqlite3_bind_text(stmt, 1, json, len, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, path, -1, SQLITE_STATIC);

    if (sqlite3_step(stmt) == SQLITE_ROW &&
        sqlite3_column_type(stmt, 0) == SQLITE_INTEGER) {
        result = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return result;
}

/* 同時支援 $.file_id 與 $.id */
static int read_file_id(sqlite3 *db, const request_ctx_t *req, int64_t *out_id)
{
    const char *json = (const char *)req->body;
    int len = (int)req->body_len;
    int has_fid = 0, has_id = 0;
    int64_t fid = 0, id = 0;

    if (read_optional_pos_id(db, json, len, "$.file_id", &has_fid, &fid) != 0)
        return -1;
    if (read_optional_pos_id(db, json, len, "$.id", &has_id, &id) != 0)
        return -1;

    if (has_fid && has_id && fid != id)
        return -1;
    if (has_fid) {
        *out_id = fid;
        return 0;
    }
    if (has_id) {
        *out_id = id;
        return 0;
    }
    return -1;
}

/* 執行已準備好的單一 JSON 文字欄位查詢並寫入 reply；會 finalize stmt */
static ol_status_t reply_from_json_stmt(sqlite3_stmt *stmt, worker_reply_t *reply,
                                        ol_status_t empty_status)
{
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return rc == SQLITE_DONE ? empty_status : STATUS_ERR_INTERNAL;
    }

    const char *json = (const char *)sqlite3_column_text(stmt, 0);
    size_t len = (size_t)sqlite3_column_bytes(stmt, 0);
    char *copy = json ? strdup(json) : NULL;
    sqlite3_finalize(stmt);

    if (!copy || len > OL_MAX_PAYLOAD) {
        free(copy);
        return STATUS_ERR_INTERNAL;
    }

    reply->data = (uint8_t *)copy;
    reply->len = len;
    return STATUS_OK;
}

/* 解析目標被授權者（user_id / grantee_user_id / username）並查詢 users 資料表 */
static ol_status_t resolve_grantee(sqlite3 *db, const request_ctx_t *req,
                                   int allow_grantee_key, db_user_t *out_user)
{
    const char *json = (const char *)req->body;
    int len = (int)req->body_len;
    int has_uid = 0, has_gid = 0, has_uname = 0;
    int64_t uid = 0, gid = 0;
    char uname[DB_USERNAME_MAX + 1] = "";
    int rc;

    if (read_optional_pos_id(db, json, len, "$.user_id", &has_uid, &uid) != 0)
        return STATUS_ERR_INVALID_PACKET;
    if (allow_grantee_key &&
        read_optional_pos_id(db, json, len, "$.grantee_user_id", &has_gid, &gid) != 0)
        return STATUS_ERR_INVALID_PACKET;
    if (has_uid && has_gid && uid != gid)
        return STATUS_ERR_INVALID_PACKET;

    has_uname = json_field_present(db, json, len, "$.username");
    if (has_uname < 0)
        return STATUS_ERR_INVALID_PACKET;
    if (has_uname) {
        if (db_json_get_string(db, json, len, "$.username",
                               uname, sizeof(uname)) != DB_OK || !uname[0])
            return STATUS_ERR_INVALID_PACKET;
    }

    if (has_uid || has_gid) {
        int64_t target_id = has_uid ? uid : gid;
        rc = db_user_get_by_id(db, target_id, out_user);
        if (rc == DB_ERR_NOT_FOUND)
            return STATUS_ERR_NOT_FOUND;
        if (rc != DB_OK)
            return STATUS_ERR_INTERNAL;
        if (has_uname && strcasecmp(out_user->username, uname) != 0)
            return STATUS_ERR_INVALID_PACKET;
        return STATUS_OK;
    }

    if (has_uname) {
        rc = db_user_get_by_name(db, uname, out_user);
        if (rc == DB_ERR_NOT_FOUND)
            return STATUS_ERR_NOT_FOUND;
        if (rc != DB_OK)
            return STATUS_ERR_INTERNAL;
        return STATUS_OK;
    }

    return STATUS_ERR_INVALID_PACKET;
}

static ol_status_t build_grant_reply(sqlite3 *db, int64_t file_id,
                                     const db_user_t *grantee,
                                     int64_t granted_by,
                                     worker_reply_t *reply)
{
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT json_object("
        " 'file_id', ?1,"
        " 'grantee_user_id', ?2,"
        " 'grantee_username', ?3,"
        " 'permission', 'viewer',"
        " 'granted_by', ?4,"
        " 'visibility', visibility)"
        " FROM files WHERE id = ?1;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, file_id);
    sqlite3_bind_int64(stmt, 2, grantee->id);
    sqlite3_bind_text(stmt, 3, grantee->username, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 4, granted_by);
    return reply_from_json_stmt(stmt, reply, STATUS_ERR_NOT_FOUND);
}

static ol_status_t build_visibility_reply(sqlite3 *db, int64_t file_id,
                                          worker_reply_t *reply)
{
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT json_object('file_id', id, 'visibility', visibility)"
        " FROM files WHERE id = ?1;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, file_id);
    return reply_from_json_stmt(stmt, reply, STATUS_ERR_NOT_FOUND);
}

static ol_status_t build_revoke_reply(sqlite3 *db, int64_t file_id,
                                      int64_t grantee_id, worker_reply_t *reply)
{
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT json_object('file_id', id, 'grantee_user_id', ?2, 'visibility', visibility)"
        " FROM files WHERE id = ?1;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, file_id);
    sqlite3_bind_int64(stmt, 2, grantee_id);
    return reply_from_json_stmt(stmt, reply, STATUS_ERR_NOT_FOUND);
}

/* OP_SHARE_GRANT: 寫入 file_permissions（viewer）並將檔案 visibility 設為 shared */
static ol_status_t share_grant(const auth_env_t *env, const request_ctx_t *req,
                               worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    const char *json = (const char *)req->body;
    int len = (int)req->body_len;
    int64_t file_id = 0, owner_id = 0;
    db_user_t grantee = { 0 };
    char detail[160] = "";
    int has_perm;
    ol_status_t status;

    if (read_file_id(db, req, &file_id) != 0)
        return STATUS_ERR_INVALID_PACKET;

    /* permission 欄位可省略（預設 viewer）；若有傳入則只接受 "viewer" */
    has_perm = json_field_present(db, json, len, "$.permission");
    if (has_perm < 0)
        return STATUS_ERR_INVALID_PACKET;
    if (has_perm) {
        char perm[16] = "";
        if (db_json_get_string(db, json, len, "$.permission",
                               perm, sizeof(perm)) != DB_OK ||
            strcmp(perm, "viewer") != 0)
            return STATUS_ERR_INVALID_PACKET;
    }

    status = authz_file_share(env, req, file_id);
    if (status == STATUS_OK)
        status = resolve_grantee(db, req, 0, &grantee);
    if (status == STATUS_OK) {
        int owner_rc = db_file_get_owner(db, file_id, &owner_id);
        if (owner_rc == DB_ERR_NOT_FOUND)
            status = STATUS_ERR_NOT_FOUND;
        else if (owner_rc != DB_OK)
            status = STATUS_ERR_INTERNAL;
        else if (grantee.id == owner_id)
            status = STATUS_ERR_INVALID_PACKET;
    }

    if (status == STATUS_OK) {
        status = STATUS_ERR_INTERNAL;
        if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK) {
            sqlite3_stmt *stmt = NULL;
            const char *ins_sql =
                "INSERT INTO file_permissions (file_id, grantee_user_id, permission, granted_by) "
                "VALUES (?1, ?2, 'viewer', ?3);";
            if (sqlite3_prepare_v2(db, ins_sql, -1, &stmt, NULL) == SQLITE_OK) {
                int rc, ext;
                sqlite3_bind_int64(stmt, 1, file_id);
                sqlite3_bind_int64(stmt, 2, grantee.id);
                sqlite3_bind_int64(stmt, 3, req->user_id);
                rc = sqlite3_step(stmt);
                ext = sqlite3_extended_errcode(db);
                sqlite3_finalize(stmt);

                if (rc == SQLITE_DONE) {
                    const char *upd_sql =
                        "UPDATE files SET visibility = 'shared', updated_at = CURRENT_TIMESTAMP "
                        "WHERE id = ?1;";
                    if (sqlite3_prepare_v2(db, upd_sql, -1, &stmt, NULL) == SQLITE_OK) {
                        sqlite3_bind_int64(stmt, 1, file_id);
                        if (sqlite3_step(stmt) == SQLITE_DONE &&
                            sqlite3_changes(db) == 1 &&
                            sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK) {
                            status = STATUS_OK;
                        }
                        sqlite3_finalize(stmt);
                    }
                } else if (ext == SQLITE_CONSTRAINT_UNIQUE) {
                    status = STATUS_ERR_CONFLICT;
                }
            }
            if (status != STATUS_OK)
                sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        }
    }

    if (status == STATUS_OK) {
        status = build_grant_reply(db, file_id, &grantee, req->user_id, reply);
        snprintf(detail, sizeof(detail), "grantee=%s (id=%lld) permission=viewer",
                 grantee.username, (long long)grantee.id);
    } else if (grantee.id > 0) {
        snprintf(detail, sizeof(detail), "grantee=%s (id=%lld) status=%s",
                 grantee.username, (long long)grantee.id, ol_status_name(status));
    } else {
        snprintf(detail, sizeof(detail), "status=%s", ol_status_name(status));
    }

    (void)audit_log_event(db, req->user_id, req->username,
                          AUDIT_ACTION_SHARE_GRANT, AUDIT_TARGET_FILE, file_id,
                          detail, env->client_ip,
                          status == STATUS_OK ? AUDIT_STATUS_SUCCESS
                                              : AUDIT_STATUS_FAILURE);
    return status;
}

/* OP_SHARE_REVOKE: 移除授權；若該檔案在 shared 狀態已無任何授權紀錄則恢復 private */
static ol_status_t share_revoke(const auth_env_t *env, const request_ctx_t *req,
                                worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    int64_t file_id = 0;
    db_user_t grantee = { 0 };
    char detail[160] = "";
    ol_status_t status;

    if (read_file_id(db, req, &file_id) != 0)
        return STATUS_ERR_INVALID_PACKET;

    status = authz_file_share(env, req, file_id);
    if (status == STATUS_OK)
        status = resolve_grantee(db, req, 1, &grantee);

    if (status == STATUS_OK) {
        status = STATUS_ERR_INTERNAL;
        if (sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK) {
            sqlite3_stmt *stmt = NULL;
            const char *del_sql =
                "DELETE FROM file_permissions WHERE file_id = ?1 AND grantee_user_id = ?2;";
            if (sqlite3_prepare_v2(db, del_sql, -1, &stmt, NULL) == SQLITE_OK) {
                int rc, deleted;
                sqlite3_bind_int64(stmt, 1, file_id);
                sqlite3_bind_int64(stmt, 2, grantee.id);
                rc = sqlite3_step(stmt);
                deleted = sqlite3_changes(db);
                sqlite3_finalize(stmt);

                if (rc == SQLITE_DONE && deleted == 0) {
                    status = STATUS_ERR_NOT_FOUND;
                } else if (rc == SQLITE_DONE && deleted > 0) {
                    const char *revert_sql =
                        "UPDATE files SET visibility = 'private', updated_at = CURRENT_TIMESTAMP "
                        "WHERE id = ?1 AND visibility = 'shared' "
                        "AND NOT EXISTS (SELECT 1 FROM file_permissions WHERE file_id = ?1);";
                    if (sqlite3_prepare_v2(db, revert_sql, -1, &stmt, NULL) == SQLITE_OK) {
                        sqlite3_bind_int64(stmt, 1, file_id);
                        if (sqlite3_step(stmt) == SQLITE_DONE &&
                            sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK) {
                            status = STATUS_OK;
                        }
                        sqlite3_finalize(stmt);
                    }
                }
            }
            if (status != STATUS_OK)
                sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        }
    }

    if (status == STATUS_OK) {
        status = build_revoke_reply(db, file_id, grantee.id, reply);
        snprintf(detail, sizeof(detail), "revoked grantee=%s (id=%lld)",
                 grantee.username, (long long)grantee.id);
    } else if (grantee.id > 0) {
        snprintf(detail, sizeof(detail), "grantee=%s (id=%lld) status=%s",
                 grantee.username, (long long)grantee.id, ol_status_name(status));
    } else {
        snprintf(detail, sizeof(detail), "status=%s", ol_status_name(status));
    }

    (void)audit_log_event(db, req->user_id, req->username,
                          AUDIT_ACTION_SHARE_REVOKE, AUDIT_TARGET_FILE, file_id,
                          detail, env->client_ip,
                          status == STATUS_OK ? AUDIT_STATUS_SUCCESS
                                              : AUDIT_STATUS_FAILURE);
    return status;
}

/* OP_SHARE_LIST_PERMS: 查詢單一檔案目前開放的權限清單 */
static ol_status_t share_list_perms(const auth_env_t *env, const request_ctx_t *req,
                                    worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    sqlite3_stmt *stmt = NULL;
    int64_t file_id = 0;
    ol_status_t status;

    if (read_file_id(db, req, &file_id) != 0)
        return STATUS_ERR_INVALID_PACKET;

    status = authz_file_share(env, req, file_id);
    if (status != STATUS_OK)
        return status;

    const char *sql =
        "SELECT json_object("
        " 'file_id', f.id,"
        " 'visibility', f.visibility,"
        " 'permissions', COALESCE(("
        "   SELECT json_group_array(json_object("
        "     'id', sub.id,"
        "     'grantee_user_id', sub.grantee_user_id,"
        "     'username', sub.username,"
        "     'permission', sub.permission,"
        "     'granted_by', sub.granted_by,"
        "     'created_at', sub.created_at))"
        "   FROM ("
        "     SELECT p.id, p.grantee_user_id, u.username, p.permission,"
        "            p.granted_by, p.created_at"
        "     FROM file_permissions p"
        "     JOIN users u ON u.id = p.grantee_user_id"
        "     WHERE p.file_id = f.id"
        "     ORDER BY p.id ASC"
        "   ) sub"
        " ), json('[]')))"
        " FROM files f WHERE f.id = ?1;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, file_id);
    return reply_from_json_stmt(stmt, reply, STATUS_ERR_NOT_FOUND);
}

/* OP_SHARE_SET_VISIBILITY: 切換檔案可見性（private / shared / public_members） */
static ol_status_t share_set_visibility(const auth_env_t *env, const request_ctx_t *req,
                                        worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    const char *json = (const char *)req->body;
    int len = (int)req->body_len;
    sqlite3_stmt *stmt = NULL;
    int64_t file_id = 0;
    char visibility[24] = "";
    ol_status_t status;
    int rc;

    if (read_file_id(db, req, &file_id) != 0)
        return STATUS_ERR_INVALID_PACKET;

    if (db_json_get_string(db, json, len, "$.visibility",
                           visibility, sizeof(visibility)) != DB_OK)
        return STATUS_ERR_INVALID_PACKET;
    if (strcmp(visibility, "private") != 0 &&
        strcmp(visibility, "shared") != 0 &&
        strcmp(visibility, "public_members") != 0)
        return STATUS_ERR_INVALID_PACKET;

    status = authz_file_share(env, req, file_id);
    if (status != STATUS_OK)
        return status;

    const char *sql =
        "UPDATE files SET visibility = ?1, updated_at = CURRENT_TIMESTAMP "
        "WHERE id = ?2;";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, visibility, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 2, file_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE)
        return STATUS_ERR_INTERNAL;
    if (sqlite3_changes(db) == 0)
        return STATUS_ERR_NOT_FOUND;

    return build_visibility_reply(db, file_id, reply);
}

/* OP_SHARE_WITH_ME: 列出其他使用者開放給目前登入者的檔案（含 shared 授權與 public_members） */
static ol_status_t share_with_me(const auth_env_t *env, const request_ctx_t *req,
                                 worker_reply_t *reply)
{
    sqlite3 *db = env->db;
    sqlite3_stmt *stmt = NULL;

    /* 若有傳入 body，必須為合法 JSON 物件，避免靜默忽略無效格式 */
    if (req->body_len > 0) {
        int ok = json_field_present(db, (const char *)req->body,
                                    (int)req->body_len, "$.__unused__");
        if (ok < 0)
            return STATUS_ERR_INVALID_PACKET;
    }

    const char *sql =
        "SELECT json_object("
        " 'files', COALESCE(("
        "   SELECT json_group_array(json_object("
        "     'file_id', sub.file_id,"
        "     'filename', sub.filename,"
        "     'size', sub.size,"
        "     'mime_type', sub.mime_type,"
        "     'visibility', sub.visibility,"
        "     'owner_id', sub.owner_id,"
        "     'owner_username', sub.owner_username,"
        "     'permission', sub.permission,"
        "     'shared_at', sub.shared_at))"
        "   FROM ("
        "     SELECT f.id AS file_id, f.filename, f.size, f.mime_type,"
        "            f.visibility, f.user_id AS owner_id,"
        "            u.username AS owner_username,"
        "            COALESCE(p.permission, 'viewer') AS permission,"
        "            COALESCE(p.created_at, f.updated_at) AS shared_at"
        "     FROM files f"
        "     JOIN users u ON u.id = f.user_id"
        "     LEFT JOIN file_permissions p"
        "       ON p.file_id = f.id AND p.grantee_user_id = ?1"
        "     WHERE f.user_id <> ?1"
        "       AND ((f.visibility = 'shared' AND p.id IS NOT NULL)"
        "            OR f.visibility = 'public_members')"
        "     ORDER BY shared_at DESC, f.id DESC"
        "   ) sub"
        " ), json('[]')));";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, req->user_id);
    return reply_from_json_stmt(stmt, reply, STATUS_ERR_INTERNAL);
}

ol_status_t h_shares_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                            const request_ctx_t *req, worker_reply_t *reply)
{
    (void)fd;

    if (!env || !env->db || !hdr || !req || !reply)
        return STATUS_ERR_INTERNAL;
    if (req->user_id <= 0)
        return STATUS_ERR_UNAUTHORIZED;

    memset(reply, 0, sizeof(*reply));

    switch (hdr->opcode) {
    case OP_SHARE_GRANT:
        return share_grant(env, req, reply);
    case OP_SHARE_REVOKE:
        return share_revoke(env, req, reply);
    case OP_SHARE_LIST_PERMS:
        return share_list_perms(env, req, reply);
    case OP_SHARE_SET_VISIBILITY:
        return share_set_visibility(env, req, reply);
    case OP_SHARE_WITH_ME:
        return share_with_me(env, req, reply);
    default:
        LOG_WARN("shares", "unsupported opcode 0x%04x", hdr->opcode);
        return STATUS_ERR_INVALID_PACKET;
    }
}
