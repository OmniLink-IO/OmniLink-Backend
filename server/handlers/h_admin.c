#define _POSIX_C_SOURCE 200809L

#include "h_admin.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "authz.h"
#include "db.h"
#include "ipc.h"
#include "logger.h"
#include "storage_minio.h"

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
        (req->body_len > ADMIN_BODY_MAX ||
         !check_json_object(db, (const char *)req->body, (int)req->body_len)))
        return STATUS_ERR_INVALID_PACKET;

    online_users = env->sessions ? ipc_online_users(env->sessions) : 0;
    ipc_stats_t stats = { 0 };
    if (env->sessions)
        stats = ipc_stats_get(env->sessions);

    const char *sql =
        "SELECT json_object("
        " 'total_used_bytes', (SELECT COALESCE(SUM(size), 0) FROM files),"
        " 'total_files', (SELECT COUNT(*) FROM files),"
        " 'online_users', ?1,"
        " 'active_connections', ?2,"
        " 'total_requests', ?3,"
        " 'total_bytes_transferred', ?4,"
        " 'total_users', (SELECT COUNT(*) FROM users),"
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
    sqlite3_bind_int64(st, 2, (sqlite3_int64)stats.active_connections);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)stats.total_requests);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)stats.total_bytes_transferred);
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
        if (req->body_len > ADMIN_BODY_MAX)
            return STATUS_ERR_INVALID_PACKET;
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

// 依 ID 由小到大列出所有帳號，只查詢管理頁面需要的欄位。
static ol_status_t list_users(sqlite3 *db, worker_reply_t *reply)
{
    // db（sqlite3 *）Worker 從 env->db 傳入的 SQLite 連線。
    // reply（worker_reply_t *，輸出）保存 JSON 和長度，Worker 送出後會釋放 data。

    // 內層 SELECT 不讀取 password_hash。100.0 讓 SQLite 使用浮點數計算百分比。
    // 上限為 -1（無限制）或 0 時，百分比沒有定義，CASE 會回傳 JSON null。
    const char *sql =  // json_object 建立每位使用者的資料，json_group_array 收集成 users 陣列。
        "SELECT json_object('users', json_group_array(json_object("
        " 'id', id, 'username', username, 'role', role, 'created_at', created_at,"
        " 'used_bytes', used_bytes, 'quota_bytes', quota_bytes,"
        " 'usage_percent', CASE WHEN quota_bytes > 0"
        " THEN round(100.0 * used_bytes / quota_bytes, 2) END)))"
        " FROM (SELECT id, username, role, created_at, used_bytes, quota_bytes"
        " FROM users ORDER BY id)";
    sqlite3_stmt *stmt;  // SQLite 編譯後的查詢指令。
    // SQL 無法編譯時，直接回報內部錯誤。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;

    // 聚合查詢應該只回傳一列，第一欄是完整 JSON。
    if (sqlite3_step(stmt) != SQLITE_ROW)
    {
        sqlite3_finalize(stmt);  // 查詢失敗也要釋放指令。
        return STATUS_ERR_INTERNAL;
    }
    const char *json = (const char *)sqlite3_column_text(stmt, 0);  // SQLite 暫時持有的 JSON 字串。
    int len = sqlite3_column_bytes(stmt, 0);  // UTF-8 位元組數，不包含結尾的空字元。
    // 清單必須能放進單一回應封包，不能截斷 JSON。
    if (!json || len > (int)OL_MAX_PAYLOAD)
    {
        sqlite3_finalize(stmt);
        return STATUS_ERR_INTERNAL;
    }
    reply->data = (uint8_t *)strdup(json);  // 複製一份給 Worker，避免查詢結束後原字串失效。
    sqlite3_finalize(stmt);  // 釋放查詢指令及原本的字串。
    // 若記憶體配置失敗，不能回傳成功狀態。
    if (!reply->data)
        return STATUS_ERR_INTERNAL;
    reply->len = len;
    return STATUS_OK;
}

// 管理員調整會員的容量上限。調降時保留原本的 used_bytes 和檔案。
static ol_status_t set_user_quota(const auth_env_t *env, const request_ctx_t *req)
{
    // env（const auth_env_t *）Worker 提供的 SQLite 連線、IPC 共享表及來源 IP。
    // req（const request_ctx_t *）已驗證的管理員身分，body 例如 {"id":2,"quota_bytes":10737418240}。
    sqlite3 *db = env->db;  // 本次請求的資料庫連線。
    sqlite3_stmt *stmt;     // 讀取 JSON 欄位的 SQL 指令。
    if (!env->sessions)
        return STATUS_ERR_INTERNAL;
    if (!req->body || req->body_len == 0 ||
        req->body_len > ADMIN_BODY_MAX ||
        !check_json_object(db, (const char *)req->body, (int)req->body_len))
        return STATUS_ERR_INVALID_PACKET;
    const char *sql =  // 兩欄都必須是 JSON 整數，避免把字串、布林值或 null 當成數字。
        "SELECT json_extract(?1,'$.id'), json_extract(?1,'$.quota_bytes')"
        " WHERE json_type(?1,'$.id')='integer' AND json_type(?1,'$.quota_bytes')='integer'";
    // SQL 編譯失敗時不修改帳號。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, (const char *)req->body, req->body_len, SQLITE_STATIC);  // ?1 是移除 Token 後的 JSON。
    // 超過 64 位元整數範圍的數值可能被轉成浮點數，不能直接拿來更新配額。
    if (sqlite3_step(stmt) != SQLITE_ROW || sqlite3_column_type(stmt, 0) != SQLITE_INTEGER ||
        sqlite3_column_type(stmt, 1) != SQLITE_INTEGER)
    {
        sqlite3_finalize(stmt);  // 格式不合法時也要釋放查詢。
        return STATUS_ERR_INVALID_PACKET;
    }
    int64_t id = sqlite3_column_int64(stmt, 0);     // 目標會員的 ID，與發出請求的管理員 ID 不同。
    int64_t quota = sqlite3_column_int64(stmt, 1);  // 新上限以 bytes 為單位，-1 代表無上限。
    sqlite3_finalize(stmt);  // 欄位已複製到區域變數，可以結束查詢。
    // 會員 ID 必須為正數，配額允許 0、正整數及 DB_QUOTA_UNLIMITED。
    if (id <= 0 || quota < DB_QUOTA_UNLIMITED)
        return STATUS_ERR_INVALID_PACKET;

    db_user_t user;  // 從資料庫讀取目標帳號，確認角色是一般會員。
    ol_status_t status = STATUS_ERR_INTERNAL;  // 只有資料庫更新成功才回報成功。
    ipc_quota_lock(env->sessions, id);  // 鎖定目標會員，與上傳及刪除檔案使用同一把鎖。
    int rc = db_user_get_by_id(db, id, &user);  // 依帳號 ID 查詢目前資料。
    // 找不到會員時不執行 UPDATE。
    if (rc == DB_ERR_NOT_FOUND)
        status = STATUS_ERR_NOT_FOUND;
    // 計畫書指定本操作只調整 member，不修改管理員的配額。
    else if (rc == DB_OK && strcmp(user.role, DB_ROLE_MEMBER) != 0)
        status = STATUS_ERR_FORBIDDEN;
    // 只更新 quota_bytes。下次 quota_check 會直接讀取新上限。
    else if (rc == DB_OK)
    {
        rc = db_user_set_quota(db, id, quota);
        if (rc == DB_OK)  // 更新成功，Worker 只需回傳狀態碼。
            status = STATUS_OK;
        else if (rc == DB_ERR_NOT_FOUND)  // 查詢後帳號可能已被其他 Worker 刪除。
            status = STATUS_ERR_NOT_FOUND;
    }
    ipc_quota_unlock(env->sessions, id);  // 所有分支都在這裡解鎖。

    char detail[96];  // 只記錄配額數值，不保存整份請求或密碼。
    snprintf(detail, sizeof(detail), "quota_bytes=%lld", (long long)quota);
    db_audit_t log = {  // 操作者是管理員，target_id 才是被修改的會員。
        .user_id = req->user_id, .username = req->username, .ip_addr = env->client_ip,
        .action = "ADMIN_QUOTA_UPDATE", .target_type = "user", .target_id = id,
        .detail = detail, .status = status == STATUS_OK ? "SUCCESS" : "FAILURE"
    };
    (void)db_audit_log(db, &log);  // 沿用現有稽核介面記錄操作結果。
    return status;
}

// db_user_each_object_key 每讀到一個物件就呼叫一次，整批共用同一份 MinIO 設定。
typedef struct
{
    minio_config_t cfg;  // 第一個物件出現時才載入，沒有檔案的帳號不需要 MinIO。
    int loaded;          // 是否已經取得設定。
    int failed;          // 回呼提前停止時，資料庫函式仍可能回傳 DB_OK，需另記失敗狀態。
} delete_objects_t;

static int delete_user_object(const char *key, void *ctx)
{
    // key（const char *）由 SQLite 讀出的檔案 object_key，不採用請求提供的路徑。
    // ctx（void *）呼叫端傳入的 delete_objects_t 位址，記錄整批清除進度。
    delete_objects_t *objects = ctx;  // 將通用指標轉回本次刪除使用的結構。
    // 設定或物件刪除失敗時，回傳非零讓資料庫停止列舉。
    if (!key || (!objects->loaded && minio_load_config_from_env(&objects->cfg) != 0) ||
        minio_delete_object(&objects->cfg, key) != 0)
    {
        objects->failed = 1;
        return 1;
    }
    objects->loaded = 1;
    return 0;
}

// 在寫入交易內重新確認管理員身分，防止等待鎖期間操作者被移除或降權。
static ol_status_t remove_account(sqlite3 *db, int64_t actor, int64_t target)
{
    // db（sqlite3 *）delete_user 已開啟交易的 Worker 連線。
    // actor（int64_t）通過 Token 驗證的管理員 ID。
    // target（int64_t）請求指定要刪除的帳號 ID。
    db_user_t admin;  // 取得操作者在這筆交易中的最新角色。
    int rc = db_user_get_by_id(db, actor, &admin);  // 查詢實際操作人。
    // 不允許刪除自己。另有一位有效管理員時，目標就不可能是最後一位管理員。
    if (target == actor || rc == DB_ERR_NOT_FOUND ||
        (rc == DB_OK && strcmp(admin.role, DB_ROLE_ADMIN) != 0))
        return STATUS_ERR_FORBIDDEN;
    // 無法驗證身分就不能開始清除物件。
    if (rc != DB_OK)
        return STATUS_ERR_INTERNAL;

    delete_objects_t objects = {0};  // 每筆請求各自記錄設定及刪除結果。
    // 先依目標 ID 列舉物件，因為刪除 users 後 files 也會一起被清除。
    if (db_user_each_object_key(db, target, delete_user_object, &objects) != DB_OK || objects.failed)
        return STATUS_ERR_INTERNAL;

    rc = db_user_delete(db, target, actor);  // 再次檢查最後一位管理員，外鍵同步清除目錄、檔案和授權。
    // 找不到目標時，包含已刪除的帳號，統一回傳查無資料。
    if (rc == DB_ERR_NOT_FOUND)
        return STATUS_ERR_NOT_FOUND;
    // 資料庫拒絕自刪或刪除最後一位管理員。
    if (rc == DB_ERR_FORBIDDEN)
        return STATUS_ERR_FORBIDDEN;
    return rc == DB_OK ? STATUS_OK : STATUS_ERR_INTERNAL;
}

// 0x0504 強制刪除帳號，成功提交後讓該帳號的所有裝置登出。
static ol_status_t delete_user(const auth_env_t *env, const request_ctx_t *req)
{
    // env（const auth_env_t *）Worker 的 SQLite 連線、共享 Session 表和來源 IP。
    // req（const request_ctx_t *）登入管理員的身分及 JSON 內容，例如 {"id":2}。
    sqlite3 *db = env->db;  // 本次操作使用的資料庫連線。
    sqlite3_stmt *stmt;  // 解析目標帳號編號的 SQL 指令。
    if (!env->sessions)
        return STATUS_ERR_INTERNAL;
    if (!req->body || req->body_len == 0 ||
        req->body_len > ADMIN_BODY_MAX ||
        !check_json_object(db, (const char *)req->body, (int)req->body_len))
        return STATUS_ERR_INVALID_PACKET;
    const char *sql = "SELECT json_extract(?1,'$.id') WHERE json_type(?1,'$.id')='integer'";
    // SQL 編譯失敗時不執行任何刪除。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, (const char *)req->body, req->body_len, SQLITE_STATIC);  // ?1 是 Token 後方的 JSON。
    int64_t id = 0;  // 預設為無效 ID，避免誤刪。
    // 只接受能存入 64 位元整數的 JSON 整數。
    if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER)
        id = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);  // 釋放 JSON 查詢。
    // 遺漏 ID、負數和 0 一律拒絕。
    if (id <= 0)
        return STATUS_ERR_INVALID_PACKET;

    ol_status_t status = STATUS_ERR_INTERNAL;  // 無法取得交易時維持失敗狀態。
    ipc_quota_lock(env->sessions, id);  // 與目標帳號的容量更新及檔案刪除共用同一把鎖。
    // 取得寫入權再列舉物件，避免清理期間資料庫新增該帳號的檔案。
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK)
    {
        status = remove_account(db, req->user_id, id);
        // 物件與帳號都清除成功才提交。
        if (status == STATUS_OK && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
            status = STATUS_ERR_INTERNAL;
        // 成功後清掉全部 Token。回滾只能恢復 SQLite，已刪除的物件要靠重試完成清理。
        if (status == STATUS_OK)
            env->sessions->remove_user(env->sessions->ctx, id);
        else
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    }
    ipc_quota_unlock(env->sessions, id);  // 不論交易結果都釋放配額鎖。
    db_audit_t log = {  // 記錄管理員和目標帳號 ID，不寫入密碼或 Token。
        .user_id = req->user_id, .username = req->username, .ip_addr = env->client_ip,
        .action = "ADMIN_USER_DELETE", .target_type = "user", .target_id = id,
        .status = status == STATUS_OK ? "SUCCESS" : "FAILURE"
    };
    (void)db_audit_log(db, &log);  // 交易結束後寫入，保留失敗紀錄。
    return status;
}

// Worker 驗證 Session 後，依管理員操作碼分派請求。
ol_status_t h_admin_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                          const request_ctx_t *req, worker_reply_t *reply)
{
    // env（const auth_env_t *）Worker 提供的資料庫連線與登入環境。
    // fd（int）用戶端 Socket，清單由 Worker 統一傳送，這裡不直接使用。
    // hdr（const ol_header_t *）Worker 解碼後的封包標頭，opcode 表示要執行的操作。
    // req（const request_ctx_t *）authz_check 依 Session 和資料庫取得的帳號 ID 與角色。
    // reply（worker_reply_t *，輸出）Worker 初始化為零的回應，查詢成功時填入 JSON。
    (void)fd;
    if (!env || !env->db || !hdr || !req || !reply)
        return STATUS_ERR_INTERNAL;
    // 沒有有效的登入帳號時拒絕請求。
    if (req->user_id <= 0)
        return STATUS_ERR_UNAUTHORIZED;
    // 即使已登入，一般會員也不能使用管理員功能。
    if (!authz_is_admin(req))
        return STATUS_ERR_FORBIDDEN;

    memset(reply, 0, sizeof(*reply));
    switch (hdr->opcode) {
    case OP_ADMIN_STORAGE_STATS:
        return admin_storage_stats(env, req, reply);
    case OP_ADMIN_USERS_LIST:
        return list_users(env->db, reply);
    case OP_ADMIN_USER_QUOTA:
        return set_user_quota(env, req);
    case OP_ADMIN_USER_DELETE:
        return delete_user(env, req);
    case OP_ADMIN_AUDIT_LOGS:
        return admin_audit_logs(env, req, reply);
    default:
        LOG_WARN("admin", "unsupported opcode 0x%04x", hdr->opcode);
        return STATUS_ERR_INVALID_PACKET;
    }
}
