#include "db.h"

#include <stdio.h>
#include <string.h>

/* 所有使用者輸入一律以 bind 傳入，不做 SQL 字串拼接 */

static const char *SCHEMA_SQL =
    "CREATE TABLE IF NOT EXISTS users ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    /* NOCASE：Bob 與 bob 視為同一帳號（UNIQUE 與比對都套用） */
    "  username TEXT NOT NULL UNIQUE COLLATE NOCASE,"
    "  password_hash TEXT NOT NULL,"
    "  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),"
    "  quota_bytes INTEGER NOT NULL DEFAULT 5368709120,"
    "  used_bytes INTEGER NOT NULL DEFAULT 0,"
    "  created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
    ");"
    "CREATE TABLE IF NOT EXISTS folders ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  user_id INTEGER NOT NULL,"
    "  parent_id INTEGER DEFAULT NULL,"
    "  name TEXT NOT NULL,"
    "  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
    "  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
    "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (parent_id) REFERENCES folders(id) ON DELETE CASCADE,"
    "  UNIQUE(user_id, parent_id, name)"
    ");"
    "CREATE TABLE IF NOT EXISTS files ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  user_id INTEGER NOT NULL,"
    "  folder_id INTEGER DEFAULT NULL,"
    "  uuid TEXT NOT NULL UNIQUE,"
    "  filename TEXT NOT NULL,"
    "  object_key TEXT NOT NULL UNIQUE,"
    "  mime_type TEXT DEFAULT 'application/octet-stream',"
    "  size INTEGER NOT NULL DEFAULT 0,"
    "  visibility TEXT NOT NULL DEFAULT 'private'"
    "    CHECK (visibility IN ('private', 'shared', 'public_members')),"
    "  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
    "  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
    "  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (folder_id) REFERENCES folders(id) ON DELETE CASCADE"
    ");"
    "CREATE TABLE IF NOT EXISTS file_permissions ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  file_id INTEGER NOT NULL,"
    "  grantee_user_id INTEGER NOT NULL,"
    "  permission TEXT NOT NULL DEFAULT 'viewer' CHECK (permission IN ('viewer')),"
    "  granted_by INTEGER NOT NULL,"
    "  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
    "  FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (grantee_user_id) REFERENCES users(id) ON DELETE CASCADE,"
    "  FOREIGN KEY (granted_by) REFERENCES users(id) ON DELETE CASCADE,"
    "  UNIQUE(file_id, grantee_user_id)"
    ");"
    /* audit_logs 刻意不設外鍵：使用者刪除後紀錄仍需保留 */
    "CREATE TABLE IF NOT EXISTS audit_logs ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  user_id INTEGER DEFAULT NULL,"
    "  username TEXT DEFAULT '',"
    "  action TEXT NOT NULL,"
    "  target_type TEXT DEFAULT '',"
    "  target_id INTEGER DEFAULT NULL,"
    "  detail TEXT DEFAULT '',"
    "  ip_addr TEXT DEFAULT '',"
    "  status TEXT NOT NULL DEFAULT 'SUCCESS',"
    "  created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_folders_user_parent ON folders(user_id, parent_id);"
    /* UNIQUE 中 NULL 彼此視為不同，根目錄同名需另外限制 */
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_folders_root_name"
    "  ON folders(user_id, name) WHERE parent_id IS NULL;"
    "CREATE INDEX IF NOT EXISTS idx_files_user_folder ON files(user_id, folder_id);"
    "CREATE INDEX IF NOT EXISTS idx_perms_grantee ON file_permissions(grantee_user_id);"
    "CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);";

#define USER_COLUMNS \
    "id, username, password_hash, role, quota_bytes, used_bytes, created_at"

/* ------------------------------------------------------------------ */
/* 內部輔助                                                            */
/* ------------------------------------------------------------------ */
static int fail(sqlite3 *db, const char *where)
{
    fprintf(stderr, "[db] %s: %s\n", where, sqlite3_errmsg(db));
    return DB_ERR_INTERNAL;
}

static int exec_sql(sqlite3 *db, const char *sql)
{
    if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK)
        return fail(db, "exec");
    return DB_OK;
}

static int prepare(sqlite3 *db, const char *sql, sqlite3_stmt **st)
{
    if (sqlite3_prepare_v2(db, sql, -1, st, NULL) != SQLITE_OK)
        return fail(db, "prepare");
    return DB_OK;
}

/* 執行不回傳資料列的 statement 並 finalize */
static int step_done(sqlite3 *db, sqlite3_stmt *st, const char *where)
{
    int rc = sqlite3_step(st);
    int result = DB_OK;

    if (rc != SQLITE_DONE) {
        int ext = sqlite3_extended_errcode(db);
        result = (ext == SQLITE_CONSTRAINT_UNIQUE) ? DB_ERR_CONFLICT
                                                   : fail(db, where);
    }
    sqlite3_finalize(st);
    return result;
}

static void copy_text(char *dst, size_t size, sqlite3_stmt *st, int col)
{
    const unsigned char *text = sqlite3_column_text(st, col);
    snprintf(dst, size, "%s", text ? (const char *)text : "");
}

static void read_user(sqlite3_stmt *st, db_user_t *u)
{
    memset(u, 0, sizeof(*u));
    u->id = sqlite3_column_int64(st, 0);
    copy_text(u->username, sizeof(u->username), st, 1);
    copy_text(u->password_hash, sizeof(u->password_hash), st, 2);
    copy_text(u->role, sizeof(u->role), st, 3);
    u->quota_bytes = sqlite3_column_int64(st, 4);
    u->used_bytes  = sqlite3_column_int64(st, 5);
    copy_text(u->created_at, sizeof(u->created_at), st, 6);
}

/* 讀取單一使用者並 finalize */
static int fetch_one_user(sqlite3 *db, sqlite3_stmt *st, db_user_t *out)
{
    int rc = sqlite3_step(st);
    int result = DB_OK;

    if (rc == SQLITE_ROW)
        read_user(st, out);
    else if (rc == SQLITE_DONE)
        result = DB_ERR_NOT_FOUND;
    else
        result = fail(db, "fetch user");
    sqlite3_finalize(st);
    return result;
}

/* ------------------------------------------------------------------ */
/* 連線與初始化                                                        */
/* ------------------------------------------------------------------ */
int db_open(const char *path, sqlite3 **out_db)
{
    sqlite3 *db = NULL;

    if (!path || !out_db)
        return DB_ERR_INVALID;
    *out_db = NULL;

    if (sqlite3_open(path, &db) != SQLITE_OK) {
        fprintf(stderr, "[db] open %s: %s\n", path,
                db ? sqlite3_errmsg(db) : "out of memory");
        sqlite3_close(db);
        return DB_ERR_INTERNAL;
    }

    /* busy_timeout 需先設，切換 WAL 時遇到其他行程鎖定才會等待 */
    sqlite3_busy_timeout(db, DB_BUSY_TIMEOUT_MS);

    if (exec_sql(db, "PRAGMA foreign_keys = ON;") != DB_OK ||
        exec_sql(db, "PRAGMA journal_mode = WAL;") != DB_OK) {
        sqlite3_close(db);
        return DB_ERR_INTERNAL;
    }

    *out_db = db;
    return DB_OK;
}

void db_close(sqlite3 *db)
{
    if (db)
        sqlite3_close_v2(db);
}

int db_init_schema(sqlite3 *db)
{
    return exec_sql(db, SCHEMA_SQL);
}

int db_seed_admin(sqlite3 *db, const char *password_hash)
{
    sqlite3_stmt *st;

    if (!password_hash || !*password_hash)
        return DB_ERR_INVALID;

    /* 單一敘述完成「空表才寫入」，避免檢查與寫入之間的競爭 */
    if (prepare(db,
            "INSERT INTO users (username, password_hash, role, quota_bytes) "
            "SELECT 'admin', ?1, 'admin', ?2 "
            "WHERE NOT EXISTS (SELECT 1 FROM users);", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_text(st, 1, password_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, DB_ADMIN_QUOTA_BYTES);
    return step_done(db, st, "seed admin");
}

/* ------------------------------------------------------------------ */
/* users                                                               */
/* ------------------------------------------------------------------ */
int db_has_users(sqlite3 *db, int *out_has_users)
{
    sqlite3_stmt *st;
    int result = DB_OK;

    if (!out_has_users)
        return DB_ERR_INVALID;
    if (prepare(db, "SELECT EXISTS (SELECT 1 FROM users);", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    if (sqlite3_step(st) == SQLITE_ROW)
        *out_has_users = sqlite3_column_int(st, 0);
    else
        result = fail(db, "has users");
    sqlite3_finalize(st);
    return result;
}

int db_user_create(sqlite3 *db, const char *username, const char *password_hash,
                   const char *role, int64_t *out_id)
{
    sqlite3_stmt *st;
    int is_admin, result;

    if (!role)
        role = DB_ROLE_MEMBER;
    is_admin = strcmp(role, DB_ROLE_ADMIN) == 0;

    if (!username || !*username || strlen(username) > DB_USERNAME_MAX ||
        !password_hash || !*password_hash ||
        strlen(password_hash) >= DB_PASSWORD_HASH_MAX ||
        (!is_admin && strcmp(role, DB_ROLE_MEMBER) != 0))
        return DB_ERR_INVALID;

    if (prepare(db,
            "INSERT INTO users (username, password_hash, role, quota_bytes) "
            "VALUES (?1, ?2, ?3, ?4);", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_text(st, 1, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, password_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, role, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, is_admin ? DB_ADMIN_QUOTA_BYTES
                                       : DB_MEMBER_QUOTA_BYTES);

    result = step_done(db, st, "create user");
    if (result == DB_OK && out_id)
        *out_id = sqlite3_last_insert_rowid(db);
    return result;
}

int db_user_get_by_name(sqlite3 *db, const char *username, db_user_t *out)
{
    sqlite3_stmt *st;

    if (!username || !out)
        return DB_ERR_INVALID;
    if (prepare(db, "SELECT " USER_COLUMNS " FROM users WHERE username = ?1;",
                &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_text(st, 1, username, -1, SQLITE_TRANSIENT);
    return fetch_one_user(db, st, out);
}

int db_user_get_by_id(sqlite3 *db, int64_t user_id, db_user_t *out)
{
    sqlite3_stmt *st;

    if (!out)
        return DB_ERR_INVALID;
    if (prepare(db, "SELECT " USER_COLUMNS " FROM users WHERE id = ?1;",
                &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, user_id);
    return fetch_one_user(db, st, out);
}

int db_user_list(sqlite3 *db, db_user_cb cb, void *ctx)
{
    sqlite3_stmt *st;
    db_user_t user;
    int rc, result = DB_OK;

    if (!cb)
        return DB_ERR_INVALID;
    if (prepare(db, "SELECT " USER_COLUMNS " FROM users ORDER BY id;",
                &st) != DB_OK)
        return DB_ERR_INTERNAL;

    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        read_user(st, &user);
        if (cb(&user, ctx) != 0)
            break;
    }
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        result = fail(db, "list users");
    sqlite3_finalize(st);
    return result;
}

int db_user_set_quota(sqlite3 *db, int64_t user_id, int64_t quota_bytes)
{
    sqlite3_stmt *st;
    int result;

    if (quota_bytes < 0 && quota_bytes != DB_QUOTA_UNLIMITED)
        return DB_ERR_INVALID;
    if (prepare(db, "UPDATE users SET quota_bytes = ?1 WHERE id = ?2;",
                &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, quota_bytes);
    sqlite3_bind_int64(st, 2, user_id);
    result = step_done(db, st, "set quota");
    if (result == DB_OK && sqlite3_changes(db) == 0)
        result = DB_ERR_NOT_FOUND;
    return result;
}

int db_user_add_used(sqlite3 *db, int64_t user_id, int64_t delta)
{
    sqlite3_stmt *st;
    db_user_t user;
    int result;

    /* 條件與更新在同一敘述，跨行程並發也不會超額 */
    if (prepare(db,
            "UPDATE users SET used_bytes = MAX(0, used_bytes + ?1) "
            "WHERE id = ?2 AND (?1 <= 0 OR quota_bytes < 0 "
            "                   OR ?1 <= quota_bytes - used_bytes);",
            &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, delta);
    sqlite3_bind_int64(st, 2, user_id);
    result = step_done(db, st, "add used_bytes");
    if (result != DB_OK || sqlite3_changes(db) > 0)
        return result;

    result = db_user_get_by_id(db, user_id, &user);
    return result == DB_OK ? DB_ERR_QUOTA : result;
}

int db_user_delete(sqlite3 *db, int64_t user_id, int64_t actor_id)
{
    sqlite3_stmt *st;
    int result;

    if (user_id == actor_id)
        return DB_ERR_FORBIDDEN;

    /* 「非最後一位 admin」的判斷放在 DELETE 條件內，維持原子性 */
    if (prepare(db,
            "DELETE FROM users WHERE id = ?1 AND (role <> 'admin' OR "
            "(SELECT COUNT(*) FROM users WHERE role = 'admin') > 1);",
            &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, user_id);
    result = step_done(db, st, "delete user");
    if (result != DB_OK || sqlite3_changes(db) > 0)
        return result;

    {
        db_user_t user;
        result = db_user_get_by_id(db, user_id, &user);
    }
    return result == DB_OK ? DB_ERR_FORBIDDEN : result;
}

int db_user_each_object_key(sqlite3 *db, int64_t user_id,
                            db_object_key_cb cb, void *ctx)
{
    sqlite3_stmt *st;
    int rc, result = DB_OK;

    if (!cb)
        return DB_ERR_INVALID;
    if (prepare(db, "SELECT object_key FROM files WHERE user_id = ?1;",
                &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, user_id);
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (cb((const char *)sqlite3_column_text(st, 0), ctx) != 0)
            break;
    }
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        result = fail(db, "list object keys");
    sqlite3_finalize(st);
    return result;
}

/* ------------------------------------------------------------------ */
/* 授權                                                                */
/* ------------------------------------------------------------------ */
int db_file_can_read(sqlite3 *db, int64_t file_id, int64_t user_id, int *out_allowed)
{
    sqlite3_stmt *st;
    int rc, result = DB_OK;

    if (!out_allowed)
        return DB_ERR_INVALID;
    *out_allowed = 0;   /* 任何錯誤路徑都視為拒絕 */

    if (prepare(db,
            "SELECT f.user_id = ?2 OR f.visibility = 'public_members' OR "
            "(f.visibility = 'shared' AND EXISTS "
            "  (SELECT 1 FROM file_permissions p "
            "   WHERE p.file_id = f.id AND p.grantee_user_id = ?2)) "
            "FROM files f WHERE f.id = ?1;", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, file_id);
    sqlite3_bind_int64(st, 2, user_id);

    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW)
        *out_allowed = sqlite3_column_int(st, 0);
    else if (rc == SQLITE_DONE)
        result = DB_ERR_NOT_FOUND;
    else
        result = fail(db, "file acl");
    sqlite3_finalize(st);
    return result;
}

/* ------------------------------------------------------------------ */
/* 稽核日誌                                                            */
/* ------------------------------------------------------------------ */
static void bind_optional_id(sqlite3_stmt *st, int idx, int64_t id)
{
    if (id > 0)
        sqlite3_bind_int64(st, idx, id);
    else
        sqlite3_bind_null(st, idx);
}

static void bind_text_or(sqlite3_stmt *st, int idx, const char *text,
                         const char *fallback)
{
    sqlite3_bind_text(st, idx, text ? text : fallback, -1, SQLITE_TRANSIENT);
}

int db_audit_log(sqlite3 *db, const db_audit_t *e)
{
    sqlite3_stmt *st;

    if (!e || !e->action)
        return DB_ERR_INVALID;
    if (prepare(db,
            "INSERT INTO audit_logs (user_id, username, action, target_type, "
            "target_id, detail, ip_addr, status) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    bind_optional_id(st, 1, e->user_id);
    bind_text_or(st, 2, e->username, "");
    bind_text_or(st, 3, e->action, "");
    bind_text_or(st, 4, e->target_type, "");
    bind_optional_id(st, 5, e->target_id);
    bind_text_or(st, 6, e->detail, "");
    bind_text_or(st, 7, e->ip_addr, "");
    bind_text_or(st, 8, e->status, "SUCCESS");
    return step_done(db, st, "audit log");
}

int db_file_get_owner(sqlite3 *db, int64_t file_id, int64_t *out_owner_id)
{
    sqlite3_stmt *st;
    int rc, result = DB_OK;

    if (!out_owner_id)
        return DB_ERR_INVALID;
    if (prepare(db, "SELECT user_id FROM files WHERE id = ?1;", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_int64(st, 1, file_id);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW)
        *out_owner_id = sqlite3_column_int64(st, 0);
    else if (rc == SQLITE_DONE)
        result = DB_ERR_NOT_FOUND;
    else
        result = fail(db, "file owner");
    sqlite3_finalize(st);
    return result;
}

int db_audit_count_failed_logins(sqlite3 *db, const char *username,
                                 const char *ip_addr, int window_seconds,
                                 int *out_count)
{
    sqlite3_stmt *st;
    int result = DB_OK;

    if (!username || !out_count || window_seconds <= 0)
        return DB_ERR_INVALID;
    if (prepare(db,
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'AUTH_LOGIN' "
            /* 不分大小寫計數，否則換大小寫就能繞過鎖定 */
            "AND status = 'FAILURE' AND username = ?1 COLLATE NOCASE "
            "AND ip_addr = ?2 "
            "AND created_at > datetime('now', '-' || ?3 || ' seconds');",
            &st) != DB_OK)
        return DB_ERR_INTERNAL;

    bind_text_or(st, 1, username, "");
    bind_text_or(st, 2, ip_addr, "");
    sqlite3_bind_int(st, 3, window_seconds);
    if (sqlite3_step(st) == SQLITE_ROW)
        *out_count = sqlite3_column_int(st, 0);
    else
        result = fail(db, "count failed logins");
    sqlite3_finalize(st);
    return result;
}

/* ------------------------------------------------------------------ */
/* JSON                                                                */
/* ------------------------------------------------------------------ */
int db_json_get_string(sqlite3 *db, const char *json, int json_len,
                       const char *path, char *out, size_t out_size)
{
    sqlite3_stmt *st;
    int result = DB_ERR_INVALID;

    if (!json || json_len <= 0 || !path || !out || out_size == 0)
        return DB_ERR_INVALID;
    out[0] = '\0';

    /* 巢狀 CASE：JSON 不合法時不會執行 json_type，避免報錯 */
    if (prepare(db,
            "SELECT CASE WHEN json_valid(?1) THEN "
            "CASE WHEN json_type(?1, ?2) = 'text' "
            "THEN json_extract(?1, ?2) END END;", &st) != DB_OK)
        return DB_ERR_INTERNAL;

    sqlite3_bind_text(st, 1, json, json_len, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, path, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_type(st, 0) == SQLITE_TEXT) {
        const char *text = (const char *)sqlite3_column_text(st, 0);
        size_t bytes = (size_t)sqlite3_column_bytes(st, 0);

        if (text && bytes < out_size && strlen(text) == bytes) {
            memcpy(out, text, bytes + 1);
            result = DB_OK;
        }
    }
    sqlite3_finalize(st);
    return result;
}
