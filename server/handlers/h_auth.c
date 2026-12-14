#include "h_auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* JSON escape 後可能較長，單一請求 body 給足夠上限即可 */
#define AUTH_BODY_MAX  4096

typedef struct {
    char username[AUTH_USERNAME_MAX + 1];
    char password[AUTH_PASSWORD_MAX + 1];
} credentials_t;

static int read_credentials(const auth_env_t *env, const request_ctx_t *req,
                            credentials_t *c)
{
    const char *json = (const char *)req->body;
    int len;

    if (!json || req->body_len == 0 || req->body_len > AUTH_BODY_MAX)
        return -1;
    len = (int)req->body_len;

    if (db_json_get_string(env->db, json, len, "$.username",
                           c->username, sizeof(c->username)) != DB_OK ||
        db_json_get_string(env->db, json, len, "$.password",
                           c->password, sizeof(c->password)) != DB_OK)
        return -1;
    return 0;
}

static void audit(const auth_env_t *env, int64_t user_id, const char *username,
                  const char *action, const char *status)
{
    db_audit_t entry = {
        .user_id  = user_id,
        .username = username,
        .action   = action,
        .ip_addr  = env->client_ip,
        .status   = status,
    };

    /* 寫入失敗已由 db 層記錄到 stderr，不影響請求結果 */
    (void)db_audit_log(env->db, &entry);
}

/* 將查詢結果（單一 JSON 文字欄位）寫入 out；會 finalize st */
static ol_status_t write_json(sqlite3_stmt *st, char *out, size_t out_size,
                              size_t *out_len)
{
    ol_status_t status = STATUS_ERR_INTERNAL;

    if (sqlite3_step(st) == SQLITE_ROW) {
        const char *text = (const char *)sqlite3_column_text(st, 0);
        size_t n = (size_t)sqlite3_column_bytes(st, 0);

        if (text && n < out_size) {
            memcpy(out, text, n + 1);
            *out_len = n;
            status = STATUS_OK;
        }
    }
    sqlite3_finalize(st);
    return status;
}

#define USER_JSON \
    "json_object('id', id, 'username', username, 'role', role, " \
    "'used_bytes', used_bytes, 'quota_bytes', quota_bytes)"

static ol_status_t do_register(const auth_env_t *env, const request_ctx_t *req,
                               char *out, size_t out_size, size_t *out_len)
{
    credentials_t c;
    char hash[AUTH_HASH_SIZE];
    int64_t id = 0;
    int rc, n;

    if (read_credentials(env, req, &c) != 0 ||
        !auth_username_valid(c.username) || !auth_password_valid(c.password)) {
        explicit_bzero(&c, sizeof(c));
        return STATUS_ERR_INVALID_PACKET;
    }

    rc = auth_hash_password(c.password, hash, sizeof(hash));
    explicit_bzero(c.password, sizeof(c.password));
    if (rc != 0)
        return STATUS_ERR_INTERNAL;

    /* 角色固定為 member，忽略 Client 傳入的任何 role */
    rc = db_user_create(env->db, c.username, hash, DB_ROLE_MEMBER, &id);
    if (rc == DB_ERR_CONFLICT)
        return STATUS_ERR_CONFLICT;
    if (rc != DB_OK)
        return STATUS_ERR_INTERNAL;

    n = snprintf(out, out_size, "{\"user_id\":%lld}", (long long)id);
    if (n < 0 || (size_t)n >= out_size)
        return STATUS_ERR_INTERNAL;
    *out_len = (size_t)n;
    return STATUS_OK;
}

static ol_status_t do_login(const auth_env_t *env, const request_ctx_t *req,
                            char *out, size_t out_size, size_t *out_len)
{
    credentials_t c;
    db_user_t user;
    session_entry_t session;
    sqlite3_stmt *st;
    ol_status_t status;
    int rc, failures = 0, verified;

    if (read_credentials(env, req, &c) != 0) {
        explicit_bzero(&c, sizeof(c));
        return STATUS_ERR_INVALID_PACKET;
    }

    if (db_audit_count_failed_logins(env->db, c.username, env->client_ip,
                                     AUTH_LOGIN_WINDOW_SECONDS,
                                     &failures) != DB_OK) {
        explicit_bzero(&c, sizeof(c));
        return STATUS_ERR_INTERNAL;
    }
    if (failures >= AUTH_LOGIN_MAX_FAILURES) {
        explicit_bzero(&c, sizeof(c));
        return STATUS_ERR_FORBIDDEN;
    }

    rc = db_user_get_by_name(env->db, c.username, &user);
    if (rc != DB_OK && rc != DB_ERR_NOT_FOUND) {
        explicit_bzero(&c, sizeof(c));
        return STATUS_ERR_INTERNAL;
    }
    verified = auth_verify_password(c.password,
                                    rc == DB_OK ? user.password_hash : NULL);
    explicit_bzero(c.password, sizeof(c.password));

    if (!verified) {
        audit(env, 0, c.username, "AUTH_LOGIN", "FAILURE");
        return STATUS_ERR_UNAUTHORIZED;
    }

    memset(&session, 0, sizeof(session));
    if (auth_generate_token(session.token) != 0)
        return STATUS_ERR_INTERNAL;
    session.user_id = user.id;
    snprintf(session.role, sizeof(session.role), "%s", user.role);
    session.expires_at = (int64_t)time(NULL) + SESSION_TTL_SECONDS;

    if (sqlite3_prepare_v2(env->db,
            "SELECT json_object('session_token', ?1, 'user', " USER_JSON ") "
            "FROM users WHERE id = ?2;", -1, &st, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(st, 1, session.token, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, user.id);
    status = write_json(st, out, out_size, out_len);
    if (status != STATUS_OK)
        return status;

    /* 回應組好後才登記 session，避免留下 Client 拿不到的 session */
    if (env->sessions->add(env->sessions->ctx, &session) != 0) {
        *out_len = 0;
        return STATUS_ERR_INTERNAL;
    }
    audit(env, user.id, user.username, "AUTH_LOGIN", "SUCCESS");
    return STATUS_OK;
}

static ol_status_t do_logout(const auth_env_t *env, const request_ctx_t *req)
{
    env->sessions->remove(env->sessions->ctx, req->token);
    audit(env, req->user_id, req->username, "AUTH_LOGOUT", "SUCCESS");
    return STATUS_OK;
}

static ol_status_t do_me(const auth_env_t *env, const request_ctx_t *req,
                         char *out, size_t out_size, size_t *out_len)
{
    sqlite3_stmt *st;

    if (sqlite3_prepare_v2(env->db,
            "SELECT " USER_JSON " FROM users WHERE id = ?1;",
            -1, &st, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(st, 1, req->user_id);
    return write_json(st, out, out_size, out_len);
}

ol_status_t h_auth_handle(const auth_env_t *env, uint16_t opcode,
                          const request_ctx_t *req,
                          char *out, size_t out_size, size_t *out_len)
{
    if (!env || !req || !out || !out_len || out_size < AUTH_REPLY_MAX)
        return STATUS_ERR_INTERNAL;
    *out_len = 0;
    out[0] = '\0';

    switch (opcode) {
    case OP_AUTH_REGISTER:
        return do_register(env, req, out, out_size, out_len);
    case OP_AUTH_LOGIN:
        return do_login(env, req, out, out_size, out_len);
    case OP_AUTH_LOGOUT:
    case OP_AUTH_ME:
        if (req->user_id <= 0)
            return STATUS_ERR_UNAUTHORIZED;
        return opcode == OP_AUTH_LOGOUT
                   ? do_logout(env, req)
                   : do_me(env, req, out, out_size, out_len);
    default:
        return STATUS_ERR_INVALID_PACKET;
    }
}

/* 建立預設管理員；只在 users 為空時呼叫 */
static int create_admin(sqlite3 *db)
{
    const char *password = getenv(AUTH_ADMIN_PASSWORD_ENV);
    char hash[AUTH_HASH_SIZE];

    if (!password || !*password) {
        fprintf(stderr, "[auth] 無法建立 admin：請於 .env 設定 %s（%d–%d bytes）\n",
                AUTH_ADMIN_PASSWORD_ENV, AUTH_PASSWORD_MIN, AUTH_PASSWORD_MAX);
        return -1;
    }
    if (!auth_password_valid(password) ||
        auth_hash_password(password, hash, sizeof(hash)) != 0) {
        fprintf(stderr, "[auth] 無法建立 admin：%s 長度須為 %d–%d bytes\n",
                AUTH_ADMIN_PASSWORD_ENV, AUTH_PASSWORD_MIN, AUTH_PASSWORD_MAX);
        return -1;
    }
    return db_seed_admin(db, hash) == DB_OK ? 0 : -1;
}

int auth_bootstrap(const char *db_path)
{
    sqlite3 *db = NULL;
    int has_users = 0;
    int result = -1;

    if (db_open(db_path, &db) != DB_OK)
        return -1;
    if (db_init_schema(db) == DB_OK && db_has_users(db, &has_users) == DB_OK)
        result = has_users ? 0 : create_admin(db);
    db_close(db);
    return result;
}
