/*
 * 登入 + 授權整合測試（:memory: 資料庫 + 單行程假 session 表）
 *
 * 在 repo 根目錄執行：
 *   gcc -Wall -Wextra -Ilib -Iserver -Iserver/handlers tests/test_h_auth.c \
 *       server/handlers/h_auth.c server/authz.c server/auth_crypto.c server/db.c \
 *       -lsqlite3 -lcrypt -o /tmp/test_h_auth && /tmp/test_h_auth
 */
#include "h_auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures = 0;

#define CHECK(cond) do {                                             \
    if (!(cond)) {                                                   \
        printf("FAIL line %d: %s\n", __LINE__, #cond);               \
        failures++;                                                  \
    }                                                                \
} while (0)

/* ---- 假 session 表 ---- */
#define SLOTS 8
static session_entry_t table[SLOTS];

static int fake_add(void *ctx, const session_entry_t *e)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++) {
        if (!table[i].token[0]) {
            table[i] = *e;
            return 0;
        }
    }
    return -1;
}

static int fake_find(void *ctx, const char *token, session_entry_t *out)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++) {
        if (table[i].token[0] && auth_secure_equal(table[i].token, token)) {
            *out = table[i];
            return 0;
        }
    }
    return -1;
}

static void fake_remove(void *ctx, const char *token)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++)
        if (strcmp(table[i].token, token) == 0)
            memset(&table[i], 0, sizeof(table[i]));
}

static void fake_remove_user(void *ctx, int64_t user_id)
{
    int i;
    (void)ctx;
    for (i = 0; i < SLOTS; i++)
        if (table[i].user_id == user_id)
            memset(&table[i], 0, sizeof(table[i]));
}

static const session_store_t store = {
    NULL, fake_add, fake_find, fake_remove, fake_remove_user
};

/* ---- 模擬 Worker：authz_check 後交給 handler ---- */
static auth_env_t env;
static char reply[AUTH_REPLY_MAX];

static ol_status_t call(uint16_t op, const char *token, const char *body)
{
    char payload[512];
    request_ctx_t req;
    size_t n = 0;
    ol_status_t st;

    snprintf(payload, sizeof(payload), "%s%s",
             token ? token : "", body ? body : "");
    reply[0] = '\0';
    st = authz_check(&env, op, (const uint8_t *)payload, strlen(payload), &req);
    if (st != STATUS_OK || OL_OP_CATEGORY(op) != OL_CAT_AUTH)
        return st;
    return h_auth_handle(&env, op, &req, reply, sizeof(reply), &n);
}

static void token_from_reply(char out[AUTH_TOKEN_SIZE])
{
    out[0] = '\0';
    CHECK(db_json_get_string(env.db, reply, (int)strlen(reply),
                             "$.session_token", out, AUTH_TOKEN_SIZE) == DB_OK);
}

#define CRED(u, p) "{\"username\":\"" u "\",\"password\":\"" p "\"}"

/* admin 密碼的環境變數只在需要建立帳號時才有影響 */
static void bootstrap_tests(void)
{
    char path[64], extra[80], too_long[81];

    snprintf(path, sizeof(path), "/tmp/ol_boot_%d.db", (int)getpid());
    memset(too_long, 'p', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = '\0';

    printf("[預期失敗測試] 未設定 OMNILINK_ADMIN_PASSWORD 應拒絕啟動 -> ");
    fflush(stdout);
    unsetenv(AUTH_ADMIN_PASSWORD_ENV);
    CHECK(auth_bootstrap(path) != 0);       /* 空資料庫：未設定密碼要回報失敗 */

    printf("[預期失敗測試] OMNILINK_ADMIN_PASSWORD 過短 (<8) 應拒絕啟動 -> ");
    fflush(stdout);
    setenv(AUTH_ADMIN_PASSWORD_ENV, "short", 1);
    CHECK(auth_bootstrap(path) != 0);       /* 空資料庫：密碼過短要回報失敗 */

    printf("[預期失敗測試] OMNILINK_ADMIN_PASSWORD 過長 (>72) 應拒絕啟動 -> ");
    fflush(stdout);
    setenv(AUTH_ADMIN_PASSWORD_ENV, too_long, 1);
    CHECK(auth_bootstrap(path) != 0);       /* 空資料庫：密碼過長要回報失敗 */

    setenv(AUTH_ADMIN_PASSWORD_ENV, "test-admin-pass", 1);
    CHECK(auth_bootstrap(path) == 0);
    unsetenv(AUTH_ADMIN_PASSWORD_ENV);
    CHECK(auth_bootstrap(path) == 0);       /* 帳號已存在：不受影響 */
    setenv(AUTH_ADMIN_PASSWORD_ENV, too_long, 1);
    CHECK(auth_bootstrap(path) == 0);       /* 帳號已存在：不受影響 */

    unlink(path);
    snprintf(extra, sizeof(extra), "%s-wal", path);
    unlink(extra);
    snprintf(extra, sizeof(extra), "%s-shm", path);
    unlink(extra);
}

int main(void)
{
    char admin[AUTH_TOKEN_SIZE], bob[AUTH_TOKEN_SIZE], amy[AUTH_TOKEN_SIZE];
    char hash[AUTH_HASH_SIZE];
    request_ctx_t req;
    db_user_t u;
    int i;

    env.sessions = &store;
    env.client_ip = "10.0.0.1";
    CHECK(db_open(":memory:", &env.db) == DB_OK);
    if (!env.db)
        return 1;
    CHECK(db_init_schema(env.db) == DB_OK);
    CHECK(auth_hash_password("admin", hash, sizeof(hash)) == 0);
    CHECK(db_seed_admin(env.db, hash) == DB_OK);

    /* 註冊 */
    CHECK(call(OP_AUTH_REGISTER, NULL, CRED("bob", "password1")) == STATUS_OK);
    CHECK(call(OP_AUTH_REGISTER, NULL, CRED("amy", "password2")) == STATUS_OK);
    CHECK(call(OP_AUTH_REGISTER, NULL, CRED("bob", "password1")) == STATUS_ERR_CONFLICT);
    CHECK(call(OP_AUTH_REGISTER, NULL, CRED("Admin", "password1")) == STATUS_ERR_CONFLICT);
    CHECK(call(OP_AUTH_REGISTER, NULL, CRED("x y", "password1")) == STATUS_ERR_INVALID_PACKET);
    CHECK(call(OP_AUTH_REGISTER, NULL, CRED("carl", "short")) == STATUS_ERR_INVALID_PACKET);
    CHECK(call(OP_AUTH_REGISTER, NULL, "not json") == STATUS_ERR_INVALID_PACKET);
    CHECK(call(OP_AUTH_REGISTER, NULL, "{\"username\":123}") == STATUS_ERR_INVALID_PACKET);
    CHECK(call(OP_AUTH_REGISTER, NULL,
          "{\"username\":\"mal\",\"password\":\"password3\",\"role\":\"admin\"}") == STATUS_OK);
    CHECK(db_user_get_by_name(env.db, "mal", &u) == DB_OK &&
          strcmp(u.role, "member") == 0);

    /* 登入 */
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("admin", "admin")) == STATUS_OK);
    token_from_reply(admin);
    CHECK(strstr(reply, "password") == NULL);
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("bob", "password1")) == STATUS_OK);
    token_from_reply(bob);
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("nobody", "password1")) == STATUS_ERR_UNAUTHORIZED);
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("BOB", "password1")) == STATUS_OK);
    CHECK(strstr(reply, "\"username\":\"bob\"") != NULL);   /* 回傳註冊時的寫法 */

    /* 授權 */
    CHECK(call(OP_PING, NULL, NULL) == STATUS_OK);
    CHECK(call(OP_AUTH_ME, bob, NULL) == STATUS_OK);
    CHECK(strstr(reply, "\"username\":\"bob\"") != NULL);
    CHECK(call(OP_AUTH_ME, NULL, NULL) == STATUS_ERR_UNAUTHORIZED);
    CHECK(call(OP_ADMIN_USERS_LIST, bob, NULL) == STATUS_ERR_FORBIDDEN);
    CHECK(call(OP_ADMIN_USERS_LIST, admin, NULL) == STATUS_OK);
    CHECK(call(0x9999, admin, NULL) == STATUS_ERR_INVALID_PACKET);

    /* 登出後 token 失效 */
    CHECK(call(OP_AUTH_LOGOUT, bob, NULL) == STATUS_OK);
    CHECK(call(OP_AUTH_ME, bob, NULL) == STATUS_ERR_UNAUTHORIZED);

    /* 過期 */
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("bob", "password1")) == STATUS_OK);
    token_from_reply(bob);
    for (i = 0; i < SLOTS; i++)
        if (strcmp(table[i].token, bob) == 0)
            table[i].expires_at = 0;
    CHECK(call(OP_AUTH_ME, bob, NULL) == STATUS_ERR_UNAUTHORIZED);

    /* 檔案 ACL：bob(id=2) 擁有檔案 1 */
    CHECK(sqlite3_exec(env.db,
        "INSERT INTO files (id, user_id, uuid, filename, object_key) "
        "VALUES (1, 2, 'u1', 'a.txt', 'k1');", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("amy", "password2")) == STATUS_OK);
    token_from_reply(amy);
    CHECK(authz_check(&env, OP_FILE_DOWNLOAD, (const uint8_t *)amy,
                      AUTHZ_TOKEN_LEN, &req) == STATUS_OK);
    CHECK(authz_file_read(&env, &req, 1) == STATUS_ERR_FORBIDDEN);
    CHECK(authz_file_modify(&env, &req, 1) == STATUS_ERR_FORBIDDEN);
    CHECK(authz_file_share(&env, &req, 1) == STATUS_ERR_FORBIDDEN);
    CHECK(authz_file_read(&env, &req, 99) == STATUS_ERR_NOT_FOUND);
    /* admin 可查看與管理分享，但不可改動他人的檔案 */
    CHECK(authz_check(&env, OP_FILE_DOWNLOAD, (const uint8_t *)admin,
                      AUTHZ_TOKEN_LEN, &req) == STATUS_OK);
    CHECK(authz_file_read(&env, &req, 1) == STATUS_OK);
    CHECK(authz_file_share(&env, &req, 1) == STATUS_OK);
    CHECK(authz_file_modify(&env, &req, 1) == STATUS_ERR_FORBIDDEN);
    CHECK(authz_file_modify(&env, &req, 99) == STATUS_ERR_NOT_FOUND);
    /* 擁有者兩者皆可 */
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("bob", "password1")) == STATUS_OK);
    token_from_reply(bob);
    CHECK(authz_check(&env, OP_FILE_DELETE, (const uint8_t *)bob,
                      AUTHZ_TOKEN_LEN, &req) == STATUS_OK);
    CHECK(authz_file_modify(&env, &req, 1) == STATUS_OK);
    CHECK(authz_file_share(&env, &req, 1) == STATUS_OK);

    /* 使用者被刪除後，舊 token 立即失效 */
    CHECK(db_user_delete(env.db, 3, 1) == DB_OK);
    CHECK(call(OP_AUTH_ME, amy, NULL) == STATUS_ERR_UNAUTHORIZED);

    /* 連續失敗鎖定：同帳號 + 同 IP，換大小寫不能繞過 */
    for (i = 0; i < AUTH_LOGIN_MAX_FAILURES; i++)
        CHECK(call(OP_AUTH_LOGIN, NULL,
                   i % 2 ? CRED("BOB", "wrongpass") : CRED("bob", "wrongpass"))
              == STATUS_ERR_UNAUTHORIZED);
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("Bob", "password1")) == STATUS_ERR_FORBIDDEN);
    env.client_ip = "10.0.0.2";
    CHECK(call(OP_AUTH_LOGIN, NULL, CRED("bob", "password1")) == STATUS_OK);

    db_close(env.db);
    bootstrap_tests();
    printf(failures ? "%d check(s) failed\n" : "all h_auth tests passed\n", failures);
    return failures != 0;
}
