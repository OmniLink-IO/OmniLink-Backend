/*
 * Admin 監控面板與稽核日誌查詢（h_admin.c）單元與 TCP 協定整合測試
 *
 * 執行方式：
 *   make test-admin
 */
#define _POSIX_C_SOURCE 200809L

#include "audit.h"
#include "auth_crypto.h"
#include "db.h"
#include "handlers/h_admin.h"
#include "ipc.h"
#include "logger.h"
#include "protocol.h"
#include "sock_wrap.h"
#include "storage_minio.h"
#include "worker.h"

#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int minio_load_config_from_env(minio_config_t *cfg)
{
    (void)cfg;
    return -1;
}

int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    (void)cfg;
    (void)key;
    return -1;
}

static ol_status_t call_admin(const auth_env_t *env, int64_t user_id,
                              const char *role, uint16_t opcode,
                              const char *json, char *out_buf, size_t out_size)
{
    ol_header_t hdr = { .opcode = opcode };
    request_ctx_t req = { 0 };
    worker_reply_t reply = { 0 };
    ol_status_t status;

    req.user_id = user_id;
    snprintf(req.role, sizeof(req.role), "%s", role ? role : "");
    if (json) {
        req.body = (const uint8_t *)json;
        req.body_len = strlen(json);
    }

    status = h_admin_handle(env, -1, &hdr, &req, &reply);
    if (out_buf && out_size > 0) {
        if (reply.data && reply.len < out_size) {
            memcpy(out_buf, reply.data, reply.len);
            out_buf[reply.len] = '\0';
        } else {
            out_buf[0] = '\0';
        }
    }
    free(reply.data);
    return status;
}

static void test_admin_unit(void)
{
    sqlite3 *db = NULL;
    session_store_t store;
    auth_env_t env = { 0 };
    char reply[8192];
    session_entry_t s1 = { .user_id = 1, .role = "admin" };
    session_entry_t s2 = { .user_id = 2, .role = "member" };
    session_entry_t s3 = { .user_id = 2, .role = "member" };

    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    assert(ipc_init(&store) == 0);

    env.db = db;
    env.sessions = &store;
    env.client_ip = "127.0.0.1";

    assert(sqlite3_exec(db,
        "INSERT INTO users(id,username,password_hash,role,quota_bytes,used_bytes) VALUES"
        " (1,'admin','h','admin',53687091200,100),"
        " (2,'alice','h','member',5368709120,2048);"
        "INSERT INTO files(id,user_id,uuid,filename,object_key,size,visibility) VALUES"
        " (1,1,'u1','a.txt','users/1/u1',100,'private'),"
        " (2,2,'u2','b.pdf','users/2/u2',2048,'private');"
        "INSERT INTO audit_logs(id,user_id,username,action,target_type,target_id,detail,ip_addr,status,created_at) VALUES"
        " (1,1,'admin','AUTH_LOGIN','user',1,'login ok','127.0.0.1','SUCCESS','2026-12-15 10:00:00'),"
        " (2,2,'alice','FILE_UPLOAD','file',2,'b.pdf','127.0.0.1','SUCCESS','2026-12-16 09:00:00'),"
        " (3,2,'alice','FILE_UPLOAD_REJECTED','file',NULL,'bad ext','127.0.0.1','FAILURE','2026-12-16 10:00:00'),"
        " (4,NULL,'','PKT_CHECKSUM_ERR','packet',NULL,'crc','10.0.0.2','FAILURE','2026-12-16 11:00:00');",
        NULL, NULL, NULL) == SQLITE_OK);

    /* 1. RBAC 驗證 */
    assert(call_admin(&env, 0, "",       OP_ADMIN_AUDIT_LOGS,    NULL, NULL, 0) == STATUS_ERR_UNAUTHORIZED);
    assert(call_admin(&env, 2, "member", OP_ADMIN_AUDIT_LOGS,    NULL, NULL, 0) == STATUS_ERR_FORBIDDEN);
    assert(call_admin(&env, 2, "member", OP_ADMIN_STORAGE_STATS, NULL, NULL, 0) == STATUS_ERR_FORBIDDEN);
    puts("1. Admin RBAC 權限防護通過");

    /* 2. 即時上線人數與全站統計 */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_STORAGE_STATS, NULL,
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"online_users\":0") != NULL);
    assert(strstr(reply, "\"total_users\":2") != NULL);
    assert(strstr(reply, "\"total_files\":2") != NULL);
    assert(strstr(reply, "\"total_used_bytes\":2148") != NULL);

    snprintf(s1.token, sizeof(s1.token), "%064d", 1);
    snprintf(s2.token, sizeof(s2.token), "%064d", 2);
    snprintf(s3.token, sizeof(s3.token), "%064d", 3);
    s1.expires_at = s2.expires_at = s3.expires_at = (int64_t)time(NULL) + 3600;
    assert(store.add(store.ctx, &s1) == 0);
    assert(store.add(store.ctx, &s2) == 0);
    assert(store.add(store.ctx, &s3) == 0); /* 同一帳號登入第二台裝置仍只計 1 人 */

    assert(call_admin(&env, 1, "admin", OP_ADMIN_STORAGE_STATS, "{}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"online_users\":2") != NULL);
    assert(strstr(reply, "\"username\":\"alice\"") != NULL);
    puts("2. 即時上線人數（跨裝置去重）與空間統計通過");

    /* 3. 稽核日誌查詢、分頁與多條件篩選 */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS, NULL,
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"total\":4") != NULL);
    assert(strstr(reply, "\"page\":1") != NULL);
    assert(strstr(reply, "\"limit\":50") != NULL);

    /* 分頁 */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "{\"page\":2,\"limit\":2}", reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"total\":4") != NULL);
    assert(strstr(reply, "\"page\":2") != NULL);
    assert(strstr(reply, "\"limit\":2") != NULL);
    assert(strstr(reply, "FILE_UPLOAD\"") != NULL);
    assert(strstr(reply, "PKT_CHECKSUM_ERR") == NULL);

    /* 依 user_id + status 篩選 */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "{\"user_id\":2,\"status\":\"FAILURE\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"total\":1") != NULL);
    assert(strstr(reply, "FILE_UPLOAD_REJECTED") != NULL);

    /* 依 action 篩選 */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "{\"action\":\"PKT_CHECKSUM_ERR\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"total\":1") != NULL);
    assert(strstr(reply, "\"user_id\":null") != NULL);

    /* 依時間區間篩選（YYYY-MM-DD 自動包含當日 23:59:59） */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "{\"start_time\":\"2026-12-16\",\"end_time\":\"2026-12-16\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"total\":3") != NULL);
    assert(strstr(reply, "AUTH_LOGIN") == NULL);

    /* 不合法篩選參數 */
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "{\"page\":0}", NULL, 0) == STATUS_ERR_INVALID_PACKET);
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "{\"status\":\"BAD\"}", NULL, 0) == STATUS_ERR_INVALID_PACKET);
    assert(call_admin(&env, 1, "admin", OP_ADMIN_AUDIT_LOGS,
                      "not-json", NULL, 0) == STATUS_ERR_INVALID_PACKET);
    puts("3. 稽核日誌查詢、分頁與條件篩選通過");

    ipc_destroy(&store);
    db_close(db);
}

static void send_auth_req(int fd, uint16_t opcode, const char *token,
                          const char *json, ol_header_t *out_hdr,
                          char *out_body, size_t out_size)
{
    uint8_t buf[4096];
    size_t body_len = json ? strlen(json) : 0;
    size_t total = AUTHZ_TOKEN_LEN + body_len;
    uint8_t *payload = NULL;

    assert(total <= sizeof(buf));
    memcpy(buf, token, AUTHZ_TOKEN_LEN);
    if (body_len > 0)
        memcpy(buf + AUTHZ_TOKEN_LEN, json, body_len);

    assert(proto_send(fd, opcode, 0, 0, buf, total) == PROTO_OK);
    assert(proto_recv(fd, out_hdr, &payload) == PROTO_OK);
    if (out_body && out_size > 0) {
        if (payload && out_hdr->length < out_size) {
            memcpy(out_body, payload, out_hdr->length);
            out_body[out_hdr->length] = '\0';
        } else {
            out_body[0] = '\0';
        }
    }
    free(payload);
}

static void extract_token(const char *json, char *token_out)
{
    const char *p = strstr(json, "\"session_token\":\"");
    assert(p != NULL);
    p += strlen("\"session_token\":\"");
    memcpy(token_out, p, AUTHZ_TOKEN_LEN);
    token_out[AUTHZ_TOKEN_LEN] = '\0';
}

static void test_admin_over_tcp(void)
{
    char db_path[] = "/tmp/omnilink-admin-tcp-XXXXXX";
    int tmp_fd = mkstemp(db_path);
    sqlite3 *db = NULL;
    char hash[AUTH_HASH_SIZE];
    int listen_fd, port, client_fd;
    pid_t pid;
    session_store_t store;
    ol_header_t hdr;
    uint8_t *payload = NULL;
    char admin_token[AUTH_TOKEN_SIZE], bob_token[AUTH_TOKEN_SIZE];
    char body[4096];

    assert(tmp_fd >= 0);
    close(tmp_fd);

    assert(db_open(db_path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    assert(auth_hash_password("secret123", hash, sizeof(hash)) == 0);
    assert(db_seed_admin(db, hash) == DB_OK);
    assert(db_user_create(db, "bob", hash, DB_ROLE_MEMBER, NULL) == DB_OK);
    db_close(db);

    assert(ipc_init(&store) == 0);
    listen_fd = sock_listen("127.0.0.1", 0, 16);
    assert(listen_fd >= 0);
    port = sock_local_port(listen_fd);
    assert(port > 0);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        worker_config_t cfg = {
            .db_path = db_path,
            .sessions = &store,
            .idle_timeout_sec = 30
        };
        assert(worker_register(OL_CAT_ADMIN, h_admin_handle) == 0);
        _exit(worker_run(listen_fd, &cfg) == 0 ? 0 : 1);
    }

    sock_close(listen_fd);
    client_fd = sock_connect("127.0.0.1", (uint16_t)port);
    assert(client_fd >= 0);
    assert(sock_set_timeouts(client_fd, 5, 5) == 0);

    /* admin 與 bob 各自登入，將產生 2 筆 AUTH_LOGIN 日誌且 online_users 應為 2 */
    assert(proto_send(client_fd, OP_AUTH_LOGIN, 0, 0,
                      "{\"username\":\"admin\",\"password\":\"secret123\"}",
                      44) == PROTO_OK);
    assert(proto_recv(client_fd, &hdr, &payload) == PROTO_OK);
    assert(hdr.status == STATUS_OK);
    extract_token((const char *)payload, admin_token);
    free(payload);

    assert(proto_send(client_fd, OP_AUTH_LOGIN, 0, 0,
                      "{\"username\":\"bob\",\"password\":\"secret123\"}",
                      42) == PROTO_OK);
    assert(proto_recv(client_fd, &hdr, &payload) == PROTO_OK);
    assert(hdr.status == STATUS_OK);
    extract_token((const char *)payload, bob_token);
    free(payload);

    /* 一般成員呼叫 Admin OpCode 必須回 FORBIDDEN */
    send_auth_req(client_fd, OP_ADMIN_AUDIT_LOGS, bob_token,
                  NULL, &hdr, body, sizeof(body));
    assert(hdr.status == STATUS_ERR_FORBIDDEN);

    /* Admin 查詢統計（online_users 應為 2） */
    send_auth_req(client_fd, OP_ADMIN_STORAGE_STATS, admin_token,
                  NULL, &hdr, body, sizeof(body));
    assert(hdr.status == STATUS_OK);
    assert(strstr(body, "\"online_users\":2") != NULL);

    /* Admin 查詢日誌（應有 2 筆 AUTH_LOGIN） */
    send_auth_req(client_fd, OP_ADMIN_AUDIT_LOGS, admin_token,
                  "{\"action\":\"AUTH_LOGIN\",\"limit\":10}",
                  &hdr, body, sizeof(body));
    assert(hdr.status == STATUS_OK);
    assert(strstr(body, "\"total\":2") != NULL);
    assert(strstr(body, "\"username\":\"bob\"") != NULL);

    sock_close(client_fd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    ipc_destroy(&store);

    unlink(db_path);
    {
        char aux[128];
        snprintf(aux, sizeof(aux), "%s-wal", db_path);
        unlink(aux);
        snprintf(aux, sizeof(aux), "%s-shm", db_path);
        unlink(aux);
    }
    puts("4. TCP Binary Protocol Admin 監控與日誌查詢測試通過");
}

int main(void)
{
    logger_init(OL_LOG_WARN);
    test_admin_unit();
    test_admin_over_tcp();
    puts("all admin monitoring & audit query tests passed");
    return 0;
}
