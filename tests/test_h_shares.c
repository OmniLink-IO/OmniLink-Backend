/*
 * 檔案分享與存取權限（h_shares.c）單元與 TCP 協定整合測試
 *
 * 執行方式：
 *   make test-shares
 */
#define _POSIX_C_SOURCE 200809L

#include "audit.h"
#include "auth_crypto.h"
#include "authz.h"
#include "db.h"
#include "handlers/h_shares.h"
#include "ipc.h"
#include "logger.h"
#include "protocol.h"
#include "sock_wrap.h"
#include "worker.h"

#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int query_int(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *stmt = NULL;
    int val = -1;

    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);
    val = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return val;
}

static void query_text(sqlite3 *db, const char *sql, char *out, size_t out_size)
{
    sqlite3_stmt *stmt = NULL;
    const unsigned char *text;

    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);
    text = sqlite3_column_text(stmt, 0);
    snprintf(out, out_size, "%s", text ? (const char *)text : "");
    sqlite3_finalize(stmt);
}

static ol_status_t call_share(const auth_env_t *env, int64_t user_id,
                              const char *username, const char *role,
                              uint16_t opcode, const char *json,
                              char *out_buf, size_t out_size)
{
    ol_header_t hdr = { .opcode = opcode };
    request_ctx_t req = { 0 };
    worker_reply_t reply = { 0 };
    ol_status_t status;

    req.user_id = user_id;
    snprintf(req.username, sizeof(req.username), "%s", username ? username : "");
    snprintf(req.role, sizeof(req.role), "%s", role ? role : "member");
    if (json) {
        req.body = (const uint8_t *)json;
        req.body_len = strlen(json);
    }

    status = h_shares_handle(env, -1, &hdr, &req, &reply);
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

static ol_status_t check_read(const auth_env_t *env, int64_t user_id,
                              const char *role, int64_t file_id)
{
    request_ctx_t req = { 0 };
    req.user_id = user_id;
    snprintf(req.role, sizeof(req.role), "%s", role);
    return authz_file_read(env, &req, file_id);
}

static void test_sharing_unit(void)
{
    sqlite3 *db = NULL;
    session_store_t store;
    auth_env_t env = { 0 };
    char reply[4096];
    char vis[32];

    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    assert(ipc_init(&store) == 0);
    audit_bind_db(db);

    env.db = db;
    env.sessions = &store;
    env.client_ip = "127.0.0.1";

    const char *seed =
        "INSERT INTO users(id,username,password_hash,role) VALUES"
        " (1,'alice','h','member'),"
        " (2,'bob','h','member'),"
        " (3,'carol','h','member'),"
        " (4,'admin','h','admin');"
        "INSERT INTO files(id,user_id,uuid,filename,object_key,size,visibility) VALUES"
        " (1,1,'u1','report.pdf','users/1/u1',2048,'private'),"
        " (2,1,'u2','notes.txt','users/1/u2',512,'private'),"
        " (3,2,'u3','bob.md','users/2/u3',128,'private');";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);

    /* 1. 初始權限（private：僅擁有者與 admin 可讀） */
    assert(check_read(&env, 1, "member", 1) == STATUS_OK);
    assert(check_read(&env, 4, "admin",  1) == STATUS_OK);
    assert(check_read(&env, 2, "member", 1) == STATUS_ERR_FORBIDDEN);
    assert(check_read(&env, 3, "member", 1) == STATUS_ERR_FORBIDDEN);
    assert(check_read(&env, 2, "member", 999) == STATUS_ERR_NOT_FOUND);
    puts("1. private 預設可見性 ACL 驗證通過");

    /* 2. 授予權限失敗案例 */
    assert(call_share(&env, 2, "bob", "member", OP_SHARE_GRANT,
                      "{\"file_id\":1,\"username\":\"carol\"}", NULL, 0) == STATUS_ERR_FORBIDDEN);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":999,\"username\":\"bob\"}", NULL, 0) == STATUS_ERR_NOT_FOUND);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":1,\"username\":\"nobody\"}", NULL, 0) == STATUS_ERR_NOT_FOUND);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":1,\"username\":\"alice\"}", NULL, 0) == STATUS_ERR_INVALID_PACKET);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":1,\"username\":\"bob\",\"permission\":\"editor\"}", NULL, 0) == STATUS_ERR_INVALID_PACKET);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":0,\"username\":\"bob\"}", NULL, 0) == STATUS_ERR_INVALID_PACKET);

    /* 3. 授予權限（username 不分大小寫 + user_id），並自動轉成 shared */
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":1,\"username\":\"Bob\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"visibility\":\"shared\"") != NULL);
    assert(strstr(reply, "\"grantee_username\":\"bob\"") != NULL);
    assert(strstr(reply, "\"permission\":\"viewer\"") != NULL);

    /* 重複授權回 CONFLICT */
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"id\":1,\"user_id\":2}", NULL, 0) == STATUS_ERR_CONFLICT);

    /* 授權第二位使用者 carol（用 user_id） */
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"id\":1,\"user_id\":3}",
                      reply, sizeof(reply)) == STATUS_OK);

    query_text(db, "SELECT visibility FROM files WHERE id=1;", vis, sizeof(vis));
    assert(strcmp(vis, "shared") == 0);
    assert(check_read(&env, 2, "member", 1) == STATUS_OK);
    assert(check_read(&env, 3, "member", 1) == STATUS_OK);
    assert(check_read(&env, 2, "member", 2) == STATUS_ERR_FORBIDDEN);
    puts("2. 授予權限、重複授權擋下、自動標記 shared 與 ACL 放行通過");

    /* 4. 查詢權限清單 & 與我共用 */
    assert(call_share(&env, 2, "bob", "member", OP_SHARE_LIST_PERMS,
                      "{\"file_id\":1}", NULL, 0) == STATUS_ERR_FORBIDDEN);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_LIST_PERMS,
                      "{\"file_id\":1}", reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"username\":\"bob\"") != NULL);
    assert(strstr(reply, "\"username\":\"carol\"") != NULL);

    assert(call_share(&env, 2, "bob", "member", OP_SHARE_WITH_ME,
                      NULL, reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"filename\":\"report.pdf\"") != NULL);
    assert(strstr(reply, "\"owner_username\":\"alice\"") != NULL);
    assert(strstr(reply, "\"size\":2048") != NULL);
    assert(strstr(reply, "\"shared_at\":\"") != NULL);
    assert(strstr(reply, "notes.txt") == NULL);
    assert(strstr(reply, "bob.md") == NULL);

    assert(call_share(&env, 1, "alice", "member", OP_SHARE_WITH_ME,
                      "{}", reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "report.pdf") == NULL);
    puts("3. 查詢權限清單與「與我共用」查詢驗證通過");

    /* 5. 撤銷權限：還有一筆紀錄時保持 shared，全部撤銷後自動恢復 private */
    assert(call_share(&env, 2, "bob", "member", OP_SHARE_REVOKE,
                      "{\"file_id\":1,\"user_id\":3}", NULL, 0) == STATUS_ERR_FORBIDDEN);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_REVOKE,
                      "{\"file_id\":1,\"grantee_user_id\":2}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"visibility\":\"shared\"") != NULL);
    assert(check_read(&env, 2, "member", 1) == STATUS_ERR_FORBIDDEN);
    assert(check_read(&env, 3, "member", 1) == STATUS_OK);

    /* 重複撤銷回 NOT_FOUND */
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_REVOKE,
                      "{\"file_id\":1,\"user_id\":2}", NULL, 0) == STATUS_ERR_NOT_FOUND);

    /* 撤銷最後一位 carol -> 自動恢復為 private */
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_REVOKE,
                      "{\"file_id\":1,\"username\":\"carol\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"visibility\":\"private\"") != NULL);
    query_text(db, "SELECT visibility FROM files WHERE id=1;", vis, sizeof(vis));
    assert(strcmp(vis, "private") == 0);
    assert(check_read(&env, 3, "member", 1) == STATUS_ERR_FORBIDDEN);
    puts("4. 撤銷權限與最後一筆移除後自動恢復 private 通過");

    /* 6. public_members 可見性切換與 Admin 權限 */
    assert(call_share(&env, 2, "bob", "member", OP_SHARE_SET_VISIBILITY,
                      "{\"file_id\":2,\"visibility\":\"public_members\"}", NULL, 0) == STATUS_ERR_FORBIDDEN);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_SET_VISIBILITY,
                      "{\"file_id\":2,\"visibility\":\"invalid\"}", NULL, 0) == STATUS_ERR_INVALID_PACKET);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_SET_VISIBILITY,
                      "{\"file_id\":2,\"visibility\":\"public_members\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"visibility\":\"public_members\"") != NULL);
    assert(check_read(&env, 2, "member", 2) == STATUS_OK);
    assert(check_read(&env, 3, "member", 2) == STATUS_OK);

    assert(call_share(&env, 2, "bob", "member", OP_SHARE_WITH_ME,
                      NULL, reply, sizeof(reply)) == STATUS_OK);
    assert(strstr(reply, "\"filename\":\"notes.txt\"") != NULL);

    /* Admin 協助將檔案 2 設回 private */
    assert(call_share(&env, 4, "admin", "admin", OP_SHARE_SET_VISIBILITY,
                      "{\"file_id\":2,\"visibility\":\"private\"}",
                      reply, sizeof(reply)) == STATUS_OK);
    assert(check_read(&env, 2, "member", 2) == STATUS_ERR_FORBIDDEN);
    assert(call_share(&env, 2, "bob", "member", OP_SHARE_WITH_ME,
                      NULL, reply, sizeof(reply)) == STATUS_OK);
    assert(strcmp(reply, "{\"files\":[]}") == 0);

    /* shared -> private 時即使 file_permissions 仍在也不應放行；切回 shared 後恢復 */
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_GRANT,
                      "{\"file_id\":1,\"username\":\"bob\"}", NULL, 0) == STATUS_OK);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_SET_VISIBILITY,
                      "{\"file_id\":1,\"visibility\":\"private\"}", NULL, 0) == STATUS_OK);
    assert(check_read(&env, 2, "member", 1) == STATUS_ERR_FORBIDDEN);
    assert(call_share(&env, 2, "bob", "member", OP_SHARE_WITH_ME,
                      NULL, reply, sizeof(reply)) == STATUS_OK);
    assert(strcmp(reply, "{\"files\":[]}") == 0);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_SET_VISIBILITY,
                      "{\"file_id\":1,\"visibility\":\"shared\"}", NULL, 0) == STATUS_OK);
    assert(check_read(&env, 2, "member", 1) == STATUS_OK);
    assert(call_share(&env, 1, "alice", "member", OP_SHARE_REVOKE,
                      "{\"file_id\":1,\"username\":\"bob\"}", NULL, 0) == STATUS_OK);
    puts("5. public_members 切換與 Admin 代管分享權限通過");

    /* 7. 確認稽核日誌有確實寫入 SHARE_GRANT / SHARE_REVOKE */
    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs WHERE action='SHARE_GRANT' AND status='SUCCESS';") == 3);
    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs WHERE action='SHARE_GRANT' AND status='FAILURE';") == 5);
    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs WHERE action='SHARE_REVOKE' AND status='SUCCESS';") == 3);
    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs WHERE action='SHARE_REVOKE' AND status='FAILURE';") == 2);
    puts("6. SHARE_GRANT / SHARE_REVOKE 稽核日誌驗證通過");

    audit_unbind_db();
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

static void test_sharing_over_tcp(void)
{
    char db_path[] = "/tmp/omnilink-share-tcp-XXXXXX";
    int tmp_fd = mkstemp(db_path);
    sqlite3 *db = NULL;
    char hash[AUTH_HASH_SIZE];
    int listen_fd, port, client_fd;
    pid_t pid;
    session_store_t store;
    ol_header_t hdr;
    uint8_t *payload = NULL;
    char alice_token[AUTH_TOKEN_SIZE], bob_token[AUTH_TOKEN_SIZE];
    char body[2048];

    assert(tmp_fd >= 0);
    close(tmp_fd);

    assert(db_open(db_path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    assert(auth_hash_password("secret123", hash, sizeof(hash)) == 0);
    assert(db_user_create(db, "alice", hash, DB_ROLE_MEMBER, NULL) == DB_OK);
    assert(db_user_create(db, "bob",   hash, DB_ROLE_MEMBER, NULL) == DB_OK);
    assert(sqlite3_exec(db,
        "INSERT INTO files(id,user_id,uuid,filename,object_key,size,visibility) "
        "VALUES (10,1,'u10','tcp_doc.pdf','users/1/u10',4096,'private');",
        NULL, NULL, NULL) == SQLITE_OK);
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
        assert(worker_register(OL_CAT_SHARE, h_shares_handle) == 0);
        _exit(worker_run(listen_fd, &cfg) == 0 ? 0 : 1);
    }

    sock_close(listen_fd);
    client_fd = sock_connect("127.0.0.1", (uint16_t)port);
    assert(client_fd >= 0);
    assert(sock_set_timeouts(client_fd, 5, 5) == 0);

    /* alice 與 bob 各自透過二進位協定登入 */
    assert(proto_send(client_fd, OP_AUTH_LOGIN, 0, 0,
                      "{\"username\":\"alice\",\"password\":\"secret123\"}",
                      44) == PROTO_OK);
    assert(proto_recv(client_fd, &hdr, &payload) == PROTO_OK);
    assert(hdr.status == STATUS_OK);
    extract_token((const char *)payload, alice_token);
    free(payload);

    assert(proto_send(client_fd, OP_AUTH_LOGIN, 0, 0,
                      "{\"username\":\"bob\",\"password\":\"secret123\"}",
                      42) == PROTO_OK);
    assert(proto_recv(client_fd, &hdr, &payload) == PROTO_OK);
    assert(hdr.status == STATUS_OK);
    extract_token((const char *)payload, bob_token);
    free(payload);

    /* alice 透過 TCP 授權 file_id=10 給 bob */
    send_auth_req(client_fd, OP_SHARE_GRANT, alice_token,
                  "{\"file_id\":10,\"username\":\"bob\"}", &hdr, body, sizeof(body));
    assert(hdr.status == STATUS_OK);
    assert(strstr(body, "\"visibility\":\"shared\"") != NULL);

    /* bob 透過 TCP 查詢與我共用 */
    send_auth_req(client_fd, OP_SHARE_WITH_ME, bob_token,
                  NULL, &hdr, body, sizeof(body));
    assert(hdr.status == STATUS_OK);
    assert(strstr(body, "\"filename\":\"tcp_doc.pdf\"") != NULL);
    assert(strstr(body, "\"owner_username\":\"alice\"") != NULL);

    /* alice 透過 TCP 撤銷授權 */
    send_auth_req(client_fd, OP_SHARE_REVOKE, alice_token,
                  "{\"file_id\":10,\"username\":\"bob\"}", &hdr, body, sizeof(body));
    assert(hdr.status == STATUS_OK);
    assert(strstr(body, "\"visibility\":\"private\"") != NULL);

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
    puts("7. TCP Binary Protocol 分享端對端測試通過");
}

int main(void)
{
    logger_init(OL_LOG_WARN);
    test_sharing_unit();
    test_sharing_over_tcp();
    puts("all sharing tests passed");
    return 0;
}
