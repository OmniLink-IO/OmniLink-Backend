#include "h_admin.h"
#include "ipc.h"
#include "quota.h"
#include "protocol.h"
#include "sock_wrap.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop = 0;  // Worker 每輪檢查的停止旗標。

static void stop_worker(int sig)
{
    // sig（int）作業系統傳來的 SIGTERM，通知測試 Worker 正常離開。
    (void)sig;
    stop = 1;
}

// 直接建立測試 Session，後續請求仍會經過 Worker 的 Token 和角色驗證。
static void add_session(session_store_t *store, int id, char ch)
{
    // store（session_store_t *）父子行程共用的 IPC 介面。
    // id（int）下方資料庫中的帳號 ID，1 為管理員、2 為會員。
    // ch（char）重複 64 次作為測試 Token，僅用於本機測試。
    session_entry_t session = {.user_id = id, .expires_at = time(NULL) + 60};  // 有效期一分鐘。
    memset(session.token, ch, AUTHZ_TOKEN_LEN);  // 其餘欄位已初始化為零，字串結尾保留空字元。
    assert(store->add(store->ctx, &session) == 0);
}

// 發送自訂二進位封包，讓 Worker 依 0x0503 路由到 h_admin_handle。
static void request(int fd, char ch, const char *json, ol_status_t expected)
{
    // fd（int）父行程連到本機 Worker 的 TCP Socket。
    // ch（char）代表測試帳號的 Token 字元，未登記的字元用來測試無效登入。
    // json（const char *）目標會員 ID 和容量上限，單位為 bytes。
    // expected（ol_status_t）這次請求預期收到的狀態碼。
    char payload[256];  // 前 64 bytes 是 Token，後面直接接 JSON，不加分隔符。
    memset(payload, ch, AUTHZ_TOKEN_LEN);
    size_t len = strlen(json);  // JSON 的實際位元組數。
    assert(AUTHZ_TOKEN_LEN + len <= sizeof(payload));
    memcpy(payload + AUTHZ_TOKEN_LEN, json, len);  // 只複製內容，不傳字串結尾。
    assert(proto_send(fd, OP_ADMIN_USER_QUOTA, 0, 0, payload, AUTHZ_TOKEN_LEN + len) == PROTO_OK);
    ol_header_t hdr;  // 收到的封包標頭，包含 OpCode、狀態及長度。
    uint8_t *body = NULL;  // 接收端由 proto_recv 配置的回應內容。
    assert(proto_recv(fd, &hdr, &body) == PROTO_OK);  // 驗證封包完整性。
    assert(hdr.opcode == OP_ADMIN_USER_QUOTA && hdr.status == expected && hdr.length == 0);
    free(body);
}

int main(void)
{
    // main(void) 不接收參數。在 Backend 目錄執行 make test-admin-quota。
    char path[] = "/tmp/omnilink-admin-quota-XXXXXX";  // 兩個行程使用同一個隔離資料庫。
    int tmp = mkstemp(path);  // 產生唯一的檔名，避免影響正式資料。
    assert(tmp >= 0);
    close(tmp);
    sqlite3 *db;  // 父行程使用的 SQLite 連線。
    assert(db_open(path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    const char *seed =  // Alice 上限 100 bytes，已使用 40 bytes。
        "INSERT INTO users(id,username,password_hash,role,quota_bytes,used_bytes) VALUES"
        "(1,'admin','test','admin',-1,0),(2,'alice','test','member',100,40)";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    db_close(db);  // fork 前關閉，之後父子各自開啟連線。

    session_store_t store;  // 共用的 Session 表和配額鎖。
    assert(ipc_init(&store) == 0);
    add_session(&store, 1, 'a');
    add_session(&store, 2, 'b');
    int listener = sock_listen("127.0.0.1", 0, 4);  // 只聆聽本機，讓系統挑選可用埠。
    assert(listener >= 0);
    int port = sock_local_port(listener);  // 取得實際分配的 TCP Port。
    assert(worker_register(OL_CAT_ADMIN, h_admin_handle) == 0);  // fork 前註冊管理員路由。
    pid_t pid = fork();  // 子行程執行 Worker，父行程扮演 Client。
    assert(pid >= 0);
    // 只有子行程進入請求迴圈。
    if (pid == 0)
    {
        worker_config_t cfg = {.db_path = path, .sessions = &store, .stop = &stop};  // Worker 啟動設定。
        signal(SIGTERM, stop_worker);  // 父行程完成測試後通知停止。
        alarm(30);  // 測試若意外中斷，避免子行程一直監聽。
        _exit(worker_run(listener, &cfg) == 0 ? 0 : 1);
    }
    close(listener);  // 父行程只需要用戶端連線。
    int fd = sock_connect("127.0.0.1", port);  // 連到剛才建立的 Worker。
    assert(fd >= 0 && sock_set_timeouts(fd, 5, 5) == 0);
    assert(db_open(path, &db) == DB_OK);
    db_user_t user;  // 從父行程重新讀取會員資料，核對 Worker 的更新。

    request(fd, 'c', "{\"id\":2,\"quota_bytes\":200}", STATUS_ERR_UNAUTHORIZED);
    request(fd, 'b', "{\"id\":2,\"quota_bytes\":200}", STATUS_ERR_FORBIDDEN);
    request(fd, 'a', "{\"id\":1,\"quota_bytes\":200}", STATUS_ERR_FORBIDDEN);
    request(fd, 'a', "{\"id\":999,\"quota_bytes\":200}", STATUS_ERR_NOT_FOUND);
    request(fd, 'a', "{\"id\":2,\"quota_bytes\":-2}", STATUS_ERR_INVALID_PACKET);
    request(fd, 'a', "{\"id\":2,\"quota_bytes\":true}", STATUS_ERR_INVALID_PACKET);
    request(fd, 'a', "{\"id\":2}", STATUS_ERR_INVALID_PACKET);
    assert(db_user_get_by_id(db, 2, &user) == DB_OK && user.quota_bytes == 100);
    puts("1. Worker 拒絕無效 Token、會員操作、管理員目標、不存在的帳號及無效配額");

    assert(quota_check(&store, db, 2, 61) == DB_ERR_QUOTA);
    request(fd, 'a', "{\"id\":2,\"quota_bytes\":10737418240}", STATUS_OK);
    assert(db_user_get_by_id(db, 2, &user) == DB_OK && user.quota_bytes == 10737418240LL);
    assert(quota_check(&store, db, 2, 61) == DB_OK);
    puts("2. 調升至 10 GiB，原本超額的 61 bytes 立即通過檢查");

    request(fd, 'a', "{\"id\":2,\"quota_bytes\":20}", STATUS_OK);
    assert(db_user_get_by_id(db, 2, &user) == DB_OK && user.used_bytes == 40 && user.quota_bytes == 20);
    assert(quota_adjust(&store, db, 2, 1) == DB_ERR_QUOTA);
    assert(quota_adjust(&store, db, 2, -30) == DB_OK);
    assert(quota_check(&store, db, 2, 10) == DB_OK);
    puts("3. 調降至 20 bytes 後保留原用量，禁止新增，仍可釋放空間");

    request(fd, 'a', "{\"id\":2,\"quota_bytes\":0}", STATUS_OK);
    assert(quota_check(&store, db, 2, 1) == DB_ERR_QUOTA);
    request(fd, 'a', "{\"id\":2,\"quota_bytes\":-1}", STATUS_OK);
    assert(quota_check(&store, db, 2, 10737418241LL) == DB_OK);
    puts("4. 零配額與無上限設定立即生效");

    sqlite3_stmt *stmt;  // 驗證四次成功修改的操作者、目標帳號及動作。
    const char *sql = "SELECT COUNT(*) FROM audit_logs WHERE action='ADMIN_QUOTA_UPDATE'"
                      " AND user_id=1 AND target_id=2 AND status='SUCCESS'";
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 4);
    sqlite3_finalize(stmt);
    puts("5. 四次成功修改都已寫入稽核日誌");

    close(fd);
    db_close(db);
    kill(pid, SIGTERM);  // 請子行程正常關閉資料庫與連線。
    int result;  // 子行程的結束狀態。
    assert(waitpid(pid, &result, 0) == pid && WIFEXITED(result) && WEXITSTATUS(result) == 0);
    ipc_destroy(&store);  // Worker 結束後才釋放共享鎖。
    unlink(path);  // 清除本次測試的暫存資料庫。
    puts("管理員修改配額測試通過");
    return 0;
}
