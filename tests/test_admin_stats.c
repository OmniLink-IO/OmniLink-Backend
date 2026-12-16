#include "h_admin.h"
#include "ipc.h"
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

// 從本機 TCP 送出 0x0501，經過 Worker 的權限驗證與管理員路由。
static int request(int fd, char ch, ol_status_t status, const char *expected)
{
    // fd（int）父行程連到 Worker 的 Socket。
    // ch（char）重複填滿 Token 的字元，對應 add_session 建立的登入紀錄。
    // status（ol_status_t）預期的回覆狀態碼。
    // expected（const char *）預期的統計 JSON，拒絕請求時傳 NULL。
    char token[AUTHZ_TOKEN_LEN];  // 此操作不需要附加 JSON。
    memset(token, ch, sizeof(token));  // 填入指定帳號的測試 Token。
    assert(proto_send(fd, OP_ADMIN_STORAGE_STATS, 0, 0, token, sizeof(token)) == PROTO_OK);
    ol_header_t hdr;  // 回覆標頭，包含操作碼、狀態和內容長度。
    uint8_t *body = NULL;  // 由 proto_recv 配置的回覆內容。
    assert(proto_recv(fd, &hdr, &body) == PROTO_OK);
    assert(hdr.opcode == OP_ADMIN_STORAGE_STATS && hdr.status == status);
    // 成功時比對六個欄位，拒絕時確認沒有洩漏統計資料。
    if (expected)
    {
        assert(hdr.length == strlen(expected) && memcmp(body, expected, hdr.length) == 0);
        puts(expected);  // 顯示已核對過的結果。
    }
    else
        assert(hdr.length == 0);
    free(body);  // 釋放本次回覆。
    return hdr.length;  // 下一次查詢的流量會包含這次的回覆內容。
}

int main(void)
{
    // main(void) 不接收參數。在 Backend 目錄執行 make test-admin-stats。
    char path[] = "/tmp/omnilink-admin-stats-XXXXXX";  // 兩個行程使用同一個隔離資料庫。
    int tmp = mkstemp(path);  // 產生唯一的檔名，避免影響正式資料。
    assert(tmp >= 0);
    close(tmp);
    sqlite3 *db;  // 父行程使用的 SQLite 連線。
    assert(db_open(path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    const char *seed =  // 先建立兩個帳號，尚未上傳檔案。
        "INSERT INTO users(id,username,password_hash,role,quota_bytes,used_bytes) VALUES"
        "(1,'admin','test','admin',-1,0),(2,'alice','test','member',100,0)";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    db_close(db);  // fork 前關閉，之後父子各自開啟連線。

    session_store_t store;  // 共用的 Session 表和配額鎖。
    assert(ipc_init(&store) == 0);
    add_session(&store, 1, 'a');
    add_session(&store, 2, 'b');
    add_session(&store, 2, 'd');  // 同一會員再登入一台裝置，上線人數仍為 2。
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
    request(fd, 'c', STATUS_ERR_UNAUTHORIZED, NULL);  // 未登記的 Token。
    request(fd, 'b', STATUS_ERR_FORBIDDEN, NULL);     // 一般會員沒有查詢權限。
    puts("1. 無效 Token 和會員均無法讀取統計");

    // 前兩次拒絕只回標頭，第三次已收完請求但尚未送出回覆。
    int incoming = OL_HEADER_SIZE + AUTHZ_TOKEN_LEN;  // 每次查詢的標頭和 Token 長度。
    int bytes = 3 * incoming + 2 * OL_HEADER_SIZE;  // 第一次成功查詢時的預期累計流量。
    char expected[1024];  // 依測試資料和實際封包長度推算的 JSON。
    snprintf(expected, sizeof(expected),
        "{\"total_used_bytes\":0,\"total_files\":0,\"online_users\":2,"
        "\"active_connections\":1,\"total_requests\":3,\"total_bytes_transferred\":%d,"
        "\"total_users\":2,\"total_quota_bytes\":100,\"users\":["
        "{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"used_bytes\":0,\"quota_bytes\":-1},"
        "{\"id\":2,\"username\":\"alice\",\"role\":\"member\",\"used_bytes\":0,\"quota_bytes\":100}]}",
        bytes);
    int len = request(fd, 'a', STATUS_OK, expected);  // 第一份統計回覆的內容長度。
    puts("2. 空站用量為零，三個 Session 對應兩人、一條連線");

    const char *files =  // 兩位使用者共三份檔案，含空檔和超過 32 位元的檔案大小。
        "INSERT INTO files(user_id,uuid,filename,object_key,size,visibility) VALUES "
        "(1,'a','big.bin','big',4294967296,'private'),"
        "(2,'b','note.txt','note',40,'private'),"
        "(2,'c','empty.txt','empty',0,'private');"
        "UPDATE users SET used_bytes=CASE id WHEN 1 THEN 4294967296 ELSE 40 END;";
    assert(sqlite3_exec(db, files, NULL, NULL, NULL) == SQLITE_OK);
    bytes += OL_HEADER_SIZE + len + incoming;  // 加入上一份回覆及本次請求。
    snprintf(expected, sizeof(expected),
        "{\"total_used_bytes\":4294967336,\"total_files\":3,\"online_users\":2,"
        "\"active_connections\":1,\"total_requests\":4,\"total_bytes_transferred\":%d,"
        "\"total_users\":2,\"total_quota_bytes\":100,\"users\":["
        "{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"used_bytes\":4294967296,\"quota_bytes\":-1},"
        "{\"id\":2,\"username\":\"alice\",\"role\":\"member\",\"used_bytes\":40,\"quota_bytes\":100}]}",
        bytes);
    request(fd, 'a', STATUS_OK, expected);
    puts("3. 新增檔案後即時更新用量、檔案數、請求數與流量");

    close(fd);
    db_close(db);
    kill(pid, SIGTERM);  // 請子行程正常關閉資料庫與連線。
    int result;  // 子行程的結束狀態。
    assert(waitpid(pid, &result, 0) == pid && WIFEXITED(result) && WEXITSTATUS(result) == 0);
    ipc_destroy(&store);  // Worker 結束後才釋放共享鎖。
    unlink(path);  // 清除本次測試的暫存資料庫。
    puts("管理員查詢全站統計測試通過");
    return 0;
}
