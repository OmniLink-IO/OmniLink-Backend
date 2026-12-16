#include "h_admin.h"
#include "ipc.h"
#include "storage_minio.h"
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

// 發送自訂二進位封包，讓 Worker 依 0x0504 路由到 h_admin_handle。
static void request(int fd, char ch, const char *json, ol_status_t expected)
{
    // fd（int）父行程連到本機 Worker 的 TCP Socket。
    // ch（char）代表測試帳號的 Token 字元，未登記的字元用來測試無效登入。
    // json（const char *）要刪除的帳號 ID。
    // expected（ol_status_t）這次請求預期收到的狀態碼。
    char payload[256];  // 前 64 bytes 是 Token，後面直接接 JSON，不加分隔符。
    memset(payload, ch, AUTHZ_TOKEN_LEN);
    size_t len = strlen(json);  // JSON 的實際位元組數。
    assert(AUTHZ_TOKEN_LEN + len <= sizeof(payload));
    memcpy(payload + AUTHZ_TOKEN_LEN, json, len);  // 只複製內容，不傳字串結尾。
    assert(proto_send(fd, OP_ADMIN_USER_DELETE, 0, 0, payload, AUTHZ_TOKEN_LEN + len) == PROTO_OK);
    ol_header_t hdr;  // 收到的封包標頭，包含 OpCode、狀態及長度。
    uint8_t *body = NULL;  // 接收端由 proto_recv 配置的回應內容。
    assert(proto_recv(fd, &hdr, &body) == PROTO_OK);  // 驗證封包完整性。
    assert(hdr.opcode == OP_ADMIN_USER_DELETE && hdr.status == expected && hdr.length == 0);
    free(body);
}

// 只有子行程會操作這兩個測試物件，沒有連結正式 MinIO。
static int calls;           // 刪除呼叫次數，用來模擬第二次操作失敗。
static int present[2] = {1, 1};  // 1 表示物件仍存在，重試時允許重複清理。

int minio_load_config_from_env(minio_config_t *cfg)
{
    // cfg（minio_config_t *，輸出）Handler 提供的設定空間，測試無需帳密。
    *cfg = (minio_config_t){0};
    return 0;
}

int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    // cfg（const minio_config_t *）測試用空設定，不會連外。
    // key（const char *）資料庫中屬於 Alice 的物件名稱。
    (void)cfg;
    assert(!strcmp(key, "alice/a") || !strcmp(key, "alice/b"));  // 不允許碰其他帳號的物件。
    // 模擬第一個物件成功，第二個物件失敗，下一次請求恢復正常。
    if (++calls == 2)
        return -1;
    int index = strcmp(key, "alice/a") == 0 ? 0 : 1;  // 物件在測試陣列中的位置。
    present[index] = 0;
    return 0;
}

static int count_rows(sqlite3 *db, const char *sql)
{
    // db（sqlite3 *）父行程重新開啟的測試連線。
    // sql（const char *）下方測試提供的 COUNT 查詢。
    sqlite3_stmt *stmt;  // 編譯後的查詢指令。
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);
    int count = sqlite3_column_int(stmt, 0);  // 讀取第一欄的筆數。
    sqlite3_finalize(stmt);  // 結束查詢，避免持有讀取鎖。
    return count;
}

int main(void)
{
    // main(void) 不接收參數。在 Backend 目錄執行 make test-admin-delete。
    char path[] = "/tmp/omnilink-admin-delete-XXXXXX";  // 兩個行程使用同一個隔離資料庫。
    int tmp = mkstemp(path);  // 產生唯一的檔名，避免影響正式資料。
    assert(tmp >= 0);
    close(tmp);
    sqlite3 *db;  // 父行程使用的 SQLite 連線。
    assert(db_open(path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    const char *seed =  // Alice 有兩個物件及子目錄，與 Bob 互相分享。Bob 的原檔應保留。
        "INSERT INTO users(id,username,password_hash,role,used_bytes) VALUES"
        "(1,'admin','test','admin',0),(2,'alice','test','member',100),(3,'bob','test','member',20),"
        "(4,'empty','test','member',0);"
        "INSERT INTO folders(id,user_id,parent_id,name) VALUES(1,2,NULL,'課程'),(2,2,1,'作業');"
        "INSERT INTO files(id,user_id,folder_id,uuid,filename,object_key,size,visibility) VALUES"
        "(1,2,NULL,'a','a.pdf','alice/a',60,'shared'),(2,2,2,'b','b.pdf','alice/b',40,'private'),"
        "(3,3,NULL,'c','c.pdf','bob/c',20,'shared');"
        "INSERT INTO file_permissions(file_id,grantee_user_id,granted_by) VALUES(1,3,2),(3,2,3);";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    db_close(db);  // fork 前關閉，之後父子各自開啟連線。

    session_store_t store;  // 共用的 Session 表和配額鎖。
    assert(ipc_init(&store) == 0);
    add_session(&store, 1, 'a');
    add_session(&store, 2, 'b');
    add_session(&store, 2, 'c');  // 同一位會員的第二台裝置。
    add_session(&store, 3, 'd');  // Bob 的 Session 應保持有效。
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
        int rc = worker_run(listener, &cfg);  // 接收 TCP 封包並分派管理員操作。
        assert(calls == 4 && !present[0] && !present[1]);  // 首次及重試各兩次，兩個物件都已清除。
        _exit(rc == 0 ? 0 : 1);
    }
    close(listener);  // 父行程只需要用戶端連線。
    int fd = sock_connect("127.0.0.1", port);  // 連到剛才建立的 Worker。
    assert(fd >= 0 && sock_set_timeouts(fd, 5, 5) == 0);
    assert(db_open(path, &db) == DB_OK);
    const char *alice = "{\"id\":2}";  // 刪除 Alice 的請求內容。
    request(fd, 'f', alice, STATUS_ERR_UNAUTHORIZED);
    request(fd, 'd', alice, STATUS_ERR_FORBIDDEN);
    request(fd, 'a', "{\"id\":1}", STATUS_ERR_FORBIDDEN);
    request(fd, 'a', "{\"id\":0}", STATUS_ERR_INVALID_PACKET);
    request(fd, 'a', "{\"id\":true}", STATUS_ERR_INVALID_PACKET);
    request(fd, 'a', "{\"id\":999}", STATUS_ERR_NOT_FOUND);
    assert(db_user_delete(db, 1, 999) == DB_ERR_FORBIDDEN);  // 直接驗證資料庫保護最後一位管理員。
    assert(count_rows(db, "SELECT count(*) FROM users") == 4);
    puts("1. 拒絕無效登入、會員操作、自刪、無效 ID 及不存在的帳號，保留最後一位管理員");

    request(fd, 'a', alice, STATUS_ERR_INTERNAL);
    assert(count_rows(db, "SELECT count(*) FROM users WHERE id=2 AND used_bytes=100") == 1);
    assert(count_rows(db, "SELECT count(*) FROM files WHERE user_id=2") == 2);
    assert(count_rows(db, "SELECT count(*) FROM file_permissions") == 2);
    request(fd, 'b', alice, STATUS_ERR_FORBIDDEN);  // Token 仍有效，會員缺少管理員權限。
    request(fd, 'c', alice, STATUS_ERR_FORBIDDEN);
    puts("2. 第二個模擬物件刪除失敗，資料庫、分享及兩組登入仍保留");

    request(fd, 'a', alice, STATUS_OK);
    assert(count_rows(db, "SELECT count(*) FROM users WHERE id=2") == 0);
    assert(count_rows(db, "SELECT count(*) FROM folders WHERE user_id=2") == 0);
    assert(count_rows(db, "SELECT count(*) FROM files WHERE user_id=2") == 0);
    assert(count_rows(db, "SELECT count(*) FROM file_permissions") == 0);
    assert(count_rows(db, "SELECT count(*) FROM files WHERE object_key='bob/c'") == 1);
    assert(ipc_online_users(&store) == 2);  // 再次送出 Token 前，IPC 就應只剩管理員和 Bob。
    request(fd, 'b', alice, STATUS_ERR_UNAUTHORIZED);
    request(fd, 'c', alice, STATUS_ERR_UNAUTHORIZED);
    request(fd, 'd', alice, STATUS_ERR_FORBIDDEN);
    puts("3. 重試成功，帳號、子目錄、檔案與雙向分享已清除，兩台裝置登出，Bob 不受影響");

    request(fd, 'a', alice, STATUS_ERR_NOT_FOUND);
    request(fd, 'a', "{\"id\":4}", STATUS_OK);  // 沒有檔案也可以刪除。
    assert(count_rows(db, "SELECT count(*) FROM users") == 2);
    assert(count_rows(db, "SELECT count(*) FROM audit_logs WHERE action='ADMIN_USER_DELETE'"
                          " AND user_id=1 AND target_id=2 AND status='SUCCESS'") == 1);
    assert(count_rows(db, "SELECT count(*) FROM audit_logs WHERE action='ADMIN_USER_DELETE'"
                          " AND user_id=1 AND target_id=2 AND status='FAILURE'") == 2);
    puts("4. 重複刪除、空帳號及操作日誌測試通過");

    close(fd);
    db_close(db);
    kill(pid, SIGTERM);  // 請子行程正常關閉資料庫與連線。
    int result;  // 子行程的結束狀態。
    assert(waitpid(pid, &result, 0) == pid && WIFEXITED(result) && WEXITSTATUS(result) == 0);
    ipc_destroy(&store);  // Worker 結束後才釋放共享鎖。
    unlink(path);  // 清除本次測試的暫存資料庫。
    puts("管理員刪除使用者測試通過");
    return 0;
}
