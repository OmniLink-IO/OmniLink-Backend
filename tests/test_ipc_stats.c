#include "h_files.h"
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

// 測試只替換 MinIO。SQLite、授權判斷、封包編解碼和 Socket 都用真正的程式。
int minio_load_config_from_env(minio_config_t *cfg)
{
    // cfg（minio_config_t *，輸出）Handler 提供的設定空間，測試不用帳密。
    *cfg = (minio_config_t){0};
    return 0;
}

// 下載測試不應觸發刪除。提供同名替身，讓檔案 Handler 可以獨立連結。
int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    // cfg（const minio_config_t *）模擬的 MinIO 設定。
    // key（const char *）要刪除的物件名稱，下載流程不應傳入此處。
    (void)cfg;
    (void)key;
    abort();
}

int minio_upload_file(const minio_config_t *cfg, const char *key, const char *path, const char *ct)
{
    (void)cfg;
    (void)key;
    (void)path;
    (void)ct;
    abort();
}

int minio_download_file(const minio_config_t *cfg, const char *key, const char *path)
{
    // cfg（const minio_config_t *）上方的空設定，測試不連外。
    // key（const char *）Handler 從 SQLite 查到的物件名稱。
    // path（const char *）Handler 用 mkstemp 建立的路徑。
    (void)cfg;
    assert(strcmp(key, "large") == 0);
    return truncate(path, 65537);  // 建立 64 KiB 加 1 byte 的全零測試檔。
}

static void check(const session_store_t *store, uint64_t active, uint64_t requests, uint64_t bytes)
{
    // store（const session_store_t *）父行程建立的共享介面。
    // active、requests、bytes（uint64_t）預期連線數、完整請求數和收送總量。
    // 收到回覆時 Worker 可能還沒更新數字，最多等待約兩秒。
    for (int i = 0; i < 200; i++)
    {
        ipc_stats_t s = ipc_stats_get(store);  // 取得同一時間點的統計。
        // 三項都符合才算通過。
        if (s.active_connections == active && s.total_requests == requests && s.total_bytes_transferred == bytes)
            return;
        usleep(10000);  // 等 10 毫秒再讀。
    }
    assert(0 && "IPC statistics mismatch");
}

static void add_session(session_store_t *store, int id, char ch)
{
    // store（session_store_t *）父子行程共用的 IPC 介面。
    // id（int）下方資料庫中的帳號 ID，1 為會員。
    // ch（char）重複 64 次作為測試 Token，僅用於本機測試。
    session_entry_t session = {.user_id = id, .expires_at = time(NULL) + 60};  // 有效期一分鐘。
    memset(session.token, ch, AUTHZ_TOKEN_LEN);  // 其餘欄位已初始化為零，字串結尾保留空字元。
    assert(store->add(store->ctx, &session) == 0);
}

int main(void)
{
    // main(void) 不接收參數。在 Backend 目錄執行 make test-ipc-stats。
    char path[] = "/tmp/omnilink-ipc-stats-XXXXXX";  // 父子行程使用同一個隔離資料庫。
    int tmp = mkstemp(path);  // 產生唯一的檔名，避免影響正式資料。
    assert(tmp >= 0);
    close(tmp);
    sqlite3 *db;  // 父行程使用的 SQLite 連線。
    assert(db_open(path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    const char *seed =  // 會員 Alice 擁有一份私人檔案。
        "INSERT INTO users(id,username,password_hash,role) VALUES (1,'alice','test','member');"
        "INSERT INTO files(id,user_id,uuid,filename,object_key,size,visibility) VALUES "
        "(1,1,'a','report.bin','large',65537,'private');";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    db_close(db);  // fork 前關閉，子行程各自開啟資料庫。
    session_store_t store;  // 共用的 Session 和統計表。
    assert(ipc_init(&store) == 0);
    check(&store, 0, 0, 0);
    add_session(&store, 1, 'a');
    assert(worker_register(OL_CAT_FILE, h_files_handle) == 0);
    pid_t pid[2];  // 記錄兩個 Worker 的行程編號。
    int port[2];  // 各自監聽不同埠，確保兩個 Worker 都收到請求。
    // 先啟動兩個 Worker，避免子行程繼承測試端的連線。
    for (int i = 0; i < 2; i++)
    {
        int listener = sock_listen("127.0.0.1", 0, 4);  // 只接受本機連線。
        assert(listener >= 0);
        port[i] = sock_local_port(listener);
        pid[i] = fork();  // 子行程繼承 IPC 共享表。
        assert(pid[i] >= 0);
        // 子行程進入 Worker 迴圈，父行程繼續準備測試。
        if (pid[i] == 0)
        {
            worker_config_t cfg = {.db_path = path, .sessions = &store, .stop = &stop};  // 啟動設定。
            signal(SIGTERM, stop_worker);  // 讓 Worker 正常清理連線。
            alarm(30);  // 避免測試失敗時子行程持續監聽。
            _exit(worker_run(listener, &cfg) == 0 ? 0 : 1);
        }
        sock_close(listener);  // 父行程不接受連線。
    }

    int first = sock_connect("127.0.0.1", port[0]);  // 測試 PING 和中途斷線。
    int second = sock_connect("127.0.0.1", port[1]);  // 測試分段下載。
    assert(first >= 0 && second >= 0);
    check(&store, 2, 0, 0);
    ol_header_t hdr;  // 每次回覆的標頭。
    uint8_t *body = NULL;  // proto_recv 配置的回覆內容。
    assert(proto_send(first, OP_PING, 0, 0, NULL, 0) == PROTO_OK);
    assert(proto_recv(first, &hdr, &body) == PROTO_OK);
    assert(hdr.status == STATUS_OK && hdr.length == 0);
    free(body);
    uint64_t bytes = 2 * OL_HEADER_SIZE;  // 空 PING 一來一回共兩個標頭。
    check(&store, 2, 1, bytes);
    puts("1. 兩個 Worker 共用連線數和 PING 統計");

    char payload[AUTHZ_TOKEN_LEN + 8];  // Token 後接 8 bytes 的 JSON。
    memset(payload, 'a', AUTHZ_TOKEN_LEN);
    memcpy(payload + AUTHZ_TOKEN_LEN, "{\"id\":1}", 8);
    assert(proto_send(second, OP_FILE_DOWNLOAD, 0, 0, payload, sizeof(payload)) == PROTO_OK);
    // 第一包由檔案 Handler 送出，最後一包由 Worker 送出。
    for (int i = 0; i < 2; i++)
    {
        assert(proto_recv(second, &hdr, &body) == PROTO_OK);
        assert(hdr.status == STATUS_OK && hdr.opcode == OP_FILE_DOWNLOAD);
        assert(hdr.length == (i == 0 ? 65536u : 1u));
        assert(hdr.flags == (i == 0 ? OL_FLAG_CHUNKED : OL_FLAG_EOF));
        free(body);  // 逐包釋放接收緩衝區。
    }
    bytes += 3 * OL_HEADER_SIZE + sizeof(payload) + 65537;  // 一個請求和兩個回覆。
    check(&store, 2, 2, bytes);
    puts("2. 下載兩包只算一次請求，兩包流量都計入");

    assert(sock_write_n(first, "abc", 3) == 0);  // 不足一個標頭便斷線。
    sock_close(first);
    check(&store, 1, 2, bytes + 3);
    // 第二條連線留到停機，驗證 Worker 主動清理也會扣除計數。
    for (int i = 0; i < 2; i++)
    {
        int status;  // 子行程結束狀態。
        kill(pid[i], SIGTERM);  // 通知 Worker 正常停止。
        assert(waitpid(pid[i], &status, 0) == pid[i]);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    check(&store, 0, 2, bytes + 3);
    sock_close(second);
    ipc_destroy(&store);  // 子行程結束後才釋放共享表。
    unlink(path);  // 移除測試資料庫。
    puts("3. 未收齊的封包只算流量，斷線及停機後連線數歸零");
    return 0;
}
