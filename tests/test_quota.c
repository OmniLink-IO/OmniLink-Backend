#include "ipc.h"
#include "quota.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    // main(void) 不接收命令列參數，測試資料由程式自行準備。

    // fork 後兩個行程要看見同一份資料，因此使用暫存檔，不使用各自獨立的 :memory:。
    char path[] = "/tmp/omnilink-quota-XXXXXX";  // 暫存資料庫路徑，末尾六個 X 由 mkstemp 替換。
    int fd = mkstemp(path);  // mkstemp 建立暫存檔後回傳的檔案描述符。
    assert(fd >= 0);
    close(fd);  // 接下來交給 SQLite 開啟這個檔案。

    sqlite3 *db;  // 本次測試使用的 SQLite 連線。
    session_store_t store;  // 共享表位址與操作 Session 的函式指標。
    int64_t id;  // 測試帳號 Alice 的使用者 ID。
    db_user_t user;  // 帳號資料，包含容量上限及已用位元組數。
    assert(ipc_init(&store) == 0);  // 在 fork 前建立共享鎖。
    assert(db_open(path, &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);  // 套用專案的 sql/schema.sql。
    assert(db_user_create(db, "alice", "test", NULL, &id) == DB_OK);
    assert(db_user_set_quota(db, id, 100) == DB_OK);  // 測試帳號只有 100 bytes。

    assert(quota_check(&store, db, id, 100) == DB_OK);
    assert(quota_check(&store, db, id, 101) == DB_ERR_QUOTA);
    assert(db_user_get_by_id(db, id, &user) == DB_OK && user.used_bytes == 0);
    puts("1. 上限 100 bytes，允許 100、拒絕 101，檢查後用量仍為 0");

    assert(quota_adjust(&store, db, id, 80) == DB_OK);
    assert(quota_adjust(&store, db, id, -40) == DB_OK);  // 模擬刪除 40 bytes。
    assert(db_user_get_by_id(db, id, &user) == DB_OK && user.used_bytes == 40);
    puts("2. 寫入 80、釋放 40，已用 40 bytes");

    // 剩下 60 bytes。兩筆各 50 的上傳都能開始，但最後只能成功一筆。
    assert(quota_check(&store, db, id, 50) == DB_OK);
    db_close(db);  // 不共用 SQLite 連線，父子行程各自重新開啟。
    pid_t pid = fork();  // fork 的回傳值，父行程取得子行程 ID，子行程取得 0。
    assert(pid >= 0);
    assert(db_open(path, &db) == DB_OK);
    int result = quota_adjust(&store, db, id, 50);  // 目前行程嘗試增加 50 bytes 的結果。
    assert(result == DB_OK || result == DB_ERR_QUOTA);
    // 只有子行程進入這段，將自己的寫入結果交給父行程統計。
    if (pid == 0) {
        db_close(db);
        _exit(result == DB_OK);  // 用退出碼傳回成功筆數，成功為 1，超額為 0。
    }

    int status;  // waitpid 寫入的子行程結束狀態。
    assert(waitpid(pid, &status, 0) == pid);  // 等子行程寫完再檢查總用量。
    assert(WIFEXITED(status));
    assert((result == DB_OK) + WEXITSTATUS(status) == 1);
    assert(db_user_get_by_id(db, id, &user) == DB_OK && user.used_bytes == 90);
    puts("3. 兩個行程各寫入 50，只有一筆成功，最終用量 90 / 100 bytes");

    db_close(db);
    unlink(path);  // 刪除本次測試的暫存資料庫。
    ipc_destroy(&store);
    puts("配額測試通過");
    return 0;
}
