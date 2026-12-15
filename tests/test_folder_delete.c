#include "h_folders.h"
#include "ipc.h"
#include "storage_minio.h"
#include "db.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

// 這個測試只連結下方兩個替身，不會讀取正式 MinIO 設定或送出網路請求。
static int calls;              // 記錄刪除物件的呼叫次數。
static int fail_at = 2;        // 第一次測試在第二個物件故意失敗，設為 0 就能重試。
static int present[] = {1, 1}; // 模擬兩個物件是否仍存在，1 表示存在。

int minio_load_config_from_env(minio_config_t *cfg)
{
    // cfg（minio_config_t *，輸出）Handler 傳入的設定空間，測試只需空設定。
    *cfg = (minio_config_t){0};
    return 0;
}

int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    // cfg（const minio_config_t *）上方的模擬設定，不需要連線。
    // key（const char *）Handler 從 files.object_key 查出的物件名稱。
    (void)cfg;
    assert(strcmp(key, "a") == 0 || strcmp(key, "b") == 0);  // 其他分支的物件絕不能被刪除。
    calls++;
    // 模擬第一個物件成功，第二個物件連線失敗。
    if (calls == fail_at)
        return -1;
    int index = strcmp(key, "a") == 0 ? 0 : 1;  // 對應 a 或 b 的位置。
    present[index] = 0;  // 重試已不存在的物件也算成功，符合正式介面的 404 處理。
    return 0;
}

// 模擬 Alice 對資料夾發出刪除指令。
static void remove_test(const auth_env_t *env, const char *json, ol_status_t expected)
{
    // env（const auth_env_t *）main 提供的記憶體資料庫與 IPC 共享表。
    // json（const char *）要刪除的資料夾 ID，格式與 Gateway 約定相同。
    // expected（ol_status_t）本次請求應回傳的狀態碼。
    ol_header_t hdr = {.opcode = OP_FOLDER_DELETE};  // 只測試遞迴刪除。
    request_ctx_t req = {.user_id = 1, .body = (const uint8_t *)json,
                         .body_len = strlen(json)};  // Alice 的 ID 為 1，長度不含結尾空字元。
    worker_reply_t reply = {0};  // 刪除只回傳狀態碼。
    assert(h_folders_handle(env, -1, &hdr, &req, &reply) == expected);
}

// 直接讀取資料庫，確認檔案、資料夾、分享權限和用量一致。
static int value(sqlite3 *db, const char *sql)
{
    // db（sqlite3 *）本次測試使用的連線。
    // sql（const char *）由下方測試指定，只回傳一個整數的查詢。
    sqlite3_stmt *stmt;  // 編譯後的 SQL。
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);  // 確認查詢有結果。
    int result = sqlite3_column_int(stmt, 0);  // 保存第一欄的值。
    sqlite3_finalize(stmt);  // 釋放查詢後仍能回傳剛才保存的數字。
    return result;
}

int main(void)
{
    // main(void) 不接收參數。在 Backend 目錄執行 make test-folder-delete。
    sqlite3 *db;  // 隔離的記憶體資料庫。
    session_store_t store;  // 使用正式 IPC 模組建立配額鎖。
    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);  // 載入 sql/schema.sql 的級聯刪除規則。
    assert(ipc_init(&store) == 0);
    auth_env_t env = {.db = db, .sessions = &store};  // 模擬 Worker 執行環境。

    // Alice 共用 100 bytes，其中課程占 30 + 50，備份占 20。Bob 另有 10 bytes。
    const char *seed =  // 孫目錄內的檔案 b 另外分享給 Bob。
        "INSERT INTO users(id,username,password_hash,used_bytes) VALUES(1,'alice','test',100),(2,'bob','test',10);"
        "INSERT INTO folders(id,user_id,parent_id,name) VALUES"
        "(1,1,NULL,'課程'),(2,1,1,'作業'),(3,1,2,'草稿'),(4,1,NULL,'備份'),(5,2,NULL,'私人'),(6,1,NULL,'空目錄');"
        "INSERT INTO files(id,user_id,folder_id,uuid,filename,object_key,size) VALUES"
        "(1,1,1,'a','課表','a',30),(2,1,3,'b','報告','b',50),(3,1,4,'c','備份','c',20),(4,2,5,'d','私人','d',10);"
        "INSERT INTO file_permissions(file_id,grantee_user_id,granted_by) VALUES(2,2,1);";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    remove_test(&env, "{\"id\":0}", STATUS_ERR_INVALID_PACKET);
    remove_test(&env, "{\"id\":5}", STATUS_ERR_NOT_FOUND);
    remove_test(&env, "{\"id\":999}", STATUS_ERR_NOT_FOUND);
    remove_test(&env, "{\"id\":6}", STATUS_OK);
    assert(calls == 0 && value(db, "SELECT count(*) FROM folders WHERE id=6") == 0);
    puts("1. 拒絕根目錄、他人目錄及不存在的 ID，空目錄可直接刪除");

    remove_test(&env, "{\"id\":1}", STATUS_ERR_INTERNAL);
    assert(calls == 2 && present[0] + present[1] == 1);
    assert(value(db, "SELECT count(*) FROM folders") == 5);
    assert(value(db, "SELECT count(*) FROM files") == 4);
    assert(value(db, "SELECT used_bytes FROM users WHERE id=1") == 100);
    puts("2. 模擬第二個物件刪除失敗，資料庫保留紀錄與 100 bytes 用量");

    fail_at = 0;  // 模擬 MinIO 恢復服務，重新刪除相同分支。
    remove_test(&env, "{\"id\":1}", STATUS_OK);
    assert(calls == 4 && !present[0] && !present[1]);
    assert(value(db, "SELECT count(*) FROM folders WHERE id IN (1,2,3)") == 0);
    assert(value(db, "SELECT count(*) FROM files WHERE id IN (1,2)") == 0);
    assert(value(db, "SELECT count(*) FROM file_permissions") == 0);
    assert(value(db, "SELECT used_bytes FROM users WHERE id=1") == 20);
    puts("3. 重試成功，移除三層目錄、兩個檔案及分享權限，回收 80 bytes");

    remove_test(&env, "{\"id\":1}", STATUS_ERR_NOT_FOUND);
    assert(calls == 4 && value(db, "SELECT used_bytes FROM users WHERE id=1") == 20);
    assert(value(db, "SELECT count(*) FROM files WHERE id IN (3,4)") == 2);
    assert(value(db, "SELECT used_bytes FROM users WHERE id=2") == 10);
    puts("4. 重複刪除不再扣容量，備份和 Bob 的檔案保持不變");
    ipc_destroy(&store);  // 銷毀配額鎖與共享記憶體。
    db_close(db);         // 清除所有測試資料。
    puts("遞迴刪除資料夾測試通過");
    return 0;
}
