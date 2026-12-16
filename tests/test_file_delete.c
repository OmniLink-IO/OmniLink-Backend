#include "h_files.h"
#include "ipc.h"
#include "storage_minio.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 本測試不連結正式 MinIO，所有物件操作都由下方替身處理。
static int calls;        // 記錄刪除次數，確認未授權及重複請求不會碰到物件。
static int offline = 1;  // 1 模擬連線失敗，0 模擬恢復服務。

int minio_load_config_from_env(minio_config_t *cfg)
{
    // cfg（minio_config_t *，輸出）Handler 提供的設定空間，測試不需要帳密。
    *cfg = (minio_config_t){0};
    return 0;
}

int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    // cfg（const minio_config_t *）上方建立的測試設定，不會連線。
    // key（const char *）Handler 從 SQLite 取得的物件名稱。
    (void)cfg;
    assert(strcmp(key, "users/1/a") == 0);  // 只能刪除指定物件，不能誤刪備份。
    calls++;
    return offline ? -1 : 0;
}

int minio_download_file(const minio_config_t *cfg, const char *key, const char *path)
{
    // cfg（const minio_config_t *）MinIO 設定，key（const char *）是物件名稱。
    // path（const char *）下載位置。刪除測試不應進入下載分支。
    (void)cfg;
    (void)key;
    (void)path;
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

// 直接呼叫檔案 Handler，免啟動正式 Server。
static void check_delete(const auth_env_t *env, int user, const char *json, ol_status_t expected)
{
    // env（const auth_env_t *）main 建立的測試資料庫及 IPC 介面。
    // user（int）1 是擁有者，2 是分享對象，3 是管理員。
    // json（const char *）模擬 Gateway 傳入的檔案 ID。
    // expected（ol_status_t）預期的執行結果，與 Handler 回傳值比較。
    ol_header_t hdr = {.opcode = OP_FILE_DELETE};  // 指定刪除操作。
    request_ctx_t req = {.user_id = user, .body = (const uint8_t *)json,
                         .body_len = strlen(json)};  // 已驗證的登入身分與請求長度。
    strcpy(req.role, user == 3 ? "admin" : "member");  // 模擬 Worker 取得的角色。
    worker_reply_t reply = {0};  // 刪除只回傳狀態碼。
    assert(h_files_handle(env, -1, &hdr, &req, &reply) == expected);
}

// 查詢資料表的實際內容，確認回傳成功時資料確實已經更新。
static int value(sqlite3 *db, const char *sql)
{
    // db（sqlite3 *）這次測試的 SQLite 連線。
    // sql（const char *）只回傳一個數值的測試查詢。
    sqlite3_stmt *stmt;  // 已編譯的查詢。
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);  // 應取得一列結果。
    int result = sqlite3_column_int(stmt, 0);  // 讀取第一欄的筆數或用量。
    sqlite3_finalize(stmt);  // 釋放查詢資源。
    return result;
}

int main(void)
{
    // main(void) 不接收參數，在 Backend 目錄執行 make test-file-delete。
    sqlite3 *db;  // 記憶體資料庫，測試結束後自動清除。
    session_store_t store;  // 正式 IPC 模組建立的共享表與配額鎖。
    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);  // 套用專案的外鍵及級聯刪除規則。
    assert(ipc_init(&store) == 0);
    auth_env_t env = {.db = db, .sessions = &store};  // 模擬 Worker 環境。
    const char *seed =  // Alice 的 100 bytes 由報告 80 和備份 20 組成，報告已分享給 Bob。
        "INSERT INTO users(id,username,password_hash,role,used_bytes) VALUES"
        "(1,'alice','test','member',100),(2,'bob','test','member',0),(3,'admin','test','admin',0);"
        "INSERT INTO files(id,user_id,uuid,filename,object_key,size,visibility) VALUES"
        "(1,1,'a','報告.pdf','users/1/a',80,'shared'),(2,1,'b','備份.pdf','users/1/b',20,'private');"
        "INSERT INTO file_permissions(file_id,grantee_user_id,granted_by) VALUES(1,2,1);";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    const char *used = "SELECT used_bytes FROM users WHERE id=1";  // Alice 的已用容量。
    const char *shared = "SELECT count(*) FROM file_permissions WHERE file_id=1";  // 報告的分享筆數。
    const char *report = "SELECT count(*) FROM files WHERE id=1";  // 報告是否仍存在。

    check_delete(&env, 2, "{\"id\":1}", STATUS_ERR_FORBIDDEN);
    check_delete(&env, 3, "{\"id\":1}", STATUS_ERR_FORBIDDEN);
    check_delete(&env, 1, "{\"id\":0}", STATUS_ERR_INVALID_PACKET);
    check_delete(&env, 1, "{\"id\":999}", STATUS_ERR_NOT_FOUND);
    assert(calls == 0);
    puts("1. 分享對象、管理員、無效及不存在的 ID 都未觸發物件刪除");

    // 刻意讓第一次刪除失敗，確認交易回滾也恢復了已級聯刪除的分享紀錄。
    check_delete(&env, 1, "{\"id\":1}", STATUS_ERR_INTERNAL);
    assert(calls == 1 && value(db, report) == 1 && value(db, shared) == 1);
    assert(value(db, used) == 100);
    puts("2. MinIO 失敗，檔案、分享權限及 100 bytes 用量完整保留");

    offline = 0;  // 模擬服務恢復，重試相同請求。
    check_delete(&env, 1, "{\"id\":1}", STATUS_OK);
    assert(calls == 2 && value(db, report) == 0 && value(db, shared) == 0);
    assert(value(db, used) == 20);
    puts("3. 刪除報告及分享權限，回收 80 bytes，剩餘用量 20 bytes");

    check_delete(&env, 1, "{\"id\":1}", STATUS_ERR_NOT_FOUND);
    assert(calls == 2 && value(db, used) == 20);
    assert(value(db, "SELECT count(*) FROM files WHERE id=2 AND size=20") == 1);
    assert(value(db, "SELECT count(*) FROM audit_logs WHERE action='FILE_DELETE' AND status='SUCCESS' AND target_id=1") == 1);
    assert(value(db, "SELECT count(*) FROM audit_logs WHERE action='FILE_DELETE' AND status='FAILURE' AND target_id=1") == 4);
    puts("4. 重複刪除不再扣容量，備份仍在，成功及失敗日誌正確");
    ipc_destroy(&store);  // 釋放共享表及配額鎖。
    db_close(db);         // 清除測試資料。
    puts("檔案刪除測試通過");
    return 0;
}
