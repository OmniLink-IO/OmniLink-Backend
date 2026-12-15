#include "h_files.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

// 模擬 Worker 傳入已驗證的使用者與更新請求，不需要啟動網路服務。
static void update(sqlite3 *db, int user, const char *json, ol_status_t expected)
{
    // db（sqlite3 *）main 建立的記憶體資料庫。
    // user（int）測試帳號 ID，1 是 Alice，2 是 Bob，3 是管理員。
    // json（const char *）包含檔案 id 及要修改的 filename 或 folder_id。
    // expected（ol_status_t）預期收到的狀態碼，與 Handler 實際結果比對。
    auth_env_t env = {.db = db};  // 提供授權及檔案查詢使用的連線。
    ol_header_t hdr = {.opcode = OP_FILE_UPDATE};  // 指定更名或移動操作。
    request_ctx_t req = {.user_id = user, .body = (const uint8_t *)json,
                         .body_len = strlen(json)};  // strlen 計算請求的位元組數。
    strcpy(req.role, user == 3 ? "admin" : "member");  // 模擬登入後的角色。
    worker_reply_t reply = {0};  // 更新只需回傳狀態碼。
    ol_status_t status = h_files_handle(&env, -1, &hdr, &req, &reply);  // 不傳檔案，Socket 填 -1。
    assert(status == expected);
}

// 每次操作後讀回檔案，檢查名稱、目錄及不應變動的欄位。
static void check_file(sqlite3 *db, const char *name, int folder)
{
    // db（sqlite3 *）執行更新的同一條測試連線。
    // name（const char *）預期的顯示檔名。
    // folder（int）預期的資料夾 ID，測試用 0 表示根目錄。
    sqlite3_stmt *stmt;  // 編譯後的檢查指令。
    const char *sql =  // 只有檔案仍指向相同物件、用量與分享權限未改變時才會取得一列。
        "SELECT filename, COALESCE(folder_id,0) FROM files f"
        " JOIN users u ON u.id=f.user_id JOIN file_permissions p ON p.file_id=f.id"
        " WHERE f.id=1 AND f.user_id=1 AND f.uuid='a' AND f.object_key='users/1/a'"
        " AND f.size=80 AND u.used_bytes=100 AND f.visibility='shared' AND p.grantee_user_id=2";
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);  // 編譯 SQL。
    assert(sqlite3_step(stmt) == SQLITE_ROW);  // 確認原檔案及分享紀錄仍存在。
    assert(strcmp((const char *)sqlite3_column_text(stmt, 0), name) == 0);  // 第一欄是檔名。
    assert(sqlite3_column_int(stmt, 1) == folder);  // 第二欄是目前所在目錄。
    sqlite3_finalize(stmt);  // 釋放查詢資源。
}

int main(void)
{
    // main(void) 不需要參數，在 Backend 目錄執行 make test-file-update。
    sqlite3 *db;  // 測試資料只存在記憶體，關閉後自動清除。
    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);  // 使用專案的 sql/schema.sql。
    const char *seed =  // Alice 有兩個目錄和兩份檔案，Bob 只能讀取分享給他的第一份檔案。
        "INSERT INTO users(id,username,password_hash,role,used_bytes) VALUES"
        "(1,'alice','test','member',100),(2,'bob','test','member',0),(3,'admin','test','admin',0);"
        "INSERT INTO folders(id,user_id,name) VALUES(10,1,'課程'),(20,1,'備份'),(30,2,'私人');"
        "INSERT INTO files(id,user_id,folder_id,uuid,filename,object_key,size,visibility) VALUES"
        "(1,1,10,'a','作業.pdf','users/1/a',80,'shared'),(2,1,20,'b','報告.pdf','users/1/b',20,'private');"
        "INSERT INTO file_permissions(file_id,grantee_user_id,granted_by) VALUES(1,2,1);";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);  // 寫入測試資料。

    // 沒有 folder_id 時保留原位置。
    update(db, 1, "{\"id\":1,\"filename\":\"期末作業.pdf\"}", STATUS_OK);
    check_file(db, "期末作業.pdf", 10);
    puts("1. 只更名，檔案仍在課程目錄");

    // 備份中已有報告.pdf，同時更名和移動時必須整筆拒絕。
    update(db, 1, "{\"id\":1,\"filename\":\"報告.pdf\",\"folder_id\":20}", STATUS_ERR_CONFLICT);
    check_file(db, "期末作業.pdf", 10);
    puts("2. 目的目錄重名，原檔名和位置都保留");

    // 省略 filename 保留檔名，明確指定 null 則移回根目錄。
    update(db, 1, "{\"id\":1,\"folder_id\":20}", STATUS_OK);
    check_file(db, "期末作業.pdf", 20);
    update(db, 1, "{\"id\":1,\"folder_id\":null}", STATUS_OK);
    check_file(db, "期末作業.pdf", 0);
    puts("3. 移至備份，再移回根目錄");

    // 不同目錄可有同名檔案，副檔名允許大小寫變化。
    update(db, 1, "{\"id\":1,\"filename\":\"報告.PDF\",\"folder_id\":10}", STATUS_OK);
    check_file(db, "報告.PDF", 10);
    puts("4. 同時更名與移動，結果為課程 / 報告.PDF");

    // 分享對象和管理員都有讀取權，但不能修改別人的檔案。
    update(db, 2, "{\"id\":1,\"filename\":\"Bob.pdf\"}", STATUS_ERR_FORBIDDEN);
    update(db, 3, "{\"id\":1,\"folder_id\":null}", STATUS_ERR_FORBIDDEN);
    update(db, 1, "{\"id\":1,\"folder_id\":30}", STATUS_ERR_NOT_FOUND);
    update(db, 1, "{\"id\":1,\"folder_id\":999}", STATUS_ERR_NOT_FOUND);
    update(db, 1, "{\"id\":999,\"folder_id\":null}", STATUS_ERR_NOT_FOUND);
    check_file(db, "報告.PDF", 10);
    puts("5. 拒絕越權修改、他人目錄和不存在的檔案或目錄");

    // 確認空請求、無效 ID、空檔名、路徑及副檔名變更都不會修改資料。
    update(db, 1, "{\"id\":1}", STATUS_ERR_INVALID_PACKET);
    update(db, 1, "{\"id\":1,\"folder_id\":false}", STATUS_ERR_INVALID_PACKET);
    update(db, 1, "{\"id\":1,\"folder_id\":0}", STATUS_ERR_INVALID_PACKET);
    update(db, 1, "{\"id\":1,\"filename\":\"\"}", STATUS_ERR_INVALID_PACKET);
    update(db, 1, "{\"id\":1,\"filename\":\"../檔案.pdf\"}", STATUS_ERR_INVALID_PACKET);
    update(db, 1, "{\"id\":1,\"filename\":\"報告.txt\"}", STATUS_ERR_INVALID_PACKET);
    check_file(db, "報告.PDF", 10);
    puts("6. 拒絕無效輸入，物件 key、檔案大小、用量及分享權限不變");
    db_close(db);  // 釋放測試資料庫。
    puts("檔案更新測試通過");
    return 0;
}
