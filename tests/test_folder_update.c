#include "h_folders.h"
#include "db.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

// 模擬已登入的 Worker，直接檢查更新指令的回傳狀態。
static void update(sqlite3 *db, const char *json, ol_status_t expected)
{
    // db（sqlite3 *）由 main 建立的記憶體資料庫，所有測試共用同一份資料。
    // json（const char *）模擬 Gateway 送來的資料夾 ID、新名稱或新位置。
    // expected（ol_status_t）這次操作應收到的狀態碼。

    auth_env_t env = {.db = db};  // Handler 讀寫資料庫所需的環境。
    ol_header_t hdr = {.opcode = OP_FOLDER_UPDATE};  // 指定更名或移動操作。
    request_ctx_t req = {.user_id = 1, .body = (const uint8_t *)json,
                         .body_len = strlen(json)};  // 模擬 Alice 登入，strlen 計算請求位元組數。
    worker_reply_t reply = {0};  // 更新只回傳狀態碼，不需要回應內容。
    ol_status_t status = h_folders_handle(&env, -1, &hdr, &req, &reply);  // 測試不使用 Socket。
    assert(status == expected);  // 狀態碼不符合預期就停止測試。
}

// 直接查表確認名稱和位置，避免只看成功訊息卻漏掉寫錯資料的情況。
static void check_folder(sqlite3 *db, int id, const char *name, int parent)
{
    // db（sqlite3 *）更新指令使用的同一條測試連線。
    // id（int）下方測試資料中的資料夾編號。
    // name（const char *）操作後預期的名稱。
    // parent（int）預期的父目錄 ID，測試用 0 表示根目錄。

    sqlite3_stmt *stmt;  // 保存編譯好的查詢。
    const char *sql = "SELECT name, COALESCE(parent_id, 0) FROM folders WHERE id = ?1";  // 將 NULL 轉成 0 比對。
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);  // 編譯 SQL。
    sqlite3_bind_int(stmt, 1, id);  // 將要查的資料夾編號填入 ?1。
    assert(sqlite3_step(stmt) == SQLITE_ROW);  // 確認資料夾仍存在。
    assert(strcmp((const char *)sqlite3_column_text(stmt, 0), name) == 0);  // 名稱完全相同時回傳 0。
    assert(sqlite3_column_int(stmt, 1) == parent);  // 第二欄必須是預期的父目錄。
    sqlite3_finalize(stmt);  // 釋放查詢。
}

int main(void)
{
    // main(void) 不需要命令列參數，在 Backend 目錄執行 make test-folder-update。
    sqlite3 *db;  // 獨立的 SQLite 記憶體資料庫，不影響正式帳號。
    assert(db_open(":memory:", &db) == DB_OK);  // 建立測試連線。
    assert(db_init_schema(db) == DB_OK);        // 套用專案的 sql/schema.sql。

    // Alice 的「課程 / 作業 / 草稿」有三層，可以測試移入孫目錄的情況。
    const char *seed =  // 固定 ID，方便逐筆核對移動前後的父子關係。
        "INSERT INTO users(id,username,password_hash) VALUES (1,'alice','test'),(2,'bob','test');"
        "INSERT INTO folders(id,user_id,parent_id,name) VALUES "
        "(1,1,NULL,'課程'),(2,1,1,'作業'),(3,1,NULL,'備份'),(4,1,2,'草稿'),"
        "(5,1,3,'報告'),(6,2,NULL,'私人');";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);  // 寫入兩個帳號和六個資料夾。

    // 只傳名稱時，即使資料夾在第二層，也要留在原本的位置。
    update(db, "{\"id\":2,\"name\":\"期末作業\"}", STATUS_OK);
    check_folder(db, 2, "期末作業", 1);
    puts("1. 只更名，仍位於「課程 / 期末作業」");

    // 不能移入自己、直接子目錄或更深的孫目錄。
    update(db, "{\"id\":1,\"parent_id\":1}", STATUS_ERR_NOT_FOUND);
    update(db, "{\"id\":1,\"parent_id\":2}", STATUS_ERR_NOT_FOUND);
    update(db, "{\"id\":1,\"parent_id\":4}", STATUS_ERR_NOT_FOUND);
    check_folder(db, 1, "課程", 0);
    puts("2. 拒絕循環移動，課程仍在根目錄");

    // 備份底下已有「報告」，同時更名與移動失敗時，兩個欄位都必須保持原狀。
    update(db, "{\"id\":2,\"name\":\"報告\",\"parent_id\":3}", STATUS_ERR_CONFLICT);
    check_folder(db, 2, "期末作業", 1);
    puts("3. 拒絕目的目錄重名，名稱和位置均未改變");

    update(db, "{\"id\":2,\"parent_id\":3}", STATUS_OK);
    check_folder(db, 2, "期末作業", 3);
    check_folder(db, 4, "草稿", 2);  // 子目錄仍指向原本的 ID，因此會跟著移動。
    puts("4. 只移動，得到「備份 / 期末作業 / 草稿」");

    update(db, "{\"id\":2,\"parent_id\":null}", STATUS_OK);
    check_folder(db, 2, "期末作業", 0);
    update(db, "{\"id\":2,\"name\":\"成果\",\"parent_id\":1}", STATUS_OK);
    check_folder(db, 2, "成果", 1);
    puts("5. 移回根目錄，再同時更名並移到「課程 / 成果」");

    // Alice 不能修改 Bob 的私人資料夾，也不能把自己的資料夾移進去。
    update(db, "{\"id\":6,\"name\":\"修改\"}", STATUS_ERR_NOT_FOUND);
    update(db, "{\"id\":2,\"parent_id\":6}", STATUS_ERR_NOT_FOUND);
    update(db, "{\"id\":2,\"parent_id\":999}", STATUS_ERR_NOT_FOUND);
    update(db, "{\"id\":2,\"name\":\"\"}", STATUS_ERR_INVALID_PACKET);
    update(db, "{\"id\":2}", STATUS_ERR_INVALID_PACKET);
    check_folder(db, 6, "私人", 0);
    check_folder(db, 2, "成果", 1);
    puts("6. 拒絕跨帳號操作、不存在的目的目錄、空名稱及未指定修改內容的請求");
    db_close(db);  // 關閉連線並清除所有測試資料。
    puts("資料夾更新測試通過");
    return 0;
}
