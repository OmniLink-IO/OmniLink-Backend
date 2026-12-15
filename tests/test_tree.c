#include "h_folders.h"
#include "db.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 模擬 Worker 查詢完整目錄樹，確認封包長度、JSON 格式與整棵樹的內容。
static void check_tree(sqlite3 *db, int64_t user, const char *expected)
{
    // db（sqlite3 *）main 建立的記憶體資料庫，所有測試共用同一份資料。
    // user（int64_t）測試帳號的 ID，模擬 Worker 驗證後取得的登入身分。
    // expected（const char *）預期收到的完整 JSON，包含每層的檔案及子資料夾。

    auth_env_t env = {.db = db};  // 提供 Handler 使用的資料庫連線。
    ol_header_t hdr = {.opcode = OP_FILE_TREE};  // 指定查詢整棵樹。
    request_ctx_t req = {.user_id = user};  // 只需要帳號 ID，不指定父資料夾。
    worker_reply_t reply = {0};  // 接收 JSON 的位址和長度。
    ol_status_t status = h_folders_handle(&env, -1, &hdr, &req, &reply);  // 直接呼叫，不需要 Socket。
    assert(status == STATUS_OK && reply.data);  // 確認成功且有回應內容。
    const char *json = (const char *)reply.data;  // 將封包內容視為 JSON 字串。
    puts(json);  // 顯示這個帳號實際收到的樹。
    assert(reply.len == strlen(json));  // 長度應等於實際傳送的位元組數。

    sqlite3_stmt *stmt;  // 用 SQLite 檢查括號、逗號及引號是否正確。
    assert(sqlite3_prepare_v2(db, "SELECT json_valid(?1)", -1, &stmt, NULL) == SQLITE_OK);
    sqlite3_bind_text(stmt, 1, json, -1, SQLITE_STATIC);  // ?1 放入實際回應。
    assert(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1);
    sqlite3_finalize(stmt);  // 完成查詢後釋放資源。
    assert(strcmp(json, expected) == 0);  // 逐字比較，漏掉檔案、放錯層或混入他人資料都會失敗。
    free(reply.data);  // 測試程式代替 Worker 釋放 JSON。
}

int main(void)
{
    // main(void) 不需要命令列參數，在 Backend 目錄執行 make test-tree。
    sqlite3 *db;  // 測試用 SQLite 連線，關閉後資料自動清除。
    assert(db_open(":memory:", &db) == DB_OK);  // 不會寫入正式資料庫。
    assert(db_init_schema(db) == DB_OK);  // 套用專案的 sql/schema.sql。

    // Alice 的「課程」有兩個子資料夾。「作業」底下還有「草稿」。
    // 備份的 ID 比作業小，用來確認查詢會先完成課程分支，再回到根目錄。
    const char *seed =  // 固定測試 ID，檔案只需 SQLite 紀錄，不需啟動 MinIO。
        "INSERT INTO users(id,username,password_hash) VALUES "
        "(1,'alice','test'),(2,'bob','test'),(3,'carol','test');"
        "INSERT INTO folders(id,user_id,parent_id,name) VALUES "
        "(1,1,NULL,'課程'),(2,1,NULL,'備份'),(3,1,1,'作業'),"
        "(4,1,1,'筆記'),(5,1,3,'草稿'),(6,2,NULL,'私人');"
        "INSERT INTO files(id,user_id,folder_id,uuid,filename,object_key,size) VALUES "
        "(1,1,NULL,'a','readme.txt','k1',10),(2,1,1,'b','課表.pdf','k2',20),"
        "(3,1,5,'c','報告.txt','k3',30),(4,2,NULL,'d','bob.txt','k4',40);";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);  // 一次建立三個帳號及各自的測試資料。

    puts("1. Alice：根目錄、三層子目錄、同層分支及空資料夾");
    const char *alice =  // 以縮排列出預期的巢狀結構，C 會串接相鄰的字串。
        "{\"files\":[{\"id\":1,\"filename\":\"readme.txt\",\"size\":10}],\"folders\":["
          "{\"id\":1,\"name\":\"課程\",\"files\":[{\"id\":2,\"filename\":\"課表.pdf\",\"size\":20}],\"folders\":["
            "{\"id\":3,\"name\":\"作業\",\"files\":[],\"folders\":["
              "{\"id\":5,\"name\":\"草稿\",\"files\":[{\"id\":3,\"filename\":\"報告.txt\",\"size\":30}],\"folders\":[]}]},"
            "{\"id\":4,\"name\":\"筆記\",\"files\":[],\"folders\":[]}]},"
          "{\"id\":2,\"name\":\"備份\",\"files\":[],\"folders\":[]}]}";
    check_tree(db, 1, alice);

    puts("2. Bob：只看見自己的檔案與資料夾");
    check_tree(db, 2, "{\"files\":[{\"id\":4,\"filename\":\"bob.txt\",\"size\":40}],"
                      "\"folders\":[{\"id\":6,\"name\":\"私人\",\"files\":[],\"folders\":[]}]}");

    puts("3. Carol：新帳號的兩個清單都是空陣列");
    check_tree(db, 3, "{\"files\":[],\"folders\":[]}");

    puts("4. 名稱包含雙引號時仍能正確解析");
    const char *quoted = "INSERT INTO folders(id,user_id,name) VALUES(7,3,'我的\"筆記\"')";  // 名稱中有兩個引號。
    assert(sqlite3_exec(db, quoted, NULL, NULL, NULL) == SQLITE_OK);
    check_tree(db, 3, "{\"files\":[],\"folders\":[{\"id\":7,\"name\":\"我的\\\"筆記\\\"\",\"files\":[],\"folders\":[]}]}");
    db_close(db);  // 關閉測試連線。
    puts("完整目錄樹測試通過");
    return 0;
}
