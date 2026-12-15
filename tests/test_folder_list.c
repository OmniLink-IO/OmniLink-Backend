#include "h_folders.h"
#include "db.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 執行 make test-folder-list。直接模擬已登入的 Worker，無須啟動 Server。
// expected 是預期的 JSON。預期查詢失敗時傳 NULL，只檢查錯誤碼。
static void check_list(sqlite3 *db, int64_t user, const char *json,
                       ol_status_t expected_status, const char *expected)
{
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // user（int64_t）測試帳號的資料庫 ID，用來模擬登入身分。
    // json（const char *）測試程式組好的請求字串，作為 Handler 收到的內容。
    // expected_status（ol_status_t）這個案例預期收到的查詢狀態碼。
    // expected（const char *）成功時應收到的 JSON 字串，預期失敗時傳 NULL。

    auth_env_t env = {.db = db};  // Handler 使用的執行環境，包含測試資料庫連線。
    ol_header_t hdr = {.opcode = OP_FOLDER_LIST};  // 封包標頭，記錄要執行的操作。
    request_ctx_t req = {.user_id = user, .body = (const uint8_t *)json,  // 模擬登入者身分及 JSON 請求內容。
                         .body_len = strlen(json)};  // strlen 計算請求的位元組數。
    worker_reply_t reply = {0};  // 接收 Handler 回傳的資料及長度，初始值為空。
    ol_status_t status = h_folders_handle(&env, -1, &hdr, &req, &reply);  // Handler 實際回傳的狀態碼，供測試比對。
    assert(status == expected_status);  // 若結果與預期不同，assert 會停止測試。
    // 有提供預期 JSON 時才比較內容，錯誤案例只檢查狀態碼。
    if (expected) {
        assert(reply.data && reply.len == strlen(expected));  // 檢查封包長度。
        assert(strcmp((char *)reply.data, expected) == 0);    // 回傳 0 表示兩個字串完全相同。
        puts((char *)reply.data);  // 印出 Handler 實際回傳的資料夾及檔案。
    }
    free(reply.data);  // 代替 Worker 釋放回應，free(NULL) 也可以安全執行。
}

int main(void)
{
    // main(void) 不接收命令列參數，測試資料由程式自行準備。

    sqlite3 *db;  // 本次測試使用的 SQLite 連線。
    assert(db_open(":memory:", &db) == DB_OK);  // 使用記憶體資料庫，不會動到正式資料。
    assert(db_init_schema(db) == DB_OK);        // 讀取專案的 sql/schema.sql。

    // 固定 ID 方便核對結果。Alice 的根目錄有「課程」和 notes.txt，
    // 「課程」裡有空的「作業」和 report.pdf。Bob 的根目錄另有私人資料。
    // 這裡只測試清單，直接新增檔案資訊，不必真的上傳到 MinIO。
    const char *seed =  // 建立測試帳號、資料夾及檔案紀錄的 SQL。
        "INSERT INTO users(id,username,password_hash) VALUES (1,'alice','test'),(2,'bob','test');"
        "INSERT INTO folders(id,user_id,parent_id,name) VALUES "
        "(10,1,NULL,'課程'),(11,1,10,'作業'),(20,2,NULL,'私人');"
        "INSERT INTO files(id,user_id,folder_id,uuid,filename,object_key,size) VALUES "
        "(1,1,NULL,'a','notes.txt','key1',30),(2,1,10,'b','report.pdf','key2',500),"
        "(3,2,NULL,'c','bob.txt','key3',20);";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);  // 依序執行上面三條 INSERT。

    puts("1. Alice 的根目錄（不含下一層或 Bob 的資料）");
    const char *root = "{\"folders\":[{\"id\":10,\"name\":\"課程\"}],"  // Alice 根目錄預期回傳的 JSON。
                       "\"files\":[{\"id\":1,\"filename\":\"notes.txt\",\"size\":30}]}";
    check_list(db, 1, "", STATUS_OK, root);  // 沒有請求內容時預設查根目錄。

    puts("2. Alice 的「課程」");
    check_list(db, 1, "{\"parent_id\":10}", STATUS_OK,
               "{\"folders\":[{\"id\":11,\"name\":\"作業\"}],"
               "\"files\":[{\"id\":2,\"filename\":\"report.pdf\",\"size\":500}]}");

    puts("3. Alice 的「課程 / 作業」（空資料夾）");
    check_list(db, 1, "{\"parent_id\":11}", STATUS_OK, "{\"folders\":[],\"files\":[]}");

    puts("4. Bob 的根目錄（明確指定 null）");
    check_list(db, 2, "{\"parent_id\":null}", STATUS_OK,
               "{\"folders\":[{\"id\":20,\"name\":\"私人\"}],"
               "\"files\":[{\"id\":3,\"filename\":\"bob.txt\",\"size\":20}]}");

    // 只對擁有者顯示資料夾。其他人查詢時，回傳和不存在的 ID 相同的錯誤碼。
    check_list(db, 2, "{\"parent_id\":10}", STATUS_ERR_NOT_FOUND, NULL);
    check_list(db, 1, "{\"parent_id\":999}", STATUS_ERR_NOT_FOUND, NULL);
    check_list(db, 1, "{\"parent_id\":-1}", STATUS_ERR_INVALID_PACKET, NULL);
    puts("5. 跨帳號、不存在及無效 ID 的測試通過");
    db_close(db);  // 關閉連線，一併清除所有測試資料。
    puts("查詢資料夾內容測試通過");
    return 0;
}
