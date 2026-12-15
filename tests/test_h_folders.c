#include "h_folders.h"
#include "db.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 在 OmniLink-Backend 目錄執行 make test-folder。
// create() 模擬 Worker 已驗證登入後的請求，直接呼叫 Handler，不需要啟動網路 Server。
// user 是登入者的 ID，json 是請求內容，expected 是這次測試預期收到的狀態碼。
// 預期成功時回傳新資料夾 ID，預期被拒絕且狀態符合時回傳 0。
static long long create(sqlite3 *db, int64_t user, const char *json, ol_status_t expected)
{
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // user（int64_t）測試帳號的資料庫 ID，用來模擬登入身分。
    // json（const char *）測試程式組好的請求字串，作為 Handler 收到的內容。
    // expected（ol_status_t）這個案例預期的狀態碼，用來比對建立結果。

    auth_env_t env = {.db = db};  // Handler 使用的執行環境，包含測試資料庫連線。
    ol_header_t hdr = {.opcode = OP_FOLDER_CREATE};  // 封包標頭，記錄要執行的操作。
    // body 指向 JSON 的原始位元組。strlen 計算位元組數，不包含字串結尾的空字元。
    request_ctx_t req = {.user_id = user, .body = (const uint8_t *)json, .body_len = strlen(json)};  // 模擬登入者身分及 JSON 請求內容。
    worker_reply_t reply = {0};  // 接收 Handler 回傳的資料及長度，初始值為空。
    // 第二個參數通常是 Socket 描述符。這次只讀取 reply，不透過網路傳送，所以填 -1。
    ol_status_t status = h_folders_handle(&env, -1, &hdr, &req, &reply);  // Handler 實際回傳的狀態碼，供測試比對。
    assert(status == expected);  // 回傳狀態和預期不同時，測試會停在此處。

    long long id = 0;  // 從回應解析出的新 ID，建立失敗時保留 0。
    // 只有建立成功才有 JSON 可解析，預期失敗時直接回傳 0。
    if (status == STATUS_OK) {
        // 例如收到 {"id":7}，%lld 會把 7 讀入 long long 型別的 id。
        assert(sscanf((char *)reply.data, "{\"id\":%lld}", &id) == 1);  // 1 表示成功讀取一個欄位。
        assert(id > 0);  // 確認取得的是 SQLite 自動產生的正整數 ID。
        free(reply.data);  // 測試程式代替 Worker 釋放回應。
    }
    return id;
}

int main(void)
{
    // main(void) 不接收命令列參數，測試資料由程式自行準備。

    sqlite3 *db;  // 本次測試使用的 SQLite 連線。
    int64_t alice, bob;  // Alice 和 Bob 各自在測試資料庫中的帳號 ID。
    assert(db_open(":memory:", &db) == DB_OK);  // 只存在記憶體，結束時自動清除。
    assert(db_init_schema(db) == DB_OK);        // 使用正式專案的 sql/schema.sql。
    // "test" 是測試用的密碼雜湊占位值，這裡不測試登入。&alice 讓函式寫回新帳號 ID。
    assert(db_user_create(db, "alice", "test", NULL, &alice) == DB_OK);
    assert(db_user_create(db, "bob", "test", NULL, &bob) == DB_OK);

    // 測試 1：parent_id 為 null，代表「課程」位於 Alice 的根目錄。
    const char *root = "{\"parent_id\":null,\"name\":\"課程\"}";  // 在根目錄建立「課程」的請求。
    long long parent = create(db, alice, root, STATUS_OK);  // 「課程」的 ID，供建立「作業」時指定父目錄。
    printf("1. Alice 建立「課程」，ID = %lld\n", parent);

    // 測試 2：用剛才取得的 ID 指定父資料夾，不假設「課程」的 ID 一定是 1。
    char child[128];  // 存放指定父目錄的子資料夾建立請求。
    snprintf(child, sizeof(child), "{\"parent_id\":%lld,\"name\":\"作業\"}", parent);
    long long id = create(db, alice, child, STATUS_OK);  // 新建的「作業」資料夾 ID。
    printf("2. 建立「課程 / 作業」，ID = %lld\n", id);

    // 測試 3：以下四次請求都應被拒絕，create 會逐一比對錯誤碼。
    create(db, alice, root, STATUS_ERR_CONFLICT);   // 根目錄已經有「課程」。
    create(db, alice, child, STATUS_ERR_CONFLICT);  // 「課程」底下已經有「作業」。
    create(db, alice, "{\"name\":\"\"}", STATUS_ERR_INVALID_PACKET);  // 名稱是空字串。
    create(db, alice, "{\"parent_id\":999,\"name\":\"作業\"}", STATUS_ERR_NOT_FOUND);  // 測試庫沒有 ID 999。
    puts("3. 拒絕同層重名、空名稱及不存在的父資料夾");

    // 測試 4：沿用原本的 JSON，只把登入者改成 Bob。
    create(db, bob, child, STATUS_ERR_NOT_FOUND);  // child 指向 Alice 的「課程」，Bob 查不到它。
    create(db, bob, root, STATUS_OK);              // root 沒有指定父 ID，因此會在 Bob 自己的根目錄建立。
    puts("4. Bob 無法寫入 Alice 的資料夾，但可以在自己的根目錄建立「課程」");

    // 直接查表，確認資料真的寫入正確位置，且被拒絕的操作沒有多建資料夾。
    // c 和 p 是同一張表的兩個別名。用 c.parent_id = p.id 把子資料夾連到父資料夾。
    // 外層 COUNT(*) 預期找到一組 Alice 的「課程 / 作業」。
    // 內層 COUNT(*) 檢查整張表只有三筆，即 Alice 的兩筆加上 Bob 的一筆。
    sqlite3_stmt *stmt;  // SQLite 編譯後的指令，用來綁定參數及讀取結果。
    const char *sql = "SELECT COUNT(*) FROM folders AS c JOIN folders AS p ON c.parent_id = p.id "  // 驗證父子關係、擁有者和總筆數的 SQL。
                      "WHERE c.id = ?1 AND p.id = ?2 AND c.user_id = ?3 AND p.user_id = ?3 "
                      "AND c.name = '作業' AND p.name = '課程' AND p.parent_id IS NULL "
                      "AND (SELECT COUNT(*) FROM folders) = 3";
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);  // 將 SQL 編譯成可執行的查詢。
    sqlite3_bind_int64(stmt, 1, id);      // ?1 填入「作業」的 ID。
    sqlite3_bind_int64(stmt, 2, parent);  // ?2 填入「課程」的 ID。
    sqlite3_bind_int64(stmt, 3, alice);   // 兩處 ?3 都使用 Alice 的 ID，確認父子資料夾都屬於她。
    // step 取得查詢結果的一列，column_int 讀取第 0 欄。COUNT(*) 必須剛好等於 1。
    assert(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1);
    sqlite3_finalize(stmt);  // 釋放查詢資源。
    db_close(db);  // 關閉連線，同時清除本次測試的記憶體資料庫。
    puts("建立資料夾測試通過");
    return 0;
}
