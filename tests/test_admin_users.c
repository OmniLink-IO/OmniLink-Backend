#include "h_admin.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 模擬 Worker 傳入不同的登入身分，直接驗證 Handler，不需要開啟 Socket。
static void check_users(sqlite3 *db, const request_ctx_t *req, ol_status_t expected)
{
    // db（sqlite3 *）main 建立的記憶體資料庫。
    // req（const request_ctx_t *）模擬 authz_check 驗證後的使用者 ID 和角色。
    // expected（ol_status_t）此身分應收到的狀態碼。
    auth_env_t env = {.db = db};  // Handler 取得帳號資料的環境。
    ol_header_t hdr = {.opcode = OP_ADMIN_USERS_LIST};  // 指定查詢使用者清單。
    worker_reply_t reply = {0};  // 存放 Handler 回傳的 JSON 和位元組數。
    ol_status_t status = h_admin_handle(&env, -1, &hdr, req, &reply);  // 不用網路，fd 填 -1。
    assert(status == expected);  // 實際狀態與預期不符時停止測試。

    // 被拒絕的請求不能夾帶任何使用者資料。
    if (status != STATUS_OK)
    {
        assert(reply.data == NULL && reply.len == 0);
        return;
    }
    const char *json = (const char *)reply.data;  // 管理員收到的完整清單。
    assert(json && strlen(json) == reply.len);  // 檢查回應長度是否正確。
    assert(!strstr(json, "password_hash") && !strstr(json, "SECRET"));  // 排除密碼欄位和測試雜湊值。
    puts(json);  // 直接印出回應，方便核對前端會收到的欄位。

    // 不依賴 JSON 欄位的排列順序。先檢查人數，再確認 ID、名稱、角色、時間與容量。
    const char *sql =  // 陣列索引從 0 開始，依序對應 admin、alice、bob、carol。
        "SELECT json_array_length(?1,'$.users')=4"
        " AND json_extract(?1,'$.users[0].role')='admin'"
        " AND json_extract(?1,'$.users[0].quota_bytes')=-1"
        " AND json_type(?1,'$.users[0].usage_percent')='null'"
        " AND json_extract(?1,'$.users[1].id')=2"
        " AND json_extract(?1,'$.users[1].username')='alice'"
        " AND json_extract(?1,'$.users[1].role')='member'"
        " AND json_extract(?1,'$.users[1].created_at')='2026-01-01 00:00:00'"
        " AND json_extract(?1,'$.users[1].used_bytes')=1"
        " AND json_extract(?1,'$.users[1].quota_bytes')=3"
        " AND json_extract(?1,'$.users[1].usage_percent')=33.33"
        " AND json_extract(?1,'$.users[2].quota_bytes')=0"
        " AND json_type(?1,'$.users[2].usage_percent')='null'"
        " AND json_extract(?1,'$.users[3].usage_percent')=100";
    sqlite3_stmt *stmt;  // 將以上所有條件合併成一個布林查詢。
    assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);  // 編譯檢查指令。
    sqlite3_bind_text(stmt, 1, json, -1, SQLITE_STATIC);  // 每一個 ?1 都引用同一份回應。
    assert(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1);  // 全部成立才會得到 1。
    sqlite3_finalize(stmt);  // 先結束使用 JSON 的查詢。
    free(reply.data);        // 代替 Worker 釋放回應。
}

int main(void)
{
    // main(void) 不接收參數，在 Backend 根目錄執行 make test-admin-users。
    sqlite3 *db;  // 獨立的記憶體資料庫，不讀寫正式使用者資料。
    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);  // 載入專案的 sql/schema.sql。
    // 故意打亂新增順序，並用容易辨認的假雜湊測試敏感資料是否外洩。
    const char *seed =  // 四種配額情境分別是無上限、部分使用、零配額及用滿。
        "INSERT INTO users(id,username,password_hash,role,used_bytes,quota_bytes,created_at) VALUES"
        "(3,'bob','SECRET3','member',0,0,'2026-01-02 00:00:00'),"
        "(1,'admin','SECRET1','admin',500,-1,'2025-12-31 00:00:00'),"
        "(4,'carol','SECRET4','member',100,100,'2026-01-03 00:00:00'),"
        "(2,'alice','SECRET2','member',1,3,'2026-01-01 00:00:00');";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);  // 一次建立四個測試帳號。

    request_ctx_t guest = {0};  // ID 為 0 代表尚未登入。
    request_ctx_t member = {.user_id = 2, .role = "member"};  // Alice 已登入，但沒有管理員權限。
    request_ctx_t admin = {.user_id = 1, .role = "admin"};    // 管理員可查看所有帳號。
    check_users(db, &guest, STATUS_ERR_UNAUTHORIZED);
    puts("1. 未登入者無法取得清單");
    check_users(db, &member, STATUS_ERR_FORBIDDEN);
    puts("2. 一般會員無法取得清單");
    check_users(db, &admin, STATUS_OK);
    puts("3. 管理員取得四筆帳號，排序、欄位、配額使用率與密碼排除檢查通過");
    db_close(db);  // 關閉連線，同時清除測試資料。
    puts("管理員查詢使用者清單測試通過");
    return 0;
}
