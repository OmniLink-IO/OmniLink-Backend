// 後端各項功能的實際處理邏輯，此 .c 檔負責建立、查詢、刪除、移動資料夾

#include "h_folders.h"
#include "db.h"
#include "ipc.h"
#include "storage_minio.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 建立與查詢共用同一套 parent_id 規則。C 裡用 0 表示根目錄，寫入 SQL 時轉成 NULL。
static ol_status_t read_parent_id(sqlite3 *db, const request_ctx_t *req, int64_t *out)
{
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // req（const request_ctx_t *）Worker 驗證後的請求，含登入者 ID、JSON 內容與長度。
    // out（int64_t *，輸出）呼叫端傳入 &parent，成功時寫入父目錄 ID，根目錄寫入 0。

    *out = 0;
    // 沒有請求內容時沿用預設值 0，代表查詢根目錄。
    if (req->body_len == 0)
        return STATUS_OK; // 未指定查詢條件，列出根目錄。
    const char *json = (const char *)req->body;  // 指向請求中的 JSON 文字。
    sqlite3_stmt *stmt;  // SQLite 編譯後的指令，用來綁定參數及讀取結果。

    // 不傳 parent_id 或傳 null 都代表根目錄。其他值只接受正整數。
    const char *read_parent = "SELECT json_extract(?1, '$.parent_id'), "  // 讀取父目錄 ID 與欄位型別的 SQL。
                              "json_type(?1, '$.parent_id') = 'integer', json_type(?1) = 'object'";
    // 若 SQLite 無法編譯解析 parent_id 的 SQL，就回報內部錯誤。
    if (sqlite3_prepare_v2(db, read_parent, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, json, req->body_len, SQLITE_STATIC); // 將請求內容填入 ?1。
    // 若解析失敗而沒有結果列，就釋放查詢並拒絕請求。
    if (sqlite3_step(stmt) != SQLITE_ROW)
    { // 執行查詢，成功時會取得一列資料。
        sqlite3_finalize(stmt);
        return STATUS_ERR_INVALID_PACKET;
    }
    int root = sqlite3_column_type(stmt, 0) == SQLITE_NULL;  // 是否為根目錄，SQL NULL 對應真值。
    int64_t parent = sqlite3_column_int64(stmt, 0);  // 父資料夾 ID，0 代表根目錄。
    int integer = sqlite3_column_int(stmt, 1);  // JSON 中的 parent_id 是否為整數。
    int object = sqlite3_column_int(stmt, 2);  // 請求最外層是否為 JSON 物件。
    sqlite3_finalize(stmt);                         // 釋放查詢資源，接下來可以重用 stmt。
    // 請求必須是物件，且非根目錄的 parent_id 必須是正整數。
    if (!object || (!root && (!integer || parent <= 0)))
        return STATUS_ERR_INVALID_PACKET;
    *out = parent;
    return STATUS_OK;
}

// parent_id 為 null 時建立在自己的根目錄，指定 ID 時只能建在自己的資料夾內。
static ol_status_t create_folder(sqlite3 *db, const request_ctx_t *req, worker_reply_t *reply)
{
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // req（const request_ctx_t *）Worker 驗證後的請求，含登入者 ID、JSON 內容與長度。
    // reply（worker_reply_t *，輸出）由 Worker 提供，函式寫入回應資料及長度，送出後由 Worker 釋放資料。

    const char *json = (const char *)req->body;  // 指向請求中的 JSON 文字。
    char name[256];  // 資料夾名稱，最多 255 bytes，最後一格留給字串結尾。
    sqlite3_stmt *stmt;  // SQLite 編譯後的指令，用來綁定參數及讀取結果。

    // 使用專案現有的 JSON 函式讀取 name。空字串或缺少名稱都不能建立。
    int rc = db_json_get_string(db, json, req->body_len, "$.name", name, sizeof(name));  // 讀取名稱的結果，稍後重用來記錄 INSERT 執行狀態。
    // 讀不到字串名稱或名稱為空時，停止建立。
    if (rc != DB_OK || name[0] == '\0')
        return STATUS_ERR_INVALID_PACKET;
    int64_t parent;  // 父資料夾 ID，0 代表根目錄。
    ol_status_t status = read_parent_id(db, req, &parent);  // 解析父資料夾 ID 的結果。
    // 父資料夾參數不合法時，直接回傳解析結果，避免寫入錯誤位置。
    if (status != STATUS_OK)
        return status;

    // 使用登入身分 req->user_id，不能由前端指定擁有者。
    // 將父資料夾的權限檢查和新增合成一條 SQL。條件不符時不會插入任何資料。
    const char *sql =  // 新增資料夾並檢查父目錄歸屬的 SQL。
        "INSERT INTO folders(user_id, parent_id, name) "
        "SELECT ?1, ?2, ?3 WHERE ?2 IS NULL OR EXISTS "
        "(SELECT 1 FROM folders WHERE id = ?2 AND user_id = ?1)";
    // 若 INSERT 指令無法編譯，就停止建立。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, req->user_id); // ?1 是目前登入者的 ID。
    // 根目錄以 SQL NULL 儲存，子目錄則填入父資料夾 ID。
    if (parent == 0)
        sqlite3_bind_null(stmt, 2); // 根目錄在 SQLite 中用 NULL 表示。
    else
        sqlite3_bind_int64(stmt, 2, parent);             // ?2 是指定的父資料夾 ID。
    sqlite3_bind_text(stmt, 3, name, -1, SQLITE_STATIC); // ?3 是資料夾名稱。

    char *data = malloc(40);  // 存放新 ID 的 JSON 緩衝區，成功後由 Worker 釋放。
    // 若無法配置回應空間，先釋放 SQL 指令再返回。
    if (!data)
    {
        sqlite3_finalize(stmt);
        return STATUS_ERR_INTERNAL;
    }
    rc = sqlite3_step(stmt); // 真正執行 INSERT，同一層的重名由資料庫唯一索引擋下。
    int error = sqlite3_extended_errcode(db);  // SQLite 詳細錯誤碼，用來辨認同層重名。
    sqlite3_finalize(stmt);
    // 執行失敗或沒有新增任何一列時，依原因回傳錯誤。
    if (rc != SQLITE_DONE || sqlite3_changes(db) == 0)
    {
        free(data);
        // SQL 已完成卻沒新增資料，表示父目錄未通過存在與擁有者檢查。
        if (rc == SQLITE_DONE)
            return STATUS_ERR_NOT_FOUND; // 父資料夾不存在或不屬於目前登入者。
        // 違反唯一索引代表同一層已有同名資料夾。
        if (error == SQLITE_CONSTRAINT_UNIQUE)
            return STATUS_ERR_CONFLICT;
        return STATUS_ERR_INTERNAL;
    }

    // 回傳新 ID，下一次建立子資料夾時就能當作 parent_id。
    long long id = sqlite3_last_insert_rowid(db);  // SQLite 剛新增的資料夾 ID。
    reply->len = snprintf(data, 40, "{\"id\":%lld}", id);
    reply->data = (uint8_t *)data;
    return STATUS_OK;
}

// 列出目前這一層的子資料夾及檔案，不展開更深的目錄。
static ol_status_t list_folder(sqlite3 *db, const request_ctx_t *req, worker_reply_t *reply)
{
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // req（const request_ctx_t *）Worker 驗證後的請求，含登入者 ID、JSON 內容與長度。
    // reply（worker_reply_t *，輸出）由 Worker 提供，函式寫入回應資料及長度，送出後由 Worker 釋放資料。

    int64_t parent;  // 父資料夾 ID，0 代表根目錄。
    ol_status_t status = read_parent_id(db, req, &parent);  // 解析父資料夾 ID 的結果。
    // 解析失敗時停止查詢，避免把錯誤的 ID 當成根目錄。
    if (status != STATUS_OK)
        return status;

    // json_object 組合欄位，json_group_array 把多筆結果收成陣列，沒有資料時回傳 []。
    // 使用 IS ?2 可同時比對一般 ID 和根目錄的 NULL。兩個查詢都只取登入者的資料。
    const char *sql =  // 查詢本層資料夾和檔案的 SQL。
        "SELECT json_object("
        " 'folders', (SELECT json_group_array(json_object('id', id, 'name', name))"
        "             FROM folders WHERE user_id = ?1 AND parent_id IS ?2),"
        " 'files', (SELECT json_group_array(json_object('id', id, 'filename', filename, 'size', size))"
        "           FROM files WHERE user_id = ?1 AND folder_id IS ?2)) "
        "WHERE ?2 IS NULL OR EXISTS (SELECT 1 FROM folders WHERE id = ?2 AND user_id = ?1)";

    sqlite3_stmt *stmt;  // SQLite 編譯後的指令，用來綁定參數及讀取結果。
    // 清單查詢無法編譯時，直接回報內部錯誤。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, req->user_id); // ?1 取自已驗證的登入身分。
    // 查根目錄時以 NULL 比對，否則以指定 ID 篩選。
    if (parent == 0)
        sqlite3_bind_null(stmt, 2); // ?2 為 NULL 時列出根目錄。
    else
        sqlite3_bind_int64(stmt, 2, parent); // 否則列出指定資料夾。

    int rc = sqlite3_step(stmt);  // 執行查詢後的狀態，SQLITE_ROW 表示取得一列。
    // 沒有結果列時，區分查無目錄和 SQL 執行失敗。
    if (rc != SQLITE_ROW)
    {
        sqlite3_finalize(stmt);
        // 查不到或不屬於自己時，最外層 WHERE 不成立。這和查到空資料夾不同。
        return rc == SQLITE_DONE ? STATUS_ERR_NOT_FOUND : STATUS_ERR_INTERNAL;
    }

    const char *json = (const char *)sqlite3_column_text(stmt, 0);  // SQLite 暫存的清單字串，結束查詢前必須複製。
    // finalize 後 SQLite 會釋放原字串，先複製一份交給 Worker，送出後由它 free。
    reply->data = json ? (uint8_t *)strdup(json) : NULL;
    sqlite3_finalize(stmt);
    // 若沒有取得 JSON 副本，就不能計算長度或送出回應。
    if (!reply->data)
        return STATUS_ERR_INTERNAL;
    reply->len = strlen((char *)reply->data); // 封包長度只計算內容，不含結尾空字元。
    return STATUS_OK;
}

// 更新名稱、移動位置，或一次完成兩者。成功時只回傳狀態碼。
static ol_status_t update_folder(sqlite3 *db, const request_ctx_t *req)
{
    // db（sqlite3 *）由 Worker 的 env->db 傳入，連到目前的 SQLite 資料庫。
    // req（const request_ctx_t *）登入驗證後的請求。body 包含 id 及要修改的欄位。

    sqlite3_stmt *stmt;  // 先用來解析 JSON，釋放後再用於更新資料。
    const char *json = (const char *)req->body;  // Gateway 將路徑中的資料夾 ID 放入 JSON 的 id。
    int64_t parent;  // 目的資料夾 ID，0 表示根目錄。
    ol_status_t status = read_parent_id(db, req, &parent);  // 沿用建立與查詢的父目錄格式檢查。
    // 拒絕空請求、格式錯誤或無效的父目錄 ID。
    if (req->body_len == 0 || status != STATUS_OK)
        return STATUS_ERR_INVALID_PACKET;

    // json_type 在欄位不存在時回傳 SQL NULL，明確傳 null 時則回傳字串 'null'。
    // 因此可分辨「不移動」與「移回根目錄」。
    const char *fields =  // 讀取目標 ID 和兩個可選欄位是否出現。
        "SELECT json_extract(?1,'$.id'), json_type(?1,'$.name') IS NOT NULL,"
        " json_type(?1,'$.parent_id') IS NOT NULL WHERE json_type(?1,'$.id') = 'integer'";
    // SQL 無法編譯時不能繼續解析。
    if (sqlite3_prepare_v2(db, fields, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, json, req->body_len, SQLITE_STATIC);  // 將請求放入 ?1。
    // id 必須是 JSON 整數，且能存入 SQLite 的 64 位元整數欄位。
    if (sqlite3_step(stmt) != SQLITE_ROW || sqlite3_column_type(stmt, 0) != SQLITE_INTEGER)
    {
        sqlite3_finalize(stmt);  // 提前返回前釋放查詢。
        return STATUS_ERR_INVALID_PACKET;
    }
    int64_t id = sqlite3_column_int64(stmt, 0);  // 要修改的資料夾 ID。
    int has_name = sqlite3_column_int(stmt, 1);  // 有傳 name 才修改名稱。
    int move = sqlite3_column_int(stmt, 2);      // 有傳 parent_id 才修改位置。
    sqlite3_finalize(stmt);  // 結束欄位查詢。

    // 目標 ID 必須為正數，而且至少要指定一項修改。
    if (id <= 0 || (!has_name && !move))
        return STATUS_ERR_INVALID_PACKET;
    char name[256];  // 新名稱，和建立資料夾一樣最多 255 bytes。
    // 只有更名時才讀取名稱，拒絕空字串、非字串及過長的名稱。
    if (has_name && (db_json_get_string(db, json, req->body_len, "$.name", name, sizeof(name)) != DB_OK || !name[0]))
        return STATUS_ERR_INVALID_PACKET;

    // 從目的資料夾往上找所有祖先。若途中遇到自己，移動後就會形成循環。
    // 把檢查與更新放在同一條 SQL，避免其他 Worker 在檢查後改變目錄結構。
    const char *sql =  // ?1 是登入者，?2 是目標，?3 是新名稱，?4 是目的目錄，?5 表示是否移動。
        "WITH RECURSIVE ancestors(id, parent_id) AS ("
        " SELECT id, parent_id FROM folders WHERE id = ?4 AND user_id = ?1"
        " UNION SELECT f.id, f.parent_id FROM folders f JOIN ancestors a ON f.id = a.parent_id"
        " WHERE f.user_id = ?1)"
        " UPDATE folders SET name = COALESCE(?3, name),"
        " parent_id = CASE WHEN ?5 THEN ?4 ELSE parent_id END, updated_at = CURRENT_TIMESTAMP"
        " WHERE id = ?2 AND user_id = ?1"
        " AND (?4 IS NULL OR EXISTS (SELECT 1 FROM ancestors))"
        " AND NOT EXISTS (SELECT 1 FROM ancestors WHERE id = ?2)";
    // 更新指令編譯失敗時，不執行後續綁定。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, req->user_id);  // 只能修改自己的資料夾。
    sqlite3_bind_int64(stmt, 2, id);            // 指定要修改的那一筆。
    // 未綁定的參數預設為 NULL，COALESCE 會保留舊名稱。
    if (has_name)
        sqlite3_bind_text(stmt, 3, name, -1, SQLITE_STATIC);  // 綁定新名稱。
    // 移回根目錄時讓 ?4 保持 NULL，另由 ?5 區分是否要移動。
    if (parent != 0)
        sqlite3_bind_int64(stmt, 4, parent);  // 綁定目的資料夾。
    sqlite3_bind_int(stmt, 5, move);  // 1 表示更新位置，0 表示保留原位置。

    int rc = sqlite3_step(stmt);  // 執行更新，若同層重名，SQLite 會拒絕整次修改。
    int error = sqlite3_extended_errcode(db);  // 保存詳細錯誤碼以辨認重名。
    sqlite3_finalize(stmt);  // 釋放 SQL 指令。
    // 同一個使用者在同一層不能有兩個同名資料夾。
    if (error == SQLITE_CONSTRAINT_UNIQUE)
        return STATUS_ERR_CONFLICT;
    // 其他執行錯誤統一回報內部錯誤。
    if (rc != SQLITE_DONE)
        return STATUS_ERR_INTERNAL;
    // 找不到符合所有條件的目標時，包含越權及循環移動，皆不修改資料。
    return sqlite3_changes(db) == 1 ? STATUS_OK : STATUS_ERR_NOT_FOUND;
}

// 從根目錄開始，依深度優先順序把每層的檔案及子資料夾組成一份 JSON。
static ol_status_t file_tree(sqlite3 *db, int64_t user_id, worker_reply_t *reply)
{
    // db（sqlite3 *）Worker 開啟的 SQLite 連線，用來查詢 folders 和 files。
    // user_id（int64_t）取自已驗證的 req->user_id，只讀取登入者自己的資料。
    // reply（worker_reply_t *，輸出）由 Worker 提供，接收完整 JSON 及位元組數。

    // 第 0 層用 NULL 代表根目錄，即使帳號沒有任何資料，也會產生這一列。
    // 每次用父 ID 找下一層。ORDER BY 3 DESC 優先展開較深的節點，
    // 同層依第 1 欄 ID 排序，讓同一個分支的資料連續出現。
    const char *sql =  // 每列包含深度、資料夾 ID、已轉義的名稱及該層的檔案陣列。
        "WITH RECURSIVE tree(id, name, depth) AS ("
        " VALUES(NULL, NULL, 0)"
        " UNION ALL"
        " SELECT f.id, f.name, t.depth + 1 FROM tree t JOIN folders f ON f.parent_id IS t.id"
        " WHERE f.user_id = ?1 ORDER BY 3 DESC, 1 ASC)"
        " SELECT depth, id, json_quote(name),"
        " (SELECT json_group_array(json_object('id',id,'filename',filename,'size',size))"
        "  FROM files WHERE user_id = ?1 AND folder_id IS t.id) FROM tree t";
    sqlite3_stmt *stmt;  // 已編譯的遞迴查詢。
    // SQL 編譯失敗時無法讀取目錄。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, user_id);  // 兩處 ?1 都綁定同一位登入者。

    char *data = NULL;  // 存放 JSON 的記憶體，關閉串流後由 Worker 接手。
    size_t len = 0;     // JSON 的位元組數，不包含結尾空字元。
    FILE *out = open_memstream(&data, &len);  // 像寫檔案一樣寫入記憶體，空間會自動擴充。
    // 若無法建立串流，釋放已編譯的查詢。
    if (!out)
    {
        sqlite3_finalize(stmt);
        return STATUS_ERR_INTERNAL;
    }

    int previous = -1;  // 上一列的深度，-1 表示尚未寫入根目錄。
    int rc;             // sqlite3_step 的結果，用來區分讀完與查詢失敗。
    // 每次取出一個資料夾，直到所有分支都處理完畢。
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
    {
        int depth = sqlite3_column_int(stmt, 0);  // 目前層級，根目錄為 0。
        int sibling = previous >= depth;  // 回到同層或上層，代表該層已經有前一個資料夾。
        // 回到同層或上層時，依序關閉上一個資料夾的 folders 陣列和物件。
        // 例如從第 3 層回到第 2 層，要先關閉第 3 層，再關閉它的父目錄。
        while (previous >= depth)
        {
            fputs("]}", out);  // 補上這個分支的結尾。
            previous--;
        }
        // 同一個陣列內的資料夾要以逗號分隔，第一個子資料夾前面不加逗號。
        if (sibling)
            fputc(',', out);
        // 第 0 層是整棵樹的外框，只有實際資料夾才有 ID 和名稱。
        if (depth > 0)
        {
            long long id = sqlite3_column_int64(stmt, 1);  // 目前的資料夾 ID。
            const unsigned char *name = sqlite3_column_text(stmt, 2);  // json_quote 已處理名稱中的引號。
            fprintf(out, "{\"id\":%lld,\"name\":%s,", id, name);
        }
        else
            fputc('{', out);  // 開始根目錄物件。
        const unsigned char *files = sqlite3_column_text(stmt, 3);  // 沒有檔案時 SQLite 回傳 []。
        fprintf(out, "\"files\":%s,\"folders\":[", files);  // 下一列若更深，就直接寫入這個陣列。
        previous = depth;
    }
    // 查詢結束時，最後一個分支到根目錄都還沒關閉。
    while (previous >= 0)
    {
        fputs("]}", out);
        previous--;
    }
    sqlite3_finalize(stmt);  // 釋放查詢資源。
    int failed = ferror(out);  // 記錄寫入記憶體時是否發生錯誤。
    // fclose 會更新 data 和 len。查詢或寫入失敗、超過單一封包上限時不送出殘缺的樹。
    if (fclose(out) != 0 || failed || rc != SQLITE_DONE || len > OL_MAX_PAYLOAD)
    {
        free(data);
        return STATUS_ERR_INTERNAL;
    }
    reply->data = (uint8_t *)data;  // 沿用 Worker 的 free 機制釋放記憶體。
    reply->len = len;
    return STATUS_OK;
}

// 在同一筆 SQLite 交易中找出整個分支、清除物件、刪除目錄並回收用量。
static ol_status_t remove_branch(sqlite3 *db, int64_t user, int64_t id)
{
    // db（sqlite3 *）呼叫端已開啟寫入交易的連線。
    // user（int64_t）已登入的帳號 ID，用於驗證整個分支的擁有者。
    // id（int64_t）要刪除的最上層資料夾 ID，來自請求的 id。

    // LEFT JOIN 保留沒有檔案的目錄。先檢查所有擁有者，避免級聯刪除他人的資料。
    const char *sql =  // 每列包含物件 key、檔案大小以及整個分支的權限檢查結果。
        "WITH RECURSIVE branch(id, owner) AS ("
        " SELECT id,user_id FROM folders WHERE id=?1 AND user_id=?2"
        " UNION ALL SELECT f.id,f.user_id FROM folders f JOIN branch b ON f.parent_id=b.id)"
        " SELECT f.object_key, f.size,"
        " MIN(b.owner=?2 AND (f.id IS NULL OR f.user_id=?2)) OVER ()"
        " FROM branch b LEFT JOIN files f ON f.folder_id=b.id";
    sqlite3_stmt *stmt;  // 先查詢分支，稍後重用來執行 DELETE。
    // 查詢無法編譯時，交由上層回滾交易。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, id);    // ?1 是遞迴起點。
    sqlite3_bind_int64(stmt, 2, user);  // ?2 是登入者 ID。
    int rc = sqlite3_step(stmt);  // 取得第一列，空資料夾也會有一列。
    // 沒有符合條件的目錄，或分支混入其他帳號的資料時，不呼叫 MinIO。
    if (rc != SQLITE_ROW || !sqlite3_column_int(stmt, 2))
    {
        sqlite3_finalize(stmt);
        return rc == SQLITE_ROW || rc == SQLITE_DONE ? STATUS_ERR_NOT_FOUND : STATUS_ERR_INTERNAL;
    }

    minio_config_t cfg;  // 從環境變數載入的 MinIO 連線設定。
    int loaded = 0;      // 第一次遇到檔案時才讀設定，空目錄不需要連線。
    int64_t bytes = 0;   // 整個分支要歸還給使用者的位元組數。
    // 第一列已經讀出，先處理它，再逐列處理所有子目錄中的檔案。
    do
    {
        // 空目錄沒有對應物件，直接讀下一列。
        if (sqlite3_column_type(stmt, 0) == SQLITE_NULL)
            continue;
        const char *key = (const char *)sqlite3_column_text(stmt, 0);  // 資料庫保存的物件路徑。
        // 設定不完整或物件刪除失敗時立即停止，保留資料庫紀錄供重試。
        if ((!loaded && minio_load_config_from_env(&cfg) != 0) || minio_delete_object(&cfg, key) != 0)
        {
            sqlite3_finalize(stmt);
            return STATUS_ERR_INTERNAL;
        }
        loaded = 1;
        bytes += sqlite3_column_int64(stmt, 1);  // 加入本檔案大小，空檔案也會執行刪除。
    } while ((rc = sqlite3_step(stmt)) == SQLITE_ROW);
    sqlite3_finalize(stmt);  // 釋放遞迴查詢。
    // 只有完整讀完所有物件，才能刪除目錄紀錄。
    if (rc != SQLITE_DONE)
        return STATUS_ERR_INTERNAL;

    // schema.sql 的 ON DELETE CASCADE 會連帶刪除子資料夾、檔案和分享權限。
    const char *del = "DELETE FROM folders WHERE id=?1 AND user_id=?2";  // 僅刪除指定分支。
    if (sqlite3_prepare_v2(db, del, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, id);
    sqlite3_bind_int64(stmt, 2, user);
    rc = sqlite3_step(stmt);  // 執行刪除。
    sqlite3_finalize(stmt);
    // 必須確實刪掉指定目錄，才能扣除用量。
    if (rc != SQLITE_DONE || sqlite3_changes(db) != 1)
        return STATUS_ERR_INTERNAL;
    // 外層已持有配額鎖，直接呼叫底層函式，避免 quota_adjust 再鎖同一把鎖。
    if (bytes > 0 && db_user_add_used(db, user, -bytes) != DB_OK)
        return STATUS_ERR_INTERNAL;
    return STATUS_OK;
}

// 解析刪除請求，控制配額鎖及 SQLite 交易的開始與結束。
static ol_status_t delete_folder(const auth_env_t *env, const request_ctx_t *req)
{
    // env（const auth_env_t *）Worker 提供的資料庫連線和 IPC 共享表。
    // req（const request_ctx_t *）含已驗證的 user_id 和 Gateway 傳入的 JSON，例如 {"id":2}。
    sqlite3 *db = env->db;  // 本次刪除全程使用同一條連線。
    sqlite3_stmt *stmt;  // 從請求解析資料夾編號的 SQL 指令。
    const char *sql = "SELECT json_extract(?1,'$.id') WHERE json_type(?1,'$.id')='integer'";
    // 解析指令無法編譯時不執行任何刪除。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, (const char *)req->body, req->body_len, SQLITE_STATIC);
    int64_t id = 0;  // 0 表示無效，不能刪除虛擬根目錄。
    // 只接受能存入 SQLite 整數欄位的 ID。
    if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER)
        id = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    // 遺漏 ID、負數或 0 都拒絕。
    if (id <= 0)
        return STATUS_ERR_INVALID_PACKET;

    ol_status_t status = STATUS_ERR_INTERNAL;  // 預設失敗，只有完整提交才算成功。
    ipc_quota_lock(env->sessions, req->user_id);  // 先鎖配額，避免其他 Worker 同時調整用量。
    // 先取得寫入權，確保清點期間沒有其他行程把檔案移入或移出。
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK)
    {
        status = remove_branch(db, req->user_id, id);
        // 只有刪除與容量更新都成功時才提交。
        if (status == STATUS_OK && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
            status = STATUS_ERR_INTERNAL;
        // SQLite 回滾無法復原已刪除的 MinIO 物件。重試時 MinIO 的 404 視為已清除。
        if (status != STATUS_OK)
            sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    }
    ipc_quota_unlock(env->sessions, req->user_id);  // 成功或失敗都必須解鎖。
    return status;
}

ol_status_t h_folders_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                             const request_ctx_t *req, worker_reply_t *reply)
{
    // env（const auth_env_t *）Worker 提供的執行環境，env->db 是目前的 SQLite 連線。
    // fd（int）客戶端連線的 Socket 描述符。此函式不直接傳送封包，測試時傳 -1。
    // hdr（const ol_header_t *）由 Worker 解碼的封包標頭，依 opcode 選擇資料夾操作。
    // req（const request_ctx_t *）Worker 驗證後的請求，含登入者 ID、JSON 內容與長度。
    // reply（worker_reply_t *，輸出）由 Worker 提供，函式寫入回應資料及長度，送出後由 Worker 釋放資料。

    (void)fd; // 回應由 Worker 統一送出，這裡不需要直接操作 Socket。
    // 收到建立指令時，交給建立資料夾的函式。
    if (hdr->opcode == OP_FOLDER_CREATE)
        return create_folder(env->db, req, reply);
    // 收到清單指令時，只查詢指定目錄的下一層。
    if (hdr->opcode == OP_FOLDER_LIST)
        return list_folder(env->db, req, reply);
    // 完整目錄樹固定從登入者的根目錄開始，不需要傳入 parent_id。
    if (hdr->opcode == OP_FILE_TREE)
        return file_tree(env->db, req->user_id, reply);
    // 更名和移動使用同一個指令，依 JSON 中提供的欄位決定修改內容。
    if (hdr->opcode == OP_FOLDER_UPDATE)
        return update_folder(env->db, req);
    // 刪除需要使用 env 內的配額鎖及資料庫連線。
    if (hdr->opcode == OP_FOLDER_DELETE)
        return delete_folder(env, req);
    return STATUS_ERR_INVALID_PACKET;
}
