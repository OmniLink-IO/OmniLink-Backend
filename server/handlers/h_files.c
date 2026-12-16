// 後端各項功能的實際處理邏輯，此 .c 檔負責上傳、下載、刪除、移動檔案
#include "h_files.h"
#include "ipc.h"
#include "protocol.h"
#include "storage_minio.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define DOWNLOAD_CHUNK (64 * 1024)  // 每包最多 64 KiB，整個下載只重用一塊緩衝區。

// 從 JSON 取出檔案編號。後續更名、移動和刪除也能使用這個函式。
static int64_t read_file_id(sqlite3 *db, const request_ctx_t *req)
{
    // db（sqlite3 *）Worker 的資料庫連線，用 SQLite 內建 JSON 函式解析請求。
    // req（const request_ctx_t *）已通過登入驗證的請求，內容例如 {"id":1}。
    sqlite3_stmt *stmt;  // 編譯後的查詢，以下用 ?1 代表請求內容。
    const char *sql = "SELECT json_extract(?1,'$.id') WHERE json_type(?1,'$.id')='integer'";
    int64_t id = 0;  // 預設為無效編號，只有成功取得整數才替換。
    // 編譯失敗時無法取得檔案 ID。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_text(stmt, 1, (const char *)req->body, req->body_len, SQLITE_STATIC);
    // 拒絕缺少 ID、浮點數、布林值和超出整數範圍的數字。
    if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER)
        id = sqlite3_column_int64(stmt, 0);  // 從第一欄讀取檔案 ID。
    sqlite3_finalize(stmt);  // 釋放查詢資源。
    return id;
}

// 讀取已下載的檔案。中間封包直接送出，最後一包交給 worker.c 的 dispatch()。
static ol_status_t send_file_chunks(int fd, FILE *fp, int64_t remaining, worker_reply_t *reply)
{
    // fd（int）Worker 傳入的用戶端 Socket，供 proto_send 傳送中間封包。
    // fp（FILE *）從頭開始讀取的暫存檔，由呼叫端負責關閉。
    // remaining（int64_t）一開始是完整檔案大小，每送出一包就減少對應的位元組數。
    // reply（worker_reply_t *，輸出）Worker 送完最後一包後會 free 掉 data。
    reply->data = malloc(DOWNLOAD_CHUNK);  // 讀取二進位資料，不需要字串結尾。
    // 無法配置緩衝區就停止下載。
    if (!reply->data)
        return STATUS_ERR_INTERNAL;

    // 超過一包時先傳送前面的完整區塊，保留最後一包給 Worker。
    while (remaining > DOWNLOAD_CHUNK)
    {
        // fread 回傳實際讀到的位元組數。讀不滿時不能把舊資料傳給用戶端。
        if (fread(reply->data, 1, DOWNLOAD_CHUNK, fp) != DOWNLOAD_CHUNK)
            return STATUS_ERR_INTERNAL;
        // CHUNKED 表示後面還有資料。proto_send 會附上封包標頭及 CRC。
        if (proto_send(fd, OP_FILE_DOWNLOAD, STATUS_OK, OL_FLAG_CHUNKED,
                       reply->data, DOWNLOAD_CHUNK) != PROTO_OK)
            return STATUS_ERR_INTERNAL;
        remaining -= DOWNLOAD_CHUNK;
    }
    // 空檔案也要送出 EOF，這時最後一包長度為 0。
    if (fread(reply->data, 1, (size_t)remaining, fp) != (size_t)remaining)
        return STATUS_ERR_INTERNAL;
    reply->len = (size_t)remaining;
    reply->flags = OL_FLAG_EOF;
    return STATUS_OK;
}

// 先驗證讀取權限，再依資料庫保存的物件 key 下載，前端不能自行指定 MinIO 路徑。
static ol_status_t download_file(const auth_env_t *env, int fd, const request_ctx_t *req,
                                 int64_t id, worker_reply_t *reply)
{
    // env（const auth_env_t *）Worker 提供的資料庫與授權環境。
    // fd（int）目前連線的 Socket 描述符。
    // req（const request_ctx_t *）登入驗證後的使用者 ID、角色與請求內容。
    // id（int64_t）read_file_id 從請求讀出的正整數檔案編號。
    // reply（worker_reply_t *，輸出）交給 Worker 的最後一段檔案內容。
    ol_status_t status = authz_file_read(env, req, id);  // 檢查擁有者、Admin、公開設定及分享名單。
    // 未登入、無權限或檔案不存在時，直接回傳授權模組的判斷結果。
    if (status != STATUS_OK)
        return status;

    sqlite3_stmt *stmt;  // 只查詢下載需要的物件名稱和大小。
    const char *sql = "SELECT object_key, size FROM files WHERE id=?1";
    // SQL 編譯失敗時無法取得物件位置。
    if (sqlite3_prepare_v2(env->db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, id);  // 將已授權的 ID 填入 ?1。
    int rc = sqlite3_step(stmt);  // 讀取檔案紀錄。
    // 若授權後紀錄已被刪除，就不再下載。
    if (rc != SQLITE_ROW)
    {
        sqlite3_finalize(stmt);
        return rc == SQLITE_DONE ? STATUS_ERR_NOT_FOUND : STATUS_ERR_INTERNAL;
    }
    char *key = sqlite3_mprintf("%s", sqlite3_column_text(stmt, 0));  // 複製 key，避免查詢結束後失效。
    int64_t size = sqlite3_column_int64(stmt, 1);  // SQLite 記錄的檔案大小，單位為 bytes。
    sqlite3_finalize(stmt);  // 網路傳輸前結束查詢。

    minio_config_t cfg;  // 由環境變數讀入的 MinIO 設定。
    char path[] = "/tmp/omnilink-download-XXXXXX";  // 每次下載使用不同的暫存路徑。
    // 缺少物件名稱或連線設定時停止。
    if (!key || minio_load_config_from_env(&cfg) != 0)
    {
        sqlite3_free(key);
        return STATUS_ERR_INTERNAL;
    }
    int tmp = mkstemp(path);  // 建立私人暫存檔並保留讀取用的描述符。
    // 建檔失敗時不能呼叫 MinIO。
    if (tmp < 0)
    {
        sqlite3_free(key);
        return STATUS_ERR_INTERNAL;
    }
    rc = minio_download_file(&cfg, key, path);  // 沿用現有介面將物件寫進暫存檔。
    sqlite3_free(key);  // 釋放 sqlite3_mprintf 配置的字串。
    unlink(path);  // 移除檔名，已開啟的描述符仍能讀取，關閉後空間自動釋放。
    struct stat info;  // fstat 取得的實際檔案大小。
    // MinIO 失敗或大小不符時，不送出不完整的檔案。
    if (rc != 0 || fstat(tmp, &info) != 0 || info.st_size != size)
    {
        close(tmp);
        return STATUS_ERR_INTERNAL;
    }
    FILE *fp = fdopen(tmp, "rb");  // 將原描述符轉成可使用 fread 的二進位串流。
    // 轉換失敗時仍須手動關閉描述符。
    if (!fp)
    {
        close(tmp);
        return STATUS_ERR_INTERNAL;
    }
    status = send_file_chunks(fd, fp, size, reply);
    fclose(fp);  // 一併關閉 tmp，釋放暫存空間。
    return status;
}

// 邏輯檔名可以更改，但不能變成路徑，也不能改變原本的檔案格式。
static int valid_filename(const char *old, const char *name)
{
    // old（const char *）SQLite 中目前的檔名，用來比對副檔名。
    // name（const char *）請求中的新檔名，呼叫端已限制在 255 bytes 內。
    const char *before = strrchr(old, '.');  // 最後一個句點開始的原副檔名。
    const char *after = strrchr(name, '.');  // 新副檔名，找不到句點時為 NULL。
    // 空名稱、目前目錄、上一層目錄及路徑分隔符都不能當作檔名。
    if (!name[0] || !strcmp(name, ".") || !strcmp(name, "..") || strpbrk(name, "/\\"))
        return 0;
    // 逐一檢查檔名字節，拒絕換行、Tab 和其他 ASCII 控制字元。
    for (const unsigned char *p = (const unsigned char *)name; *p; p++)
    {
        if (*p < 32 || *p == 127)  // ASCII 0 到 31 及 127 為控制字元。
            return 0;
    }
    // 原檔沒有副檔名時仍可更名，其他檔案只允許副檔名大小寫改變。
    return strcasecmp(before ? before : "", after ? after : "") == 0;
}

// 只更新 SQLite 的顯示名稱及位置，MinIO 物件、分享紀錄和使用容量都保持不變。
static ol_status_t update_file(const auth_env_t *env, const request_ctx_t *req, int64_t id)
{
    // env（const auth_env_t *）Worker 提供的授權環境，env->db 是 SQLite 連線。
    // req（const request_ctx_t *）已驗證的使用者身分及 JSON 修改內容。
    // id（int64_t）read_file_id 從請求讀出的檔案編號。
    ol_status_t status = authz_file_modify(env, req, id);  // 只允許擁有者修改，管理員也適用。
    // 沒有權限或檔案不存在時，直接回傳原本的授權結果。
    if (status != STATUS_OK)
        return status;

    sqlite3 *db = env->db;  // 本次操作使用的資料庫連線。
    sqlite3_stmt *stmt;     // 先解析請求，再重用來執行更新。
    const char *json = (const char *)req->body;  // Gateway 傳來的 JSON。
    // json_type 遇到缺少欄位時為 SQL NULL，明確傳 null 時則為字串 'null'。
    const char *fields =  // 讀出原檔名、新名稱是否出現、目的資料夾的型別和數值。
        "SELECT filename, json_type(?1,'$.filename') IS NOT NULL,"
        " json_type(?1,'$.folder_id') IS NOT NULL, json_type(?1,'$.folder_id')='integer',"
        " json_extract(?1,'$.folder_id'),"
        " EXISTS (SELECT 1 FROM folders WHERE id=json_extract(?1,'$.folder_id') AND user_id=?3)"
        " FROM files WHERE id=?2 AND user_id=?3";
    // 查詢無法編譯時停止操作。
    if (sqlite3_prepare_v2(db, fields, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_text(stmt, 1, json, req->body_len, SQLITE_STATIC);  // ?1 是完整 JSON。
    sqlite3_bind_int64(stmt, 2, id);            // ?2 是檔案 ID。
    sqlite3_bind_int64(stmt, 3, req->user_id);  // ?3 是登入者 ID。
    int rc = sqlite3_step(stmt);  // 取得目前的檔案紀錄。
    // 檔案可能在授權檢查後被移除。
    if (rc != SQLITE_ROW)
    {
        sqlite3_finalize(stmt);
        return rc == SQLITE_DONE ? STATUS_ERR_NOT_FOUND : STATUS_ERR_INTERNAL;
    }
    int rename_file = sqlite3_column_int(stmt, 1);  // 有 filename 才更名。
    int move = sqlite3_column_int(stmt, 2);         // 有 folder_id 才移動。
    int integer = sqlite3_column_int(stmt, 3);      // JSON 原始值是否為整數，排除 true 和 false。
    int type = sqlite3_column_type(stmt, 4);        // SQL NULL 表示未指定或移回根目錄。
    int64_t folder = sqlite3_column_int64(stmt, 4); // 目的資料夾 ID。
    int owned = sqlite3_column_int(stmt, 5);        // 指定的資料夾是否屬於登入者。
    char name[256];  // 最多 255 bytes，最後一格留給字串結尾。
    // 至少要改一個欄位，且指定的資料夾必須是 null 或正整數。
    if ((!rename_file && !move) || (type != SQLITE_NULL && (!integer || type != SQLITE_INTEGER || folder <= 0)))
        status = STATUS_ERR_INVALID_PACKET;
    // 只移動時不需要檔名。更名時檢查型別、長度、路徑及原副檔名。
    if (rename_file && (db_json_get_string(db, json, req->body_len, "$.filename", name, sizeof(name)) != DB_OK ||
                        !valid_filename((const char *)sqlite3_column_text(stmt, 0), name)))
        status = STATUS_ERR_INVALID_PACKET;
    sqlite3_finalize(stmt);  // 釋放原檔名及欄位查詢。
    // 任一欄位不合法，整次修改都不執行。
    if (status != STATUS_OK)
        return status;
    // 根目錄沒有實體 ID。其他目錄必須存在且屬於登入者。
    if (folder > 0 && !owned)
        return STATUS_ERR_NOT_FOUND;

    // 未綁定的 ?3 預設為 NULL，COALESCE 會保留原檔名。?4 控制是否套用 ?5 的新位置。
    // 同一條 UPDATE 內檢查目錄歸屬及同層重名，避免只改了名稱卻沒移動成功。
    const char *sql =  // IS 比較也能正確處理根目錄的 NULL。
        "UPDATE files AS f SET filename=COALESCE(?3,filename),"
        " folder_id=CASE WHEN ?4 THEN ?5 ELSE folder_id END, updated_at=CURRENT_TIMESTAMP"
        " WHERE id=?1 AND user_id=?2"
        " AND (?5 IS NULL OR EXISTS (SELECT 1 FROM folders WHERE id=?5 AND user_id=?2))"
        " AND NOT EXISTS (SELECT 1 FROM files other WHERE other.user_id=?2 AND other.id<>?1"
        " AND other.filename=COALESCE(?3,f.filename)"
        " AND other.folder_id IS (CASE WHEN ?4 THEN ?5 ELSE f.folder_id END))";
    // 無法編譯更新指令時直接回報資料庫錯誤。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, id);
    sqlite3_bind_int64(stmt, 2, req->user_id);
    // 只在更名時才使用新檔名。
    if (rename_file)
        sqlite3_bind_text(stmt, 3, name, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 4, move);  // 0 保留位置，1 套用目的目錄。
    // 明確傳 null 時讓 ?5 維持 NULL，表示移回根目錄。
    if (folder > 0)
        sqlite3_bind_int64(stmt, 5, folder);
    rc = sqlite3_step(stmt);  // 同時套用更名和移動。
    sqlite3_finalize(stmt);
    // SQL 執行失敗與條件不符是兩種不同結果。
    if (rc != SQLITE_DONE)
        return STATUS_ERR_INTERNAL;
    // 同層重名或更新時資料已改變，SQL 不會修改任何一筆。
    return sqlite3_changes(db) == 1 ? STATUS_OK : STATUS_ERR_CONFLICT;
}

// 在尚未提交的交易內刪除檔案紀錄、回收容量，最後才呼叫 MinIO。
static ol_status_t remove_file_object(sqlite3 *db, int64_t user, int64_t id)
{
    // db（sqlite3 *）delete_file 已開啟寫入交易的 SQLite 連線。
    // user（int64_t）已驗證的登入者 ID，刪除時再次限制檔案歸屬。
    // id（int64_t）從請求取得的檔案編號，不接受用戶端指定 object_key。
    // RETURNING 取回實際刪除的物件名稱和大小。外鍵會一併清除 file_permissions。
    const char *sql = "DELETE FROM files WHERE id=?1 AND user_id=?2 RETURNING object_key,size";
    sqlite3_stmt *stmt;  // 記錄已編譯的刪除指令。
    // 無法編譯 SQL 時，不接觸 MinIO。
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return STATUS_ERR_INTERNAL;
    sqlite3_bind_int64(stmt, 1, id);    // ?1 指定檔案。
    sqlite3_bind_int64(stmt, 2, user);  // ?2 指定擁有者。
    int rc = sqlite3_step(stmt);  // 執行刪除並取得被刪除的那一列。
    // 其他 Worker 可能已經刪除相同檔案，查無該列時不能再次回收容量。
    if (rc != SQLITE_ROW)
    {
        sqlite3_finalize(stmt);
        return rc == SQLITE_DONE ? STATUS_ERR_NOT_FOUND : STATUS_ERR_INTERNAL;
    }
    char *key = sqlite3_mprintf("%s", sqlite3_column_text(stmt, 0));  // 複製物件名稱，讓查詢結束後仍能使用。
    int64_t size = sqlite3_column_int64(stmt, 1);  // 原檔案大小，單位為 bytes。
    rc = sqlite3_step(stmt);  // 確認 DELETE 已執行完畢。
    sqlite3_finalize(stmt);  // 釋放 SQL 指令。

    minio_config_t cfg;  // 從環境變數載入的物件儲存設定。
    ol_status_t status = STATUS_ERR_INTERNAL;  // 只有所有步驟成功才回報成功。
    // 外層已持有配額鎖，直接呼叫 db_user_add_used，避免重複上鎖。
    // 依序檢查 SQL、設定和用量，前面任一步失敗就不會刪除實體物件。
    if (rc == SQLITE_DONE && key && size >= 0 &&
        minio_load_config_from_env(&cfg) == 0 &&
        db_user_add_used(db, user, -size) == DB_OK &&
        minio_delete_object(&cfg, key) == 0)
        status = STATUS_OK;
    sqlite3_free(key);  // 配對釋放 sqlite3_mprintf 建立的字串。
    return status;
}

// 由擁有者刪除單一檔案。移除紀錄及扣除容量必須一起提交或一起回滾。
static ol_status_t delete_file(const auth_env_t *env, const request_ctx_t *req, int64_t id)
{
    // env（const auth_env_t *）Worker 提供的資料庫、IPC 介面及連線 IP。
    // req（const request_ctx_t *）登入驗證後的帳號身分，供授權、配額鎖及日誌使用。
    // id（int64_t）read_file_id 從 JSON 讀出的正整數檔案 ID。
    sqlite3 *db = env->db;  // 整筆交易共用同一條連線。
    ol_status_t status = authz_file_modify(env, req, id);  // 分享對象與管理員也不能刪除別人的檔案。
    // 只有擁有者才需要取得配額鎖並開始交易。
    if (status == STATUS_OK)
    {
        ipc_quota_lock(env->sessions, req->user_id);  // 防止其他 Worker 同時修改這位使用者的容量。
        status = STATUS_ERR_INTERNAL;
        // 取得 SQLite 寫入權後才開始刪除。
        if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK)
        {
            status = remove_file_object(db, req->user_id, id);
            // MinIO 刪除成功才提交 SQLite 變更。
            if (status == STATUS_OK && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
                status = STATUS_ERR_INTERNAL;
            // 回滾會恢復 SQLite 紀錄和用量，但無法復原已刪除的 MinIO 物件。
            if (status != STATUS_OK)
                sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        }
        ipc_quota_unlock(env->sessions, req->user_id);  // 所有交易結果都要解鎖。
    }
    db_audit_t log = {  // 保存操作者、檔案 ID 及結果，不記錄 token 或物件路徑。
        .user_id = req->user_id, .username = req->username, .ip_addr = env->client_ip,
        .action = "FILE_DELETE", .target_type = "file", .target_id = id,
        .status = status == STATUS_OK ? "SUCCESS" : "FAILURE"
    };
    (void)db_audit_log(db, &log);  // 交易結束後另外記錄，失敗的操作也能查到。
    return status;
}

// Worker 依 OL_CAT_FILE 分派到此入口，其他檔案操作可以在這裡增加分支。
ol_status_t h_files_handle(const auth_env_t *env, int fd, const ol_header_t *hdr,
                           const request_ctx_t *req, worker_reply_t *reply)
{
    // env（const auth_env_t *）由 Worker 提供的授權環境和 SQLite 連線。
    // fd（int）目前用戶端的 Socket，供多段下載使用。
    // hdr（const ol_header_t *）解碼後的封包標頭，opcode 代表操作種類。
    // req（const request_ctx_t *）通過驗證的身分與移除 token 後的請求內容。
    // reply（worker_reply_t *，輸出）Worker 初始化的回應，送出後由 Worker 釋放。
    // 下載、更新和刪除都需要檔案 ID。
    if (hdr->opcode != OP_FILE_DOWNLOAD && hdr->opcode != OP_FILE_UPDATE && hdr->opcode != OP_FILE_DELETE)
        return STATUS_ERR_INVALID_PACKET;
    int64_t id = read_file_id(env->db, req);  // 要操作的檔案 ID。
    // 只接受正整數 ID。
    if (id <= 0)
        return STATUS_ERR_INVALID_PACKET;
    // 更新只回傳狀態，不需要傳送檔案內容。
    if (hdr->opcode == OP_FILE_UPDATE)
        return update_file(env, req, id);
    // 刪除由獨立函式處理授權、配額和 MinIO。
    if (hdr->opcode == OP_FILE_DELETE)
        return delete_file(env, req, id);
    ol_status_t status = download_file(env, fd, req, id, reply);
    db_audit_t log = {
        .user_id = req->user_id, .username = req->username, .ip_addr = env->client_ip,
        .action = "FILE_DOWNLOAD", .target_type = "file", .target_id = id,
        .status = status == STATUS_OK ? "SUCCESS" : "FAILURE"
    };
    (void)db_audit_log(env->db, &log);
    return status;
}
