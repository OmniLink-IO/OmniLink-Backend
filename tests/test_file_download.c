#include "h_files.h"
#include "protocol.h"
#include "storage_minio.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned char original[131079];  // 兩個 64 KiB 區塊加 7 bytes，最後一包不滿一整塊。
static int downloads;  // 計算存取物件的次數，確認無權限時根本沒有下載。

// 測試只替換 MinIO。SQLite、授權判斷、封包編解碼和 Socket 都用真正的程式。
int minio_load_config_from_env(minio_config_t *cfg)
{
    // cfg（minio_config_t *，輸出）Handler 提供的設定空間，測試不用帳密。
    *cfg = (minio_config_t){0};
    return 0;
}

// 下載測試不應觸發刪除。提供同名替身，讓檔案 Handler 可以獨立連結。
int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    // cfg（const minio_config_t *）模擬的 MinIO 設定。
    // key（const char *）要刪除的物件名稱，下載流程不應傳入此處。
    (void)cfg;
    (void)key;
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

int minio_download_file(const minio_config_t *cfg, const char *key, const char *path)
{
    // cfg（const minio_config_t *）上方的空設定，測試不連外。
    // key（const char *）Handler 從 SQLite 查到的物件名稱。
    // path（const char *）Handler 用 mkstemp 建立的路徑。
    (void)cfg;
    downloads++;
    // 模擬 MinIO 連線失敗。
    if (strcmp(key, "offline") == 0)
        return -1;
    FILE *fp = fopen(path, "wb");  // 以二進位方式寫入測試資料。
    assert(fp);
    // empty 保留為空檔，large 則寫入完整的測試內容。
    if (strcmp(key, "large") == 0)
        assert(fwrite(original, 1, sizeof(original), fp) == sizeof(original));
    else
        assert(strcmp(key, "empty") == 0);
    assert(fclose(fp) == 0);  // 確認所有資料都已寫入。
    return 0;
}

// 模擬 Gateway 收到下載封包，不能用 strcmp 比較可能含有 0 的二進位檔案。
static void receive_file(int fd, size_t size)
{
    // fd（int）子行程持有的 Socket 接收端。
    // size（size_t）預期下載的總位元組數，空檔為 0。
    size_t offset = 0;  // 下一段資料在原始檔案中的起點。
    // 空檔也要收到一包 EOF，故先收包再判斷是否結束。
    do
    {
        ol_header_t hdr;  // proto_recv 解碼後的標頭。
        uint8_t *data = NULL;  // 本次封包內容，使用完後由接收端釋放。
        assert(proto_recv(fd, &hdr, &data) == PROTO_OK);  // 同時檢查 CRC。
        assert(hdr.opcode == OP_FILE_DOWNLOAD && hdr.status == STATUS_OK);
        assert(hdr.length <= size - offset && hdr.length <= 65536);
        // 空檔沒有資料可比較，其他封包逐位元組對照原始內容。
        if (hdr.length > 0)
            assert(memcmp(data, original + offset, hdr.length) == 0);
        offset += hdr.length;
        free(data);
        // 只有收滿整份檔案時，才應收到 EOF。
        if (offset == size)
        {
            assert(hdr.flags == OL_FLAG_EOF);
            break;
        }
        assert(hdr.flags == OL_FLAG_CHUNKED && hdr.length == 65536);
    } while (offset < size);
}

// 直接呼叫已通過登入驗證後的 Handler，並模擬 Worker 送出最後一包。
static void check(const auth_env_t *env, int user, const char *json, ol_status_t expected, size_t size)
{
    // env（const auth_env_t *）main 建立的 SQLite 測試環境。
    // user（int）測試帳號 ID，1 為擁有者，2 為一般會員，3 為管理員。
    // json（const char *）模擬 Gateway 傳入的檔案編號。
    // expected（ol_status_t）預期收到的 Handler 狀態碼。
    // size（size_t）成功時預期收到的檔案大小，失敗時不使用。
    ol_header_t hdr = {.opcode = OP_FILE_DOWNLOAD};  // 本次操作為下載。
    request_ctx_t req = {.user_id = user, .body = (const uint8_t *)json,
                         .body_len = strlen(json)};  // 模擬 Worker 移除 token 後的請求。
    strcpy(req.role, user == 3 ? "admin" : "member");  // 測試直接指定已驗證的角色。
    worker_reply_t reply = {0};  // 最後一包的資料、長度與旗標。
    int pair[2];  // 兩個互相連通的本機串流 Socket。
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    pid_t pid = fork();  // 同時傳送與接收，避免大檔塞滿 Socket 緩衝區。
    assert(pid >= 0);
    // 子行程只接收資料，不操作 SQLite。
    if (pid == 0)
    {
        close(pair[0]);
        // 成功時驗證所有封包，失敗時不應收到任何檔案內容。
        if (expected == STATUS_OK)
            receive_file(pair[1], size);
        char extra;  // 確認對方關閉連線後沒有多傳任何位元組。
        assert(read(pair[1], &extra, 1) == 0);
        close(pair[1]);
        _exit(0);
    }
    close(pair[1]);  // 父行程只使用傳送端。
    ol_status_t status = h_files_handle(env, pair[0], &hdr, &req, &reply);  // 呼叫正式下載邏輯。
    assert(status == expected);
    // 中間封包已由 Handler 送出，這裡只補上 Worker 負責的最後一包。
    if (status == STATUS_OK)
        assert(proto_send(pair[0], hdr.opcode, status, reply.flags, reply.data, reply.len) == PROTO_OK);
    free(reply.data);
    close(pair[0]);
    int result;  // 子行程的結束狀態，確認接收端所有斷言都通過。
    assert(waitpid(pid, &result, 0) == pid);
    assert(WIFEXITED(result) && WEXITSTATUS(result) == 0);
}

int main(void)
{
    // main(void) 不需要參數，在 Backend 目錄執行 make test-file-download。
    // 每 251 個位元組循環一次，確保各區塊包含空字元且起始內容不同。
    for (size_t i = 0; i < sizeof(original); i++)
        original[i] = (unsigned char)(i % 251);

    sqlite3 *db;  // 獨立測試庫，關閉後自動清除。
    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    auth_env_t env = {.db = db};  // Handler 的資料庫來源。
    const char *seed =  // 建立私人檔案、會員公開空檔、下載失敗及大小不符的案例。
        "INSERT INTO users(id,username,password_hash,role) VALUES "
        "(1,'alice','test','member'),(2,'bob','test','member'),(3,'admin','test','admin');"
        "INSERT INTO files(id,user_id,uuid,filename,object_key,size,visibility) VALUES "
        "(1,1,'a','report.bin','large',131079,'private'),"
        "(2,1,'b','empty.txt','empty',0,'public_members'),"
        "(3,1,'c','error.txt','offline',10,'private');";
    assert(sqlite3_exec(db, seed, NULL, NULL, NULL) == SQLITE_OK);
    check(&env, 2, "{\"id\":1}", STATUS_ERR_FORBIDDEN, 0);
    check(&env, 0, "{\"id\":2}", STATUS_ERR_UNAUTHORIZED, 0);
    check(&env, 1, "{\"id\":999}", STATUS_ERR_NOT_FOUND, 0);
    check(&env, 1, "{\"id\":0}", STATUS_ERR_INVALID_PACKET, 0);
    assert(downloads == 0);
    puts("1. 拒絕未授權、未登入、不存在及無效 ID，沒有存取 MinIO");

    check(&env, 1, "{\"id\":1}", STATUS_OK, sizeof(original));
    check(&env, 3, "{\"id\":1}", STATUS_OK, sizeof(original));
    puts("2. 擁有者和管理員各收到三包，131079 bytes 逐一比對正確");
    check(&env, 2, "{\"id\":2}", STATUS_OK, 0);
    puts("3. 一般會員下載公開空檔，收到長度為 0 的 EOF");

    const char *share =  // 只有可見性及授權名單都符合，Bob 才能下載。
        "UPDATE files SET visibility='shared' WHERE id=1;"
        "INSERT INTO file_permissions(file_id,grantee_user_id,granted_by) VALUES(1,2,1);";
    assert(sqlite3_exec(db, share, NULL, NULL, NULL) == SQLITE_OK);
    check(&env, 2, "{\"id\":1}", STATUS_OK, sizeof(original));
    assert(sqlite3_exec(db, "DELETE FROM file_permissions WHERE file_id=1", NULL, NULL, NULL) == SQLITE_OK);
    check(&env, 2, "{\"id\":1}", STATUS_ERR_FORBIDDEN, 0);
    puts("4. Bob 取得分享權限後可下載，撤銷後被拒絕");

    check(&env, 1, "{\"id\":3}", STATUS_ERR_INTERNAL, 0);
    assert(sqlite3_exec(db, "UPDATE files SET size=1 WHERE id=2", NULL, NULL, NULL) == SQLITE_OK);
    check(&env, 1, "{\"id\":2}", STATUS_ERR_INTERNAL, 0);
    puts("5. 模擬 MinIO 失敗及檔案大小不符，未送出檔案內容");
    db_close(db);
    puts("檔案下載測試通過");
    return 0;
}
