#include "quota.h"
#include "ipc.h"

// 上傳前先確認空間，避免明知容量不足還傳送整個檔案。
int quota_check(const session_store_t *store, sqlite3 *db, int64_t user_id, int64_t size)
{
    // store（const session_store_t *）指向 ipc_init 填好的介面，透過 store->ctx 存取共享表。
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // user_id（int64_t）要檢查配額的帳號 ID，通常取自登入身分或檔案擁有者。
    // size（int64_t）上傳初始化時提供的檔案大小，以 bytes 計算。

    // 檔案大小不能是負數，直接拒絕這次檢查。
    if (size < 0)
        return DB_ERR_INVALID;

    db_user_t user;  // 帳號資料，包含容量上限及已用位元組數。
    ipc_quota_lock(store, user_id);  // 只鎖住查詢期間，不會在整段上傳過程占用鎖。
    int result = db_user_get_by_id(db, user_id, &user);  // 帳號查詢結果，容量不足時改為 DB_ERR_QUOTA。

    // 上限為 -1 代表無限制。剛好用完剩餘空間也允許上傳。
    // 只有查到帳號、設有上限且檔案大於剩餘空間時，才回報超額。
    if (result == DB_OK && user.quota_bytes != DB_QUOTA_UNLIMITED &&
        size > user.quota_bytes - user.used_bytes)
        result = DB_ERR_QUOTA;

    ipc_quota_unlock(store, user_id);  // 查無帳號或容量不足也要解鎖。
    return result;
}

// 兩個上傳可能同時通過初步檢查，所以真正寫入時仍要再次確認配額。
int quota_adjust(const session_store_t *store, sqlite3 *db, int64_t user_id, int64_t delta)
{
    // store（const session_store_t *）指向 ipc_init 填好的介面，透過 store->ctx 存取共享表。
    // db（sqlite3 *）由 db_open 開啟的資料庫連線。
    // user_id（int64_t）要更新配額的帳號 ID，通常取自登入身分或檔案擁有者。
    // delta（int64_t）此次用量變化的位元組數，上傳時傳入檔案大小，刪除時傳入其負值。

    ipc_quota_lock(store, user_id);
    // SQLite 用同一條 UPDATE 檢查並增減用量。超額時不寫入，釋放後最低為 0。
    int result = db_user_add_used(db, user_id, delta);  // 更新用量的結果，包含成功、超額或資料庫錯誤。
    ipc_quota_unlock(store, user_id);
    return result;
}
