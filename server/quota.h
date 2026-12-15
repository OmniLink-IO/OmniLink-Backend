#ifndef OMNILINK_QUOTA_H
#define OMNILINK_QUOTA_H

#include "db.h"
#include "session.h"

// 上傳前檢查檔案大小（bytes），不預扣容量。回傳 DB_OK、DB_ERR_QUOTA 或其他 DB 錯誤。
int quota_check(const session_store_t *store, sqlite3 *db, int64_t user_id, int64_t size);

// 上傳完成傳正數，刪除完成傳負數。兩個函式都會自行加鎖，呼叫端不必再鎖。
int quota_adjust(const session_store_t *store, sqlite3 *db, int64_t user_id, int64_t delta);

#endif
