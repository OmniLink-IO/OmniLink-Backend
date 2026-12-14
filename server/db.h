/*
 * db.h - SQLite3 資料存取層
 *
 * 範圍：連線、Schema 初始化、users、稽核日誌寫入、檔案存取權限查詢。
 * 檔案／資料夾／分享的 CRUD 由各模組以同一個 sqlite3 連線自行擴充。
 *
 * 多行程用法：
 *   Master : db_open -> db_init_schema -> db_seed_admin -> db_close -> fork()
 *   Worker : fork() 之後各自 db_open（SQLite 連線不可跨 fork 使用）
 */
#ifndef OMNILINK_DB_H
#define OMNILINK_DB_H

#include <stddef.h>
#include <stdint.h>
#include <sqlite3.h>

#define DB_DEFAULT_PATH        "data/omnilink.db"
#define DB_DEFAULT_SCHEMA_PATH "sql/schema.sql"
#define DB_BUSY_TIMEOUT_MS     5000

#define DB_MEMBER_QUOTA_BYTES  INT64_C(5368709120)    /* 5 GB  */
#define DB_ADMIN_QUOTA_BYTES   INT64_C(53687091200)   /* 50 GB */
#define DB_QUOTA_UNLIMITED     INT64_C(-1)

#define DB_USERNAME_MAX        64
#define DB_PASSWORD_HASH_MAX   128                    /* bcrypt 為 60 字元 */

#define DB_ROLE_ADMIN          "admin"
#define DB_ROLE_MEMBER         "member"

/* 回傳值 */
typedef enum {
    DB_OK            =  0,
    DB_ERR_INTERNAL  = -1,   /* SQLite 錯誤，細節已印到 stderr */
    DB_ERR_NOT_FOUND = -2,
    DB_ERR_CONFLICT  = -3,   /* username 重複 */
    DB_ERR_FORBIDDEN = -4,   /* 刪除自己或最後一位 admin */
    DB_ERR_QUOTA     = -5,   /* 超過儲存額度 */
    DB_ERR_INVALID   = -6    /* 參數不合法 */
} db_result_t;

typedef struct {
    int64_t id;
    char    username[DB_USERNAME_MAX + 1];
    char    password_hash[DB_PASSWORD_HASH_MAX];   /* 不可回傳給 Client */
    char    role[8];                               /* "admin" / "member" */
    int64_t quota_bytes;
    int64_t used_bytes;
    char    created_at[20];                        /* "YYYY-MM-DD HH:MM:SS" (UTC) */
} db_user_t;

typedef struct {
    int64_t     user_id;       /* <= 0 表示 NULL（例如登入失敗時） */
    const char *username;      /* 以下字串欄位可為 NULL */
    const char *action;        /* 必填，例如 "AUTH_LOGIN" */
    const char *target_type;
    int64_t     target_id;     /* <= 0 表示 NULL */
    const char *detail;        /* 不可放密碼或 token */
    const char *ip_addr;
    const char *status;        /* NULL 表示 "SUCCESS" */
} db_audit_t;

/* ---- 連線與初始化 ---- */
int  db_open(const char *path, sqlite3 **out_db);
void db_close(sqlite3 *db);
int  db_init_schema(sqlite3 *db);

/* users 為空時寫入預設管理員 "admin"；雜湊由呼叫端（auth_crypto）產生 */
int  db_seed_admin(sqlite3 *db, const char *password_hash);

/* ---- users ---- */
/* username 不分大小寫：建立、查詢與登入失敗計數皆同 */

/* users 表是否已有任何帳號 */
int  db_has_users(sqlite3 *db, int *out_has_users);

/* role 為 NULL 時視為 member；out_id 可為 NULL */
int  db_user_create(sqlite3 *db, const char *username, const char *password_hash,
                    const char *role, int64_t *out_id);
int  db_user_get_by_name(sqlite3 *db, const char *username, db_user_t *out);
int  db_user_get_by_id(sqlite3 *db, int64_t user_id, db_user_t *out);

/* 依 id 順序逐筆回呼；回呼傳回非 0 即停止 */
typedef int (*db_user_cb)(const db_user_t *user, void *ctx);
int  db_user_list(sqlite3 *db, db_user_cb cb, void *ctx);

/* quota_bytes >= 0，或 DB_QUOTA_UNLIMITED */
int  db_user_set_quota(sqlite3 *db, int64_t user_id, int64_t quota_bytes);

/*
 * 原子調整 used_bytes。delta > 0 時超過額度回 DB_ERR_QUOTA 且不變更；
 * delta < 0（刪檔）一律允許，最低歸零。
 */
int  db_user_add_used(sqlite3 *db, int64_t user_id, int64_t delta);

/*
 * 刪除使用者（folders / files / file_permissions 級聯刪除）。
 * actor_id 為執行刪除的管理員。MinIO 物件須由呼叫端「先」取得 key。
 */
int  db_user_delete(sqlite3 *db, int64_t user_id, int64_t actor_id);

typedef int (*db_object_key_cb)(const char *object_key, void *ctx);
int  db_user_each_object_key(sqlite3 *db, int64_t user_id,
                             db_object_key_cb cb, void *ctx);

/* ---- 授權 ---- */
/*
 * 一般使用者能否讀取檔案：擁有者、public_members，或 visibility 為 shared
 * 且列於 file_permissions（private 時授權紀錄不生效，分享功能授權時
 * 須一併把 visibility 設為 shared）。
 * admin 的放行由授權層判斷。檔案不存在回 DB_ERR_NOT_FOUND。
 */
int  db_file_can_read(sqlite3 *db, int64_t file_id, int64_t user_id, int *out_allowed);

/* 取得檔案擁有者；檔案不存在回 DB_ERR_NOT_FOUND */
int  db_file_get_owner(sqlite3 *db, int64_t file_id, int64_t *out_owner_id);

/* ---- 稽核日誌 ---- */
int  db_audit_log(sqlite3 *db, const db_audit_t *entry);

/* 同一帳號 + IP 在最近 window_seconds 秒內的登入失敗次數 */
int  db_audit_count_failed_logins(sqlite3 *db, const char *username,
                                  const char *ip_addr, int window_seconds,
                                  int *out_count);

/* ---- JSON（使用 SQLite 內建 JSON 函式，不需額外函式庫） ---- */
/*
 * 取出頂層字串欄位，path 例如 "$.username"。
 * JSON 不合法、欄位不存在、非字串、含 NUL 或放不下時回 DB_ERR_INVALID。
 */
int  db_json_get_string(sqlite3 *db, const char *json, int json_len,
                        const char *path, char *out, size_t out_size);

#endif /* OMNILINK_DB_H */
