/*
 * auth_crypto.h - 密碼雜湊（bcrypt）、session token、UUID
 *
 * 連結需加 -lcrypt。所有函式可在多行程／多執行緒下使用。
 */
#ifndef OMNILINK_AUTH_CRYPTO_H
#define OMNILINK_AUTH_CRYPTO_H

#include <stddef.h>

#define AUTH_BCRYPT_COST      12
#define AUTH_HASH_SIZE        64   /* bcrypt 雜湊 60 字元 + '\0' */

#define AUTH_USERNAME_MIN     3
#define AUTH_USERNAME_MAX     64
#define AUTH_PASSWORD_MIN     8
#define AUTH_PASSWORD_MAX     72   /* bcrypt 只使用前 72 bytes，超過一律拒絕 */

#define AUTH_TOKEN_BYTES      32
#define AUTH_TOKEN_SIZE       (AUTH_TOKEN_BYTES * 2 + 1)   /* hex + '\0' */
#define AUTH_UUID_SIZE        37

/* ---- 註冊時的輸入格式檢查：合法回 1，否則 0 ---- */
int auth_username_valid(const char *username);   /* [A-Za-z0-9_.-]，3–64 */
int auth_password_valid(const char *password);   /* 8–72 bytes */

/* ---- 密碼 ---- */
/* 成功回 0。只限制最大長度；最小長度由 auth_password_valid 檢查 */
int auth_hash_password(const char *password, char *out, size_t out_size);

/*
 * 相符回 1，否則 0。
 * 查無使用者時請傳 hash = NULL：仍會做一次等量運算再回 0，
 * 避免由回應時間推測帳號是否存在。
 */
int auth_verify_password(const char *password, const char *hash);

/* ---- 亂數 ---- */
/* 以下三者成功回 0，失敗回 -1 */
int auth_random_bytes(void *buf, size_t len);
int auth_generate_token(char out[AUTH_TOKEN_SIZE]);
int auth_generate_uuid(char out[AUTH_UUID_SIZE]);   /* RFC 4122 v4 */

/* 常數時間字串比較（比對 token 用）：相同回 1 */
int auth_secure_equal(const char *a, const char *b);

#endif /* OMNILINK_AUTH_CRYPTO_H */
