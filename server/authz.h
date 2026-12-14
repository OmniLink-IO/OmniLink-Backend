/*
 * authz.h - 授權：session 驗證、RBAC、檔案存取控制
 *
 * 封包約定（Client / Gateway 需遵守）：
 *   需要登入的請求（ol_opcode_requires_auth() 為真），Payload 為
 *       [64 bytes session token（小寫 hex，無 '\0'）][body...]
 *   PING / LOGIN / REGISTER 的 Payload 即 body。
 *
 * Worker 用法：收到封包、CRC 驗證（及解密）後，先呼叫 authz_check()；
 * 回傳 STATUS_OK 才進入 handler，否則直接以該 status 回覆。
 */
#ifndef OMNILINK_AUTHZ_H
#define OMNILINK_AUTHZ_H

#include <stddef.h>
#include <stdint.h>

#include "db.h"
#include "omnilink_proto.h"
#include "session.h"

#define AUTHZ_TOKEN_LEN  (AUTH_TOKEN_SIZE - 1)   /* 64 */

/* 每個 Worker 一份；client_ip 每條連線更新 */
typedef struct {
    sqlite3               *db;
    const session_store_t *sessions;
    const char            *client_ip;            /* 可為 NULL */
} auth_env_t;

/* 單一請求的身分與 body */
typedef struct {
    int64_t        user_id;                      /* 0 = 未登入 */
    char           username[DB_USERNAME_MAX + 1];
    char           role[8];
    char           token[AUTH_TOKEN_SIZE];
    const uint8_t *body;                         /* 指向 payload 內部 */
    size_t         body_len;
    uint64_t       conn_id;                      /* Worker 填入的連線編號 */
} request_ctx_t;

/*
 * 回傳 STATUS_OK、ERR_INVALID_PACKET、ERR_UNAUTHORIZED、
 * ERR_FORBIDDEN 或 ERR_INTERNAL。
 */
ol_status_t authz_check(const auth_env_t *env, uint16_t opcode,
                        const uint8_t *payload, size_t len,
                        request_ctx_t *out);

int authz_is_admin(const request_ctx_t *req);

/* 下載／查看：admin、擁有者、public_members，或 shared 且已被授權者 */
ol_status_t authz_file_read(const auth_env_t *env, const request_ctx_t *req,
                            int64_t file_id);

/* 重命名／移動／刪除：僅擁有者（admin 不可改動他人的檔案） */
ol_status_t authz_file_modify(const auth_env_t *env, const request_ctx_t *req,
                              int64_t file_id);

/* 可見性與授權名單：擁有者或 admin */
ol_status_t authz_file_share(const auth_env_t *env, const request_ctx_t *req,
                             int64_t file_id);

#endif /* OMNILINK_AUTHZ_H */
