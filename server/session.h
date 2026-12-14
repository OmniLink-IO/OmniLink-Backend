/*
 * session.h - Session 表介面（由 IPC 模組實作，登入／授權模組使用）
 *
 * 實作者（server/ipc.c）需填好一個 session_store_t，放進 auth_env_t.sessions。
 * 所有函式須自行加鎖，可被多個 Worker 行程同時呼叫。
 * 參考用的單行程實作見 tests/test_h_auth.c。
 */
#ifndef OMNILINK_SESSION_H
#define OMNILINK_SESSION_H

#include <stdint.h>

#include "auth_crypto.h"

#define SESSION_TTL_SECONDS  (24 * 60 * 60)

typedef struct {
    char    token[AUTH_TOKEN_SIZE];
    int64_t user_id;
    char    role[8];
    int64_t expires_at;          /* Unix time（秒） */
} session_entry_t;

typedef struct {
    void *ctx;                   /* 原樣傳給下列函式，例如 SHM 指標 */

    /* 新增；成功回 0，表滿回 -1（過期項目可直接覆蓋） */
    int  (*add)(void *ctx, const session_entry_t *entry);
    /* 依 token 查詢；找到回 0 並複製到 out，否則 -1 */
    int  (*find)(void *ctx, const char *token, session_entry_t *out);
    /* 移除單一 session（登出） */
    void (*remove)(void *ctx, const char *token);
    /* 移除某使用者的全部 session（admin 刪除使用者時踢下線） */
    void (*remove_user)(void *ctx, int64_t user_id);
} session_store_t;

#endif /* OMNILINK_SESSION_H */
