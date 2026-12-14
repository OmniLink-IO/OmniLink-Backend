/*
 * h_auth.h - 認證 OpCode（0x01xx）handler
 *
 * body 與回應皆為 UTF-8 JSON（不含結尾 '\0'）：
 *   REGISTER  body {"username","password"}
 *             回應 {"user_id"}
 *   LOGIN     body {"username","password"}
 *             回應 {"session_token","user":{id,username,role,used_bytes,quota_bytes}}
 *   LOGOUT    body 空；回應空
 *   ME        body 空；回應 {id,username,role,used_bytes,quota_bytes}
 *
 * 錯誤回應一律沒有 body：
 *   ERR_INVALID_PACKET  JSON 或欄位格式不符
 *   ERR_CONFLICT        帳號已存在
 *   ERR_UNAUTHORIZED    帳號或密碼錯誤（不區分）
 *   ERR_FORBIDDEN       登入失敗次數過多，暫時鎖定
 */
#ifndef OMNILINK_H_AUTH_H
#define OMNILINK_H_AUTH_H

#include <stddef.h>

#include "authz.h"

#define AUTH_REPLY_MAX            1024
#define AUTH_LOGIN_MAX_FAILURES   5
#define AUTH_LOGIN_WINDOW_SECONDS (15 * 60)
#define AUTH_ADMIN_PASSWORD_ENV   "OMNILINK_ADMIN_PASSWORD"

/*
 * Master 在 fork() 之前呼叫一次：建立 Schema，users 為空時建立 admin。
 * 只有在需要建立時才讀環境變數 OMNILINK_ADMIN_PASSWORD（未設定則為
 * "admin"，超過 72 bytes 視為失敗）。帳號已存在時不受它影響。
 * 成功回 0。
 */
int auth_bootstrap(const char *db_path);

/*
 * 處理認證類請求。req 必須是 authz_check() 回 STATUS_OK 的結果。
 * out 至少 AUTH_REPLY_MAX bytes；*out_len 為回應 body 長度。
 */
ol_status_t h_auth_handle(const auth_env_t *env, uint16_t opcode,
                          const request_ctx_t *req,
                          char *out, size_t out_size, size_t *out_len);

#endif /* OMNILINK_H_AUTH_H */
