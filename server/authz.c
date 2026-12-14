#include "authz.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int token_format_ok(const uint8_t *p)
{
    size_t i;

    for (i = 0; i < AUTHZ_TOKEN_LEN; i++) {
        if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f')))
            return 0;
    }
    return 1;
}

ol_status_t authz_check(const auth_env_t *env, uint16_t opcode,
                        const uint8_t *payload, size_t len,
                        request_ctx_t *out)
{
    session_entry_t session;
    db_user_t user;
    int rc;

    if (!env || !out || (!payload && len > 0))
        return STATUS_ERR_INTERNAL;
    memset(out, 0, sizeof(*out));

    if (!ol_opcode_valid(opcode))
        return STATUS_ERR_INVALID_PACKET;

    if (!ol_opcode_requires_auth(opcode)) {
        out->body = payload;
        out->body_len = len;
        return STATUS_OK;
    }

    if (len < AUTHZ_TOKEN_LEN || !token_format_ok(payload))
        return STATUS_ERR_UNAUTHORIZED;
    memcpy(out->token, payload, AUTHZ_TOKEN_LEN);

    if (env->sessions->find(env->sessions->ctx, out->token, &session) != 0)
        return STATUS_ERR_UNAUTHORIZED;
    if (session.expires_at <= (int64_t)time(NULL)) {
        env->sessions->remove(env->sessions->ctx, out->token);
        return STATUS_ERR_UNAUTHORIZED;
    }

    /* 以資料庫為準：使用者被刪除或角色變更立即生效 */
    rc = db_user_get_by_id(env->db, session.user_id, &user);
    if (rc == DB_ERR_NOT_FOUND) {
        env->sessions->remove(env->sessions->ctx, out->token);
        return STATUS_ERR_UNAUTHORIZED;
    }
    if (rc != DB_OK)
        return STATUS_ERR_INTERNAL;

    out->user_id = user.id;
    snprintf(out->username, sizeof(out->username), "%s", user.username);
    snprintf(out->role, sizeof(out->role), "%s", user.role);
    out->body = payload + AUTHZ_TOKEN_LEN;
    out->body_len = len - AUTHZ_TOKEN_LEN;

    if (ol_opcode_admin_only(opcode) && !authz_is_admin(out))
        return STATUS_ERR_FORBIDDEN;
    return STATUS_OK;
}

int authz_is_admin(const request_ctx_t *req)
{
    return req && strcmp(req->role, DB_ROLE_ADMIN) == 0;
}

ol_status_t authz_file_read(const auth_env_t *env, const request_ctx_t *req,
                            int64_t file_id)
{
    int allowed = 0;
    int rc;

    if (!env || !req || req->user_id <= 0)
        return STATUS_ERR_UNAUTHORIZED;

    rc = db_file_can_read(env->db, file_id, req->user_id, &allowed);
    if (rc == DB_ERR_NOT_FOUND)
        return STATUS_ERR_NOT_FOUND;
    if (rc != DB_OK)
        return STATUS_ERR_INTERNAL;
    return (allowed || authz_is_admin(req)) ? STATUS_OK : STATUS_ERR_FORBIDDEN;
}

/* 要求是檔案擁有者；admin_allowed 非 0 時 admin 也可以 */
static ol_status_t require_owner(const auth_env_t *env, const request_ctx_t *req,
                                 int64_t file_id, int admin_allowed)
{
    int64_t owner = 0;
    int rc;

    if (!env || !req || req->user_id <= 0)
        return STATUS_ERR_UNAUTHORIZED;

    rc = db_file_get_owner(env->db, file_id, &owner);
    if (rc == DB_ERR_NOT_FOUND)
        return STATUS_ERR_NOT_FOUND;
    if (rc != DB_OK)
        return STATUS_ERR_INTERNAL;
    return (owner == req->user_id || (admin_allowed && authz_is_admin(req)))
               ? STATUS_OK : STATUS_ERR_FORBIDDEN;
}

ol_status_t authz_file_modify(const auth_env_t *env, const request_ctx_t *req,
                              int64_t file_id)
{
    return require_owner(env, req, file_id, 0);
}

ol_status_t authz_file_share(const auth_env_t *env, const request_ctx_t *req,
                             int64_t file_id)
{
    return require_owner(env, req, file_id, 1);
}
