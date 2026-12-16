#define _POSIX_C_SOURCE 200809L

#include "gw_routes.h"
#include "omnilink_proto.h"
#include "protocol.h"
#include "sock_wrap.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GW_TOKEN_LEN        64
#define GW_UPLOAD_CHUNK_SZ  (64 * 1024)

static int status_to_http(uint16_t st)
{
    switch (st) {
    case STATUS_OK:                    return 200;
    case STATUS_ERR_INVALID_PACKET:    return 400;
    case STATUS_ERR_CHECKSUM:          return 400;
    case STATUS_ERR_UNAUTHORIZED:      return 401;
    case STATUS_ERR_FORBIDDEN:         return 403;
    case STATUS_ERR_NOT_FOUND:         return 404;
    case STATUS_ERR_QUOTA_EXCEEDED:    return 507;
    case STATUS_ERR_CONFLICT:          return 409;
    case STATUS_ERR_UNSUPPORTED_MEDIA: return 415;
    default:                           return 500;
    }
}

static int parse_positive_i64(const char *s, int64_t *out)
{
    if (!s || !*s) return 0;
    char *end = NULL;
    long long n = strtoll(s, &end, 10);
    if (end == s || *end != '\0' || n <= 0) return 0;
    *out = (int64_t)n;
    return 1;
}

/* 匹配像 "/api/folders/123"（suffix 為 NULL）或 "/api/files/123/download"（suffix="/download"） */
static int match_id_route(const char *path, const char *prefix,
                          const char *suffix, int64_t *out_id)
{
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0)
        return 0;

    const char *id_start = path + plen;
    const char *id_end = NULL;
    if (suffix && suffix[0]) {
        const char *slash = strchr(id_start, '/');
        if (!slash || strcmp(slash, suffix) != 0)
            return 0;
        id_end = slash;
    } else {
        if (strchr(id_start, '/') != NULL)
            return 0;
        id_end = id_start + strlen(id_start);
    }

    size_t len = (size_t)(id_end - id_start);
    if (len == 0 || len >= 24) return 0;

    char tmp[24];
    memcpy(tmp, id_start, len);
    tmp[len] = '\0';
    return parse_positive_i64(tmp, out_id);
}

/* 將 [64B token][body] 打包後送出（若 opcode 不需認證則直接送 body） */
static int send_authed_packet(int sfd, uint16_t opcode, uint8_t flags,
                              const char *token, const void *body, size_t body_len)
{
    if (!ol_opcode_requires_auth(opcode)) {
        return proto_send(sfd, opcode, 0, flags, body, body_len);
    }

    if (!token || strlen(token) != GW_TOKEN_LEN)
        return -99;

    size_t total = GW_TOKEN_LEN + body_len;
    uint8_t *buf = malloc(total);
    if (!buf) return PROTO_ERR_NOMEM;

    memcpy(buf, token, GW_TOKEN_LEN);
    if (body_len > 0 && body)
        memcpy(buf + GW_TOKEN_LEN, body, body_len);

    int rc = proto_send(sfd, opcode, 0, flags, buf, total);
    free(buf);
    return rc;
}

/* 單次請求-回應 JSON 轉發 */
static void proxy_json_op(int client_fd, const gw_backend_cfg_t *backend,
                          uint16_t opcode, const char *token,
                          const char *json_body, size_t json_len)
{
    if (ol_opcode_requires_auth(opcode) && (!token || strlen(token) != GW_TOKEN_LEN)) {
        gw_http_send_json_envelope(client_fd, 401, STATUS_ERR_UNAUTHORIZED, "unauthorized", NULL);
        return;
    }

    int sfd = sock_connect(backend->server_host, backend->server_port);
    if (sfd < 0) {
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend unavailable", NULL);
        return;
    }
    sock_set_timeouts(sfd, backend->timeout_sec, backend->timeout_sec);

    int rc = send_authed_packet(sfd, opcode, 0, token, json_body, json_len);
    if (rc != PROTO_OK) {
        sock_close(sfd);
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend send failed", NULL);
        return;
    }

    ol_header_t hdr;
    uint8_t *payload = NULL;
    rc = proto_recv(sfd, &hdr, &payload);
    sock_close(sfd);

    if (rc != PROTO_OK) {
        free(payload);
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend recv failed", NULL);
        return;
    }

    int http_st = status_to_http(hdr.status);
    const char *msg = (hdr.status == STATUS_OK) ? "ok" : ol_status_name(hdr.status);
    gw_http_send_json_envelope(client_fd, http_st, hdr.status, msg,
                               (hdr.status == STATUS_OK && payload) ? (const char *)payload : NULL);
    free(payload);
}

/* 將 URL 上的 :id 注入 JSON 物件 body: {"name":"x"} -> {"id":12,"name":"x"} */
static char *inject_id_into_json(int64_t id, const uint8_t *body, size_t body_len, size_t *out_len)
{
    const char *p = body ? (const char *)body : "";
    const char *end = p + body_len;
    while (p < end && isspace((unsigned char)*p)) p++;

    if (p >= end || *p != '{')
        return NULL;
    p++; /* skip '{' */
    while (p < end && isspace((unsigned char)*p)) p++;

    size_t rest_len = (size_t)(end - p);
    char *out = malloc(rest_len + 64);
    if (!out) return NULL;

    int n;
    if (rest_len > 0 && *p == '}') {
        n = snprintf(out, rest_len + 64, "{\"id\":%lld}", (long long)id);
    } else {
        n = snprintf(out, rest_len + 64, "{\"id\":%lld,%.*s", (long long)id, (int)rest_len, p);
    }
    *out_len = (size_t)n;
    return out;
}

static void json_escape_str(const char *src, char *dst, size_t dst_sz)
{
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 2 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_sz) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 32 && c != 127) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static void handle_file_download(int client_fd, const gw_backend_cfg_t *backend,
                                 const char *token, int64_t file_id)
{
    if (!token || strlen(token) != GW_TOKEN_LEN) {
        gw_http_send_json_envelope(client_fd, 401, STATUS_ERR_UNAUTHORIZED, "unauthorized", NULL);
        return;
    }

    int sfd = sock_connect(backend->server_host, backend->server_port);
    if (sfd < 0) {
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend unavailable", NULL);
        return;
    }
    sock_set_timeouts(sfd, backend->timeout_sec, backend->timeout_sec);

    char body[64];
    int blen = snprintf(body, sizeof(body), "{\"id\":%lld}", (long long)file_id);
    if (send_authed_packet(sfd, OP_FILE_DOWNLOAD, 0, token, body, (size_t)blen) != PROTO_OK) {
        sock_close(sfd);
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend send failed", NULL);
        return;
    }

    int headers_sent = 0;
    for (;;) {
        ol_header_t hdr;
        uint8_t *payload = NULL;
        int rc = proto_recv(sfd, &hdr, &payload);
        if (rc != PROTO_OK) {
            free(payload);
            if (!headers_sent)
                gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend recv failed", NULL);
            break;
        }

        if (hdr.status != STATUS_OK) {
            free(payload);
            if (!headers_sent) {
                gw_http_send_json_envelope(client_fd, status_to_http(hdr.status),
                                           hdr.status, ol_status_name(hdr.status), NULL);
            }
            break;
        }

        if (!headers_sent) {
            if (gw_http_send_stream_headers(client_fd, 200, "application/octet-stream") != 0) {
                free(payload);
                break;
            }
            headers_sent = 1;
        }

        if (hdr.length > 0 && payload) {
            if (gw_http_send_chunk(client_fd, payload, hdr.length) != 0) {
                free(payload);
                break;
            }
        }
        free(payload);

        if (hdr.flags & OL_FLAG_EOF) {
            gw_http_send_chunk_eof(client_fd);
            break;
        }
    }

    sock_close(sfd);
}

static void handle_file_upload(int client_fd, const gw_request_t *req,
                               const gw_backend_cfg_t *backend)
{
    if (strlen(req->auth_token) != GW_TOKEN_LEN) {
        gw_http_send_json_envelope(client_fd, 401, STATUS_ERR_UNAUTHORIZED, "unauthorized", NULL);
        return;
    }

    char filename[256];
    int64_t folder_id = 0;
    const uint8_t *file_data = NULL;
    size_t file_len = 0;

    if (gw_http_parse_multipart(req, filename, sizeof(filename), &folder_id,
                                &file_data, &file_len) != 0 || filename[0] == '\0') {
        gw_http_send_json_envelope(client_fd, 400, STATUS_ERR_INVALID_PACKET, "invalid multipart upload", NULL);
        return;
    }

    int sfd = sock_connect(backend->server_host, backend->server_port);
    if (sfd < 0) {
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend unavailable", NULL);
        return;
    }
    sock_set_timeouts(sfd, backend->timeout_sec, backend->timeout_sec);

    /* 1. OP_FILE_UPLOAD_INIT */
    char esc_name[512];
    json_escape_str(filename, esc_name, sizeof(esc_name));
    char init_json[768];
    int init_len;
    if (folder_id > 0) {
        init_len = snprintf(init_json, sizeof(init_json),
                            "{\"filename\":\"%s\",\"size\":%zu,\"folder_id\":%lld}",
                            esc_name, file_len, (long long)folder_id);
    } else {
        init_len = snprintf(init_json, sizeof(init_json),
                            "{\"filename\":\"%s\",\"size\":%zu,\"folder_id\":null}",
                            esc_name, file_len);
    }

    if (send_authed_packet(sfd, OP_FILE_UPLOAD_INIT, 0, req->auth_token,
                           init_json, (size_t)init_len) != PROTO_OK) {
        sock_close(sfd);
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend send failed", NULL);
        return;
    }

    ol_header_t hdr;
    uint8_t *reply = NULL;
    if (proto_recv(sfd, &hdr, &reply) != PROTO_OK) {
        free(reply);
        sock_close(sfd);
        gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "backend recv failed", NULL);
        return;
    }
    free(reply);

    if (hdr.status != STATUS_OK) {
        sock_close(sfd);
        gw_http_send_json_envelope(client_fd, status_to_http(hdr.status),
                                   hdr.status, ol_status_name(hdr.status), NULL);
        return;
    }

    /* 2. OP_FILE_UPLOAD_CHUNK (64 KiB 分塊傳送，最後一塊帶 OL_FLAG_EOF) */
    size_t offset = 0;
    do {
        size_t remain = file_len - offset;
        size_t chunk = remain > GW_UPLOAD_CHUNK_SZ ? GW_UPLOAD_CHUNK_SZ : remain;
        uint8_t flags = (offset + chunk >= file_len) ? OL_FLAG_EOF : OL_FLAG_CHUNKED;

        if (send_authed_packet(sfd, OP_FILE_UPLOAD_CHUNK, flags, req->auth_token,
                               file_data + offset, chunk) != PROTO_OK) {
            sock_close(sfd);
            gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "upload chunk send failed", NULL);
            return;
        }

        reply = NULL;
        if (proto_recv(sfd, &hdr, &reply) != PROTO_OK) {
            free(reply);
            sock_close(sfd);
            gw_http_send_json_envelope(client_fd, 502, STATUS_ERR_INTERNAL, "upload chunk recv failed", NULL);
            return;
        }

        if (hdr.status != STATUS_OK) {
            free(reply);
            sock_close(sfd);
            gw_http_send_json_envelope(client_fd, status_to_http(hdr.status),
                                       hdr.status, ol_status_name(hdr.status), NULL);
            return;
        }

        offset += chunk;
        if (flags & OL_FLAG_EOF) {
            sock_close(sfd);
            gw_http_send_json_envelope(client_fd, 200, STATUS_OK, "ok",
                                       reply ? (const char *)reply : NULL);
            free(reply);
            return;
        }
        free(reply);
    } while (offset < file_len);

    sock_close(sfd);
}

void gw_route_dispatch(int client_fd, const gw_request_t *req,
                       const gw_backend_cfg_t *backend)
{
    if (strcmp(req->method, "OPTIONS") == 0) {
        gw_http_send_cors_preflight(client_fd);
        return;
    }

    /* ---- Auth ---- */
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/auth/register") == 0) {
        proxy_json_op(client_fd, backend, OP_AUTH_REGISTER, NULL,
                      (const char *)req->body, req->body_len);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/auth/login") == 0) {
        proxy_json_op(client_fd, backend, OP_AUTH_LOGIN, NULL,
                      (const char *)req->body, req->body_len);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/auth/logout") == 0) {
        proxy_json_op(client_fd, backend, OP_AUTH_LOGOUT, req->auth_token, "", 0);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/auth/me") == 0) {
        proxy_json_op(client_fd, backend, OP_AUTH_ME, req->auth_token, "", 0);
        return;
    }

    /* ---- Folders & Tree ---- */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/folders") == 0) {
        int64_t parent_id = 0;
        int qrc = gw_query_get_i64(req->query, "parent_id", &parent_id);
        if (qrc < 0) {
            gw_http_send_json_envelope(client_fd, 400, STATUS_ERR_INVALID_PACKET, "invalid parent_id", NULL);
            return;
        }
        char body[64];
        size_t blen = 0;
        if (qrc == 1 && parent_id > 0)
            blen = (size_t)snprintf(body, sizeof(body), "{\"parent_id\":%lld}", (long long)parent_id);
        proxy_json_op(client_fd, backend, OP_FOLDER_LIST, req->auth_token, body, blen);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/files/tree") == 0) {
        proxy_json_op(client_fd, backend, OP_FILE_TREE, req->auth_token, "", 0);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/folders") == 0) {
        proxy_json_op(client_fd, backend, OP_FOLDER_CREATE, req->auth_token,
                      (const char *)req->body, req->body_len);
        return;
    }

    int64_t id = 0;
    if (strcmp(req->method, "PATCH") == 0 && match_id_route(req->path, "/api/folders/", NULL, &id)) {
        size_t jlen = 0;
        char *merged = inject_id_into_json(id, req->body, req->body_len, &jlen);
        if (!merged) {
            gw_http_send_json_envelope(client_fd, 400, STATUS_ERR_INVALID_PACKET, "invalid json body", NULL);
            return;
        }
        proxy_json_op(client_fd, backend, OP_FOLDER_UPDATE, req->auth_token, merged, jlen);
        free(merged);
        return;
    }
    if (strcmp(req->method, "DELETE") == 0 && match_id_route(req->path, "/api/folders/", NULL, &id)) {
        char body[64];
        int blen = snprintf(body, sizeof(body), "{\"id\":%lld}", (long long)id);
        proxy_json_op(client_fd, backend, OP_FOLDER_DELETE, req->auth_token, body, (size_t)blen);
        return;
    }

    /* ---- Files ---- */
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/files/upload") == 0) {
        handle_file_upload(client_fd, req, backend);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && match_id_route(req->path, "/api/files/", "/download", &id)) {
        handle_file_download(client_fd, backend, req->auth_token, id);
        return;
    }
    if (strcmp(req->method, "PATCH") == 0 && match_id_route(req->path, "/api/files/", NULL, &id)) {
        size_t jlen = 0;
        char *merged = inject_id_into_json(id, req->body, req->body_len, &jlen);
        if (!merged) {
            gw_http_send_json_envelope(client_fd, 400, STATUS_ERR_INVALID_PACKET, "invalid json body", NULL);
            return;
        }
        proxy_json_op(client_fd, backend, OP_FILE_UPDATE, req->auth_token, merged, jlen);
        free(merged);
        return;
    }
    if (strcmp(req->method, "DELETE") == 0 && match_id_route(req->path, "/api/files/", NULL, &id)) {
        char body[64];
        int blen = snprintf(body, sizeof(body), "{\"id\":%lld}", (long long)id);
        proxy_json_op(client_fd, backend, OP_FILE_DELETE, req->auth_token, body, (size_t)blen);
        return;
    }

    /* ---- Admin ---- */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/admin/stats") == 0) {
        proxy_json_op(client_fd, backend, OP_ADMIN_STORAGE_STATS, req->auth_token, "", 0);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/admin/users") == 0) {
        proxy_json_op(client_fd, backend, OP_ADMIN_USERS_LIST, req->auth_token, "", 0);
        return;
    }
    if (strcmp(req->method, "PATCH") == 0 && match_id_route(req->path, "/api/admin/users/", "/quota", &id)) {
        size_t jlen = 0;
        char *merged = inject_id_into_json(id, req->body, req->body_len, &jlen);
        if (!merged) {
            gw_http_send_json_envelope(client_fd, 400, STATUS_ERR_INVALID_PACKET, "invalid json body", NULL);
            return;
        }
        proxy_json_op(client_fd, backend, OP_ADMIN_USER_QUOTA, req->auth_token, merged, jlen);
        free(merged);
        return;
    }
    if (strcmp(req->method, "DELETE") == 0 && match_id_route(req->path, "/api/admin/users/", NULL, &id)) {
        char body[64];
        int blen = snprintf(body, sizeof(body), "{\"id\":%lld}", (long long)id);
        proxy_json_op(client_fd, backend, OP_ADMIN_USER_DELETE, req->auth_token, body, (size_t)blen);
        return;
    }

    gw_http_send_json_envelope(client_fd, 404, STATUS_ERR_NOT_FOUND, "endpoint not found", NULL);
}
