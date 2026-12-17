#define _POSIX_C_SOURCE 200809L

#include "gw_http.h"
#include "sock_wrap.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

const char *gw_cors_origin(void)
{
    const char *origin = getenv("CORS_ORIGIN");
    return (origin && origin[0]) ? origin : "http://localhost:5173";
}

static const char *http_reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 415: return "Unsupported Media Type";
    case 502: return "Bad Gateway";
    case 507: return "Insufficient Storage";
    default:  return "Internal Server Error";
    }
}

static const uint8_t *find_bytes(const uint8_t *hay, size_t hay_len,
                                 const uint8_t *needle, size_t needle_len)
{
    if (needle_len == 0 || hay_len < needle_len)
        return NULL;
    for (size_t i = 0; i <= hay_len - needle_len; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, needle_len) == 0)
            return hay + i;
    }
    return NULL;
}

static void trim_spaces(char *s)
{
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r'))
        s[--len] = '\0';
}

int gw_http_read_request(int fd, gw_request_t *req)
{
    if (!req) return -1;
    memset(req, 0, sizeof(*req));

    uint8_t hbuf[GW_MAX_HEADER_SIZE + 1];
    size_t total = 0;
    const uint8_t *hdr_end = NULL;

    while (total < GW_MAX_HEADER_SIZE) {
        ssize_t n = recv(fd, hbuf + total, GW_MAX_HEADER_SIZE - total, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0)
            return -1;
        total += (size_t)n;
        hdr_end = find_bytes(hbuf, total, (const uint8_t *)"\r\n\r\n", 4);
        if (hdr_end)
            break;
    }
    if (!hdr_end)
        return -1;

    size_t hdr_bytes = (size_t)(hdr_end - hbuf);
    size_t body_start = hdr_bytes + 4;
    size_t leftover = total - body_start;

    char *hdr_copy = malloc(hdr_bytes + 1);
    if (!hdr_copy) return -1;
    memcpy(hdr_copy, hbuf, hdr_bytes);
    hdr_copy[hdr_bytes] = '\0';

    /* 解析第一行: METHOD TARGET HTTP/1.x */
    char *line_end = strstr(hdr_copy, "\r\n");
    if (line_end) *line_end = '\0';

    char target[1024] = {0};
    if (sscanf(hdr_copy, "%15s %1023s", req->method, target) != 2) {
        free(hdr_copy);
        return -1;
    }

    char *qmark = strchr(target, '?');
    if (qmark) {
        *qmark = '\0';
        snprintf(req->query, sizeof(req->query), "%s", qmark + 1);
    }
    snprintf(req->path, sizeof(req->path), "%s", target);

    /* 解析其餘 Headers */
    size_t content_len = 0;
    char *cur = line_end ? line_end + 2 : NULL;
    while (cur && *cur) {
        char *next = strstr(cur, "\r\n");
        if (next) *next = '\0';

        char *colon = strchr(cur, ':');
        if (colon) {
            *colon = '\0';
            char *val = colon + 1;
            trim_spaces(val);

            if (strcasecmp(cur, "Content-Length") == 0) {
                char *end = NULL;
                unsigned long cl = strtoul(val, &end, 10);
                if (end != val) content_len = (size_t)cl;
            } else if (strcasecmp(cur, "Content-Type") == 0) {
                snprintf(req->content_type, sizeof(req->content_type), "%s", val);
            } else if (strcasecmp(cur, "Authorization") == 0) {
                if (strncasecmp(val, "Bearer ", 7) == 0) {
                    const char *tok = val + 7;
                    while (*tok == ' ') tok++;
                    snprintf(req->auth_token, sizeof(req->auth_token), "%s", tok);
                }
            }
        }
        cur = next ? next + 2 : NULL;
    }
    free(hdr_copy);

    if (content_len > GW_MAX_BODY_SIZE)
        return -2;

    req->body = malloc(content_len + 1);
    if (!req->body) return -1;

    size_t copied = leftover < content_len ? leftover : content_len;
    if (copied > 0)
        memcpy(req->body, hbuf + body_start, copied);

    if (copied < content_len) {
        ssize_t got = sock_read_n(fd, req->body + copied, content_len - copied);
        if (got != (ssize_t)(content_len - copied)) {
            gw_request_free(req);
            return -1;
        }
    }
    req->body[content_len] = '\0';
    req->body_len = content_len;
    return 0;
}

void gw_request_free(gw_request_t *req)
{
    if (!req) return;
    free(req->body);
    req->body = NULL;
    req->body_len = 0;
}

int gw_http_send_cors_preflight(int fd)
{
    char resp[512];
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 204 No Content\r\n"
                     "Access-Control-Allow-Origin: %s\r\n"
                     "Access-Control-Allow-Methods: GET, POST, PATCH, DELETE, OPTIONS\r\n"
                     "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
                     "Access-Control-Max-Age: 86400\r\n"
                     "Content-Length: 0\r\n"
                     "Connection: close\r\n\r\n",
                     gw_cors_origin());
    return sock_write_n(fd, resp, (size_t)n);
}

int gw_http_send_json_envelope(int fd, int http_status, int code,
                               const char *message, const char *raw_json_data)
{
    const char *msg = message ? message : "";
    const char *data = (raw_json_data && raw_json_data[0]) ? raw_json_data : "null";

    size_t body_cap = strlen(msg) + strlen(data) + 128;
    char *body = malloc(body_cap);
    if (!body) return -1;

    int body_len = snprintf(body, body_cap,
                            "{\"code\":%d,\"message\":\"%s\",\"data\":%s}",
                            code, msg, data);

    char hdr[512];
    int hdr_len = snprintf(hdr, sizeof(hdr),
                           "HTTP/1.1 %d %s\r\n"
                           "Content-Type: application/json; charset=utf-8\r\n"
                           "Access-Control-Allow-Origin: %s\r\n"
                           "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
                           "X-Content-Type-Options: nosniff\r\n"
                           "Content-Length: %d\r\n"
                           "Connection: close\r\n\r\n",
                           http_status, http_reason(http_status),
                           gw_cors_origin(), body_len);

    int rc = sock_write_more(fd, hdr, (size_t)hdr_len);
    if (rc == 0)
        rc = sock_write_n(fd, body, (size_t)body_len);
    free(body);
    return rc;
}

int gw_http_send_stream_headers(int fd, int http_status, const char *content_type)
{
    const char *ct = (content_type && content_type[0]) ? content_type : "application/octet-stream";
    char hdr[512];
    int hdr_len = snprintf(hdr, sizeof(hdr),
                           "HTTP/1.1 %d %s\r\n"
                           "Content-Type: %s\r\n"
                           "Content-Disposition: attachment\r\n"
                           "X-Content-Type-Options: nosniff\r\n"
                           "Access-Control-Allow-Origin: %s\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "Connection: close\r\n\r\n",
                           http_status, http_reason(http_status),
                           ct, gw_cors_origin());
    return sock_write_n(fd, hdr, (size_t)hdr_len);
}

int gw_http_send_chunk(int fd, const void *data, size_t len)
{
    if (len == 0) return 0;
    char prefix[32];
    int plen = snprintf(prefix, sizeof(prefix), "%zx\r\n", len);
    if (sock_write_more(fd, prefix, (size_t)plen) != 0)
        return -1;
    if (sock_write_more(fd, data, len) != 0)
        return -1;
    return sock_write_n(fd, "\r\n", 2);
}

int gw_http_send_chunk_eof(int fd)
{
    return sock_write_n(fd, "0\r\n\r\n", 5);
}

int gw_query_get_i64(const char *query, const char *key, int64_t *out)
{
    if (!query || !*query || !key || !out) return 0;
    size_t klen = strlen(key);
    const char *p = query;

    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            size_t vlen = seg_len - klen - 1;
            if (vlen == 0) return 0;
            char tmp[32];
            if (vlen >= sizeof(tmp)) return -1;
            memcpy(tmp, val, vlen);
            tmp[vlen] = '\0';
            char *end = NULL;
            long long n = strtoll(tmp, &end, 10);
            if (end == tmp || *end != '\0' || n < 0) return -1;
            *out = (int64_t)n;
            return 1;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int gw_query_get_str(const char *query, const char *key, char *out, size_t out_sz)
{
    if (!query || !*query || !key || !out || out_sz == 0) return 0;
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = query;

    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            size_t vlen = seg_len - klen - 1;
            if (vlen == 0) return 0;
            size_t j = 0;
            for (size_t i = 0; i < vlen && j + 1 < out_sz; i++) {
                if (val[i] == '+') {
                    out[j++] = ' ';
                } else if (val[i] == '%' && i + 2 < vlen) {
                    int hi = hex_val(val[i + 1]);
                    int lo = hex_val(val[i + 2]);
                    if (hi >= 0 && lo >= 0) {
                        out[j++] = (char)((hi << 4) | lo);
                        i += 2;
                    } else {
                        out[j++] = val[i];
                    }
                } else {
                    out[j++] = val[i];
                }
            }
            out[j] = '\0';
            return j > 0 ? 1 : 0;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

static int extract_quoted_param(const char *hdr, const char *param,
                                char *out, size_t out_sz)
{
    const char *p = strstr(hdr, param);
    if (!p) return 0;
    p += strlen(param);
    if (*p != '"') return 0;
    p++;
    const char *end = strchr(p, '"');
    if (!end) return 0;
    size_t len = (size_t)(end - p);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 1;
}

int gw_http_parse_multipart(const gw_request_t *req,
                            char *filename_out, size_t filename_sz,
                            int64_t *folder_id_out,
                            const uint8_t **file_data_out, size_t *file_len_out)
{
    if (!req || !filename_out || !file_data_out || !file_len_out)
        return -1;
    filename_out[0] = '\0';
    *file_data_out = NULL;
    *file_len_out = 0;
    if (folder_id_out) *folder_id_out = 0;

    const char *bpos = strstr(req->content_type, "boundary=");
    if (!bpos) return -1;
    bpos += 9;

    char boundary[160];
    size_t blen = 0;
    if (*bpos == '"') {
        bpos++;
        while (*bpos && *bpos != '"' && blen < sizeof(boundary) - 4)
            boundary[blen++] = *bpos++;
    } else {
        while (*bpos && *bpos != ';' && *bpos != ' ' && blen < sizeof(boundary) - 4)
            boundary[blen++] = *bpos++;
    }
    if (blen == 0) return -1;

    char delim[168];
    int dlen = snprintf(delim, sizeof(delim), "--%.*s", (int)blen, boundary);

    const uint8_t *cur = req->body;
    const uint8_t *end = req->body + req->body_len;
    const uint8_t *part = find_bytes(cur, (size_t)(end - cur),
                                     (const uint8_t *)delim, (size_t)dlen);
    int found_file = 0;

    while (part) {
        part += dlen;
        if (end - part >= 2 && part[0] == '-' && part[1] == '-')
            break; /* 結尾 boundary */
        if (end - part >= 2 && part[0] == '\r' && part[1] == '\n')
            part += 2;

        const uint8_t *next = find_bytes(part, (size_t)(end - part),
                                         (const uint8_t *)delim, (size_t)dlen);
        if (!next) break;

        const uint8_t *part_body_sep = find_bytes(part, (size_t)(next - part),
                                                  (const uint8_t *)"\r\n\r\n", 4);
        if (part_body_sep) {
            size_t phdr_len = (size_t)(part_body_sep - part);
            char *phdr = malloc(phdr_len + 1);
            if (phdr) {
                memcpy(phdr, part, phdr_len);
                phdr[phdr_len] = '\0';

                const uint8_t *pdata = part_body_sep + 4;
                size_t plen = (size_t)(next - pdata);
                if (plen >= 2 && pdata[plen - 2] == '\r' && pdata[plen - 1] == '\n')
                    plen -= 2;

                char field_name[64] = {0};
                extract_quoted_param(phdr, "name=", field_name, sizeof(field_name));

                if (strcmp(field_name, "folder_id") == 0 && folder_id_out && plen > 0 && plen < 32) {
                    char tmp[32];
                    memcpy(tmp, pdata, plen);
                    tmp[plen] = '\0';
                    char *ep = NULL;
                    long long fid = strtoll(tmp, &ep, 10);
                    if (ep != tmp && *ep == '\0' && fid > 0)
                        *folder_id_out = (int64_t)fid;
                } else if (strcmp(field_name, "file") == 0) {
                    extract_quoted_param(phdr, "filename=", filename_out, filename_sz);
                    *file_data_out = pdata;
                    *file_len_out = plen;
                    found_file = 1;
                }
                free(phdr);
            }
        }
        part = next;
    }

    return found_file ? 0 : -1;
}

