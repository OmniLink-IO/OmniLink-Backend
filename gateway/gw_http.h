#ifndef OMNILINK_GW_HTTP_H
#define OMNILINK_GW_HTTP_H

#include <stddef.h>
#include <stdint.h>

#define GW_MAX_HEADER_SIZE (16 * 1024)
#define GW_MAX_BODY_SIZE   (64 * 1024 * 1024) /* 64 MiB 單次請求上限 */

typedef struct {
    char     method[16];
    char     path[512];
    char     query[512];
    char     auth_token[128];
    char     content_type[256];
    uint8_t *body;
    size_t   body_len;
} gw_request_t;

/* 讀取並解析 HTTP/1.1 請求；成功回 0，失敗回 -1，超過大小回 -2 */
int  gw_http_read_request(int fd, gw_request_t *req);
void gw_request_free(gw_request_t *req);

/* 取得允許的 CORS Origin（預設 http://localhost:5173，可由 CORS_ORIGIN 覆寫） */
const char *gw_cors_origin(void);

/* 回傳 OPTIONS CORS 預檢 (204 No Content) */
int  gw_http_send_cors_preflight(int fd);

/* 回傳統一 JSON 格式: {"code":<code>,"message":"<msg>","data":<raw_json or null>} */
int  gw_http_send_json_envelope(int fd, int http_status, int code,
                                const char *message, const char *raw_json_data);

/* 串流二進位下載（使用 HTTP/1.1 Transfer-Encoding: chunked + nosniff） */
int  gw_http_send_stream_headers(int fd, int http_status, const char *content_type);
int  gw_http_send_chunk(int fd, const void *data, size_t len);
int  gw_http_send_chunk_eof(int fd);

/* 從 query string（如 "parent_id=12&foo=bar"）取出正整數；找到且合法回 1，未出現回 0，格式錯誤回 -1 */
int  gw_query_get_i64(const char *query, const char *key, int64_t *out);

/* 從 query string 取出字串值（自動做 %XX 與 '+' 解碼）；找到且非空回 1，未出現或空值回 0 */
int  gw_query_get_str(const char *query, const char *key, char *out, size_t out_sz);

/* 解析 multipart/form-data，取出 file 欄位內容、檔名與可選的 folder_id；成功回 0 */
int  gw_http_parse_multipart(const gw_request_t *req,
                             char *filename_out, size_t filename_sz,
                             int64_t *folder_id_out,
                             const uint8_t **file_data_out, size_t *file_len_out);

#endif /* OMNILINK_GW_HTTP_H */

