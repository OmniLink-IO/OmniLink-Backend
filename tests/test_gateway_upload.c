/*
 * HTTP Gateway -> Binary Server 檔案上傳/下載端對端整合測試
 *
 * 啟動真實 Worker 子行程（:9090 隨機埠 + SQLite 暫存檔 + 記憶體 mock MinIO），
 * 透過真實 HTTP/1.1 multipart/form-data 呼叫 gw_http + gw_routes，完整驗證：
 *   1. Register -> Login 取得 64-byte session_token
 *   2. POST /api/folders 建立目標資料夾
 *   3. POST /api/files/upload 分塊上傳 150 KiB 合法 PDF（3 個 chunk）-> 200 OK
 *   4. GET  /api/files/:id/download 下載並逐位元組比對 150 KiB + nosniff
 *   5. 非白名單 (.php) -> 415
 *   6. Magic Bytes 偽裝 (純文字假裝 .png) -> 415
 *   7. 未登入上傳 -> 401
 *   8. 重複檔名 -> 409
 *   9. 超過配額 -> 507
 */
#define _POSIX_C_SOURCE 200809L

#include "db.h"
#include "gw_http.h"
#include "gw_routes.h"
#include "h_auth.h"
#include "h_files.h"
#include "h_folders.h"
#include "ipc.h"
#include "sock_wrap.h"
#include "storage_minio.h"
#include "worker.h"

#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---- 本地暫存目錄充當 Mock MinIO（跨 fork 子行程可讀寫） ---- */
static char g_mock_minio_dir[128];

int minio_global_init(void) { return 0; }
void minio_global_cleanup(void) {}
int minio_load_config_from_env(minio_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->endpoint, sizeof(cfg->endpoint), "http://mock:9000");
    snprintf(cfg->bucket, sizeof(cfg->bucket), "mock-bucket");
    return 0;
}
int minio_ensure_bucket(const minio_config_t *cfg) { (void)cfg; return 0; }

static void mock_key_path(const char *key, char *out, size_t out_sz)
{
    char safe[256];
    size_t i = 0;
    for (; key[i] && i + 1 < sizeof(safe); i++)
        safe[i] = (key[i] == '/') ? '_' : key[i];
    safe[i] = '\0';
    snprintf(out, out_sz, "%s/%s", g_mock_minio_dir, safe);
}

static int copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    if (!in) return -1;
    FILE *out = fopen(dst, "wb");
    if (!out) { fclose(in); return -1; }
    uint8_t buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            fclose(in); fclose(out); return -1;
        }
    }
    fclose(in);
    fclose(out);
    return 0;
}

int minio_upload_file(const minio_config_t *cfg, const char *key,
                      const char *local_path, const char *ct)
{
    (void)cfg; (void)ct;
    char dst[384];
    mock_key_path(key, dst, sizeof(dst));
    return copy_file(local_path, dst);
}

int minio_upload_buffer(const minio_config_t *cfg, const char *key,
                        const void *data, size_t size, const char *ct)
{
    (void)cfg; (void)key; (void)data; (void)size; (void)ct;
    return 0;
}

int minio_download_file(const minio_config_t *cfg, const char *key, const char *local_path)
{
    (void)cfg;
    char src[384];
    mock_key_path(key, src, sizeof(src));
    return copy_file(src, local_path);
}

int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    (void)cfg;
    char p[384];
    mock_key_path(key, p, sizeof(p));
    unlink(p);
    return 0;
}

/* ---- HTTP 測試輔助：透過 socketpair 呼叫 gw_http_read_request + gw_route_dispatch ---- */
static volatile sig_atomic_t g_worker_stop = 0;
static void on_term(int sig) { (void)sig; g_worker_stop = 1; }

typedef struct {
    int      status;
    char    *raw;
    size_t   raw_len;
    const char *body;
    size_t   body_len;
} http_resp_t;

static void http_resp_free(http_resp_t *r)
{
    free(r->raw);
    memset(r, 0, sizeof(*r));
}

static void run_gateway_http(const gw_backend_cfg_t *backend,
                             const uint8_t *raw_req, size_t raw_req_len,
                             http_resp_t *resp)
{
    memset(resp, 0, sizeof(*resp));
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        gw_request_t req;
        int rc = gw_http_read_request(sv[1], &req);
        assert(rc == 0);
        gw_route_dispatch(sv[1], &req, backend);
        gw_request_free(&req);
        close(sv[1]);
        _exit(0);
    }

    close(sv[1]);
    assert(sock_write_n(sv[0], raw_req, raw_req_len) == 0);
    shutdown(sv[0], SHUT_WR);

    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    assert(buf != NULL);
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            buf = realloc(buf, cap);
            assert(buf != NULL);
        }
        ssize_t n = recv(sv[0], buf + len, cap - len - 1, 0);
        if (n <= 0) break;
        len += (size_t)n;
    }
    buf[len] = '\0';
    close(sv[0]);
    waitpid(pid, NULL, 0);

    resp->raw = buf;
    resp->raw_len = len;
    assert(sscanf(buf, "HTTP/1.1 %d", &resp->status) == 1);
    const char *sep = strstr(buf, "\r\n\r\n");
    assert(sep != NULL);
    resp->body = sep + 4;
    resp->body_len = len - (size_t)(resp->body - buf);
}

static void http_json(const gw_backend_cfg_t *backend,
                      const char *method, const char *path,
                      const char *token, const char *json_body,
                      http_resp_t *resp)
{
    char req[2048];
    size_t blen = json_body ? strlen(json_body) : 0;
    int n;
    if (token) {
        n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: localhost:8080\r\n"
                     "Authorization: Bearer %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n\r\n%s",
                     method, path, token, blen, json_body ? json_body : "");
    } else {
        n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: localhost:8080\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n\r\n%s",
                     method, path, blen, json_body ? json_body : "");
    }
    run_gateway_http(backend, (const uint8_t *)req, (size_t)n, resp);
}

static void http_upload(const gw_backend_cfg_t *backend,
                        const char *token, const char *filename,
                        int64_t folder_id, const uint8_t *data, size_t data_len,
                        http_resp_t *resp)
{
    const char *boundary = "----OmniLinkBoundary12345";
    char prefix[1024];
    int plen;
    if (folder_id > 0) {
        plen = snprintf(prefix, sizeof(prefix),
                        "--%s\r\n"
                        "Content-Disposition: form-data; name=\"folder_id\"\r\n\r\n"
                        "%lld\r\n"
                        "--%s\r\n"
                        "Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
                        "Content-Type: application/octet-stream\r\n\r\n",
                        boundary, (long long)folder_id, boundary, filename);
    } else {
        plen = snprintf(prefix, sizeof(prefix),
                        "--%s\r\n"
                        "Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
                        "Content-Type: application/octet-stream\r\n\r\n",
                        boundary, filename);
    }

    char suffix[128];
    int slen = snprintf(suffix, sizeof(suffix), "\r\n--%s--\r\n", boundary);
    size_t body_len = (size_t)plen + data_len + (size_t)slen;

    char hdr[1024];
    int hlen;
    if (token) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "POST /api/files/upload HTTP/1.1\r\n"
                        "Host: localhost:8080\r\n"
                        "Authorization: Bearer %s\r\n"
                        "Content-Type: multipart/form-data; boundary=%s\r\n"
                        "Content-Length: %zu\r\n\r\n",
                        token, boundary, body_len);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "POST /api/files/upload HTTP/1.1\r\n"
                        "Host: localhost:8080\r\n"
                        "Content-Type: multipart/form-data; boundary=%s\r\n"
                        "Content-Length: %zu\r\n\r\n",
                        boundary, body_len);
    }

    size_t total = (size_t)hlen + body_len;
    uint8_t *full = malloc(total);
    assert(full != NULL);
    memcpy(full, hdr, (size_t)hlen);
    memcpy(full + hlen, prefix, (size_t)plen);
    if (data_len > 0)
        memcpy(full + hlen + plen, data, data_len);
    memcpy(full + hlen + plen + data_len, suffix, (size_t)slen);

    run_gateway_http(backend, full, total, resp);
    free(full);
}

/* 解碼 HTTP chunked body，回傳實際位元組數 */
static size_t decode_chunked(const char *src, size_t src_len, uint8_t *out, size_t out_cap)
{
    size_t pos = 0, out_len = 0;
    while (pos < src_len) {
        const char *crlf = strstr(src + pos, "\r\n");
        assert(crlf != NULL);
        size_t chunk_sz = (size_t)strtoul(src + pos, NULL, 16);
        pos = (size_t)(crlf - src) + 2;
        if (chunk_sz == 0)
            break;
        assert(out_len + chunk_sz <= out_cap);
        memcpy(out + out_len, src + pos, chunk_sz);
        out_len += chunk_sz;
        pos += chunk_sz + 2;
    }
    return out_len;
}

int main(void)
{
    char db_path[128], wal[160], shm[160];
    snprintf(db_path, sizeof(db_path), "/tmp/ol_gw_up_%d.db", (int)getpid());
    snprintf(g_mock_minio_dir, sizeof(g_mock_minio_dir), "/tmp/ol_gw_minio_%d", (int)getpid());
    mkdir(g_mock_minio_dir, 0700);

    setenv(AUTH_ADMIN_PASSWORD_ENV, "gw-admin-pass-123", 1);
    assert(auth_bootstrap(db_path) == 0);

    session_store_t sessions;
    assert(ipc_init(&sessions) == 0);
    assert(worker_register(OL_CAT_FOLDER, h_folders_handle) == 0);
    assert(worker_register(OL_CAT_FILE, h_files_handle) == 0);
    assert(worker_on_close(h_files_on_close) == 0);

    int listen_fd = sock_listen("127.0.0.1", 0, 32);
    assert(listen_fd >= 0);
    int port = sock_local_port(listen_fd);
    assert(port > 0);

    pid_t wpid = fork();
    assert(wpid >= 0);
    if (wpid == 0) {
        signal(SIGTERM, on_term);
        worker_config_t wcfg = {
            .db_path = db_path,
            .sessions = &sessions,
            .stop = &g_worker_stop,
            .idle_timeout_sec = 10
        };
        int rc = worker_run(listen_fd, &wcfg);
        sock_close(listen_fd);
        _exit(rc == 0 ? 0 : 1);
    }
    sock_close(listen_fd);

    gw_backend_cfg_t backend = {
        .server_host = "127.0.0.1",
        .server_port = (uint16_t)port,
        .timeout_sec = 10
    };

    http_resp_t resp;

    /* 1. 註冊 + 登入取得 64-char session_token */
    http_json(&backend, "POST", "/api/auth/register", NULL,
              "{\"username\":\"alice\",\"password\":\"alicepass123\"}", &resp);
    assert(resp.status == 200);
    http_resp_free(&resp);

    http_json(&backend, "POST", "/api/auth/login", NULL,
              "{\"username\":\"alice\",\"password\":\"alicepass123\"}", &resp);
    assert(resp.status == 200);
    const char *tp = strstr(resp.body, "\"session_token\":\"");
    assert(tp != NULL);
    char token[65];
    memcpy(token, tp + 17, 64);
    token[64] = '\0';
    http_resp_free(&resp);

    /* 2. 建立資料夾 */
    http_json(&backend, "POST", "/api/folders", token,
              "{\"parent_id\":null,\"name\":\"Docs\"}", &resp);
    assert(resp.status == 200);
    const char *idp = strstr(resp.body, "\"id\":");
    assert(idp != NULL);
    int64_t folder_id = strtoll(idp + 5, NULL, 10);
    assert(folder_id > 0);
    http_resp_free(&resp);

    /* 3. 分塊上傳 150 KiB 合法 PDF (3 chunks) */
    size_t pdf_size = 150 * 1024;
    uint8_t *pdf = malloc(pdf_size);
    assert(pdf != NULL);
    memcpy(pdf, "%PDF-1.4\n", 9);
    for (size_t i = 9; i < pdf_size; i++)
        pdf[i] = (uint8_t)((i * 31 + 7) & 0xFF);

    http_upload(&backend, token, "big_report.pdf", folder_id, pdf, pdf_size, &resp);
    assert(resp.status == 200);
    assert(strstr(resp.body, "\"filename\":\"big_report.pdf\"") != NULL);
    assert(strstr(resp.body, "\"mime_type\":\"application/pdf\"") != NULL);
    const char *fidp = strstr(resp.body, "\"id\":");
    assert(fidp != NULL);
    int64_t file_id = strtoll(fidp + 5, NULL, 10);
    assert(file_id > 0);
    http_resp_free(&resp);
    printf("1. 150 KiB 多分塊 PDF 上傳成功 (file_id=%lld)\n", (long long)file_id);

    /* 4. 下載並逐位元組比對 */
    char dl_path[64];
    snprintf(dl_path, sizeof(dl_path), "/api/files/%lld/download", (long long)file_id);
    http_json(&backend, "GET", dl_path, token, NULL, &resp);
    assert(resp.status == 200);
    assert(strstr(resp.raw, "X-Content-Type-Options: nosniff") != NULL);
    uint8_t *dl_buf = malloc(pdf_size + 64);
    assert(dl_buf != NULL);
    size_t dl_len = decode_chunked(resp.body, resp.body_len, dl_buf, pdf_size + 64);
    assert(dl_len == pdf_size);
    assert(memcmp(dl_buf, pdf, pdf_size) == 0);
    free(dl_buf);
    free(pdf);
    http_resp_free(&resp);
    printf("2. 150 KiB 下載逐位元組比對與 nosniff 標頭驗證通過\n");

    /* 5. 非白名單 (.php) -> 415 */
    http_upload(&backend, token, "shell.php", 0, (const uint8_t *)"<?php ?>", 8, &resp);
    assert(resp.status == 415);
    http_resp_free(&resp);

    /* 6. Magic Bytes 偽裝 (.png 裡放純文字) -> 415 */
    http_upload(&backend, token, "spoof.png", 0, (const uint8_t *)"not a real png!", 15, &resp);
    assert(resp.status == 415);
    http_resp_free(&resp);

    /* 7. 未登入上傳 -> 401 */
    http_upload(&backend, NULL, "ok.txt", 0, (const uint8_t *)"hi", 2, &resp);
    assert(resp.status == 401);
    http_resp_free(&resp);

    /* 8. 同目錄同名衝突 -> 409 */
    http_upload(&backend, token, "big_report.pdf", folder_id, (const uint8_t *)"%PDF-1.7", 8, &resp);
    assert(resp.status == 409);
    http_resp_free(&resp);

    /* 9. 調低配額後上傳超額 -> 507 */
    sqlite3 *db = NULL;
    assert(db_open(db_path, &db) == DB_OK);
    assert(db_user_set_quota(db, 2, (int64_t)pdf_size + 5) == DB_OK);
    db_close(db);
    http_upload(&backend, token, "over.txt", 0, (const uint8_t *)"0123456789", 10, &resp);
    assert(resp.status == 507);
    http_resp_free(&resp);
    printf("3. 安全攔截驗證通過 (415 白名單/Magic Bytes, 401 未登入, 409 重名, 507 超額)\n");

    /* 清理 Worker 與暫存檔 */
    kill(wpid, SIGTERM);
    waitpid(wpid, NULL, 0);
    ipc_destroy(&sessions);

    unlink(db_path);
    snprintf(wal, sizeof(wal), "%s-wal", db_path); unlink(wal);
    snprintf(shm, sizeof(shm), "%s-shm", db_path); unlink(shm);
    char rm_cmd[256];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf %s", g_mock_minio_dir);
    int rm_rc = system(rm_cmd);
    (void)rm_rc;

    printf("all gateway upload e2e tests passed\n");
    return 0;
}
