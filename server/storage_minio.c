#include "storage_minio.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <sys/stat.h>

#define EMPTY_SHA256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

static size_t discard_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata)
{
    (void)ptr;
    (void)userdata;
    return size * nmemb;
}

typedef struct
{
    const unsigned char *data;
    size_t size;
    size_t offset;
} mem_reader_t;

static size_t mem_read_cb(char *dest, size_t size, size_t nmemb, void *userdata)
{
    mem_reader_t *r = (mem_reader_t *)userdata;
    size_t max_bytes = size * nmemb;
    size_t remain = r->size - r->offset;
    size_t to_copy = remain < max_bytes ? remain : max_bytes;
    if (to_copy > 0)
    {
        memcpy(dest, r->data + r->offset, to_copy);
        r->offset += to_copy;
    }
    return to_copy;
}

static void build_url(char *out, size_t out_sz,
                      const minio_config_t *cfg,
                      const char *object_key)
{
    size_t len = strlen(cfg->endpoint);
    const char *slash = (len > 0 && cfg->endpoint[len - 1] == '/') ? "" : "/";
    if (object_key && object_key[0] != '\0')
    {
        const char *key = (object_key[0] == '/') ? object_key + 1 : object_key;
        snprintf(out, out_sz, "%s%s%s/%s", cfg->endpoint, slash, cfg->bucket, key);
    }
    else
    {
        snprintf(out, out_sz, "%s%s%s", cfg->endpoint, slash, cfg->bucket);
    }
}

static CURL *create_signed_curl(const minio_config_t *cfg,
                                const char *url,
                                char *sigv4_buf, size_t sigv4_sz,
                                char *cred_buf, size_t cred_sz)
{
    CURL *curl = curl_easy_init();
    if (!curl)
        return NULL;

    const char *region = (cfg->region[0] != '\0') ? cfg->region : "us-east-1";
    snprintf(sigv4_buf, sigv4_sz, "aws:amz:%s:s3", region);
    snprintf(cred_buf, cred_sz, "%s:%s", cfg->access_key, cfg->secret_key);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_AWS_SIGV4, sigv4_buf);
    curl_easy_setopt(curl, CURLOPT_USERPWD, cred_buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg->timeout_sec > 0 ? cfg->timeout_sec : 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    return curl;
}

int minio_global_init(void)
{
    return (curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK) ? 0 : -1;
}

void minio_global_cleanup(void)
{
    curl_global_cleanup();
}

int minio_load_config_from_env(minio_config_t *cfg)
{
    if (!cfg)
        return -1;
    memset(cfg, 0, sizeof(*cfg));

    const char *endpoint = getenv("MINIO_ENDPOINT");
    const char *access_key = getenv("MINIO_ACCESS_KEY");
    const char *secret_key = getenv("MINIO_SECRET_KEY");
    const char *bucket = getenv("MINIO_BUCKET");
    const char *region = getenv("MINIO_REGION");
    const char *timeout_str = getenv("MINIO_TIMEOUT_SEC");

    if (!endpoint || !endpoint[0] ||
        !access_key || !access_key[0] ||
        !secret_key || !secret_key[0] ||
        !bucket || !bucket[0] ||
        !region || !region[0])
    {
        fprintf(stderr, "[MinIO] Missing required MINIO_* env vars in .env\n");
        return -2;
    }

    snprintf(cfg->endpoint, sizeof(cfg->endpoint), "%s", endpoint);
    snprintf(cfg->access_key, sizeof(cfg->access_key), "%s", access_key);
    snprintf(cfg->secret_key, sizeof(cfg->secret_key), "%s", secret_key);
    snprintf(cfg->bucket, sizeof(cfg->bucket), "%s", bucket);
    snprintf(cfg->region, sizeof(cfg->region), "%s", region);
    cfg->timeout_sec = (timeout_str && timeout_str[0]) ? strtol(timeout_str, NULL, 10) : 30;
    return 0;
}

int minio_ensure_bucket(const minio_config_t *cfg)
{
    if (!cfg)
        return -1;

    char url[512], sigv4[128], cred[260];
    build_url(url, sizeof(url), cfg, NULL);

    /* 1. HEAD /{bucket} 檢查是否存在 */
    CURL *curl = create_signed_curl(cfg, url, sigv4, sizeof(sigv4), cred, sizeof(cred));
    if (!curl)
        return -1;

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "x-amz-content-sha256: " EMPTY_SHA256);

    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_write_cb);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK)
    {
        fprintf(stderr, "[MinIO] HEAD bucket failed: %s\n", curl_easy_strerror(res));
        return -2;
    }
    if (http_code == 200)
        return 0;

    /* 2. 不存在 (404) 則 PUT /{bucket} 建立 */
    curl = create_signed_curl(cfg, url, sigv4, sizeof(sigv4), cred, sizeof(cred));
    if (!curl)
        return -1;

    headers = NULL;
    headers = curl_slist_append(headers, "x-amz-content-sha256: " EMPTY_SHA256);
    headers = curl_slist_append(headers, "Content-Length: 0");

    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PUT");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_write_cb);

    res = curl_easy_perform(curl);
    http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || (http_code != 200 && http_code != 409))
    {
        fprintf(stderr, "[MinIO] PUT bucket failed: curl=%s http=%ld\n",
                curl_easy_strerror(res), http_code);
        return -3;
    }
    return 0;
}

int minio_upload_file(const minio_config_t *cfg,
                      const char *object_key,
                      const char *local_path,
                      const char *content_type)
{
    if (!cfg || !object_key || !local_path)
        return -1;

    struct stat st;
    if (stat(local_path, &st) != 0)
    {
        fprintf(stderr, "[MinIO] Cannot stat local file: %s\n", local_path);
        return -2;
    }

    FILE *fp = fopen(local_path, "rb");
    if (!fp)
    {
        fprintf(stderr, "[MinIO] Cannot open local file: %s\n", local_path);
        return -3;
    }

    char url[1024], sigv4[128], cred[260];
    build_url(url, sizeof(url), cfg, object_key);

    CURL *curl = create_signed_curl(cfg, url, sigv4, sizeof(sigv4), cred, sizeof(cred));
    if (!curl)
    {
        fclose(fp);
        return -1;
    }

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "x-amz-content-sha256: UNSIGNED-PAYLOAD");
    if (content_type && content_type[0])
    {
        char ct_hdr[256];
        snprintf(ct_hdr, sizeof(ct_hdr), "Content-Type: %s", content_type);
        headers = curl_slist_append(headers, ct_hdr);
    }

    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_READDATA, fp);
    curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)st.st_size);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_write_cb);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    fclose(fp);

    if (res != CURLE_OK || (http_code < 200 || http_code >= 300))
    {
        fprintf(stderr, "[MinIO] Upload file failed: curl=%s http=%ld\n",
                curl_easy_strerror(res), http_code);
        return -4;
    }
    return 0;
}

int minio_upload_buffer(const minio_config_t *cfg,
                        const char *object_key,
                        const void *data,
                        size_t size,
                        const char *content_type)
{
    if (!cfg || !object_key || (!data && size > 0))
        return -1;

    char url[1024], sigv4[128], cred[260];
    build_url(url, sizeof(url), cfg, object_key);

    CURL *curl = create_signed_curl(cfg, url, sigv4, sizeof(sigv4), cred, sizeof(cred));
    if (!curl)
        return -1;

    mem_reader_t reader = {
        .data = (const unsigned char *)data,
        .size = size,
        .offset = 0};

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "x-amz-content-sha256: UNSIGNED-PAYLOAD");
    if (content_type && content_type[0])
    {
        char ct_hdr[256];
        snprintf(ct_hdr, sizeof(ct_hdr), "Content-Type: %s", content_type);
        headers = curl_slist_append(headers, ct_hdr);
    }

    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, mem_read_cb);
    curl_easy_setopt(curl, CURLOPT_READDATA, &reader);
    curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)size);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_write_cb);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || (http_code < 200 || http_code >= 300))
    {
        fprintf(stderr, "[MinIO] Upload buffer failed: curl=%s http=%ld\n",
                curl_easy_strerror(res), http_code);
        return -4;
    }
    return 0;
}

int minio_download_file(const minio_config_t *cfg,
                        const char *object_key,
                        const char *local_path)
{
    if (!cfg || !object_key || !local_path)
        return -1;

    FILE *fp = fopen(local_path, "wb");
    if (!fp)
    {
        fprintf(stderr, "[MinIO] Cannot open output file: %s\n", local_path);
        return -2;
    }

    char url[1024], sigv4[128], cred[260];
    build_url(url, sizeof(url), cfg, object_key);

    CURL *curl = create_signed_curl(cfg, url, sigv4, sizeof(sigv4), cred, sizeof(cred));
    if (!curl)
    {
        fclose(fp);
        return -1;
    }

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "x-amz-content-sha256: " EMPTY_SHA256);

    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, fp);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    fclose(fp);

    if (res != CURLE_OK || http_code != 200)
    {
        fprintf(stderr, "[MinIO] Download failed: curl=%s http=%ld\n",
                curl_easy_strerror(res), http_code);
        remove(local_path);
        return -3;
    }
    return 0;
}

int minio_delete_object(const minio_config_t *cfg, const char *object_key)
{
    if (!cfg || !object_key)
        return -1;

    char url[1024], sigv4[128], cred[260];
    build_url(url, sizeof(url), cfg, object_key);

    CURL *curl = create_signed_curl(cfg, url, sigv4, sizeof(sigv4), cred, sizeof(cred));
    if (!curl)
        return -1;

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "x-amz-content-sha256: " EMPTY_SHA256);

    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_write_cb);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || (http_code != 204 && http_code != 200 && http_code != 404))
    {
        fprintf(stderr, "[MinIO] Delete failed: curl=%s http=%ld\n",
                curl_easy_strerror(res), http_code);
        return -3;
    }
    return 0;
}
