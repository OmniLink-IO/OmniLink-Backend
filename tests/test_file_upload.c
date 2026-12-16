/*
 * 檔案上傳安全性與配額單元測試（使用 mock MinIO，不需外部網路）
 */
#include "h_files.h"
#include "ipc.h"
#include "storage_minio.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_minio_uploads = 0;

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
int minio_upload_file(const minio_config_t *cfg, const char *key,
                      const char *local_path, const char *ct)
{
    (void)cfg; (void)key; (void)local_path; (void)ct;
    g_minio_uploads++;
    return 0;
}
int minio_upload_buffer(const minio_config_t *cfg, const char *key,
                        const void *data, size_t size, const char *ct)
{
    (void)cfg; (void)key; (void)data; (void)size; (void)ct;
    return 0;
}
int minio_download_file(const minio_config_t *cfg, const char *key, const char *path)
{
    (void)cfg; (void)key; (void)path;
    return 0;
}
int minio_delete_object(const minio_config_t *cfg, const char *key)
{
    (void)cfg; (void)key;
    return 0;
}

static ol_status_t send_op(const auth_env_t *env, int64_t uid, uint64_t conn_id,
                           uint16_t opcode, uint8_t flags,
                           const void *body, size_t body_len,
                           worker_reply_t *reply)
{
    ol_header_t hdr = { .opcode = opcode, .flags = flags };
    request_ctx_t req = {
        .user_id = uid,
        .body = (const uint8_t *)body,
        .body_len = body_len,
        .conn_id = conn_id
    };
    snprintf(req.username, sizeof(req.username), "bob");
    snprintf(req.role, sizeof(req.role), "member");
    memset(reply, 0, sizeof(*reply));
    return h_files_handle(env, -1, &hdr, &req, reply);
}

int main(void)
{
    sqlite3 *db = NULL;
    session_store_t store;
    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);
    assert(ipc_init(&store) == 0);

    int64_t bob = 0;
    assert(db_user_create(db, "bob", "hash", "member", &bob) == DB_OK);
    assert(db_user_set_quota(db, bob, 100) == DB_OK);

    auth_env_t env = { .db = db, .sessions = &store, .client_ip = "127.0.0.1" };
    worker_reply_t reply;

    /* 1. 非白名單副檔名 (.php) 拒絕 */
    const char *bad_ext = "{\"filename\":\"shell.php\",\"size\":10,\"folder_id\":null}";
    assert(send_op(&env, bob, 1, OP_FILE_UPLOAD_INIT, 0, bad_ext, strlen(bad_ext), &reply) == STATUS_ERR_UNSUPPORTED_MEDIA);

    /* 2. 路徑穿越檔名拒絕 */
    const char *bad_path = "{\"filename\":\"../../evil.txt\",\"size\":10,\"folder_id\":null}";
    assert(send_op(&env, bob, 1, OP_FILE_UPLOAD_INIT, 0, bad_path, strlen(bad_path), &reply) == STATUS_ERR_UNSUPPORTED_MEDIA);

    /* 3. 配額超額拒絕 */
    const char *too_big = "{\"filename\":\"big.txt\",\"size\":101,\"folder_id\":null}";
    assert(send_op(&env, bob, 1, OP_FILE_UPLOAD_INIT, 0, too_big, strlen(too_big), &reply) == STATUS_ERR_QUOTA_EXCEEDED);

    /* 4. Magic Bytes 偽裝攔截 (.pdf) */
    const char *fake_pdf = "{\"filename\":\"fake.pdf\",\"size\":12,\"folder_id\":null}";
    assert(send_op(&env, bob, 2, OP_FILE_UPLOAD_INIT, 0, fake_pdf, strlen(fake_pdf), &reply) == STATUS_OK);
    assert(send_op(&env, bob, 2, OP_FILE_UPLOAD_CHUNK, OL_FLAG_EOF, "not a pdf...", 12, &reply) == STATUS_ERR_UNSUPPORTED_MEDIA);

    /* 5. Magic Bytes 偽裝攔截 (ELF -> .txt) */
    const char *fake_txt = "{\"filename\":\"evil.txt\",\"size\":8,\"folder_id\":null}";
    assert(send_op(&env, bob, 3, OP_FILE_UPLOAD_INIT, 0, fake_txt, strlen(fake_txt), &reply) == STATUS_OK);
    assert(send_op(&env, bob, 3, OP_FILE_UPLOAD_CHUNK, OL_FLAG_EOF, "\x7F" "ELF\x02\x01\x01\x00", 8, &reply) == STATUS_ERR_UNSUPPORTED_MEDIA);

    /* 6. 合法 .pdf 分塊上傳成功 */
    const char *ok_pdf = "{\"filename\":\"report.pdf\",\"size\":10,\"folder_id\":null}";
    assert(send_op(&env, bob, 4, OP_FILE_UPLOAD_INIT, 0, ok_pdf, strlen(ok_pdf), &reply) == STATUS_OK);
    assert(send_op(&env, bob, 4, OP_FILE_UPLOAD_CHUNK, OL_FLAG_CHUNKED, "%PDF-1", 6, &reply) == STATUS_OK);
    assert(send_op(&env, bob, 4, OP_FILE_UPLOAD_CHUNK, OL_FLAG_EOF, ".4\n%", 4, &reply) == STATUS_OK);
    assert(reply.data != NULL && strstr((char *)reply.data, "\"filename\":\"report.pdf\"") != NULL);
    free(reply.data);
    assert(g_minio_uploads == 1);

    db_user_t u;
    assert(db_user_get_by_id(db, bob, &u) == DB_OK && u.used_bytes == 10);

    /* 7. 同名衝突 */
    assert(send_op(&env, bob, 5, OP_FILE_UPLOAD_INIT, 0, ok_pdf, strlen(ok_pdf), &reply) == STATUS_ERR_CONFLICT);

    /* 8. 斷線清理 */
    const char *ok_txt = "{\"filename\":\"note.txt\",\"size\":5,\"folder_id\":null}";
    assert(send_op(&env, bob, 6, OP_FILE_UPLOAD_INIT, 0, ok_txt, strlen(ok_txt), &reply) == STATUS_OK);
    h_files_on_close(&env, 6);
    assert(send_op(&env, bob, 6, OP_FILE_UPLOAD_CHUNK, OL_FLAG_EOF, "hello", 5, &reply) == STATUS_ERR_INVALID_PACKET);

    ipc_destroy(&store);
    db_close(db);
    printf("all file upload tests passed\n");
    return 0;
}
