/*
 * logger.c + audit.c 單元測試
 *
 * 預設使用 :memory: 資料庫測試，不影響 data/：
 *   make test-logger
 *
 * 若需實際寫入測試紀錄到 data/omnilink.db 驗證：
 *   ./build/tests/test_logger --write-db data/omnilink.db
 */
#include "audit.h"
#include "db.h"
#include "logger.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int query_int(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    int val = -1;

    assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    val = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return val;
}

static void test_stderr_logger(void)
{
    logger_init(OL_LOG_INFO);
    assert(logger_get_level() == OL_LOG_INFO);
    assert(strcmp(logger_level_name(OL_LOG_DEBUG), "DEBUG") == 0);
    assert(strcmp(logger_level_name(OL_LOG_INFO),  "INFO")  == 0);
    assert(strcmp(logger_level_name(OL_LOG_WARN),  "WARN")  == 0);
    assert(strcmp(logger_level_name(OL_LOG_ERROR), "ERROR") == 0);

    logger_set_level(OL_LOG_DEBUG);
    assert(logger_get_level() == OL_LOG_DEBUG);

    LOG_DEBUG("test", "debug message check (%d)", 1);
    LOG_INFO("test",  "info message check");
    LOG_WARN("test",  "warn message check");
    LOG_ERROR("test", "error message check");

    logger_set_level(OL_LOG_INFO);
}

static void test_action_and_status_validation(void)
{
    static const char *const valid_actions[] = {
        AUDIT_ACTION_AUTH_LOGIN,
        AUDIT_ACTION_AUTH_LOGOUT,
        AUDIT_ACTION_FILE_UPLOAD,
        AUDIT_ACTION_FILE_UPLOAD_REJECTED,
        AUDIT_ACTION_FILE_DOWNLOAD,
        AUDIT_ACTION_FILE_DELETE,
        AUDIT_ACTION_SHARE_GRANT,
        AUDIT_ACTION_SHARE_REVOKE,
        AUDIT_ACTION_ADMIN_QUOTA_UPDATE,
        AUDIT_ACTION_ADMIN_USER_DELETE,
        AUDIT_ACTION_PKT_CHECKSUM_ERR
    };
    size_t i;

    for (i = 0; i < sizeof(valid_actions) / sizeof(valid_actions[0]); i++)
        assert(audit_action_is_valid(valid_actions[i]) == 1);

    assert(audit_action_is_valid(NULL) == 0);
    assert(audit_action_is_valid("") == 0);
    assert(audit_action_is_valid("UNKNOWN_ACTION") == 0);

    assert(audit_status_is_valid(AUDIT_STATUS_SUCCESS) == 1);
    assert(audit_status_is_valid(AUDIT_STATUS_FAILURE) == 1);
    assert(audit_status_is_valid(NULL) == 0);
    assert(audit_status_is_valid("") == 0);
    assert(audit_status_is_valid("OK") == 0);
}

static void test_audit_memory_db(void)
{
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    audit_log_entry_t missing_action = { .action = NULL };

    /* 尚未綁定 DB sink 時，logger_audit_write 應安全失敗 */
    assert(logger_audit_write(&missing_action) == -1);
    assert(logger_audit_write(&(audit_log_entry_t){
        .action = AUDIT_ACTION_AUTH_LOGIN
    }) == -1);

    assert(db_open(":memory:", &db) == DB_OK);
    assert(db_init_schema(db) == DB_OK);

    /* 參數驗證 */
    assert(audit_write(NULL, &(audit_log_entry_t){ .action = AUDIT_ACTION_AUTH_LOGIN }) == DB_ERR_INVALID);
    assert(audit_write(db, NULL) == DB_ERR_INVALID);
    assert(audit_write(db, &missing_action) == DB_ERR_INVALID);
    assert(audit_write(db, &(audit_log_entry_t){ .action = "" }) == DB_ERR_INVALID);
    assert(audit_write(db, &(audit_log_entry_t){
        .action = AUDIT_ACTION_AUTH_LOGIN, .status = "BAD_STATUS"
    }) == DB_ERR_INVALID);

    audit_bind_db(db);

    /* 寫入全部 11 種標準事件 */
    assert(logger_audit_write(&(audit_log_entry_t){
        .user_id = 1, .username = "admin", .action = AUDIT_ACTION_AUTH_LOGIN,
        .target_type = AUDIT_TARGET_USER, .target_id = 1,
        .detail = "login ok", .ip_addr = "127.0.0.1", .status = AUDIT_STATUS_SUCCESS
    }) == DB_OK);
    assert(logger_audit_write(&(audit_log_entry_t){
        .user_id = 1, .username = "admin", .action = AUDIT_ACTION_AUTH_LOGOUT,
        .target_type = AUDIT_TARGET_USER, .target_id = 1,
        .detail = "logout", .ip_addr = "127.0.0.1", .status = NULL /* 預設 SUCCESS */
    }) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_FILE_UPLOAD,
                           AUDIT_TARGET_FILE, 10, "report.pdf (2048 bytes)",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_FILE_UPLOAD_REJECTED,
                           AUDIT_TARGET_FILE, 0, "blocked extension: evil.php",
                           "127.0.0.1", AUDIT_STATUS_FAILURE) == DB_OK);
    assert(audit_log_event(db, 3, "bob", AUDIT_ACTION_FILE_DOWNLOAD,
                           AUDIT_TARGET_FILE, 10, "download report.pdf",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_FILE_DELETE,
                           AUDIT_TARGET_FILE, 10, "deleted report.pdf",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_SHARE_GRANT,
                           AUDIT_TARGET_SHARE, 10, "grant viewer to bob",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_SHARE_REVOKE,
                           AUDIT_TARGET_SHARE, 10, "revoke viewer from bob",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 1, "admin", AUDIT_ACTION_ADMIN_QUOTA_UPDATE,
                           AUDIT_TARGET_USER, 2, "quota_bytes=10737418240",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 1, "admin", AUDIT_ACTION_ADMIN_USER_DELETE,
                           AUDIT_TARGET_USER, 4, "deleted user eve",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(logger_audit_write(&(audit_log_entry_t){
        .user_id = 0, .username = NULL, .action = AUDIT_ACTION_PKT_CHECKSUM_ERR,
        .target_type = AUDIT_TARGET_PACKET, .target_id = 0,
        .detail = "OP_FILE_DOWNLOAD crc mismatch", .ip_addr = "10.0.0.5",
        .status = AUDIT_STATUS_FAILURE
    }) == DB_OK);

    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs;") == 11);
    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs WHERE status = 'SUCCESS';") == 9);
    assert(query_int(db, "SELECT COUNT(*) FROM audit_logs WHERE status = 'FAILURE';") == 2);

    /* 查詢分頁與篩選驗證 */
    {
        char *qjson = NULL;
        size_t qlen = 0;
        audit_query_filter_t f1 = { .page = 1, .limit = 5 };
        assert(audit_query_json(db, &f1, &qjson, &qlen) == DB_OK);
        assert(strstr(qjson, "\"total\":11") != NULL);
        assert(strstr(qjson, "\"page\":1") != NULL);
        assert(strstr(qjson, "\"limit\":5") != NULL);
        free(qjson);

        audit_query_filter_t f2 = { .action = AUDIT_ACTION_PKT_CHECKSUM_ERR };
        assert(audit_query_json(db, &f2, &qjson, &qlen) == DB_OK);
        assert(strstr(qjson, "\"total\":1") != NULL);
        assert(strstr(qjson, "\"user_id\":null") != NULL);
        free(qjson);

        audit_query_filter_t f3 = { .user_id = 2, .status = AUDIT_STATUS_FAILURE };
        assert(audit_query_json(db, &f3, &qjson, &qlen) == DB_OK);
        assert(strstr(qjson, "\"total\":1") != NULL);
        assert(strstr(qjson, "FILE_UPLOAD_REJECTED") != NULL);
        free(qjson);

        audit_query_filter_t fbad = { .status = "BAD" };
        assert(audit_query_json(db, &fbad, &qjson, &qlen) == DB_ERR_INVALID);
    }

    /* 驗證 NULL 欄位與預設值 */
    assert(sqlite3_prepare_v2(db,
        "SELECT user_id, username, target_id, status, created_at "
        "FROM audit_logs WHERE action = 'PKT_CHECKSUM_ERR';",
        -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(sqlite3_column_type(st, 0) == SQLITE_NULL);
    assert(strcmp((const char *)sqlite3_column_text(st, 1), "") == 0);
    assert(sqlite3_column_type(st, 2) == SQLITE_NULL);
    assert(strcmp((const char *)sqlite3_column_text(st, 3), "FAILURE") == 0);
    assert(sqlite3_column_type(st, 4) == SQLITE_TEXT);
    sqlite3_finalize(st);

    audit_unbind_db();
    assert(logger_audit_write(&(audit_log_entry_t){
        .action = AUDIT_ACTION_AUTH_LOGIN
    }) == -1);

    db_close(db);
}

static int write_sample_to_db(const char *db_path)
{
    sqlite3 *db = NULL;
    int before, after;

    if (db_open(db_path, &db) != DB_OK)
        return 1;
    if (db_init_schema(db) != DB_OK) {
        db_close(db);
        return 1;
    }

    before = query_int(db, "SELECT COUNT(*) FROM audit_logs;");
    audit_bind_db(db);

    assert(logger_audit_write(&(audit_log_entry_t){
        .user_id = 1, .username = "admin",
        .action = AUDIT_ACTION_AUTH_LOGIN,
        .target_type = AUDIT_TARGET_USER, .target_id = 1,
        .detail = "logger smoke test login",
        .ip_addr = "127.0.0.1", .status = AUDIT_STATUS_SUCCESS
    }) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_FILE_UPLOAD,
                           AUDIT_TARGET_FILE, 1, "demo.pdf (1024 bytes)",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(audit_log_event(db, 2, "alice", AUDIT_ACTION_SHARE_GRANT,
                           AUDIT_TARGET_SHARE, 1, "grant viewer to bob",
                           "127.0.0.1", AUDIT_STATUS_SUCCESS) == DB_OK);
    assert(logger_audit_write(&(audit_log_entry_t){
        .user_id = 0, .username = NULL,
        .action = AUDIT_ACTION_PKT_CHECKSUM_ERR,
        .target_type = AUDIT_TARGET_PACKET, .target_id = 0,
        .detail = "crc32 check failed",
        .ip_addr = "127.0.0.1", .status = AUDIT_STATUS_FAILURE
    }) == DB_OK);

    audit_unbind_db();
    after = query_int(db, "SELECT COUNT(*) FROM audit_logs;");
    db_close(db);

    printf("Wrote %d audit log(s) to %s (total rows: %d -> %d)\n",
           after - before, db_path, before, after);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--write-db") == 0)
        return write_sample_to_db(argv[2]);

    test_stderr_logger();
    test_action_and_status_validation();
    test_audit_memory_db();
    puts("all logger & audit tests passed");
    return 0;
}
