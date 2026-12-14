/*
 * db.c 單元測試（使用 :memory: 資料庫，不影響 data/）
 *
 * 在 repo 根目錄執行：
 *   gcc -Wall -Wextra -Iserver tests/test_db.c server/db.c -lsqlite3 -o /tmp/test_db && /tmp/test_db
 */
#include "db.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond) do {                                             \
    if (!(cond)) {                                                   \
        printf("FAIL line %d: %s\n", __LINE__, #cond);               \
        failures++;                                                  \
    }                                                                \
} while (0)

int main(void)
{
    sqlite3 *db = NULL;
    db_user_t u;
    int64_t bob = 0, amy = 0;
    int allowed = 1;

    CHECK(db_open(":memory:", &db) == DB_OK);
    if (!db)
        return 1;
    CHECK(db_init_schema(db) == DB_OK);
    CHECK(db_init_schema(db) == DB_OK);                     /* 可重複執行 */

    CHECK(db_has_users(db, &allowed) == DB_OK && !allowed);
    CHECK(db_seed_admin(db, "hash-a") == DB_OK);
    CHECK(db_has_users(db, &allowed) == DB_OK && allowed);
    CHECK(db_seed_admin(db, "hash-b") == DB_OK);            /* 非空表不再寫入 */
    CHECK(db_user_get_by_name(db, "admin", &u) == DB_OK);
    CHECK(strcmp(u.password_hash, "hash-a") == 0);
    CHECK(u.quota_bytes == DB_ADMIN_QUOTA_BYTES);
    CHECK(db_user_delete(db, u.id, 999) == DB_ERR_FORBIDDEN);  /* 最後一位 admin */

    CHECK(db_user_create(db, "bob", "h", NULL, &bob) == DB_OK);
    CHECK(db_user_create(db, "amy", "h", NULL, &amy) == DB_OK);
    CHECK(db_user_create(db, "bob", "h", NULL, NULL) == DB_ERR_CONFLICT);
    CHECK(db_user_create(db, "BOB", "h", NULL, NULL) == DB_ERR_CONFLICT);  /* 不分大小寫 */
    CHECK(db_user_create(db, "Admin", "h", NULL, NULL) == DB_ERR_CONFLICT);
    CHECK(db_user_get_by_name(db, "Bob", &u) == DB_OK && u.id == bob &&
          strcmp(u.username, "bob") == 0);
    CHECK(db_user_create(db, "eve", "h", "root", NULL) == DB_ERR_INVALID);
    CHECK(db_user_get_by_name(db, "' OR 1=1 --", &u) == DB_ERR_NOT_FOUND);

    CHECK(db_user_set_quota(db, bob, 100) == DB_OK);
    CHECK(db_user_add_used(db, bob, 100) == DB_OK);
    CHECK(db_user_add_used(db, bob, 1) == DB_ERR_QUOTA);
    CHECK(db_user_set_quota(db, bob, 10) == DB_OK);
    CHECK(db_user_add_used(db, bob, -500) == DB_OK);        /* 超額後仍可釋放 */
    CHECK(db_user_get_by_id(db, bob, &u) == DB_OK && u.used_bytes == 0);
    CHECK(db_user_add_used(db, 999, 1) == DB_ERR_NOT_FOUND);

    CHECK(sqlite3_exec(db,
        "INSERT INTO files (id, user_id, uuid, filename, object_key) "
        "VALUES (1, 2, 'u1', 'a.txt', 'k1');", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(db_file_can_read(db, 1, bob, &allowed) == DB_OK && allowed);
    CHECK(db_file_can_read(db, 1, amy, &allowed) == DB_OK && !allowed);
    CHECK(sqlite3_exec(db,
        "INSERT INTO file_permissions (file_id, grantee_user_id, granted_by) "
        "VALUES (1, 3, 2);", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(db_file_can_read(db, 1, amy, &allowed) == DB_OK && !allowed);  /* private */
    CHECK(sqlite3_exec(db, "UPDATE files SET visibility = 'shared';",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(db_file_can_read(db, 1, amy, &allowed) == DB_OK && allowed);
    CHECK(db_file_can_read(db, 99, amy, &allowed) == DB_ERR_NOT_FOUND && !allowed);

    CHECK(db_audit_log(db, &(db_audit_t){ .action = "AUTH_LOGIN" }) == DB_OK);

    CHECK(db_user_delete(db, bob, bob) == DB_ERR_FORBIDDEN);
    CHECK(db_user_delete(db, bob, 1) == DB_OK);
    CHECK(db_file_can_read(db, 1, amy, &allowed) == DB_ERR_NOT_FOUND);  /* 級聯刪除 */
    CHECK(db_user_delete(db, bob, 1) == DB_ERR_NOT_FOUND);

    db_close(db);
    printf(failures ? "%d check(s) failed\n" : "all db tests passed\n", failures);
    return failures != 0;
}
