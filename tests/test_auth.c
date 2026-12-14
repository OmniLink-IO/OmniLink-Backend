/*
 * auth_crypto.c 單元測試
 *
 * 在 repo 根目錄執行：
 *   gcc -Wall -Wextra -Iserver tests/test_auth.c server/auth_crypto.c -lcrypt -o /tmp/test_auth && /tmp/test_auth
 */
#include "auth_crypto.h"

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
    char h1[AUTH_HASH_SIZE], h2[AUTH_HASH_SIZE], small[10];
    char t1[AUTH_TOKEN_SIZE], t2[AUTH_TOKEN_SIZE];
    char uuid[AUTH_UUID_SIZE];
    char longpw[AUTH_PASSWORD_MAX + 2];

    CHECK(auth_username_valid("bob_01.x-y"));
    CHECK(!auth_username_valid("ab"));
    CHECK(!auth_username_valid("bob smith"));
    CHECK(!auth_username_valid("../etc"));
    CHECK(!auth_username_valid(NULL));
    CHECK(auth_password_valid("12345678"));
    CHECK(!auth_password_valid("1234567"));

    CHECK(auth_hash_password("correct horse", h1, sizeof(h1)) == 0);
    CHECK(auth_hash_password("correct horse", h2, sizeof(h2)) == 0);
    CHECK(strlen(h1) == 60 && strncmp(h1, "$2b$12$", 7) == 0);
    CHECK(strcmp(h1, h2) != 0);                       /* salt 不同 */
    CHECK(auth_verify_password("correct horse", h1));
    CHECK(!auth_verify_password("wrong horse", h1));
    CHECK(!auth_verify_password("correct horse", NULL));
    CHECK(!auth_verify_password("correct horse", "not-a-hash"));
    CHECK(auth_hash_password("x", small, sizeof(small)) == -1);

    memset(longpw, 'a', sizeof(longpw) - 1);
    longpw[sizeof(longpw) - 1] = '\0';
    CHECK(auth_hash_password(longpw, h1, sizeof(h1)) == -1);

    CHECK(auth_generate_token(t1) == 0);
    CHECK(auth_generate_token(t2) == 0);
    CHECK(strlen(t1) == AUTH_TOKEN_SIZE - 1);
    CHECK(!auth_secure_equal(t1, t2));
    CHECK(auth_secure_equal(t1, t1));

    CHECK(auth_generate_uuid(uuid) == 0);
    CHECK(strlen(uuid) == 36 && uuid[14] == '4' && strchr("89ab", uuid[19]));

    printf(failures ? "%d check(s) failed\n" : "all auth tests passed\n", failures);
    return failures != 0;
}
