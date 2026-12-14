#include "auth_crypto.h"

#include <crypt.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BCRYPT_PREFIX "$2b$"

int auth_username_valid(const char *username)
{
    size_t len, i;

    if (!username)
        return 0;
    len = strlen(username);
    if (len < AUTH_USERNAME_MIN || len > AUTH_USERNAME_MAX)
        return 0;

    /* 不用 isalnum()，避免受 locale 影響 */
    for (i = 0; i < len; i++) {
        char c = username[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'))
            return 0;
    }
    return 1;
}

int auth_password_valid(const char *password)
{
    size_t len;

    if (!password)
        return 0;
    len = strlen(password);
    return len >= AUTH_PASSWORD_MIN && len <= AUTH_PASSWORD_MAX;
}

int auth_random_bytes(void *buf, size_t len)
{
    unsigned char *p = buf;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return -1;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    close(fd);
    return 0;
}

/* 以 setting（salt 或既有雜湊）計算 bcrypt，成功回 0 */
static int bcrypt_run(const char *password, const char *setting,
                      char *out, size_t out_size)
{
    struct crypt_data *data = calloc(1, sizeof(*data));
    const char *hash;
    int result = -1;

    if (!data)
        return -1;

    hash = crypt_r(password, setting, data);
    /* libxcrypt 失敗時回 NULL 或以 '*' 開頭的字串 */
    if (hash && hash[0] != '*' && strlen(hash) < out_size) {
        strcpy(out, hash);
        result = 0;
    }

    explicit_bzero(data, sizeof(*data));
    free(data);
    return result;
}

static int bcrypt_new_salt(char *salt, int salt_size)
{
    char rnd[16];

    if (auth_random_bytes(rnd, sizeof(rnd)) != 0)
        return -1;
    return crypt_gensalt_rn(BCRYPT_PREFIX, AUTH_BCRYPT_COST,
                            rnd, sizeof(rnd), salt, salt_size) ? 0 : -1;
}

int auth_hash_password(const char *password, char *out, size_t out_size)
{
    char salt[CRYPT_GENSALT_OUTPUT_SIZE];

    if (!password || !out || !*password ||
        strlen(password) > AUTH_PASSWORD_MAX)
        return -1;
    if (bcrypt_new_salt(salt, sizeof(salt)) != 0)
        return -1;
    return bcrypt_run(password, salt, out, out_size);
}

int auth_secure_equal(const char *a, const char *b)
{
    size_t len, i;
    unsigned char diff = 0;

    if (!a || !b)
        return 0;
    len = strlen(a);
    if (len != strlen(b))     /* 長度（token、雜湊格式固定）不屬機密 */
        return 0;
    for (i = 0; i < len; i++)
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return diff == 0;
}

int auth_verify_password(const char *password, const char *hash)
{
    char computed[AUTH_HASH_SIZE];
    char dummy[CRYPT_GENSALT_OUTPUT_SIZE];
    int match;

    if (!password || strlen(password) > AUTH_PASSWORD_MAX)
        return 0;

    if (!hash) {
        if (bcrypt_new_salt(dummy, sizeof(dummy)) == 0)
            bcrypt_run(password, dummy, computed, sizeof(computed));
        return 0;
    }

    if (bcrypt_run(password, hash, computed, sizeof(computed)) != 0)
        return 0;
    match = auth_secure_equal(computed, hash);
    explicit_bzero(computed, sizeof(computed));
    return match;
}

static void to_hex(const unsigned char *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; i++) {
        out[i * 2]     = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

int auth_generate_token(char out[AUTH_TOKEN_SIZE])
{
    unsigned char raw[AUTH_TOKEN_BYTES];

    if (!out || auth_random_bytes(raw, sizeof(raw)) != 0)
        return -1;
    to_hex(raw, sizeof(raw), out);
    explicit_bzero(raw, sizeof(raw));
    return 0;
}

int auth_generate_uuid(char out[AUTH_UUID_SIZE])
{
    unsigned char b[16];
    char hex[33];

    if (!out || auth_random_bytes(b, sizeof(b)) != 0)
        return -1;
    b[6] = (b[6] & 0x0F) | 0x40;   /* version 4 */
    b[8] = (b[8] & 0x3F) | 0x80;   /* variant 10xx */
    to_hex(b, sizeof(b), hex);
    snprintf(out, AUTH_UUID_SIZE, "%.8s-%.4s-%.4s-%.4s-%.12s",
             hex, hex + 8, hex + 12, hex + 16, hex + 20);
    return 0;
}
