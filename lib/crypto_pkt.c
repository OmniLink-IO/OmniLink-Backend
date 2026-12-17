#include "crypto_pkt.h"

#include <stdlib.h>
#include <string.h>

/*
 * 簡易確定性位元組混合串流（以 key + 位置雜湊展開），
 * 對稱 XOR：呼叫一次加密，以相同 key 再呼叫一次即解密還原。
 */
int crypto_pkt_xor(uint8_t *buf, size_t len, const uint8_t *key, size_t key_len)
{
    if (!key || key_len == 0)
        return -1;
    if (len == 0)
        return 0;
    if (!buf)
        return -1;

    uint32_t state = 0x9E3779B9u;
    for (size_t i = 0; i < key_len; i++)
        state = (state * 16777619u) ^ key[i];

    for (size_t i = 0; i < len; i++) {
        uint8_t k = key[i % key_len];
        state ^= (uint32_t)k + 0x9E3779B9u + (state << 6) + (state >> 2);
        buf[i] ^= (uint8_t)((state >> ((i & 3u) * 8u)) ^ k);
    }
    return 0;
}

size_t crypto_pkt_load_env_key(uint8_t *out, size_t out_sz)
{
    const char *k = getenv("OMNILINK_PKT_KEY");
    if (!k || !*k || !out || out_sz == 0)
        return 0;
    size_t len = strlen(k);
    if (len > out_sz)
        len = out_sz;
    memcpy(out, k, len);
    return len;
}
