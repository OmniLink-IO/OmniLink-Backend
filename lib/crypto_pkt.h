/*
 * crypto_pkt.h - 可選封包 Payload 加解密輔助（搭配 OL_FLAG_ENCRYPTED）
 */
#ifndef OMNILINK_CRYPTO_PKT_H
#define OMNILINK_CRYPTO_PKT_H

#include <stddef.h>
#include <stdint.h>

/*
 * 以密鑰串流對資料進行就地（in-place）加解密（對稱操作：再呼叫一次即可還原）。
 * key 為任意非空位元組序列；成功回 0，參數無效回 -1。
 */
int crypto_pkt_xor(uint8_t *buf, size_t len, const uint8_t *key, size_t key_len);

/*
 * 從環境變數 OMNILINK_PKT_KEY 讀取加解密密鑰（可選）；
 * 有設定回傳密鑰長度（> 0），未設定回 0。
 */
size_t crypto_pkt_load_env_key(uint8_t *out, size_t out_sz);

#endif /* OMNILINK_CRYPTO_PKT_H */
