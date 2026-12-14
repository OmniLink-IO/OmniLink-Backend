/*
 * crc32.h - IEEE 802.3 CRC32（與 zlib crc32 結果相同）
 *
 * 函式加 ol_ 前綴，避免與 libcurl 相依的 zlib 撞名。
 */
#ifndef OMNILINK_CRC32_H
#define OMNILINK_CRC32_H

#include <stddef.h>
#include <stdint.h>

/* 分段計算：第一段 crc 傳 0，之後傳上一次的回傳值 */
uint32_t ol_crc32_update(uint32_t crc, const void *buf, size_t len);

#endif /* OMNILINK_CRC32_H */
