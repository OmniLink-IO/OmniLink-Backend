/*
 * omnilink_proto.h - OmniLink 自訂二進位協定定義
 *
 * 內容：Magic、版本、Flags、封包 Header、OpCode、Status Code。
 * 對應規格：docs/plan_full_introduction.md 第 4 節。
 *
 * Header 固定 16 Bytes，多位元組欄位於網路上一律使用 Network Byte Order，
 * 序列化／反序列化（htons/htonl）由 protocol.c 負責。
 */
#ifndef OMNILINK_PROTO_H
#define OMNILINK_PROTO_H

#include <stdint.h>

/* ------------------------------------------------------------------ */
/* Magic / Version / Header                                            */
/* ------------------------------------------------------------------ */
#define OL_MAGIC_0        0x4F            /* 'O' */
#define OL_MAGIC_1        0x4C            /* 'L' */
#define OL_VERSION        1
#define OL_HEADER_SIZE    16

/* Payload 長度上限，接收端須在配置緩衝區前檢查（單塊 chunk 最大 1MB + 控制資料） */
#define OL_MAX_PAYLOAD    (2u * 1024u * 1024u)

/* Flags (Header.flags) */
#define OL_FLAG_ENCRYPTED 0x01            /* Payload 已加密（XOR / AES） */
#define OL_FLAG_CHUNKED   0x02            /* 分塊串流中 */
#define OL_FLAG_EOF       0x04            /* 串流最後一塊 */

/*
 * 線上格式（wire format）：
 *   offset 0  magic[2]   'O','L'
 *   offset 2  version    1
 *   offset 3  flags      OL_FLAG_*
 *   offset 4  opcode     uint16 (NBO)
 *   offset 6  status     uint16 (NBO)，請求時填 0
 *   offset 8  length     uint32 (NBO)，Payload 長度
 *   offset 12 crc32      uint32 (NBO)，涵蓋 [opcode + status + length + payload]
 *
 * 此結構為「主機位元組序」的記憶體表示，不可直接 write()/send() 到 socket，
 * 需經 protocol.c 序列化。
 */
typedef struct {
    uint8_t  magic[2];
    uint8_t  version;
    uint8_t  flags;
    uint16_t opcode;
    uint16_t status;
    uint32_t length;
    uint32_t crc32;
} ol_header_t;

/* ------------------------------------------------------------------ */
/* OpCode                                                              */
/* 高位元組 = 類別，低位元組 = 該類別內的功能編號                        */
/* ------------------------------------------------------------------ */
typedef enum {
    /* 連線控制 0x00xx */
    OP_PING                 = 0x0001,   /* Heartbeat 請求 */
    OP_PONG                 = 0x0001,   /* Heartbeat 回應（與 PING 同編號，以封包方向區分） */

    /* 認證 0x01xx */
    OP_AUTH_LOGIN           = 0x0101,
    OP_AUTH_REGISTER        = 0x0102,
    OP_AUTH_LOGOUT          = 0x0103,
    OP_AUTH_ME              = 0x0104,

    /* 資料夾管理 0x02xx */
    OP_FOLDER_CREATE        = 0x0201,
    OP_FOLDER_LIST          = 0x0202,   /* Folder 檢視 */
    OP_FILE_TREE            = 0x0203,   /* Tree 檢視 */
    OP_FOLDER_UPDATE        = 0x0204,
    OP_FOLDER_DELETE        = 0x0205,

    /* 檔案管理 0x03xx */
    OP_FILE_UPLOAD_INIT     = 0x0301,
    OP_FILE_UPLOAD_CHUNK    = 0x0302,
    OP_FILE_DOWNLOAD        = 0x0303,
    OP_FILE_UPDATE          = 0x0304,
    OP_FILE_DELETE          = 0x0305,

    /* 權限分享 0x04xx */
    OP_SHARE_GRANT          = 0x0401,
    OP_SHARE_REVOKE         = 0x0402,
    OP_SHARE_LIST_PERMS     = 0x0403,
    OP_SHARE_SET_VISIBILITY = 0x0404,
    OP_SHARE_WITH_ME        = 0x0405,

    /* Admin 管理 0x05xx */
    OP_ADMIN_STORAGE_STATS  = 0x0501,
    OP_ADMIN_USERS_LIST     = 0x0502,
    OP_ADMIN_USER_QUOTA     = 0x0503,
    OP_ADMIN_USER_DELETE    = 0x0504,
    OP_ADMIN_AUDIT_LOGS     = 0x0505
} ol_opcode_t;

/* OpCode 類別（opcode >> 8） */
#define OL_OP_CATEGORY(op)  ((uint16_t)(op) >> 8)
#define OL_CAT_CONTROL      0x00
#define OL_CAT_AUTH         0x01
#define OL_CAT_FOLDER       0x02
#define OL_CAT_FILE         0x03
#define OL_CAT_SHARE        0x04
#define OL_CAT_ADMIN        0x05

/* ------------------------------------------------------------------ */
/* Status Code（回應封包 Header.status）                                */
/* ------------------------------------------------------------------ */
typedef enum {
    STATUS_OK                    = 0x0000,
    STATUS_ERR_INVALID_PACKET    = 0x0001,
    STATUS_ERR_CHECKSUM          = 0x0002,
    STATUS_ERR_UNAUTHORIZED      = 0x0003,
    STATUS_ERR_FORBIDDEN         = 0x0004,
    STATUS_ERR_NOT_FOUND         = 0x0005,
    STATUS_ERR_QUOTA_EXCEEDED    = 0x0006,
    STATUS_ERR_CONFLICT          = 0x0007,
    STATUS_ERR_INTERNAL          = 0x0008,
    STATUS_ERR_UNSUPPORTED_MEDIA = 0x0009   /* 副檔名不在白名單或 Magic Bytes 不符 */
} ol_status_t;

/* ------------------------------------------------------------------ */
/* 輔助函式（header-only，供 log 與除錯使用）                           */
/* ------------------------------------------------------------------ */

/* 是否為已定義的 OpCode；Worker 路由前應先檢查，未知者回 STATUS_ERR_INVALID_PACKET */
static inline int ol_opcode_valid(uint16_t op)
{
    switch (op) {
    case OP_PING:
    case OP_AUTH_LOGIN: case OP_AUTH_REGISTER: case OP_AUTH_LOGOUT: case OP_AUTH_ME:
    case OP_FOLDER_CREATE: case OP_FOLDER_LIST: case OP_FILE_TREE:
    case OP_FOLDER_UPDATE: case OP_FOLDER_DELETE:
    case OP_FILE_UPLOAD_INIT: case OP_FILE_UPLOAD_CHUNK: case OP_FILE_DOWNLOAD:
    case OP_FILE_UPDATE: case OP_FILE_DELETE:
    case OP_SHARE_GRANT: case OP_SHARE_REVOKE: case OP_SHARE_LIST_PERMS:
    case OP_SHARE_SET_VISIBILITY: case OP_SHARE_WITH_ME:
    case OP_ADMIN_STORAGE_STATS: case OP_ADMIN_USERS_LIST: case OP_ADMIN_USER_QUOTA:
    case OP_ADMIN_USER_DELETE: case OP_ADMIN_AUDIT_LOGS:
        return 1;
    default:
        return 0;
    }
}

/* OpCode 是否需要已登入（除 PING / LOGIN / REGISTER 外皆需 session_token） */
static inline int ol_opcode_requires_auth(uint16_t op)
{
    return !(op == OP_PING || op == OP_AUTH_LOGIN || op == OP_AUTH_REGISTER);
}

/* OpCode 是否僅限 admin（0x05xx） */
static inline int ol_opcode_admin_only(uint16_t op)
{
    return OL_OP_CATEGORY(op) == OL_CAT_ADMIN;
}

static inline const char *ol_opcode_name(uint16_t op)
{
    switch (op) {
    case OP_PING:                 return "OP_PING";
    case OP_AUTH_LOGIN:           return "OP_AUTH_LOGIN";
    case OP_AUTH_REGISTER:        return "OP_AUTH_REGISTER";
    case OP_AUTH_LOGOUT:          return "OP_AUTH_LOGOUT";
    case OP_AUTH_ME:              return "OP_AUTH_ME";
    case OP_FOLDER_CREATE:        return "OP_FOLDER_CREATE";
    case OP_FOLDER_LIST:          return "OP_FOLDER_LIST";
    case OP_FILE_TREE:            return "OP_FILE_TREE";
    case OP_FOLDER_UPDATE:        return "OP_FOLDER_UPDATE";
    case OP_FOLDER_DELETE:        return "OP_FOLDER_DELETE";
    case OP_FILE_UPLOAD_INIT:     return "OP_FILE_UPLOAD_INIT";
    case OP_FILE_UPLOAD_CHUNK:    return "OP_FILE_UPLOAD_CHUNK";
    case OP_FILE_DOWNLOAD:        return "OP_FILE_DOWNLOAD";
    case OP_FILE_UPDATE:          return "OP_FILE_UPDATE";
    case OP_FILE_DELETE:          return "OP_FILE_DELETE";
    case OP_SHARE_GRANT:          return "OP_SHARE_GRANT";
    case OP_SHARE_REVOKE:         return "OP_SHARE_REVOKE";
    case OP_SHARE_LIST_PERMS:     return "OP_SHARE_LIST_PERMS";
    case OP_SHARE_SET_VISIBILITY: return "OP_SHARE_SET_VISIBILITY";
    case OP_SHARE_WITH_ME:        return "OP_SHARE_WITH_ME";
    case OP_ADMIN_STORAGE_STATS:  return "OP_ADMIN_STORAGE_STATS";
    case OP_ADMIN_USERS_LIST:     return "OP_ADMIN_USERS_LIST";
    case OP_ADMIN_USER_QUOTA:     return "OP_ADMIN_USER_QUOTA";
    case OP_ADMIN_USER_DELETE:    return "OP_ADMIN_USER_DELETE";
    case OP_ADMIN_AUDIT_LOGS:     return "OP_ADMIN_AUDIT_LOGS";
    default:                      return "OP_UNKNOWN";
    }
}

static inline const char *ol_status_name(uint16_t st)
{
    switch (st) {
    case STATUS_OK:                    return "OK";
    case STATUS_ERR_INVALID_PACKET:    return "ERR_INVALID_PACKET";
    case STATUS_ERR_CHECKSUM:          return "ERR_CHECKSUM";
    case STATUS_ERR_UNAUTHORIZED:      return "ERR_UNAUTHORIZED";
    case STATUS_ERR_FORBIDDEN:         return "ERR_FORBIDDEN";
    case STATUS_ERR_NOT_FOUND:         return "ERR_NOT_FOUND";
    case STATUS_ERR_QUOTA_EXCEEDED:    return "ERR_QUOTA_EXCEEDED";
    case STATUS_ERR_CONFLICT:          return "ERR_CONFLICT";
    case STATUS_ERR_INTERNAL:          return "ERR_INTERNAL";
    case STATUS_ERR_UNSUPPORTED_MEDIA: return "ERR_UNSUPPORTED_MEDIA";
    default:                           return "ERR_UNKNOWN";
    }
}

#endif /* OMNILINK_PROTO_H */
