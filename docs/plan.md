# OmniDrop C 語言實作計劃書

## 1. 專案概述

**OmniDrop** 是一套自架式（Self-hosted）檔案交換與訪客上傳通道（Dropzone）系統，並結合**前後端分離**的 Web 介面設計：

1. **核心後端服務 (`omnidrop_server`)**：
   - 採用 **Multi-Process（Master-Worker / Preforking）** 架構處理連線，實作**自訂二進位應用層協定（Custom Binary Protocol）**。
   - 透過 **IPC（POSIX Shared Memory + Semaphore / Unix Domain Socket）** 在行程間同步系統統計數據、共用設定快取與使用者 Session 狀態。
   - 搭配 **SQLite3** 單檔資料庫與本地 `storage/` 磁碟儲存。
2. **共用函式庫 (`libomnidrop.a` / `libomnidrop.so`)**：
   - 將 Socket 封裝、自訂二進位協定編解碼、CRC32 校驗與日誌系統封裝為靜態/動態函式庫，供伺服器、壓測客戶端與 Web Gateway 共用。
3. **多執行緒壓力測試客戶端 (`omnidrop_client`)**：
   - 使用 `pthread` 實作 **Multi-threaded** 壓測工具，模擬 **100+ 並發連線** 同時向 `omnidrop_server` 發送請求，並統計 **Latency（延遲）** 與 **Throughput（吞吐量）**。
4. **前後端分離 Web 介面 (`static/` + `omnidrop_gateway`)**：
   - **前端 (`static/`)**：純靜態 HTML5 + CSS3 + 原生 JavaScript (`fetch` API)。
   - **協定轉換閘道 (`omnidrop_gateway`)**：獨立的輕量 HTTP/JSON 轉接層，負責將瀏覽器的 HTTP 請求轉譯為 **OmniDrop 自訂二進位協定** 並透過 `libomnidrop` 與核心 `omnidrop_server` 通訊，確保核心 Server 與壓測 Client **完全不涉及 HTTP/WebSocket 協定**。

---

## 2. 系統架構與規範

### 規範

| 規範項目 | 本系統實作方式 |
|---|---|
| **Client 端架構** | `omnidrop_client` 使用 POSIX Threads (`pthread`) 實作多執行緒架構，支援 100+ 並發連線壓測與延遲/吞吐量統計 |
| **Server 端架構** | `omnidrop_server` 使用 Multi-Process（Master `fork()` Prefork N 個 Worker Processes）處理 TCP 連線 |
| **IPC 機制** | POSIX Shared Memory (`shm_open` + `mmap`) + Process-Shared Mutex/Semaphore，同步總請求數、在線 Session 表與系統設定快取 |
| **通訊協定** | **嚴格禁用 HTTP/WebSocket**；核心 Server 與 Client 間採用自訂二進位協定（Header + CRC32 + Binary/JSON Payload） |
| **模組化函式庫** | 共用程式碼編譯為 `libomnidrop.a`（與 `libomnidrop.so`），由 Server、Client 與 Gateway 共同連結 |
| **安全性 (Security)** | 封包 **CRC32 Integrity Check**、**Login Handshake** 認證（bcrypt）、可選 Payload XOR 加密、SQLite3 參數化查詢 |
| **可靠性 (Reliability)** | **Heartbeat (`OP_PING`/`OP_PONG`)**、**Graceful Shutdown (`SIGINT`/`SIGTERM` 回收子行程與釋放 IPC)**、**Socket Timeout (`SO_RCVTIMEO`/`SO_SNDTIMEO`)** |
| **建置系統** | 根目錄提供完整 `Makefile`（一鍵編譯函式庫、Server、Client、Gateway 與執行測試） |

### 系統架構圖

```mermaid
flowchart TB
    subgraph Frontend ["前端瀏覽器 (純靜態 HTML/CSS/JS)"]
        WebUI["static HTML/JS (fetch JSON API)"]
    end

    subgraph GatewayLayer ["HTTP 轉譯閘道 (僅服務瀏覽器)"]
        GW["omnidrop_gateway :12340 (HTTP/JSON 轉譯)"]
    end

    subgraph CoreClient ["多執行緒壓測客戶端 (100+ Threads)"]
        StressClient["omnidrop_client (pthread 併發壓測與統計)"]
    end

    subgraph SharedLib ["共用函式庫 (libomnidrop.a / .so)"]
        Lib["Socket Wrapper + Binary Protocol + CRC32 + Logger"]
    end

    subgraph CoreServer ["核心多行程伺服器 (:9090，禁用 HTTP)"]
        Master["Master Process (訊號處理 / IPC 初始化)"]
        W1["Worker Process 1"]
        W2["Worker Process N"]
        IPC["IPC: Shared Memory + Semaphore"]
        DB["SQLite3 (data/omnidrop.db)"]
        Disk["本地磁碟儲存 (storage/)"]
    end

    WebUI -->|"HTTP/JSON"| GW
    GW -.->|"連結"| Lib
    StressClient -.->|"連結"| Lib
    Master -.->|"連結"| Lib
    GW -->|"Custom Binary Protocol (TCP)"| Master
    StressClient -->|"Custom Binary Protocol (TCP, 100+ 並發)"| Master
    Master -->|"fork"| W1
    Master -->|"fork"| W2
    W1 -->|"IPC 同步"| IPC
    W2 -->|"IPC 同步"| IPC
    W1 -->|"Prepared SQL"| DB
    W2 -->|"Prepared SQL"| DB
    W1 -->|"檔案讀寫"| Disk
    W2 -->|"檔案讀寫"| Disk
```

---

## 3. 自訂應用層二進位協定規格 (Custom Protocol)

核心伺服器 `omnidrop_server` 監聽 TCP Port `9090`，所有連線（包含 `omnidrop_client` 與 `omnidrop_gateway`）必須使用以下自訂二進位封包格式：

### 3.1 封包結構 (Packet Framing)

```text
 0               1               2               3
+---------------+---------------+---------------+---------------+
|     Magic (0x4F, 0x44 'OD')   |  Version (1)  |   Flags (1B)  |
+---------------+---------------+---------------+---------------+
|          OpCode (2B)          |      Status / Reserved (2B)   |
+-------------------------------+-------------------------------+
|                        Payload Length (4B)                    |
+---------------------------------------------------------------+
|                        CRC32 Checksum (4B)                    |
+---------------------------------------------------------------+
|                     Payload (Variable Length)                 |
|                  (Meta JSON / Binary File Chunk)              |
+---------------------------------------------------------------+
```

- **Header 固定長度**：16 Bytes（所有多字節整數皆使用 Network Byte Order `htonl`/`htons`）。
- **Flags**：`0x01` = Payload 啟用簡易 XOR 加密、`0x02` = 分塊傳輸中（Chunked Stream）。
- **CRC32 Checksum**：針對 `[OpCode + Status + Payload Length + Payload]` 計算 IEEE 802.3 CRC32，接收端驗證失敗即回傳 `STATUS_ERR_CHECKSUM` 並記錄異常。

### 3.2 OpCode 定義表

| 類別 | OpCode | 名稱 | 說明 |
|---|---|---|---|
| **連線控制** | `0x0001` | `OP_PING` / `OP_PONG` | Heartbeat 心跳檢測與存活確認 |
| **認證** | `0x0101` | `OP_AUTH_LOGIN` | Login Handshake（帳號/密碼 bcrypt 驗證，回傳 `session_token` 寫入 IPC） |
| | `0x0102` | `OP_AUTH_REGISTER` | 註冊新帳號 |
| | `0x0103` | `OP_AUTH_LOGOUT` | 登出並從 IPC 移除 Session |
| | `0x0104` | `OP_AUTH_ME` | 查詢目前 Session 使用者資訊與系統主題色 |
| **檔案管理** | `0x0201` | `OP_FILE_LIST` | 取得個人檔案清單 |
| | `0x0202` | `OP_FILE_UPLOAD` | 上傳檔案（Header 後接檔名長度 + 檔名 + 二進位檔案內容） |
| | `0x0203` | `OP_FILE_DOWNLOAD` | 下載 / 預覽檔案（驗證 `user_id` 權限後串流回傳二進位內容） |
| | `0x0204` | `OP_FILE_DELETE` | 刪除檔案（含磁碟實體檔與 `shares` 紀錄） |
| **分享功能** | `0x0301` | `OP_SHARE_CREATE` | 建立分享連結（可選密碼、次數上限、到期時間） |
| | `0x0302` | `OP_SHARE_LIST` | 列出分享連結 |
| | `0x0303` | `OP_SHARE_REVOKE` | 撤銷分享連結 |
| | `0x0304` | `OP_SHARE_PUBLIC_INFO` | 免登入查詢公開分享狀態（是否需密碼、是否有效） |
| | `0x0305` | `OP_SHARE_UNLOCK` | 驗證分享密碼並於 IPC Session 記錄解鎖狀態 |
| | `0x0306` | `OP_SHARE_DOWNLOAD` | 驗證期限/次數/密碼後遞增 `downloads` 並下載檔案 |
| **Dropzone** | `0x0401` | `OP_DROPZONE_CREATE` | 建立訪客上傳 Token |
| | `0x0402` | `OP_DROPZONE_LIST` | 列出訪客上傳通道 |
| | `0x0403` | `OP_DROPZONE_DELETE` | 刪除訪客上傳通道 |
| | `0x0404` | `OP_DROPZONE_CHECK` | 訪客端檢查 Token 有效性 |
| | `0x0405` | `OP_DROPZONE_UPLOAD` | 訪客免登入上傳檔案（自動加 `[Guest]` 前綴並遞增 `used_count`） |
| **設定與管理** | `0x0501` | `OP_SETTINGS_AVATAR` | 上傳 / 移除個人頭像 |
| | `0x0502` | `OP_SETTINGS_PASSWORD` | 變更密碼 |
| | `0x0503` | `OP_SETTINGS_DEL_ACC` | 刪除個人帳號（非管理員） |
| | `0x0601` | `OP_ADMIN_OVERVIEW` | 管理員取得系統設定、全體使用者與全體檔案清單 |
| | `0x0602` | `OP_ADMIN_CONFIG` | 更新 `max_upload_mb` 或 `theme_color`（同步更新 IPC 快取） |
| | `0x0603` | `OP_ADMIN_DELETE` | 管理員強制刪除使用者或任意檔案 |

---

## 4. 專案目錄結構

```text
OmniDrop/
├── Makefile                    # 建置 libomnidrop.a/.so, omnidrop_server, omnidrop_client, omnidrop_gateway
├── config.h                    # 核心 Port (9090)、Gateway Port (12340)、Worker 數量、IPC Key 與逾時設定
├── lib/                        # [共用函式庫原始碼 -> 編譯為 build/libomnidrop.a & .so]
│   ├── omnidrop_proto.h        # 協定 Header 結構、OpCode、Status Code 定義
│   ├── sock_wrap.c / .h        # POSIX Socket 建立、SO_RCVTIMEO 逾時、read_n / write_n 完整讀寫
│   ├── protocol.c / .h         # 封包序列化/反序列化、XOR 加解密、網路字節序轉換
│   ├── crc32.c / .h            # CRC32 校驗碼實作
│   └── logger.c / .h           # 多行程/多執行緒安全日誌系統
├── server/                     # [核心 Multi-Process Server]
│   ├── main.c                  # Master Process：初始化 IPC/DB、fork Workers、SIGINT Graceful Shutdown
│   ├── worker.c / .h           # Worker 迴圈：accept 連線、解析 OpCode、執行業務邏輯
│   ├── ipc.c / .h              # POSIX Shared Memory + Semaphore (全域統計、Session 表、設定快取)
│   ├── db.c / .h               # SQLite3 Prepared Statements 封裝與 Schema 自動初始化
│   ├── crypto.c / .h           # /dev/urandom UUID/Token 生成、bcrypt 雜湊驗證 (crypt_r)
│   ├── util.c / .h             # 副檔名白名單、檔名安全清理 (sanitize_filename)
│   └── handlers/               # 業務邏輯處理 (auth, files, shares, reverse_shares, settings, admin)
├── client/                     # [Multi-threaded 壓力測試客戶端]
│   └── stress_client.c         # pthread 100+ 並發連線壓測、Heartbeat、Latency/Throughput 統計報表
├── gateway/                    # [前後端分離 HTTP-to-Binary 轉譯閘道]
│   ├── gw_main.c               # 輕量 HTTP/1.1 伺服器 (Port 12340)，託管 static/ 並轉發 /api/* 至 Server
│   └── gw_http.c / .h          # HTTP JSON / Multipart 解析與靜態資源串流
├── static/                     # [純靜態前端 (無 Node.js / React)]
│   ├── index.html              # 登入與註冊頁
│   ├── files.html              # 個人檔案管理 (My Drive)
│   ├── shares.html             # 分享連結管理
│   ├── reverse_shares.html     # Dropzone 管理
│   ├── s.html                  # 公開分享下載 / 密碼解鎖頁
│   ├── r.html                  # 訪客上傳入口頁
│   ├── settings.html           # 使用者設定頁
│   ├── admin.html              # 管理員面板
│   ├── js/common.js            # 共用 fetch 封裝、側邊欄渲染、主題切換、customConfirm、時間格式化
│   ├── css/style.css           # UI 樣式表（深色/淺色模式）
│   └── images/                 # 背景圖與預設頭像
├── storage/                    # 本地檔案與頭像實體存放目錄
├── data/                       # SQLite3 資料庫目錄 (omnidrop.db)
└── tests/                      # 單元測試與自動化驗證腳本
```

---

## 5. 資料庫設計 (SQLite3 Schema)

核心伺服器 `omnidrop_server` 啟動時於 Master Process 呼叫 `db_init()`，開啟 `data/omnidrop.db`（啟用 `PRAGMA foreign_keys = ON;` 與 `PRAGMA journal_mode = WAL;` 以支援多行程並發存取），並執行以下 SQL 腳本：

```sql
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    is_admin INTEGER DEFAULT 0,
    avatar TEXT DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    uuid TEXT NOT NULL,
    filename TEXT NOT NULL,
    real_path TEXT NOT NULL,
    size INTEGER DEFAULT 0,
    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS shares (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL,
    share_uuid TEXT NOT NULL UNIQUE,
    password TEXT DEFAULT NULL,
    max_downloads INTEGER DEFAULT 0,
    downloads INTEGER DEFAULT 0,
    expires_at DATETIME DEFAULT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS reverse_shares (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT NOT NULL UNIQUE,
    note TEXT DEFAULT '',
    is_active INTEGER DEFAULT 1,
    max_uses INTEGER DEFAULT 0,
    used_count INTEGER DEFAULT 0,
    expires_at DATETIME DEFAULT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS system_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    setting_key TEXT NOT NULL UNIQUE,
    setting_value TEXT NOT NULL
);
```

### 預設初始資料（僅於資料表為空時寫入）
- **預設管理員帳號**：帳號 `admin`、密碼 `admin`（bcrypt 雜湊值：`$2y$10$U4l8XXCo72K1FVoITK2V8OK69UADR6pq1Q/MR8wnv/pFoM8xhgexi`，`is_admin = 1`）。
- **預設系統設定**：
  - `theme_color`: `'#3b82f6'`
  - `max_upload_mb`: `'10'`

---

## 6. 核心機制與前後端分離實作細節

### 6.1 Multi-Process Server 與 IPC 同步 (`server/main.c`, `server/ipc.c`)
- **Preforking 模型**：Master Process 建立監聽 Socket (`:9090`) 並初始化 POSIX Shared Memory (`/omnidrop_shm`) 後，預先 `fork()` 固定數量（如 8 或 16 個）Worker Processes 同時 `accept()` 連線。
- **Shared Memory 結構 (`shm_state_t`)**：
  - `pthread_mutex_t lock`（設定 `PTHREAD_PROCESS_SHARED` 屬性跨行程互斥鎖）。
  - `uint64_t total_requests`、`uint64_t active_connections`、`uint64_t total_bytes_transferred`（即時統計數據，可於壓測或管理員面板查看）。
  - `char theme_color[16]`、`int max_upload_mb`（共享設定快取，管理員修改後所有 Worker 立即生效）。
  - `session_entry_t sessions[MAX_SESSIONS]`（跨行程共享 Session 表，確保任意 Worker 皆能驗證 `session_token` 與已解鎖的分享連結）。
- **Graceful Shutdown**：Master 攔截 `SIGINT` / `SIGTERM`，設定停止旗標並向所有 Worker 發送 `SIGTERM`，`waitpid()` 等待所有子行程結束後呼叫 `shm_unlink()` 釋放 IPC 資源與關閉 DB。

### 6.2 Multi-threaded 壓力測試客戶端 (`client/stress_client.c`)
- 支援命令列參數：`./omnidrop_client -h 127.0.0.1 -p 9090 -t 120 -n 20`（120 個並發執行緒，每執行緒執行 20 次操作）。
- 每個執行緒建立獨立 TCP 連線，依序執行 `OP_PING` (Heartbeat) → `OP_AUTH_LOGIN` (Handshake) → `OP_FILE_LIST` / `OP_FILE_UPLOAD` / `OP_FILE_DOWNLOAD`，並記錄每次請求耗時。
- 壓測結束後輸出統計報表：總請求數、成功率、**Throughput (req/sec)**、**Latency (Min / Avg / P95 / Max ms)**。

### 6.3 前後端分離：靜態前端與 Gateway 轉譯層 (`static/`, `gateway/`)
- **靜態前端 (`static/*.html`, `static/js/common.js`)**：
  - 透過瀏覽器 `fetch('/api/...')` 存取 JSON API，並使用 `element.textContent` 安全渲染資料（防止 XSS）。
  - 保留原有毛玻璃（Glassmorphism）設計、深/淺色主題切換（`localStorage` `omni_theme`）、自訂確認彈窗（`customConfirm`）與 `.local-time` 本地時間轉換。
- **Web Gateway (`omnidrop_gateway`)**：
  - 監聽 `:12340`，專責服務瀏覽器靜態檔案（`static/*.html`, `css/`, `js/`, `images/`）與 `/api/*` 請求。
  - 收到 `/api/*` 請求時，從 Cookie `OMNIDROP_SID` 取出 `session_token`，透過 `libomnidrop` 封裝為對應 `OpCode` 的**自訂二進位封包**送往 `omnidrop_server (:9090)`，取得回應後轉為 JSON 或檔案串流回傳給瀏覽器。
  - **此設計確保核心系統 (`omnidrop_server` 與 `omnidrop_client`) 100% 獨立運作且完全不依賴 HTTP/WebSocket**。

---

## 7. 驗證與測試計劃

### 7.1 編譯建置 (`Makefile`)
```bash
make clean && make all
```
產出：
- `build/libomnidrop.a`（與 `build/libomnidrop.so`）
- `omnidrop_server`
- `omnidrop_client`
- `omnidrop_gateway`

### 7.2 核心系統與高並發壓測驗證
1. **啟動核心伺服器**：`./omnidrop_server`（確認 Master 與 Worker 子行程正常啟動）。
2. **執行 100+ 並發壓測**：
   ```bash
   ./omnidrop_client -h 127.0.0.1 -p 9090 -t 120 -n 10
   ```
   驗證 120 個並發執行緒全數通過 CRC32 驗證與 Login Handshake，並印出 Latency 與 Throughput 統計數據。
3. **Graceful Shutdown 驗證**：對 `omnidrop_server` 發送 `Ctrl+C` (`SIGINT`)，確認子行程全數正常回收且 `/dev/shm/omnidrop_shm` 已清除無殘留。

### 7.3 前後端分離 Web 功能驗證
1. 同時啟動 `./omnidrop_server` 與 `./omnidrop_gateway`。
2. 瀏覽器開啟 `http://127.0.0.1:12340/`，使用預設帳號 `admin` / `admin` 登入。
3. 依序測試：檔案上傳（副檔名白名單與大小限制）、預覽/下載、密碼保護分享連結（`/s?u=...`）、Dropzone 訪客上傳（`/r?token=...`）、使用者設定與管理員面板（修改主題色與上傳上限即時生效）。
