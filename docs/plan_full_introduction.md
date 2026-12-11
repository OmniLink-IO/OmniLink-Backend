# OmniLink C 語言後端實作計劃書

## 1. 專案概述

**OmniLink** 是一套自架式（Self-hosted，本地部署、暫不上雲端）高並發檔案管理與權限共享後端系統。Web 前端由獨立的 **React + Vite** 專案實作，本專案專注於**高效能 C 語言後端核心**、**自訂二進位協定**、**共用函式庫**、**多執行緒壓力測試工具**以及供前端串接的 **RESTful API Gateway**：

1. **核心多行程後端服務 (`omnilink_server`)**：
   - 採用 **Multi-Process（Master-Worker / Preforking）** 架構處理並發連線，實作**自訂二進位應用層協定（Custom Binary Protocol）**，嚴格不使用 HTTP/WebSocket。
   - 透過 **IPC（POSIX Shared Memory + Process-Shared Mutex/Semaphore）** 在行程間同步系統請求統計、在線 Session 表與配額寫入鎖定狀態。
   - 儲存層採 **MinIO + SQLite3** 混合架構（本地部署）：**MinIO** 負責存放實體檔案物件，**SQLite3** 負責存放使用者資料、RBAC 權限、目錄/檔案中繼資料、檔案共享 ACL 與稽核日誌。
   - 選配（Phase 6 加分項）：整合本地 **Redis** 快取層，加速目錄樹查詢、Session 與權限驗證，並支援無 Redis 時自動降級（Graceful Degradation）。
2. **共用函式庫 (`libomnilink.a` / `libomnilink.so`)**：
   - 將 POSIX Socket 封裝、自訂二進位協定編解碼、CRC32 校驗、Payload 加解密與多行程/多執行緒安全日誌封裝為靜態與動態函式庫，供 Server、壓測 Client 與 API Gateway 共用。
3. **多執行緒壓力測試客戶端 (`omnilink_client`)**： 
   - 使用 POSIX Threads (`pthread`) 實作 **Multi-threaded** 壓測工具，模擬 **100+ 並發連線**同時對 `omnilink_server` 發送自訂協定請求，並輸出 **Latency（Min / Avg / P95 / Max）** 與 **Throughput（req/sec）** 統計報表。
4. **RESTful API 轉譯閘道 (`omnilink_gateway`)**：
   - 專為外部 **React + Vite** 前端打造的輕量 HTTP/JSON 轉接層（支援 CORS、Bearer Token / Multipart 上傳）。
   - 負責將瀏覽器的 REST API 請求轉譯為 **OmniLink 自訂二進位協定** 並透過 `libomnilink` 與 `omnilink_server` 通訊，確保核心 `omnilink_server` 與 `omnilink_client` **100% 獨立且不涉及 HTTP/WebSocket**。

---

## 2. 系統架構與課程規範對照

### 2.1 `finalterm-instruction.md` 規範對照表

| 規範項目 | 本系統實作方式 |
|---|---|
| **Client 端架構** | `omnilink_client` 使用 `pthread` 實作 Multi-threaded 壓測工具，支援 100+ 並發連線與 Latency / Throughput 統計（Bonus） |
| **Server 端架構** | `omnilink_server` 使用 Multi-Process（Master `fork()` Prefork N 個 Worker Processes）處理 TCP 連線 |
| **IPC 機制** | POSIX Shared Memory (`shm_open` + `mmap`) + `PTHREAD_PROCESS_SHARED` Mutex/Semaphore，同步全域統計（總請求數、活躍連線、即時上線人數、傳輸位元組）、在線 Session 表與使用者配額併發鎖 |
| **通訊協定** | 核心 Server 與 Client（及 Gateway 與 Server）間**嚴格禁用 HTTP/WebSocket**，完全採用自訂二進位協定（16B Header + CRC32 + Payload） |
| **模組化函式庫** | 共用模組編譯為 `build/libomnilink.a` 與 `build/libomnilink.so`，由 Server、Client、Gateway 共同連結 |
| **安全性 (Security)** | 封包 **CRC32 Integrity Check**、**Login Handshake**（密碼雜湊 + JWT/Session）、可選 **Payload 加密（XOR / AES）**、RBAC 權限控管、SQLite3 Prepared Statements、**檔案上傳白名單與防漏洞驗證（副檔名 + Magic Bytes + 路徑淨化）** |
| **可靠性 (Reliability)** | **Heartbeat (`OP_PING`/`OP_PONG`) 與自動重連**、**Graceful Shutdown (`SIGINT`/`SIGTERM` 回收 Worker、釋放 SHM、關閉連線)**、**Socket Timeout (`SO_RCVTIMEO`/`SO_SNDTIMEO`)** |
| **建置與交付** | 根目錄提供完整 `Makefile`、本地 `docker-compose.yml`（MinIO / Redis）、GitHub 版本控管與團隊模組分工說明 |

### 2.2 系統架構圖

```mermaid
flowchart TB
    subgraph ExternalUI ["外部前端 (另行實作)"]
        ReactUI["React + Vite Web App (:5173)"]
    end

    subgraph GatewayLayer ["HTTP-to-Binary API 閘道"]
        GW["omnilink_gateway :8080\n(REST JSON API + CORS + Multipart)"]
    end

    subgraph CoreClient ["多執行緒壓測客戶端 (100+ Threads)"]
        StressClient["omnilink_client\n(pthread 併發壓測 + Latency/Throughput 統計)"]
    end

    subgraph SharedLib ["共用函式庫 (libomnilink.a / .so)"]
        Lib["Socket Wrapper + Binary Protocol + CRC32 + Crypto + Logger"]
    end

    subgraph CoreServer ["核心多行程伺服器 (:9090，嚴格禁用 HTTP)"]
        Master["Master Process\n(訊號處理 / IPC 與 DB 初始化 / fork 管理)"]
        W1["Worker Process 1"]
        W2["Worker Process N"]
        IPC["IPC: POSIX Shared Memory + Semaphore\n(全域統計 / Session 表 / 配額鎖)"]
    end

    subgraph LocalInfra ["本地資料與儲存層 (不上雲，Docker / Local)"]
        SQLite["SQLite3 (data/omnilink.db)\n使用者 / 配額 / 目錄樹 / 分享 ACL / 稽核日誌"]
        MinIO["MinIO (:9000)\n實體檔案物件儲存 (Bucket: omnilink-files)"]
        Redis["Redis (:6379) [選配快取]\nSession / 目錄樹 / 權限快取"]
    end

    ReactUI -->|"HTTP/JSON REST API"| GW
    GW -.->|"連結"| Lib
    StressClient -.->|"連結"| Lib
    Master -.->|"連結"| Lib
    GW -->|"Custom Binary Protocol (TCP)"| Master
    StressClient -->|"Custom Binary Protocol (TCP, 100+ 並發)"| Master
    Master -->|"fork"| W1
    Master -->|"fork"| W2
    W1 <-->|"IPC 同步"| IPC
    W2 <-->|"IPC 同步"| IPC
    W1 <-->|"Prepared SQL (WAL)"| SQLite
    W2 <-->|"Prepared SQL (WAL)"| SQLite
    W1 <-->|"S3 Local Object I/O"| MinIO
    W2 <-->|"S3 Local Object I/O"| MinIO
    W1 -.->|"Cache-Aside (選配)"| Redis
    W2 -.->|"Cache-Aside (選配)"| Redis
```

---

## 3. 核心功能與權限規劃

### 3.1 角色權限劃分 (RBAC)

系統劃分為 `admin` 與 `member` 兩種角色：

| 功能模組 | `member`（一般使用者） | `admin`（系統管理員） |
|---|---|---|
| 登入 / 登出 / 查詢個人資訊與空間用量 | 支援 | 支援 |
| 檔案上傳 / 下載 / 重命名 / 移動 / 刪除（個人檔案） | 支援（受限於儲存額度，預設 **5GB**） | 支援（預設無上限或自訂配額） |
| 資料夾管理（建立 / 重命名 / 移動 / 刪除） | 支援 | 支援 |
| 檢視模式：Folder 檢視 & Tree 樹狀檢視 | 支援（個人目錄 + 與我共用） | 支援 |
| 檔案權限分享（開放/撤銷他人檢視權限） | 支援（針對自己擁有的檔案） | 支援（可檢視或管理所有檔案權限） |
| 監控與調整所有使用者的儲存額度 | 無權限 (`403`) | 支援 |
| 人員管控（檢視使用者清單、刪除使用者） | 無權限 (`403`) | 支援（禁止刪除自己與最後一位 admin） |
| 系統與操作稽核日誌查詢 (`audit_logs`) | 無權限 (`403`) | 支援（可依使用者、動作、時間篩選） |

### 3.2 檔案上傳安全防護與 5GB 儲存配額控管

- **檔案白名單與防上傳漏洞設計（嚴格驗證）**：
  1. **副檔名白名單**：僅允許上傳 `.pdf`、`.jpg`、`.png`、`.md`、`.txt`（大小寫不敏感，拒絕雙副檔名偽裝如 `shell.php.jpg` 中的危險字元或不在白名單的尾碼）。
  2. **Magic Bytes（檔案簽章）內容驗證**：上傳第一塊資料時由 `omnilink_server` 驗證檔頭真實內容，防止攻擊者改副檔名偽造（Content-Type / Extension Spoofing）：
     - `.pdf`：開頭必須為 `%PDF-`（`25 50 44 46 2D`）
     - `.jpg`：開頭必須為 JPEG SOI（`FF D8 FF`）
     - `.png`：開頭必須為 PNG Signature（`89 50 4E 47 0D 0A 1A 0A`）
     - `.md` / `.txt`：檢查前段內容不得包含 Null Byte (`\0`) 或明顯二進位執行檔標頭（如 ELF `7F 45 4C 46`、PE `4D 5A`），確保為純文字。
  3. **檔名與路徑穿越防護 (Path Traversal)**：嚴格過濾檔名中的 `../`、`/`、`\`、控制字元與 Null Byte，限制檔名長度上限（如 255 Bytes）；實體儲存於 MinIO 一律改用後端產生的 `users/{user_id}/{file_uuid}`，完全不將使用者輸入的檔名直接作為檔案系統路徑。
  4. **下載安全標頭 (防 XSS / MIME Sniffing)**：`omnilink_gateway` 回傳下載或預覽時一律加上 `X-Content-Type-Options: nosniff`，並依白名單對應安全 `Content-Type`（必要時加上 `Content-Disposition: attachment`），避免惡意檔案在瀏覽器被當成腳本執行。
- **預設額度**：新註冊的 `member` 預設配額 `quota_bytes = 5,368,709,120` Bytes（**5 GB**）。
- **原子配額檢查（防併發超額）**：
  1. 檔案上傳初始化（`OP_FILE_UPLOAD_INIT`）時，先通過上述檔名與副檔名白名單檢查，再由 Worker 透過 IPC 取得使用者配額鎖，檢查 `used_bytes + incoming_size <= quota_bytes`。
  2. 若格式不符或 Magic Bytes 驗證失敗，立即拒絕並回傳 `STATUS_ERR_UNSUPPORTED_MEDIA`（Gateway 轉為 HTTP `415 Unsupported Media Type` 或 `400`）；若超出額度，回傳 `STATUS_ERR_QUOTA_EXCEEDED`（Gateway 轉為 HTTP `507 Insufficient Storage` 或 `413`）。
  3. 通過檢查後串流寫入 MinIO，完成後於 SQLite Transaction 寫入 `files` 中繼資料並更新 `users.used_bytes`。
  4. 若上傳中斷、驗證失敗或超額，自動清除 MinIO 殘留物件且不扣除額度。
- **空間回收**：刪除檔案、刪除資料夾（遞迴）或 Admin 刪除使用者時，同步刪除 MinIO 對應物件並更新 `users.used_bytes`。

### 3.3 檔案管理：雙檢視模式（Folder View & Tree View）

- **資料夾階層設計**：
  - 使用 `folders` 表以 `parent_id` 建立任意深度的巢狀目錄（根目錄 `parent_id = NULL`）。
  - 移動資料夾時後端檢查不可移動至自身或其子孫資料夾內，防止目錄循環。
- **模式一：Folder 檢視（單層瀏覽）**：
  - 傳入 `folder_id`（若為空或 `0` 代表根目錄），回傳該目錄的麵包屑路徑（`breadcrumbs`）、當前層級的子資料夾清單（`folders`）與檔案清單（`files`）。
- **模式二：Tree 樹狀檢視（全域結構）**：
  - 後端利用 SQLite `WITH RECURSIVE` CTE 撈取使用者所有資料夾與檔案，於記憶體組裝為巢狀 JSON 樹狀結構回傳，方便 React 前端直接渲染側邊欄 File Tree 或展開式樹狀檔案總管。

```json
{
  "id": 0,
  "name": "root",
  "type": "folder",
  "children": [
    {
      "id": 12,
      "name": "Projects",
      "type": "folder",
      "children": [
        {
          "id": 101,
          "name": "report.pdf",
          "type": "file",
          "size": 204800,
          "mime_type": "application/pdf",
          "visibility": "shared"
        }
      ]
    }
  ]
}
```

### 3.4 分享功能：開放檔案權限模式 (ACL)

本系統不採用匿名公開短網址，而是透過**檔案存取權限控制（ACL）**讓其他系統使用者檢視檔案：

- **可見性層級 (`visibility`)**：
  - `private`（預設）：僅檔案擁有者與 `admin` 可檢視/下載。
  - `shared`：除擁有者與 `admin` 外，列入 `file_permissions` 的指定使用者可檢視/下載。
  - `public_members`（可選）：開放給所有已登入成員檢視/下載。
- **權限操作**：
  - **授予權限**：檔案擁有者指定目標使用者的 `username` 或 `user_id`，寫入 `file_permissions`（權限角色預設 `viewer`：可檢視中繼資料與下載檔案），並自動將檔案 `visibility` 標記為 `shared`。
  - **撤銷權限**：移除特定使用者的存取權；若該檔案已無任何授權紀錄，自動恢復為 `private`。
  - **與我共用 (Shared with Me)**：提供獨立查詢介面，列出所有其他使用者授權給目前登入者的檔案（含擁有者名稱、檔名、大小、授權時間）。
- **存取驗證**：任何檔案資訊查詢或下載請求皆於 `omnilink_server` 驗證：
  `is_owner || requester.role == "admin" || file.visibility == "public_members" || exists_in_file_permissions(file_id, requester.id)`。

### 3.5 Admin 監控、人員管控與日誌機制

- **儲存額度監控、即時上線人數與管理**：
  - 取得全站總使用空間、總檔案數、各使用者已用空間 / 配額上限 / 使用率。
  - **即時上線人數 (`online_users`)**：透過 IPC `sessions[]` 即時統計目前未過期的不重複登入使用者數，並同步提供 `active_connections`（即時 TCP 連線數），方便於 Admin 監控面板展示 Demo 與高並發壓測狀態。
  - 支援即時調整任意 `member` 的 `quota_bytes`（例如由 5GB 調升至 10GB 或調降）。
- **人員管控**：
  - 列出所有註冊使用者（含角色、空間使用狀況、建立時間）。
  - 強制刪除使用者：踢除該使用者在 IPC 中的所有活躍 Session、批次刪除其於 MinIO 的所有實體檔案，再級聯刪除 SQLite 中的檔案、資料夾與授權紀錄。
- **單一精簡日誌機制（初版設計）**：
  - 暫時統一使用**單一日誌紀錄 (`audit_logs` 資料表)** 集中記錄關鍵操作與安全事件（`AUTH_LOGIN`, `AUTH_LOGOUT`, `FILE_UPLOAD`, `FILE_UPLOAD_REJECTED`, `FILE_DOWNLOAD`, `FILE_DELETE`, `SHARE_GRANT`, `SHARE_REVOKE`, `ADMIN_QUOTA_UPDATE`, `ADMIN_USER_DELETE`, `PKT_CHECKSUM_ERR`），直接透過 `GET /api/admin/logs` 顯示於 Admin 監控面板。
  - 系統啟動與除錯訊息暫先由 `lib/logger.c` 精簡輸出至 `stderr`（未來有需要再擴充獨立檔案輪替）。

---

## 4. 自訂應用層二進位協定規格 (Custom Binary Protocol)

核心伺服器 `omnilink_server` 監聽 TCP Port `9090`，所有連線（包含 `omnilink_client` 與 `omnilink_gateway`）必須使用此協定。

### 4.1 封包結構 (Packet Framing)

```text
 0               1               2               3
+---------------+---------------+---------------+---------------+
|     Magic (0x4F, 0x4C 'OL')   |  Version (1)  |   Flags (1B)  |
+---------------+---------------+---------------+---------------+
|          OpCode (2B)          |      Status / Reserved (2B)   |
+-------------------------------+-------------------------------+
|                        Payload Length (4B)                    |
+---------------------------------------------------------------+
|                        CRC32 Checksum (4B)                    |
+---------------------------------------------------------------+
|                     Payload (Variable Length)                 |
|                (JSON Metadata / Raw Binary Chunk)             |
+---------------------------------------------------------------+
```

- **Header 固定長度**：16 Bytes，多字節欄位一律使用 Network Byte Order（`htons` / `htonl`）。
- **Magic**：`0x4F, 0x4C`（ASCII `'OL'`，代表 OmniLink）。
- **Flags**：
  - `0x01`：Payload 已加密（XOR / AES）。
  - `0x02`：分塊串流中（Chunked Transfer，用於大檔上傳/下載，預設每塊 64KB–1MB，避免單一封包佔用過多記憶體）。
  - `0x04`：串流最後一塊（`EOF`）。
- **CRC32 Checksum**：針對 `[OpCode + Status + Payload Length + Payload]` 計算 IEEE 802.3 CRC32；接收端校驗失敗回傳 `STATUS_ERR_CHECKSUM` 並寫入系統日誌。
- **Status Code 範例**：`0x0000` (`OK`), `0x0001` (`ERR_INVALID_PACKET`), `0x0002` (`ERR_CHECKSUM`), `0x0003` (`ERR_UNAUTHORIZED`), `0x0004` (`ERR_FORBIDDEN`), `0x0005` (`ERR_NOT_FOUND`), `0x0006` (`ERR_QUOTA_EXCEEDED`), `0x0007` (`ERR_CONFLICT`), `0x0008` (`ERR_INTERNAL`), `0x0009` (`ERR_UNSUPPORTED_MEDIA`：檔案格式不符白名單或 Magic Bytes 驗證失敗)。

### 4.2 OpCode 定義表

| 類別 | OpCode | 名稱 | 說明 |
|---|---|---|---|
| **連線控制** | `0x0001` | `OP_PING` / `OP_PONG` | Heartbeat 心跳檢測與存活確認 |
| **認證** | `0x0101` | `OP_AUTH_LOGIN` | Login Handshake（bcrypt 驗證，發放 `session_token` 並寫入 IPC） |
| | `0x0102` | `OP_AUTH_REGISTER` | 註冊新 `member` 帳號（預設 5GB 配額） |
| | `0x0103` | `OP_AUTH_LOGOUT` | 登出並從 IPC（與 Redis）移除 Session |
| | `0x0104` | `OP_AUTH_ME` | 查詢目前使用者資訊、角色、`used_bytes` 與 `quota_bytes` |
| **資料夾管理** | `0x0201` | `OP_FOLDER_CREATE` | 建立新資料夾（指定 `parent_id` 與 `name`） |
| | `0x0202` | `OP_FOLDER_LIST` | **Folder 檢視**：列出指定 `folder_id` 下的子資料夾與檔案 |
| | `0x0203` | `OP_FILE_TREE` | **Tree 檢視**：回傳使用者的完整目錄與檔案樹狀 JSON |
| | `0x0204` | `OP_FOLDER_UPDATE` | 重新命名或移動資料夾（防循環檢測） |
| | `0x0205` | `OP_FOLDER_DELETE` | 遞迴刪除資料夾及其內所有檔案（同步刪除 MinIO 物件） |
| **檔案管理** | `0x0301` | `OP_FILE_UPLOAD_INIT` | 檢查 5GB 配額並初始化檔案上傳工作 |
| | `0x0302` | `OP_FILE_UPLOAD_CHUNK` | 傳送檔案二進位分塊（搭配 `Flags` 的 Chunked/EOF 旗標） |
| | `0x0303` | `OP_FILE_DOWNLOAD` | 驗證擁有者/Admin/ACL 權限後，從 MinIO 串流回傳檔案 |
| | `0x0304` | `OP_FILE_UPDATE` | 重新命名或移動檔案至其他資料夾 |
| | `0x0305` | `OP_FILE_DELETE` | 刪除檔案（MinIO 物件 + SQLite 紀錄 + 釋放配額） |
| **權限分享** | `0x0401` | `OP_SHARE_GRANT` | 開放檔案權限給指定使用者（`viewer`） |
| | `0x0402` | `OP_SHARE_REVOKE` | 撤銷指定使用者的檔案檢視權限 |
| | `0x0403` | `OP_SHARE_LIST_PERMS` | 查詢單一檔案目前開放的權限清單 |
| | `0x0404` | `OP_SHARE_SET_VISIBILITY` | 切換檔案可見性（`private` / `shared` / `public_members`） |
| | `0x0405` | `OP_SHARE_WITH_ME` | 列出其他使用者開放給我的檔案清單 |
| **Admin 管理** | `0x0501` | `OP_ADMIN_STORAGE_STATS` | 取得全站空間統計、**即時上線人數 (`online_users`)** 與 IPC 即時連線/請求數據 |
| | `0x0502` | `OP_ADMIN_USERS_LIST` | 列出所有使用者及其角色、已用空間、配額上限 |
| | `0x0503` | `OP_ADMIN_USER_QUOTA` | 調整指定使用者的儲存配額（`quota_bytes`） |
| | `0x0504` | `OP_ADMIN_USER_DELETE` | 強制刪除使用者及其所有 MinIO 檔案與 DB 紀錄 |
| | `0x0505` | `OP_ADMIN_AUDIT_LOGS` | 分頁與條件篩選查詢稽核日誌 (`audit_logs`) |

---

## 5. RESTful API 規格（供 React + Vite 前端串接）

`omnilink_gateway` 監聽 `:8080`，負責處理 CORS（允許 `http://localhost:5173` 等前端來源）、解析 JSON 與 `multipart/form-data`，並將請求透過 `libomnilink` 轉譯為二進位封包送往 `omnilink_server (:9090)`。

- **認證方式**：Header 帶入 `Authorization: Bearer <session_token>`。
- **統一回應格式**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {}
  }
  ```

### 5.1 API Endpoint 一覽

| 分類 | Method | Endpoint | 權限 | 說明 |
|---|---|---|---|---|
| **認證** | `POST` | `/api/auth/register` | 公開 | 註冊新帳號（預設 `member`，配額 5GB） |
| | `POST` | `/api/auth/login` | 公開 | 登入並回傳 `session_token` 與使用者資訊 |
| | `POST` | `/api/auth/logout` | 登入 | 登出並註銷 Session |
| | `GET` | `/api/auth/me` | 登入 | 取得個人資料、角色、`used_bytes` / `quota_bytes` |
| **檔案與資料夾** | `GET` | `/api/folders?parent_id=<id>` | 登入 | **Folder 檢視**：列出指定資料夾內容（預設根目錄） |
| | `GET` | `/api/files/tree` | 登入 | **Tree 檢視**：取得完整巢狀目錄與檔案樹 |
| | `POST` | `/api/folders` | 登入 | 建立資料夾 (`{ "parent_id": null, "name": "Docs" }`) |
| | `PATCH` | `/api/folders/:id` | 登入 | 重命名或移動資料夾 (`{ "name": "...", "parent_id": ... }`) |
| | `DELETE` | `/api/folders/:id` | 登入 | 遞迴刪除資料夾與內部檔案 |
| | `POST` | `/api/files/upload` | 登入 | 上傳檔案（`multipart/form-data`，含 `folder_id` 與 `file`） |
| | `GET` | `/api/files/:id/download` | 登入+權限 | 下載或預覽檔案（驗證擁有者 / Admin / ACL 權限） |
| | `PATCH` | `/api/files/:id` | 登入 | 重命名或移動檔案 (`{ "filename": "...", "folder_id": ... }`) |
| | `DELETE` | `/api/files/:id` | 登入 | 刪除檔案並釋放配額 |
| **權限分享** | `GET` | `/api/files/:id/permissions` | 擁有者/Admin | 查詢該檔案已開放權限的使用者清單 |
| | `POST` | `/api/files/:id/permissions` | 擁有者/Admin | 開放權限給他人 (`{ "username": "bob", "permission": "viewer" }`) |
| | `DELETE` | `/api/files/:id/permissions/:userId` | 擁有者/Admin | 撤銷該使用者的檢視權限 |
| | `PATCH` | `/api/files/:id/visibility` | 擁有者/Admin | 設定可見性 (`private` / `shared` / `public_members`) |
| | `GET` | `/api/shared-with-me` | 登入 | 取得其他人開放權限給我的檔案清單 |
| **Admin 管理** | `GET` | `/api/admin/stats` | `admin` | 全站儲存統計、**即時上線人數 (`online_users`)**、活躍連線與總請求數 |
| | `GET` | `/api/admin/users` | `admin` | 列出所有使用者與儲存配額使用率 |
| | `PATCH` | `/api/admin/users/:id/quota` | `admin` | 修改使用者儲存上限 (`{ "quota_bytes": 10737418240 }`) |
| | `DELETE` | `/api/admin/users/:id` | `admin` | 刪除使用者及其所有檔案與資料 |
| | `GET` | `/api/admin/logs?page=1&limit=50&action=&user_id=` | `admin` | 查詢稽核日誌（支援分頁與篩選） |

---

## 6. 資料儲存與快取架構（本地部署，不上雲）

### 6.1 本地基礎設施 (`docker-compose.yml`)

透過本機 Docker Compose 啟動 MinIO 與選配 Redis，方便開發與助教驗收：
- **MinIO**：API `127.0.0.1:9000`、Web Console `127.0.0.1:9001`，本地掛載 `./minio_data:/data`，預設 Bucket `omnilink-files`。
- **Redis（選配）**：`127.0.0.1:6379`，僅綁定本機迴路介面。

### 6.2 MinIO 物件儲存設計 (`server/storage_minio.c`)

- **Object Key 規範**：`users/{user_id}/{file_uuid}`，完全解耦實體儲存名稱與使用者邏輯檔名/目錄結構（重新命名或移動資料夾只需更新 SQLite，無須搬移 MinIO 物件）。
- **C 語言整合**：使用 `libcurl` + OpenSSL (`HMAC-SHA256`) 實作 S3 Signature V4 請求（`PUT` 上傳、`GET` 串流下載、`DELETE` 刪除），檔案資料直接串流於 Socket 與 MinIO 之間，降低記憶體與暫存磁碟開銷。

### 6.3 SQLite3 資料庫 Schema (`data/omnilink.db`)

Master Process 啟動時初始化 `data/omnilink.db`，啟用 `PRAGMA foreign_keys = ON;`、`PRAGMA journal_mode = WAL;` 與 `PRAGMA busy_timeout = 5000;` 以支援多行程安全並發讀寫：

```sql
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
    quota_bytes INTEGER NOT NULL DEFAULT 5368709120, -- 預設 5GB
    used_bytes INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS folders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    parent_id INTEGER DEFAULT NULL,
    name TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (parent_id) REFERENCES folders(id) ON DELETE CASCADE,
    UNIQUE(user_id, parent_id, name)
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    folder_id INTEGER DEFAULT NULL,
    uuid TEXT NOT NULL UNIQUE,
    filename TEXT NOT NULL,
    object_key TEXT NOT NULL UNIQUE,
    mime_type TEXT DEFAULT 'application/octet-stream',
    size INTEGER NOT NULL DEFAULT 0,
    visibility TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'shared', 'public_members')),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (folder_id) REFERENCES folders(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL,
    grantee_user_id INTEGER NOT NULL,
    permission TEXT NOT NULL DEFAULT 'viewer' CHECK (permission IN ('viewer')),
    granted_by INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
    FOREIGN KEY (grantee_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (granted_by) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE(file_id, grantee_user_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER DEFAULT NULL,
    username TEXT DEFAULT '',
    action TEXT NOT NULL,
    target_type TEXT DEFAULT '',
    target_id INTEGER DEFAULT NULL,
    detail TEXT DEFAULT '',
    ip_addr TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'SUCCESS',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_folders_user_parent ON folders(user_id, parent_id);
CREATE INDEX IF NOT EXISTS idx_files_user_folder ON files(user_id, folder_id);
CREATE INDEX IF NOT EXISTS idx_perms_grantee ON file_permissions(grantee_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);
```

- **預設初始資料（僅於 `users` 為空時寫入）**：
  - 預設管理員：`username = 'admin'`、密碼 `admin`（bcrypt 雜湊）、`role = 'admin'`、`quota_bytes = 53687091200`（50GB，或設 `-1` 代表無上限）。

### 6.4 Redis 快取機制（選配 / 有時間加上）

使用 `hiredis` 實作 `server/cache_redis.c`，採 **Cache-Aside** 策略；啟動時若偵測到 Redis 未運行或設定關閉（`ENABLE_REDIS=0`），自動退回 IPC SHM + SQLite，不影響核心功能：

| Cache Key | 內容 | TTL | 失效時機 (Invalidation) |
|---|---|---|---|
| `omnilink:session:{token}` | 使用者 Session JSON（`user_id`, `role`） | 24 小時 | 登出、Admin 刪除使用者 |
| `omnilink:quota:{user_id}` | `used_bytes` 與 `quota_bytes` | 5 分鐘 | 上傳/刪除檔案、Admin 修改配額 |
| `omnilink:tree:{user_id}` | Tree 檢視序列化 JSON | 5 分鐘 | 該使用者新增/修改/刪除檔案或資料夾 |
| `omnilink:perm:{file_id}:{user_id}` | 權限檢查結果 (`allow` / `deny`) | 5 分鐘 | 權限授予/撤銷、可見性變更、檔案刪除 |

---

## 7. 專案目錄結構

```text
OmniLink/
├── Makefile                    # 一鍵建置 libomnilink.a/.so, omnilink_server, omnilink_client, omnilink_gateway
├── docker-compose.yml          # 本機啟動 MinIO 與選配 Redis（不上雲）
├── .env.example                # 本機環境變數範本（MinIO 金鑰、Port、Redis 開關）
├── config.h                    # Core Port (9090)、Gateway Port (8080)、Worker 數、5GB 常數、逾時設定
├── lib/                        # [共用函式庫 -> build/libomnilink.a & build/libomnilink.so]
│   ├── omnilink_proto.h        # Header 結構、Magic ('OL')、OpCode、Status Code
│   ├── sock_wrap.c / .h        # POSIX Socket、SO_RCVTIMEO/SO_SNDTIMEO、read_n / write_n
│   ├── protocol.c / .h         # 封包序列化/反序列化、網路字節序轉換、Chunked 串流輔助
│   ├── crc32.c / .h            # IEEE 802.3 CRC32 校驗碼
│   ├── crypto_pkt.c / .h       # Payload XOR / AES 加解密
│   └── logger.c / .h           # 多行程/多執行緒安全系統日誌
├── server/                     # [核心 Multi-Process Server]
│   ├── main.c                  # Master Process：初始化 IPC/DB/MinIO、fork Workers、Graceful Shutdown
│   ├── worker.c / .h           # Worker 迴圈：accept、OpCode 路由、Heartbeat 與逾時處理
│   ├── ipc.c / .h              # POSIX Shared Memory (/omnilink_shm) + Process-Shared Mutex
│   ├── db.c / .h               # SQLite3 Prepared Statements、WAL 初始化、Recursive CTE 樹狀查詢
│   ├── storage_minio.c / .h    # 本機 MinIO S3 API 封裝 (libcurl + HMAC-SHA256)
│   ├── cache_redis.c / .h      # [選配] hiredis 快取與降級邏輯
│   ├── auth_crypto.c / .h      # /dev/urandom Token/UUID 生成、bcrypt 驗證
│   └── handlers/               # 業務邏輯處理
│       ├── h_auth.c            # 註冊、登入、登出、/me
│       ├── h_folders.c         # Folder CRUD、Folder 檢視、Tree 檢視
│       ├── h_files.c           # 上傳(配額原子鎖)、下載(ACL 驗證)、重命名、移動、刪除
│       ├── h_shares.c          # 權限授權/撤銷、可見性設定、Shared with Me
│       └── h_admin.c           # 空間監控、配額調整、刪除使用者、稽核日誌查詢
├── client/                     # [Multi-threaded 壓力測試客戶端]
│   └── stress_client.c         # pthread 100+ 並發壓測、Heartbeat 自動重連、Latency/Throughput 報表
├── gateway/                    # [供 React + Vite 串接的 RESTful API Gateway]
│   ├── gw_main.c               # 輕量 HTTP/1.1 API Server (:8080) 與 CORS 處理
│   ├── gw_http.c / .h          # HTTP Request/JSON/Multipart 解析與 Response 封裝
│   └── gw_routes.c / .h        # REST Endpoint 到 Custom Binary OpCode 的轉譯對應表
├── data/                       # SQLite3 資料庫存放目錄 (omnilink.db)
├── logs/                       # 系統日誌目錄 (omnilink.log)
├── docs/                       # 系統設計文件、協定規格與實測截圖
└── tests/                      # 單元測試與 API 整合測試腳本
```

---

## 8. 核心機制：高並發、IPC、安全性與可靠性

### 8.1 Multi-Process Server 與 IPC 同步 (`server/main.c`, `server/ipc.c`)
- **Preforking 模型**：Master Process 建立監聽 Socket (`:9090`) 並初始化 POSIX Shared Memory (`/omnilink_shm`) 後，預先 `fork()` 固定數量（例如 8 或 16 個）Worker Processes 同時 `accept()` 處理 TCP 連線。
- **Shared Memory 結構 (`shm_state_t`)**：
  - `pthread_mutex_t lock`（`PTHREAD_PROCESS_SHARED` 屬性跨行程互斥鎖）。
  - `uint64_t total_requests`、`uint64_t active_connections`、`uint64_t total_bytes_transferred`（即時統計數據）。
  - `session_entry_t sessions[MAX_SESSIONS]`（跨行程共享 Session 表，含 `token`, `user_id`, `role`, `expires_at`；同時用於計算**即時上線人數 `online_users`** 與支援強制踢下線）。
  - `quota_lock_slot_t quota_locks[MAX_LOCK_SLOTS]`（依 `user_id % MAX_LOCK_SLOTS` 進行細粒度配額寫入互斥，避免同一使用者多執行緒並發上傳突破 5GB 限制）。
- **Graceful Shutdown**：Master 攔截 `SIGINT` / `SIGTERM`，設定停止旗標並向所有 Worker 發送 `SIGTERM`，`waitpid()` 等待子行程完成當前請求並退出，最後關閉 DB/Redis 連線並呼叫 `shm_unlink("/omnilink_shm")` 確保無 IPC 資源殘留。

### 8.2 Multi-threaded 壓力測試客戶端 (`client/stress_client.c`)
- 命令列介面：`./omnilink_client -h 127.0.0.1 -p 9090 -t 120 -n 20`（120 個並發執行緒，每執行緒執行 20 輪請求）。
- 流程：各執行緒建立獨立 TCP 連線 → `OP_PING`（含斷線偵測與自動重連）→ `OP_AUTH_LOGIN` → 混合執行 `OP_FOLDER_LIST` / `OP_FILE_TREE` / `OP_FILE_UPLOAD` / `OP_FILE_DOWNLOAD`。
- 統計報表：輸出總請求數、成功/失敗數、**Throughput (req/sec)** 與 **Latency (Min / Avg / P95 / P99 / Max ms)**。

---

## 9. 開發里程碑與團隊分工建議

> 依課程規範，每位成員須至少負責一個核心功能模組並記錄於 `README.md`。

### 開發階段
1. **Phase 1（核心通訊與共用函式庫）**：完成 `libomnilink.a/.so`（Socket、Binary Protocol、CRC32、Crypto、Logger）與 Master-Worker + POSIX SHM 骨架。
2. **Phase 2（認證、資料庫與 MinIO）**：完成 SQLite Schema、RBAC (`admin`/`member`)、本機 `docker-compose.yml`、MinIO S3 串接與 5GB 配額控管。
3. **Phase 3（檔案管理、權限分享與 Admin）**：完成 Folder 檢視、Tree 檢視（Recursive CTE）、ACL 權限分享、Admin 配額/人員管控與 `audit_logs`。
4. **Phase 4（REST API Gateway）**：完成 `omnilink_gateway`，提供 CORS、Multipart 上傳與完整 REST API 供 React + Vite 前端聯調。
5. **Phase 5（高並發壓測與交付）**：完成 `omnilink_client` 100+ 並發壓測、Graceful Shutdown 驗證、設計說明與實測截圖。
6. **Phase 6（Bonus：Redis 快取）**：實作 `cache_redis.c`（Session / Tree / Quota / ACL 快取與自動降級），並對比開啟 Redis 前後的壓測 Latency 與 Throughput。

---

## 10. 建置、驗證與測試計劃

### 10.1 環境相依與建置
- 系統套件：`gcc`, `make`, `libsqlite3-dev`, `libcurl4-openssl-dev`, `libssl-dev`, `libcrypt-dev`（選配：`libhiredis-dev`）。
- 啟動本地儲存服務：
  ```bash
  docker compose up -d minio
  # 若啟用 Redis 快取：docker compose up -d minio redis
  ```
- 編譯所有目標：
  ```bash
  make clean && make all
  ```
  產出：`build/libomnilink.a`、`build/libomnilink.so`、`omnilink_server`、`omnilink_client`、`omnilink_gateway`。

### 10.2 驗證項目與截圖留存（符合評分要求）
1. **核心高並發壓測驗證**：
   ```bash
   ./omnilink_server
   ./omnilink_client -h 127.0.0.1 -p 9090 -t 120 -n 10
   ```
   驗證 120 個並發執行緒全部通過 CRC32 與 Login Handshake，並截圖保存 Latency / Throughput 統計報表。
2. **安全性與可靠性驗證**：
   - 故意竄改封包位元組，驗證 Server 回傳 `STATUS_ERR_CHECKSUM` 並寫入 `audit_logs`。
   - **檔案上傳漏洞防護驗證**：測試上傳非白名單副檔名（如 `.php`/`.sh`）、偽造副檔名（如把 `.sh` 改名為 `.jpg` 但 Magic Bytes 不符）與路徑穿越檔名（`../../evil.txt`），確認 Server 一律攔截並記錄 `FILE_UPLOAD_REJECTED`。
   - 對 `omnilink_server` 發送 `Ctrl+C` (`SIGINT`)，確認所有 Worker 行程正常回收且 `/dev/shm/omnilink_shm` 已清除。
3. **後端業務與 API 整合驗證（搭配 `curl` 或 React + Vite 前端）**：
   - `member` 帳號測試：5GB 配額攔截、白名單檔案上傳/下載（`.pdf`/`.jpg`/`.png`/`.md`/`.txt`）、建立巢狀資料夾、Folder 檢視與 Tree 檢視比對、開放檔案權限給另一帳號並在對方「與我共用」成功下載。
   - `admin` 帳號測試：檢視全站空間用量與**即時上線人數 (`online_users`)**、使用個人檔案管理功能、調整使用者配額立即生效、刪除使用者並確認 MinIO 物件與 Session 同步清除、於監控面板查詢 `audit_logs`。
