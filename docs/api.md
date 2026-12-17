# OmniLink RESTful API 前端串接指南

本文件提供外部 **React + Vite** 前端串接 `omnilink_gateway` 的完整規格、回應格式與範例。

---

## 1. 服務啟動與基本設定

前端一律透過 **API Gateway (`:8080`)** 溝通，不直接連接核心 Binary Server (`:9090`)：

```bash
# Terminal 1：啟動核心 Binary Server (:9090)
set -a && source .env && set +a
./omnilink_server

# Terminal 2：啟動 REST API Gateway (:8080)
./omnilink_gateway
```

- **Base URL**：`http://localhost:8080`
- **CORS 預設來源**：`http://localhost:5173`（若前端跑在其他 Port，啟動 Gateway 前可覆寫：`CORS_ORIGIN=http://localhost:3000 ./omnilink_gateway`）
- **認證方式**：除 `register` 與 `login` 外，所有請求皆須於 Header 帶入登入取得的 64 字元 `session_token`：
  ```http
  Authorization: Bearer <64-char-session-token>
  ```

---

## 2. 統一回應格式與狀態碼

除檔案下載（`GET /api/files/:id/download`）回傳原始二進位串流外，所有 API 皆回傳 JSON：

```json
{
  "code": 0,
  "message": "ok",
  "data": {}
}
```

### HTTP Status 與 `code` 對照表

| HTTP Status | `code` | 意義 | 常見情境 |
|---:|---:|---|---|
| `200` | `0` | `ok` | 成功 |
| `400` | `1` / `2` | `ERR_INVALID_PACKET` / `ERR_CHECKSUM` | JSON 格式錯誤、欄位缺少、ID 不合法 |
| `401` | `3` | `ERR_UNAUTHORIZED` | 未帶 Token、Token 無效/已過期、帳密錯誤 |
| `403` | `4` | `ERR_FORBIDDEN` | 權限不足（非 admin、非擁有者、登入連續失敗 5 次鎖定 15 分鐘） |
| `404` | `5` | `ERR_NOT_FOUND` | 檔案、資料夾、使用者或路由不存在 |
| `409` | `7` | `ERR_CONFLICT` | 帳號重複、同目錄同名檔案/資料夾衝突 |
| `413` | `413` | `payload too large` | 單次 HTTP Body 超過 64 MiB |
| `415` | `9` | `ERR_UNSUPPORTED_MEDIA` | 檔名非法、副檔名不在白名單（`.pdf`/`.jpg`/`.png`/`.md`/`.txt`）或 Magic Bytes 驗證失敗 |
| `507` | `6` | `ERR_QUOTA_EXCEEDED` | 超出使用者儲存配額（預設 5GB） |
| `502` | `8` | `backend unavailable` | Gateway 連不到 `omnilink_server (:9090)` |
| `500` | `8` | `ERR_INTERNAL` | 伺服器內部錯誤（SQLite / MinIO 例外） |

---

## 3. API 端點規格

### 3.1 認證（Auth）

#### `POST /api/auth/register`（公開）
註冊新 `member` 帳號（帳號 3–64 字元 `[A-Za-z0-9_.-]`、不分大小寫；密碼 8–72 bytes；預設 5GB 配額）。

- **Request Body**：
  ```json
  { "username": "alice", "password": "password123" }
  ```
- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": { "user_id": 2 }
  }
  ```

#### `POST /api/auth/login`（公開）
登入並取得 `session_token`（有效期 24 小時）。同帳號同 IP 15 分鐘內失敗 5 次回傳 `403`。

- **Request Body**：
  ```json
  { "username": "alice", "password": "password123" }
  ```
- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "session_token": "<64-char-hex-token>",
      "user": {
        "id": 2,
        "username": "alice",
        "role": "member",
        "used_bytes": 0,
        "quota_bytes": 5368709120
      }
    }
  }
  ```

#### `POST /api/auth/logout`（需登入）
登出並即時註銷該 `session_token`。

- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

#### `GET /api/auth/me`（需登入）
取得目前登入者資訊與空間用量。

- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "id": 2,
      "username": "alice",
      "role": "member",
      "used_bytes": 1024,
      "quota_bytes": 5368709120
    }
  }
  ```

---

### 3.2 資料夾與樹狀檢視（Folders & Tree）

#### `GET /api/folders` / `GET /api/folders?parent_id=<id>`（需登入）
**Folder 檢視**：列出指定資料夾下的子資料夾與檔案；省略 `parent_id` 代表根目錄。

- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "folders": [
        { "id": 10, "name": "Projects" }
      ],
      "files": [
        { "id": 1, "filename": "notes.txt", "size": 30 }
      ]
    }
  }
  ```

#### `GET /api/files/tree`（需登入）
**Tree 檢視**：取得目前使用者的完整巢狀目錄與檔案樹。

- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "files": [
        { "id": 1, "filename": "readme.txt", "size": 10 }
      ],
      "folders": [
        {
          "id": 10,
          "name": "Projects",
          "files": [
            { "id": 2, "filename": "report.pdf", "size": 20480 }
          ],
          "folders": []
        }
      ]
    }
  }
  ```

#### `POST /api/folders`（需登入）
建立資料夾（`parent_id` 為 `null` 或省略時建於根目錄）。

- **Request Body**：
  ```json
  { "parent_id": null, "name": "Projects" }
  ```
- **Response (`200`)**：
  ```json
  { "code": 0, "message": "ok", "data": { "id": 10 } }
  ```

#### `PATCH /api/folders/:id`（需登入）
重命名或移動資料夾（至少提供 `name` 或 `parent_id` 其一；`parent_id: null` 代表移回根目錄；禁止移入自身或子孫資料夾）。

- **Request Body**：
  ```json
  { "name": "Work", "parent_id": null }
  ```
- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

#### `DELETE /api/folders/:id`（需登入）
遞迴刪除資料夾及其內所有子資料夾與檔案（同步刪除 MinIO 物件並歸還空間配額）。

- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

---

### 3.3 檔案管理（Files）

#### `POST /api/files/upload`（需登入）
使用 `multipart/form-data` 上傳檔案。

- **安全限制**：
  - 副檔名白名單：僅允許 `.pdf`、`.jpg`、`.png`、`.md`、`.txt`（不符或 Magic Bytes 偽裝一律回 `415`）。
  - 檔名禁止路徑穿越字元（`../`、`/`、`\`）。
  - 超出個人儲存配額回 `507`。
- **Form Fields**：
  - `file`（必填）：檔案本體
  - `folder_id`（選填）：目標資料夾 ID，未傳則存於根目錄
- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "id": 5,
      "filename": "report.pdf",
      "size": 20480,
      "mime_type": "application/pdf"
    }
  }
  ```

#### `GET /api/files/:id/download`（需登入＋讀取權限）
下載檔案。成功時回傳 `200 OK` 原始二進位串流（含 `Content-Disposition: attachment` 與 `X-Content-Type-Options: nosniff`）；無權限或不存在時回傳標準 JSON 錯誤（`401` / `403` / `404`）。

#### `PATCH /api/files/:id`（需登入，僅擁有者）
重命名或移動檔案（不可更改副檔名；`folder_id: null` 代表移回根目錄）。

- **Request Body**：
  ```json
  { "filename": "final_report.pdf", "folder_id": 10 }
  ```
- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

#### `DELETE /api/files/:id`（需登入，僅擁有者）
刪除檔案並同步清除 MinIO 物件與退還儲存配額。

- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

---

### 3.4 Admin 管理（限 `role === "admin"`，一般成員呼叫回 `403`）

#### `GET /api/admin/stats`
取得全站空間統計、**即時上線人數 (`online_users`)** 與 IPC 即時連線/流量數據。

- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "total_used_bytes": 20480,
      "total_files": 1,
      "online_users": 2,
      "active_connections": 3,
      "total_requests": 42,
      "total_bytes_transferred": 65536
    }
  }
  ```

#### `GET /api/admin/users`
列出所有註冊使用者與配額使用率（`quota_bytes` 為 `-1` 或 `0` 時 `usage_percent` 為 `null`）。

- **Response (`200`)**：
  ```json
  {
    "code": 0,
    "message": "ok",
    "data": {
      "users": [
        {
          "id": 1,
          "username": "admin",
          "role": "admin",
          "created_at": "2026-12-16 07:00:00",
          "used_bytes": 0,
          "quota_bytes": 53687091200,
          "usage_percent": 0
        }
      ]
    }
  }
  ```

#### `PATCH /api/admin/users/:id/quota`
調整指定 `member` 的配額上限（bytes；`-1` 代表無上限；不可修改 `admin` 配額）。

- **Request Body**：
  ```json
  { "quota_bytes": 10737418240 }
  ```
- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

#### `DELETE /api/admin/users/:id`
強制刪除使用者（清除所有 MinIO 物件、SQLite 資料並即時踢除該使用者所有 Session；不可刪除自己或最後一位 admin）。

- **Response (`200`)**：`{ "code": 0, "message": "ok", "data": null }`

#### `GET /api/admin/logs`
查詢系統稽核日誌（支援分頁與條件篩選）。

- **Query Parameters**（皆可選）：
  - `page`（預設 `1`）、`limit`（預設 `50`）
  - `user_id`、`action`（如 `AUTH_LOGIN`、`FILE_UPLOAD`、`FILE_UPLOAD_REJECTED`、`SHARE_GRANT`、`ADMIN_QUOTA_UPDATE`、`ADMIN_USER_DELETE`、`PKT_CHECKSUM_ERR`）
  - `status`（`SUCCESS` / `FAILURE`）、`start_time`、`end_time`（`YYYY-MM-DD HH:MM:SS`）
- **Response (`200`)**：回傳 `page`、`limit`、`total` 與 `logs` 陣列。

---

### 3.5 權限分享（Shares / ACL）

#### `GET /api/files/:id/permissions`（擁有者或 `admin`）
查詢單一檔案目前開放權限的使用者清單與可見性狀態。

#### `POST /api/files/:id/permissions`（擁有者或 `admin`）
開放檔案檢視權限給指定使用者（自動將檔案 `visibility` 設為 `shared`）。

- **Request Body**：`{ "username": "bob", "permission": "viewer" }`（亦可傳 `user_id`）

#### `DELETE /api/files/:id/permissions/:userId`（擁有者或 `admin`）
撤銷該使用者的檢視權限；若該檔案在 `shared` 狀態已無任何授權紀錄，自動恢復為 `private`。

#### `PATCH /api/files/:id/visibility`（擁有者或 `admin`）
切換檔案可見性（`private` / `shared` / `public_members`）。

- **Request Body**：`{ "visibility": "public_members" }`

#### `GET /api/shared-with-me`（需登入）
列出其他使用者授權給目前登入者（以及 `public_members`）的所有檔案。

---

## 4. React 前端串接範例 (`fetch`)

```ts
const API_BASE = "http://localhost:8080";

// 1. 登入並保存 session_token
export async function login(username: string, password: string) {
  const res = await fetch(`${API_BASE}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const json = await res.json();
  if (!res.ok) throw new Error(json.message);
  localStorage.setItem("token", json.data.session_token);
  return json.data;
}

// 2. 帶 Token 查詢資料夾內容
export async function listFolder(parentId?: number) {
  const qs = parentId ? `?parent_id=${parentId}` : "";
  const res = await fetch(`${API_BASE}/api/folders${qs}`, {
    headers: { Authorization: `Bearer ${localStorage.getItem("token")}` },
  });
  return res.json();
}

// 3. 上傳檔案 (multipart/form-data；請勿手動設定 Content-Type，瀏覽器會自動帶 boundary)
export async function uploadFile(file: File, folderId?: number) {
  const form = new FormData();
  if (folderId) form.append("folder_id", String(folderId));
  form.append("file", file);

  const res = await fetch(`${API_BASE}/api/files/upload`, {
    method: "POST",
    headers: { Authorization: `Bearer ${localStorage.getItem("token")}` },
    body: form,
  });
  return res.json();
}

// 4. 下載檔案 (Blob)
export async function downloadFile(fileId: number, filename: string) {
  const res = await fetch(`${API_BASE}/api/files/${fileId}/download`, {
    headers: { Authorization: `Bearer ${localStorage.getItem("token")}` },
  });
  if (!res.ok) throw new Error((await res.json()).message);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
```

---

## 5. 多執行緒壓測與 CRC32 驗證 (`omnilink_client`)

```bash
# 編譯全部執行檔（libomnilink.a/.so, omnilink_server, omnilink_client, omnilink_gateway）
make clean && make all

# 120 執行緒高並發壓測（每執行緒 10 輪 + PING/LOGIN/LOGOUT）
./omnilink_client -h 127.0.0.1 -p 9090 -t 120 -n 10

# 驗證 CRC32 封包竄改攔截
./omnilink_client -h 127.0.0.1 -p 9090 -c
```
