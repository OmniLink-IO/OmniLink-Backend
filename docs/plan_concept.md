# OmniLink

**version**: 1.0

## Role Privilege

- **Member**
    - 上傳檔案
    - 管理檔案
    - 分享檔案

- **Admin**
    - 儲存額度監控與管理
    - 人員管控
    - 日誌系統

## Features

### Member
#### 上傳檔案
- 支援檔案上傳形式 (.pdf, .jpg, .png, .md, .txt)

#### 管理檔案
- folder 檢視
- tree 檢視

#### 分享檔案
- **授予權限**：Member 可以設定檔案檢視權限
    - private（預設）：僅檔案擁有者與 admin 可檢視/下載。
    - shared：除擁有者與 admin 外，列入 file_permissions 的指定使用者可檢視/下載。
    - public_members：開放給所有已登入成員檢視/下載。
- **撤銷權限**：移除特定使用者的存取權；若該檔案已無任何授權紀錄，自動恢復為 `private`。
 - **與我共用**：提供獨立查詢介面，列出所有其他使用者授權給目前登入者的檔案（含擁有者名稱、檔名、大小、授權時間）。


### Admin

- **繼承所有 Member 權限**

- **儲存額度監控與管理**
  - 取得全站總使用空間、總檔案數、各使用者已用空間 / 配額上限 / 使用率。
  - 支援即時調整任意 `member` 的 `quota_bytes`（例如由 5GB 調升至 10GB 或調降）。

- **人員管控**
  - 列出所有註冊使用者（含角色、空間使用狀況、建立時間）。
  - 強制刪除使用者

- **日誌系統**
  - 顯示在監控面板上
  - 即時上線人數 (方便做 Demo 使用)


### Tools

- **Frontend**:
  - React + Vite

- **Backend**:
  - C

- **Database**:
  - sqlite3: 存系統的基礎資訊
  - MinIO: 存檔案資料