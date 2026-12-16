#include "ipc.h"
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#define MAX_SESSIONS 128
#define MAX_LOCK_SLOTS 32 // 多位使用者共用 32 把配額鎖，與 Session 的鎖分開。

// 鎖和資料放在同一塊共享記憶體，所有 Worker 共用。
typedef struct
{
    ipc_stats_t stats;           // 匿名共享記憶體的初始值全為 0。
    pthread_mutex_t stats_lock;  // 更新統計時不必鎖住 Session 表。
    pthread_mutex_t lock;  // 保護整張 Session 表的讀寫。
    pthread_mutex_t quota_locks[MAX_LOCK_SLOTS];  // 依使用者 ID 分配的配額鎖。
    session_entry_t entries[MAX_SESSIONS];  // 每一格保存一筆登入紀錄。
} shared_table_t;

// 新增一筆 Session。成功回傳 0，找不到空位時回傳 -1。
static int add(void *ctx, const session_entry_t *entry)
{
    // ctx（void *）由呼叫端傳入 store.ctx，指向 ipc_init 建立的共享表。
    // entry（const session_entry_t *）指向登入成功後建立的紀錄，包含 token、帳號 ID、角色與到期時間。

    shared_table_t *table = ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    int result = -1;  // 操作結果，預設 -1，成功後改為 0。
    pthread_mutex_lock(&table->lock); // 取得共享鎖，若其他行程或執行緒已持有這把鎖，就等待它釋放。
    time_t now = time(NULL);  // 本次掃描的基準時間，time(NULL) 取得目前的 Unix 秒數。
    // 逐格尋找可寫入的位置，找到第一個空位或過期紀錄就停止。
    for (int i = 0; i < MAX_SESSIONS; i++)
    {
        // 空位的到期時間是 0，已過期的位置也能重用。
        // 到期時間為 0 或已到期時，可以覆寫這一格。
        if (table->entries[i].expires_at <= now)
        {
            table->entries[i] = *entry;
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&table->lock); // 釋放鎖，讓其他等待中的 Worker 有機會取得鎖。
    return result;
}

// 依 token 查詢有效的 Session。找到時回傳 0，找不到或已過期時回傳 -1。
static int find(void *ctx, const char *token, session_entry_t *out)
{
    // ctx（void *）由呼叫端傳入 store.ctx，指向 ipc_init 建立的共享表。
    // token（const char *）要比對的登入憑證，正式請求由驗證模組從封包取出。
    // out（session_entry_t *，輸出）呼叫端提供的空間，查詢成功時寫入登入紀錄的副本。

    shared_table_t *table = ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    int result = -1;  // 操作結果，預設 -1，成功後改為 0。
    pthread_mutex_lock(&table->lock); // 取得共享鎖，若其他行程或執行緒已持有這把鎖，就等待它釋放。
    time_t now = time(NULL);  // 本次掃描的基準時間，time(NULL) 取得目前的 Unix 秒數。
    // 依序比對每筆登入紀錄，找到有效的 token 就停止。
    for (int i = 0; i < MAX_SESSIONS; i++)
    {
        session_entry_t *entry = &table->entries[i];  // 指向第 i 格，直接讀取共享表中的紀錄。
        // 只有尚未過期且 token 完全相同才算登入有效。
        if (entry->expires_at > now && strcmp(entry->token, token) == 0)
        {                  // strcmp 回傳 0 表示兩個字串相同。
            *out = *entry; // 在鎖內複製一份紀錄給呼叫端，解鎖後仍可讀取這份副本。
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&table->lock); // 釋放鎖，讓其他等待中的 Worker 有機會取得鎖。
    return result;
}

// 登出只清除指定 token。
static void remove_token(void *ctx, const char *token)
{
    // ctx（void *）由呼叫端傳入 store.ctx，指向 ipc_init 建立的共享表。
    // token（const char *）要比對的登入憑證，正式請求由驗證模組從封包取出。

    shared_table_t *table = ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    pthread_mutex_lock(&table->lock); // 取得共享鎖，若其他行程或執行緒已持有這把鎖，就等待它釋放。
    // 逐格找出要登出的 token，清掉一筆就停止。
    for (int i = 0; i < MAX_SESSIONS; i++)
    {
        // 只清除此 token，保留同帳號在其他裝置上的登入。
        if (strcmp(table->entries[i].token, token) == 0)
        {                                             // 比對完整 token，找出這次登入的紀錄。
            table->entries[i] = (session_entry_t){0}; // 將整筆紀錄歸零，讓這個位置可以再次使用。
            break;
        }
    }
    pthread_mutex_unlock(&table->lock); // 釋放鎖，讓其他等待中的 Worker 有機會取得鎖。
}

// 刪除帳號時，清除該帳號在所有裝置上的登入紀錄。
static void remove_user(void *ctx, int64_t user_id)
{
    // ctx（void *）由呼叫端傳入 store.ctx，指向 ipc_init 建立的共享表。
    // user_id（int64_t）要登出所有裝置的帳號 ID，例如管理員刪除帳號時指定的使用者。

    shared_table_t *table = ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    pthread_mutex_lock(&table->lock); // 取得共享鎖，若其他行程或執行緒已持有這把鎖，就等待它釋放。
    // 掃描整張表，因為同一帳號可能有多筆登入紀錄。
    for (int i = 0; i < MAX_SESSIONS; i++)
    {
        // 只要帳號 ID 相同，就清除該筆登入。
        if (table->entries[i].user_id == user_id)
            table->entries[i] = (session_entry_t){0}; // 將整筆紀錄歸零，讓這個位置可以再次使用。
    }
    pthread_mutex_unlock(&table->lock); // 釋放鎖，讓其他等待中的 Worker 有機會取得鎖。
}

int ipc_online_users(const session_store_t *store)
{
    // store（const session_store_t *）指向 ipc_init 填好的介面，透過 store->ctx 存取共享表。

    shared_table_t *table = store->ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    int64_t ids[MAX_SESSIONS];  // 已計入人數的帳號 ID，只有前 count 格有效。
    int count = 0;  // 目前已統計的不重複上線人數。
    pthread_mutex_lock(&table->lock); // 取得共享鎖，若其他行程或執行緒已持有這把鎖，就等待它釋放。
    time_t now = time(NULL);  // 本次掃描的基準時間，time(NULL) 取得目前的 Unix 秒數。
    // 逐格掃描共享表，統計不同的有效登入帳號。
    for (int i = 0; i < MAX_SESSIONS; i++)
    {
        session_entry_t *entry = &table->entries[i];  // 指向第 i 格，直接讀取共享表中的紀錄。
        // 跳過空位與已過期的紀錄。
        if (entry->expires_at <= now)
            continue;

        // 同一帳號登入多次，只算一人。
        int j = 0;  // 在已統計的 ID 清單中比對到的位置。
        // 還有 ID 沒比對且目前這筆不同時，繼續檢查下一筆。
        while (j < count && ids[j] != entry->user_id)
            j++;
        // 掃到清單尾端都沒找到相同 ID，才把這位使用者計入。
        if (j == count)
            ids[count++] = entry->user_id; // 先用目前的 count 當索引存入 ID，再把人數加一。
    }
    pthread_mutex_unlock(&table->lock); // 釋放鎖，讓其他等待中的 Worker 有機會取得鎖。
    return count;
}

// 例如 ID 1 和 33 都使用第 1 號鎖。兩人會輪流操作，但各自的用量仍分開計算。
void ipc_quota_lock(const session_store_t *store, int64_t user_id)
{
    // store（const session_store_t *）指向 ipc_init 填好的介面，透過 store->ctx 存取共享表。
    // user_id（int64_t）要更新配額的帳號 ID，通常取自登入身分或檔案擁有者。

    shared_table_t *table = store->ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    size_t slot = (uint64_t)user_id % MAX_LOCK_SLOTS;  // 使用者 ID 取餘數後對應的鎖索引。
    pthread_mutex_lock(&table->quota_locks[slot]); // 若其他 Worker 正在使用這把鎖，就等待。
}

void ipc_quota_unlock(const session_store_t *store, int64_t user_id)
{
    // store（const session_store_t *）指向 ipc_init 填好的介面，透過 store->ctx 存取共享表。
    // user_id（int64_t）必須與加鎖時的帳號 ID 相同，才能找到原本的鎖。

    shared_table_t *table = store->ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    size_t slot = (uint64_t)user_id % MAX_LOCK_SLOTS;  // 使用者 ID 取餘數後對應的鎖索引。
    pthread_mutex_unlock(&table->quota_locks[slot]); // 釋放同一把鎖，讓下一個 Worker 繼續。
}

// 建立共享記憶體與初始化鎖
int ipc_init(session_store_t *store)
{
    // store（session_store_t *，輸出）父行程傳入結構的位址，函式填入共享表位址和四個操作函式。

    // 匿名共享記憶體初始值全為 0，fork 後子行程會繼承。
    // NULL 讓系統選擇位址，大小剛好容納一張表，PROT_READ 和 PROT_WRITE 允許讀寫。
    shared_table_t *table = mmap(NULL, sizeof(*table), PROT_READ | PROT_WRITE,  // 指向所有 Worker 共用的 Session 表和配額鎖。
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0); // 父子行程共用這塊記憶體，不需開啟檔案。
    // 映射失敗時沒有可用的共享表，直接回傳錯誤。
    if (table == MAP_FAILED)
        return -1;

    pthread_mutexattr_t attr;  // 建立互斥鎖時使用的跨行程設定。
    pthread_mutexattr_init(&attr);                               // 初始化互斥鎖的屬性設定。
    pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED); // 允許不同行程共用這把鎖。
    pthread_mutex_init(&table->stats_lock, &attr); // 讓各行程輪流更新統計。
    pthread_mutex_init(&table->lock, &attr);                     // 依照上述設定，在共享表內建立互斥鎖。
    // 逐一初始化所有配額鎖，讓每個槽位都能跨行程使用。
    for (int i = 0; i < MAX_LOCK_SLOTS; i++)
        pthread_mutex_init(&table->quota_locks[i], &attr); // 沿用跨行程共享的設定。
    pthread_mutexattr_destroy(&attr);                      // 釋放設定物件，已建立的鎖仍可使用。

    // 接上 session.h 已定義的四個操作。
    *store = (session_store_t){
        .ctx = table, .add = add, .find = find, .remove = remove_token, .remove_user = remove_user};
    return 0;
}

void ipc_stats_add(const session_store_t *store, int delta, uint64_t requests, uint64_t bytes)
{
    // store（const session_store_t *）Worker 從啟動設定取得的共享介面。
    // delta（int）接入連線傳 1，關閉傳 -1，單純收送資料傳 0。
    // requests（uint64_t）收齊一個請求傳 1，其他情況傳 0。
    // bytes（uint64_t）本次 recv 或 send 實際成功傳輸的位元組數。
    // 獨立網路測試可自行提供 Session 介面，其 ctx 沒有 IPC 統計欄位。
    if (store->add != add)
        return;

    shared_table_t *table = store->ctx;  // 父行程建立的共享表。
    pthread_mutex_lock(&table->stats_lock);  // 避免兩個 Worker 同時改寫同一數值。
    table->stats.active_connections += delta;
    table->stats.total_requests += requests;
    table->stats.total_bytes_transferred += bytes;
    pthread_mutex_unlock(&table->stats_lock);  // 更新完成，讓其他行程讀寫。
}

ipc_stats_t ipc_stats_get(const session_store_t *store)
{
    // store（const session_store_t *）由 ipc_init 建立的共享介面。
    shared_table_t *table = store->ctx;  // 所有 Worker 累計數值的位置。
    pthread_mutex_lock(&table->stats_lock);  // 讀取期間暫停更新，取得同一時刻的三個數值。
    ipc_stats_t stats = table->stats;  // 複製一份，解鎖後仍能安全讀取。
    pthread_mutex_unlock(&table->stats_lock);  // 讀完立即解鎖。
    return stats;
}

// 釋放共享記憶體
void ipc_destroy(session_store_t *store)
{
    // store（session_store_t *）父行程傳入先前初始化的介面，用來找到要釋放的共享表。

    shared_table_t *table = store->ctx;  // 指向所有 Worker 共用的 Session 表和配額鎖。
    pthread_mutex_destroy(&table->stats_lock); // 所有 Worker 已停止，釋放統計鎖。
    pthread_mutex_destroy(&table->lock); // 所有 Worker 結束後，銷毀互斥鎖。
    // 逐一銷毀配額鎖，完成後才能解除記憶體映射。
    for (int i = 0; i < MAX_LOCK_SLOTS; i++)
        pthread_mutex_destroy(&table->quota_locks[i]); // 解除映射前逐一銷毀配額鎖。
    munmap(table, sizeof(*table));                     // 解除記憶體映射，之後不可再透過 table 存取資料。
}
