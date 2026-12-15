#ifndef OMNILINK_IPC_H
#define OMNILINK_IPC_H

#include "session.h"

// 父行程在 fork 前初始化，等所有子行程結束後再釋放。
// 建立共享表並設定操作函式。成功回傳 0，映射失敗回傳 -1。
int ipc_init(session_store_t *store);
// 只計算有有效 Session 的不同帳號，同一帳號登入兩台裝置仍算一人。
int ipc_online_users(const session_store_t *store);

// 同一位使用者的配額操作共用一把鎖。取得後必須用相同的 user_id 解鎖。
void ipc_quota_lock(const session_store_t *store, int64_t user_id);
void ipc_quota_unlock(const session_store_t *store, int64_t user_id);

// 銷毀鎖並解除映射，之後不可再使用這個 store。
void ipc_destroy(session_store_t *store);

#endif
