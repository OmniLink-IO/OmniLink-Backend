#include "ipc.h"
#include <assert.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
    // main(void) 不接收命令列參數，測試資料由程式自行準備。

    // 父行程新增一筆登入紀錄。
    session_store_t store;  // 共享表位址與操作 Session 的函式指標。
    assert(ipc_init(&store) == 0);  // 確認初始化成功。若條件不成立，assert 會中止測試。
    session_entry_t user = {  // 父行程建立的 Alice 測試登入紀錄。
        .token = "alice", .user_id = 1, .expires_at = time(NULL) + 60  // 這筆測試紀錄在 60 秒後過期。
    };
    assert(store.add(store.ctx, &user) == 0);
    assert(ipc_online_users(&store) == 1);

    // 子行程讀取父行程的紀錄，然後登出。
    pid_t pid = fork();  // fork 的回傳值，父行程取得子行程 ID，子行程取得 0。
    assert(pid >= 0);  // fork 失敗會回傳 -1。
    // 只有子行程會拿到 0，負責驗證能否讀取並移除父行程建立的 Session。
    if (pid == 0) {
        session_entry_t found;  // 子行程依 token 查到的登入紀錄副本。
        assert(store.find(store.ctx, "alice", &found) == 0);
        assert(found.user_id == 1);
        printf("子行程查到 Alice，上線人數 = %d\n", ipc_online_users(&store));
        store.remove(store.ctx, "alice");  // 透過函式指標呼叫 ipc.c 的 remove_token。
        return 0;
    }

    // 等子行程結束後，確認父行程也看得到變更。
    int status;  // waitpid 寫入的子行程結束狀態。
    assert(waitpid(pid, &status, 0) == pid);  // 父行程等待指定子行程結束，將結束狀態存入 status。
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);  // 先確認子行程正常結束，再檢查退出碼是否為 0。
    assert(ipc_online_users(&store) == 0);
    puts("父行程確認 Alice 已登出，上線人數 = 0");
    ipc_destroy(&store);  // 由父行程清理共享資源。
    puts("IPC 測試通過");
    return 0;
}
