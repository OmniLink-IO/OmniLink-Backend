CC      := gcc
AR      := ar
CFLAGS  := -Wall -Wextra -g -O2 -I. -Ilib -Iserver -Igateway
PICFLAGS := -fPIC

BUILD_DIR := build

# 輸出目標
LIB_STATIC := $(BUILD_DIR)/libomnilink.a
LIB_SHARED := $(BUILD_DIR)/libomnilink.so
SERVER_BIN := omnilink_server
CLIENT_BIN := omnilink_client
GATEWAY_BIN := omnilink_gateway

# 原始碼清單
LIB_SRCS := $(wildcard lib/*.c)
SERVER_SRCS := $(wildcard server/*.c server/handlers/*.c)
CLIENT_SRCS := $(wildcard client/*.c)
GATEWAY_SRCS := $(wildcard gateway/*.c)

# 對應的 .o 檔（統一放在 build/ 下）
LIB_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
SERVER_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(SERVER_SRCS))
CLIENT_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(CLIENT_SRCS))
GATEWAY_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(GATEWAY_SRCS))

# 連結函式庫
BASE_LIBS   := -lpthread -lrt
SERVER_LIBS := -lsqlite3 -lssl -lcrypto -lcurl -lcrypt $(BASE_LIBS)
CLIENT_LIBS := -lssl -lcrypto $(BASE_LIBS)
GATEWAY_LIBS := $(BASE_LIBS)

# Redis 選配（安裝 libhiredis-dev 後可用 make server ENABLE_REDIS=1 開啟）
ifeq ($(ENABLE_REDIS),1)
    CFLAGS      += -DENABLE_REDIS
    SERVER_LIBS += -lhiredis
endif

.PHONY: all lib server client gateway clean

# 建置所有目標（需等 client 與 gateway 都有 main() 後再跑 make all）
all: lib server client gateway

# 只建置共用函式庫 (.a 與 .so)
lib: $(LIB_STATIC) $(LIB_SHARED)

# 單獨建置各執行檔
server: $(SERVER_BIN)
client: $(CLIENT_BIN)
gateway: $(GATEWAY_BIN)

# 靜態函式庫 libomnilink.a
$(LIB_STATIC): $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

# 動態函式庫 libomnilink.so
$(LIB_SHARED): $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(CC) -shared -o $@ $^

# 核心 Multi-Process Server
$(SERVER_BIN): $(SERVER_OBJS) $(LIB_STATIC)
	$(CC) $(CFLAGS) -o $@ $(SERVER_OBJS) $(LIB_STATIC) $(SERVER_LIBS)

# Multi-threaded 壓測 Client
$(CLIENT_BIN): $(CLIENT_OBJS) $(LIB_STATIC)
	$(CC) $(CFLAGS) -o $@ $(CLIENT_OBJS) $(LIB_STATIC) $(CLIENT_LIBS)

# RESTful API Gateway
$(GATEWAY_BIN): $(GATEWAY_OBJS) $(LIB_STATIC)
	$(CC) $(CFLAGS) -o $@ $(GATEWAY_OBJS) $(LIB_STATIC) $(GATEWAY_LIBS)

# 編譯 lib/*.c（加上 -fPIC 供靜態與動態函式庫共用）
$(BUILD_DIR)/lib/%.o: lib/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(PICFLAGS) -c $< -o $@

# 編譯其餘 .c 檔
$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

# 清除編譯產物
clean:
	rm -rf $(BUILD_DIR) $(SERVER_BIN) $(CLIENT_BIN) $(GATEWAY_BIN)
