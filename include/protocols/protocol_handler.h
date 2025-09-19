// protocol_handler.h
#ifndef PROTOCOL_HANDLER_H
#define PROTOCOL_HANDLER_H 

#include <rte_mbuf.h>
#include "protocol_parser.h"

#define MAX_HADLERS 64

typedef enum {
    HANDLE_SUCCESS = 0,      // 处理成功，继续下一层
    HANDLE_ERROR = -1,       // 处理错误
} handle_result_t;

typedef handle_result_t (*protocol_handler_func_t)(struct rte_mempool *mbuf_pool, struct proto_context *ctx, void *user_data);

struct protocol_handler {
    char name[MAX_PROTOCOL_NAME];           // 处理名称
    uint16_t proto_id;                      // 协议ID (0表示通用解析器)
    protocol_handler_func_t handle_func;      // 解析函数
    void *user_data;                        // 用户数据
    uint32_t priority;                      // 优先级 (数值越小优先级越高)
    uint8_t enabled;                        // 是否启用
};

struct handle_engine {
    struct protocol_handler handlers[MAX_HADLERS];
    uint32_t handle_count;
    uint8_t initialized;
};

int protocol_handler_init(void);
void protocol_handler_cleanup(void);
int register_protocol_handler(const char *name, uint16_t proto_id,
                            protocol_handler_func_t handle_func, void *user_data, uint32_t priority);



handle_result_t handle_packet(struct rte_mempool *mbuf_pool, struct proto_context *ctx);

#endif
