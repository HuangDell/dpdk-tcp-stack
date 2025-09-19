#include "protocols/protocol_handler.h"
#include "utils/log.h"



static struct handle_engine g_engine = {0};
int protocol_handler_init(void)
{
    if(g_engine.initialized){
        return 0;
    }
    memset(&g_engine, 0, sizeof(g_engine));
    g_engine.initialized = 1;
    DEBUG_PRINT("Protocol handle engine initialized\n");
    return 0;
}

void protocol_handler_cleanup(void)
{
    g_engine.initialized = 0;
}

int register_protocol_handler(const char *name, uint16_t proto_id, protocol_handler_func_t handle_func, void *user_data, uint32_t priority)
{
    if (!g_engine.initialized || !name || !handle_func) {
        return -1;
    }

    if (g_engine.handle_count >= MAX_HADLERS) {
        printf("Error: Maximum number of handlers reached\n");
        return -2;
    }

    for (uint32_t i = 0; i < g_engine.handle_count; i++) {
        if (strcmp(g_engine.handlers[i].name, name) == 0) {
            printf("Error: Handle '%s' already exists\n", name);
            return -3;
        }
    }

    struct protocol_handler *handler = &g_engine.handlers[g_engine.handle_count];
    strncpy(handler->name, name, MAX_PROTOCOL_NAME - 1);
    handler->name[MAX_PROTOCOL_NAME - 1] = '\0';
    handler->proto_id = proto_id;
    handler->handle_func = handle_func;
    handler->user_data = user_data;
    handler->priority = priority;
    handler->enabled = 1;

    g_engine.handle_count++;

    // 按优先级排序 (简单冒泡排序)
    for (uint32_t i = g_engine.handle_count - 1; i > 0; i--) {
        if (g_engine.handlers[i].priority < g_engine.handlers[i-1].priority) {
            struct protocol_handler temp = g_engine.handlers[i];
            g_engine.handlers[i] = g_engine.handlers[i-1];
            g_engine.handlers[i-1] = temp;
        } else {
            break;
        }
    }

    DEBUG_PRINT("Registered handler '%s', proto_id 0x%x\n", name, proto_id);
    return 0;
}

handle_result_t handle_packet(struct rte_mempool *mbuf_pool, struct proto_context *ctx)
{
    if (!g_engine.initialized || !mbuf_pool || !ctx) {
        DEBUG_PRINT("Handle packet error");
        return HANDLE_ERROR;
    }

    handle_result_t result = HANDLE_SUCCESS;

    for (uint32_t i = 0; i < g_engine.handle_count; i++) {
        struct protocol_handler *handler = &g_engine.handlers[i];
        
        if (!handler->enabled) {
            continue;
        }
        
        // 检查协议ID匹配 (0表示通用解析器)
        if (handler->proto_id != 0 && handler->proto_id != ctx->proto_id) {
            continue;
        }

        ctx->data -= ctx->offset;
        // 调用解析器
        result = handler->handle_func(mbuf_pool, ctx, NULL);

        if(result == HANDLE_SUCCESS || result == HANDLE_ERROR)
            break;
    }
    
    return HANDLE_SUCCESS;
}
