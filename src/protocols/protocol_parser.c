// protocol_parser.c
#include <rte_malloc.h>
#include <string.h>
#include <stdio.h>
#include "protocols/protocol_parser.h"
#include "utils/log.h"

static struct parse_engine g_engine = {0};

// 统计信息
struct parse_stats {
    uint64_t total_packets;
    uint64_t successful_parses;
    uint64_t parse_errors;
    uint64_t insufficient_data;
    uint64_t parser_calls[MAX_PARSERS];
} g_stats = {0};

// 初始化解析引擎
int protocol_parser_init(void) {
    if (g_engine.initialized) {
        return 0;
    }
    
    memset(&g_engine, 0, sizeof(g_engine));
    memset(&g_stats, 0, sizeof(g_stats));
    g_engine.initialized = 1;
    
    DEBUG_PRINT("Protocol parser engine initialized\n");
    return 0;
}

// 清理解析引擎
void protocol_parser_cleanup(void) {
    print_parse_stats();
    g_engine.initialized = 0;
}

// 注册协议解析器
int register_protocol_parser(const char *name, proto_layer_t layer, uint16_t proto_id,
                            protocol_parser_func_t parse_func, void *user_data, uint32_t priority) {
    if (!g_engine.initialized || !name || !parse_func) {
        return -1;
    }
    
    if (g_engine.parser_count >= MAX_PARSERS) {
        printf("Error: Maximum number of parsers reached\n");
        return -2;
    }
    
    // 检查是否已存在同名解析器
    for (uint32_t i = 0; i < g_engine.parser_count; i++) {
        if (strcmp(g_engine.parsers[i].name, name) == 0) {
            printf("Error: Parser '%s' already exists\n", name);
            return -3;
        }
    }
    
    struct protocol_parser *parser = &g_engine.parsers[g_engine.parser_count];
    strncpy(parser->name, name, MAX_PROTOCOL_NAME - 1);
    parser->name[MAX_PROTOCOL_NAME - 1] = '\0';
    parser->layer = layer;
    parser->proto_id = proto_id;
    parser->parse_func = parse_func;
    parser->user_data = user_data;
    parser->priority = priority;
    parser->enabled = 1;
    
    g_engine.parser_count++;
    
    // 按优先级排序 (简单冒泡排序)
    for (uint32_t i = g_engine.parser_count - 1; i > 0; i--) {
        if (g_engine.parsers[i].priority < g_engine.parsers[i-1].priority) {
            struct protocol_parser temp = g_engine.parsers[i];
            g_engine.parsers[i] = g_engine.parsers[i-1];
            g_engine.parsers[i-1] = temp;
        } else {
            break;
        }
    }
    
    DEBUG_PRINT("Registered parser '%s' for layer %d, proto_id 0x%x", name, layer, proto_id);
    return 0;
}

// 创建协议上下文
struct proto_context *create_proto_context(struct rte_mbuf *mbuf) {
    if (!mbuf) return NULL;
    
    struct proto_context *ctx = rte_zmalloc("proto_context", sizeof(struct proto_context), 0);
    if (!ctx) return NULL;
    
    ctx->mbuf = mbuf;
    ctx->data = rte_pktmbuf_mtod(mbuf, uint8_t*);
    ctx->offset = 0;
    ctx->remaining = mbuf->data_len;
    ctx->layer = PROTO_LAYER_L2;
    ctx->proto_id = 0;
    ctx->flags = 0;
    ctx->result = PARSE_SUCCESS;
    memset(ctx->layer_data, 0, sizeof(ctx->layer_data));
    
    return ctx;
}

// 销毁协议上下文
void destroy_proto_context(struct proto_context *ctx) {
    if (ctx) {
        rte_free(ctx);
    }
}

// 推进上下文指针
int advance_context(struct proto_context *ctx, uint32_t bytes) {
    if (!ctx || bytes > ctx->remaining) {
        return -1;
    }
    
    ctx->data += bytes;
    ctx->offset += bytes;
    ctx->remaining -= bytes;
    return 0;
}

// 获取层数据
void *get_layer_data(struct proto_context *ctx, proto_layer_t layer) {
    if (!ctx || layer > 7) return NULL;
    return ctx->layer_data[layer];
}

// 设置层数据
void set_layer_data(struct proto_context *ctx, proto_layer_t layer, void *data) {
    if (ctx && layer <= 7) {
        ctx->layer_data[layer] = data;
    }
}


// 解析数据包
struct proto_context *parse_packet(struct rte_mbuf *mbuf) {
    if (!g_engine.initialized || !mbuf) {
        return NULL;
    }
    
    g_stats.total_packets++;
    
    struct proto_context *ctx = create_proto_context(mbuf);
    if (!ctx) {
        g_stats.parse_errors++;
        return NULL;
    }
    
    ctx->result = PARSE_SUCCESS;
    
    // 逐层解析
    for (proto_layer_t current_layer = PROTO_LAYER_L2; current_layer <= PROTO_LAYER_L7; current_layer++) {
        if (ctx->remaining == 0) break;
        
        ctx->layer = current_layer;
        parse_result_t layer_result = PARSE_SKIP;
        
        // 尝试当前层的所有解析器
        for (uint32_t i = 0; i < g_engine.parser_count; i++) {
            struct protocol_parser *parser = &g_engine.parsers[i];
            
            if (!parser->enabled || parser->layer != current_layer) {
                continue;
            }
            
            // 检查协议ID匹配 (0表示通用解析器)
            if (parser->proto_id != 0 && parser->proto_id != ctx->proto_id) {
                continue;
            }
            
            // 调用解析器
            g_stats.parser_calls[i]++;
            layer_result = parser->parse_func(ctx, parser->user_data);
            
            if (layer_result == PARSE_SUCCESS || layer_result == PARSE_STOP) {
                break; // 解析成功，跳出当前层的解析器循环
            } else if (layer_result == PARSE_ERROR) {
                ctx->result = PARSE_ERROR;
                goto cleanup;
            } else if (layer_result == PARSE_INSUFFICIENT) {
                ctx->result  = PARSE_INSUFFICIENT;
                goto cleanup;
            }
            // PARSE_SKIP: 继续尝试下一个解析器
        }
        
        if (layer_result == PARSE_STOP) {
            ctx->result  = PARSE_STOP;
            break;
        }
        
        if (layer_result == PARSE_SKIP) {
            // 当前层没有找到合适的解析器，停止解析
            break;
        }
    }
    
    if (ctx->result == PARSE_SUCCESS || ctx->result  == PARSE_STOP) {
        g_stats.successful_parses++;
    } else if (ctx->result == PARSE_INSUFFICIENT) {
        g_stats.insufficient_data++;
    } else {
        g_stats.parse_errors++;
    }
    
cleanup:
    // destroy_proto_context(ctx);
    return ctx;
}

// 打印统计信息
void print_parse_stats(void) {
    printf("\n=== Protocol Parser Statistics ===\n");
    printf("Total packets:     %lu\n", g_stats.total_packets);
    printf("Successful parses: %lu\n", g_stats.successful_parses);
    printf("Parse errors:      %lu\n", g_stats.parse_errors);
    printf("Insufficient data: %lu\n", g_stats.insufficient_data);
    
    printf("\nParser call statistics:\n");
    for (uint32_t i = 0; i < g_engine.parser_count; i++) {
        if (g_stats.parser_calls[i] > 0) {
            printf("  %-20s: %lu calls\n", g_engine.parsers[i].name, g_stats.parser_calls[i]);
        }
    }
    printf("===================================\n");
}