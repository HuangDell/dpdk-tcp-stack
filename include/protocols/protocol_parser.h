// protocol_parser.h
#ifndef PROTOCOL_PARSER_H
#define PROTOCOL_PARSER_H

#include <rte_mbuf.h>
#include <stdint.h>

#define MAX_PROTOCOL_NAME 32
#define MAX_PARSERS 64

// 协议层级定义
typedef enum {
    PROTO_LAYER_L2 = 2,     // 数据链路层 (Ethernet)
    PROTO_LAYER_L3 = 3,     // 网络层 (IP, ARP, etc.)
    PROTO_LAYER_L4 = 4,     // 传输层 (TCP, UDP, ICMP, etc.)
    PROTO_LAYER_L5 = 5,     // 会话层
    PROTO_LAYER_L7 = 7,     // 应用层 (HTTP, DNS, etc.)
} proto_layer_t;

// 解析结果状态
typedef enum {
    PARSE_SUCCESS = 0,      // 解析成功，继续下一层
    PARSE_STOP = 1,         // 解析成功，停止解析
    PARSE_SKIP = 2,         // 跳过当前协议，尝试其他解析器
    PARSE_ERROR = -1,       // 解析错误
    PARSE_INSUFFICIENT = -2  // 数据不足
} parse_result_t;

// 协议上下文结构
struct proto_context {
    struct rte_mbuf *mbuf;          // 原始mbuf
    uint8_t *data;                  // 当前解析位置
    uint32_t offset;                // 从mbuf开始的偏移量
    uint32_t remaining;             // 剩余数据长度
    proto_layer_t layer;            // 当前解析层级
    uint16_t proto_id;              // 上层协议指示的协议ID
    void *layer_data[8];            // 各层解析结果存储
    uint64_t flags;                 // 解析标志位
    parse_result_t result;
};

// 协议解析器函数类型
typedef parse_result_t (*protocol_parser_func_t)(struct proto_context *ctx, void *user_data);

// 协议解析器结构
struct protocol_parser {
    char name[MAX_PROTOCOL_NAME];           // 解析器名称
    proto_layer_t layer;                    // 所属层级
    uint16_t proto_id;                      // 协议ID (0表示通用解析器)
    protocol_parser_func_t parse_func;      // 解析函数
    void *user_data;                        // 用户数据
    uint32_t priority;                      // 优先级 (数值越小优先级越高)
    uint8_t enabled;                        // 是否启用
};

// 解析引擎
struct parse_engine {
    struct protocol_parser parsers[MAX_PARSERS];
    uint32_t parser_count;
    uint8_t initialized;
};

// 核心API
int protocol_parser_init(void);
void protocol_parser_cleanup(void);
int register_protocol_parser(const char *name, proto_layer_t layer, uint16_t proto_id,
                            protocol_parser_func_t parse_func, void *user_data, uint32_t priority);
int unregister_protocol_parser(const char *name);
struct proto_context *parse_packet(struct rte_mbuf *mbuf);
void print_parse_stats(void);

// 辅助函数
struct proto_context *create_proto_context(struct rte_mbuf *mbuf);
void destroy_proto_context(struct proto_context *ctx);
int advance_context(struct proto_context *ctx, uint32_t bytes);
void *get_layer_data(struct proto_context *ctx, proto_layer_t layer);
void set_layer_data(struct proto_context *ctx, proto_layer_t layer, void *data);

#endif