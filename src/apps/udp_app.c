#include "protocols/udp.h"
#include <rte_malloc.h>
extern uint32_t localIP;

void udp_application_init(){
    udp_socket_init();
}
// 本质上是一个udp的回调函数
static int udp_helloworld_application(udp_socket_t *sock,
                                      uint8_t *data, uint16_t len,
                                      struct proto_context *ctx)
{
    char message[]="Hello UDP ABCDEFGHIJKLMNOPQRSTUVWXZY";
    size_t length = strlen(message);
    ctx->payload = rte_zmalloc("udp_message",length,0);
    rte_memcpy(ctx->payload,message,length);
    ctx->payload_len = length;
}

void create_udp_helloworld_application(){
    udp_socket_create(8080,localIP,&udp_helloworld_application);
}