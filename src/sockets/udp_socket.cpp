#include "udp_socket.h"

udp_socket_t udp_socket_create(void) {
    
    for (int i = 0; i < MAX_UDP_SOCKETS; i++) {
        if (!g_udp_sockets[i].active) {
            memset(&g_udp_sockets[i], 0, sizeof(struct udp_socket));
            g_udp_sockets[i].active = 1;
            
            printf("Created UDP socket %d\n", i);
            return i;
        }
    }
    
    return -1;  // 没有可用socket
}

int udp_bind(udp_socket_t sock, uint16_t local_port) {
    if (sock < 0 || sock >= MAX_UDP_SOCKETS || !g_udp_sockets[sock].active) {
        return -1;
    }
    
    // 检查端口是否已被使用
    for (int i = 0; i < MAX_UDP_SOCKETS; i++) {
        if (i != sock && g_udp_sockets[i].active && 
            g_udp_sockets[i].bound && g_udp_sockets[i].local_port == local_port) {
            return -2;  // 端口已占用
        }
    }
    
    g_udp_sockets[sock].local_port = local_port;
    g_udp_sockets[sock].bound = 1;
    
    printf("UDP socket %d bound to port %u\n", sock, local_port);
    return 0;
}

int udp_sendto(udp_socket_t sock, const void* data, uint16_t len,
               uint32_t dst_ip, uint16_t dst_port) {
    if (sock < 0 || sock >= MAX_UDP_SOCKETS || !g_udp_sockets[sock].active) {
        return -1;
    }
    
    struct udp_socket* socket = &g_udp_sockets[sock];
    
    // 如果没有绑定端口，使用动态端口
    if (!socket->bound) {
        static uint16_t next_port = 32768;
        socket->local_port = next_port++;
        socket->bound = 1;
    }
    
    // 使用简单发送接口
    struct udp_endpoint src = {
        .ip_addr = g_local_endpoint.ip_addr,
        .port = socket->local_port,
        .mac_addr = g_local_endpoint.mac_addr
    };
    
    struct udp_endpoint dst = {
        .ip_addr = dst_ip,
        .port = dst_port,
        .mac_addr = {{0}}  // 需要ARP解析
    };
    
    return udp_send(&src, &dst, data, len);
}

// UDP数据包处理函数（在主处理循环中调用）
void udp_packet_input(struct rte_mbuf* pkt, struct proto_context* ctx) {
    if (!ctx->has_udp) {
        return;
    }
    
    uint32_t src_ip = ctx->ipv4_hdr->src_addr;
    uint16_t src_port = rte_be_to_cpu_16(ctx->udp_hdr->src_port);
    uint16_t dst_port = rte_be_to_cpu_16(ctx->udp_hdr->dst_port);
    
    // 查找绑定到目标端口的socket
    struct udp_socket* target_socket = NULL;
    udp_socket_t target_sock = -1;
    
    for (int i = 0; i < MAX_UDP_SOCKETS; i++) {
        if (g_udp_sockets[i].active && g_udp_sockets[i].bound &&
            g_udp_sockets[i].local_port == dst_port) {
            target_socket = &g_udp_sockets[i];
            target_sock = i;
            break;
        }
    }
    
    if (!target_socket) {
        return;  // 没有绑定的socket
    }
    
    // 提取UDP载荷
    uint8_t* udp_data = (uint8_t*)(ctx->udp_hdr + 1);
    uint16_t udp_len = rte_be_to_cpu_16(ctx->udp_hdr->dgram_len) - sizeof(struct rte_udp_hdr);
    
    // 如果有回调函数，直接调用
    if (target_socket->recv_callback) {
        target_socket->recv_callback(target_sock, udp_data, udp_len, src_ip, src_port);
        return;
    }
    
    // 否则缓存到接收缓冲区
    uint8_t next_head = (target_socket->rx_head + 1) % 16;
    if (next_head != target_socket->rx_tail) {  // 缓冲区未满
        struct udp_packet* rx_pkt = &target_socket->rx_buffer[target_socket->rx_head];
        rx_pkt->src_ip = src_ip;
        rx_pkt->src_port = src_port;
        rx_pkt->data_len = udp_len;
        memcpy(rx_pkt->data, udp_data, udp_len);
        
        target_socket->rx_head = next_head;
    }
}

int udp_recvfrom(udp_socket_t sock, void* buffer, uint16_t buffer_size,
                 uint32_t* src_ip, uint16_t* src_port) {
    if (sock < 0 || sock >= MAX_UDP_SOCKETS || !g_udp_sockets[sock].active) {
        return -1;
    }
    
    struct udp_socket* socket = &g_udp_sockets[sock];
    
    // 检查是否有数据
    if (socket->rx_head == socket->rx_tail) {
        return 0;  // 无数据可读
    }
    
    struct udp_packet* rx_pkt = &socket->rx_buffer[socket->rx_tail];
    socket->rx_tail = (socket->rx_tail + 1) % 16;
    
    uint16_t copy_len = (rx_pkt->data_len > buffer_size) ? buffer_size : rx_pkt->data_len;
    memcpy(buffer, rx_pkt->data, copy_len);
    
    if (src_ip) *src_ip = rx_pkt->src_ip;
    if (src_port) *src_port = rx_pkt->src_port;
    
    return copy_len;
}