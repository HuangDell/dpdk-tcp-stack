#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>

#include <stdio.h>
#include <arpa/inet.h>
#include "protocols/protocol_parser.h"
#include "protocols/protocol_handler.h"
#include "apps/udp_app.h"
#include "utils/arp_table.h"
#include <signal.h>

#define NUM_MBUFS (4096-1)

#define BURST_SIZE	32

extern parse_result_t ethernet_parser(struct proto_context *ctx);
extern parse_result_t ipv4_parser(struct proto_context *ctx);
extern parse_result_t icmp_parser(struct proto_context *ctx);
extern parse_result_t udp_parser(struct proto_context *ctx);
extern parse_result_t tcp_parser(struct proto_context *ctx);
extern parse_result_t arp_parser(struct proto_context *ctx);

extern handle_result_t arp_handler(struct rte_mempool *mbuf_pool, struct proto_context *ctx);
extern handle_result_t icmp_handler(struct rte_mempool *mbuf_pool, struct proto_context *ctx);
extern handle_result_t udp_handler(struct rte_mempool *mbuf_pool, struct proto_context *ctx);


int gDpdkPortId = 0;

static const struct rte_eth_conf port_conf_default = {
	.rxmode = {.max_rx_pkt_len = RTE_ETHER_MAX_LEN }
};

static void ng_init_port(struct rte_mempool *mbuf_pool) {

	uint16_t nb_sys_ports= rte_eth_dev_count_avail(); //
	if (nb_sys_ports == 0) {
		rte_exit(EXIT_FAILURE, "No Supported eth found\n");
	}

	struct rte_eth_dev_info dev_info;
	rte_eth_dev_info_get(gDpdkPortId, &dev_info); //
	
	const int num_rx_queues = 1;
	const int num_tx_queues = 1;
	struct rte_eth_conf port_conf = port_conf_default;
	rte_eth_dev_configure(gDpdkPortId, num_rx_queues, num_tx_queues, &port_conf);


	if (rte_eth_rx_queue_setup(gDpdkPortId, 0 , 1024, 
		rte_eth_dev_socket_id(gDpdkPortId),NULL, mbuf_pool) < 0) {

		rte_exit(EXIT_FAILURE, "Could not setup RX queue\n");

	}

	if (rte_eth_tx_queue_setup(gDpdkPortId, 0 , 1024, 
		rte_eth_dev_socket_id(gDpdkPortId), NULL) < 0) {
		
		rte_exit(EXIT_FAILURE, "Could not setup TX queue\n");
	}


	if (rte_eth_dev_start(gDpdkPortId) < 0 ) {
		rte_exit(EXIT_FAILURE, "Could not start\n");
	}

}

static void register_all_parsers(void) {
    // L2层解析器
    register_protocol_parser("ethernet", PROTO_LAYER_L2, 0, ethernet_parser, 100);

    // L3层解析器
    register_protocol_parser("arp", PROTO_LAYER_L3, RTE_ETHER_TYPE_ARP, arp_parser, 100);
    register_protocol_parser("ipv4", PROTO_LAYER_L3, RTE_ETHER_TYPE_IPV4, ipv4_parser, 100);
    
    // L4层解析器
    register_protocol_parser("icmp", PROTO_LAYER_L4, IPPROTO_ICMP, icmp_parser, 100);
    register_protocol_parser("udp", PROTO_LAYER_L4, IPPROTO_UDP, udp_parser, 100);
    register_protocol_parser("tcp", PROTO_LAYER_L4, IPPROTO_TCP, tcp_parser, 100);
}

static void register_all_handlers(void) {
    register_protocol_handler("arp",RTE_ETHER_TYPE_ARP,arp_handler,100);
    register_protocol_handler("icmp",IPPROTO_ICMP,icmp_handler,100);
    register_protocol_handler("udp",IPPROTO_UDP,udp_handler,100);

}

static void create_applications(void){
    udp_application_init();
    create_udp_helloworld_application();
}

static void signal_handler(int sig)
{
    printf("Signal %d received\n", sig);
    // 在信号处理函数中调用清理
    udp_socket_cleanup();
    exit(0);  // 正常退出，这样atexit函数也会被调用
}

void packet_handler_main_loop(struct rte_mempool *mbuf_pool,uint16_t port_id) {
    struct rte_mbuf *mbufs[BURST_SIZE];
    
    printf("Starting packet handler with protocol parser framework\n");
    
    while (1) {
        unsigned num_recvd = rte_eth_rx_burst(port_id, 0, mbufs, BURST_SIZE);
        
        for (unsigned i = 0; i < num_recvd; i++) {
            printf("\n--- Handle packet %u ---\n", i);
            struct proto_context *result = parse_packet(mbufs[i]);
            
            switch (result->result) {
                case PARSE_SUCCESS:
                case PARSE_STOP:
                    handle_result_t handle_result = handle_packet(mbuf_pool,result);
                    break;
                case PARSE_ERROR:
                    printf("Parse error occurred\n");
                    break;
                case PARSE_INSUFFICIENT:
                    printf("Insufficient data\n");
                    break;
                default:
                    printf("Unknown parse result\n");
                    break;
            }

            destroy_proto_context(result);
            rte_pktmbuf_free(mbufs[i]);
        }
    }
}

int main(int argc, char *argv[]) {

	if (rte_eal_init(argc, argv) < 0) {
		rte_exit(EXIT_FAILURE, "Error with EAL init\n");
		
	}

	struct rte_mempool *mbuf_pool = rte_pktmbuf_pool_create("mbuf pool", NUM_MBUFS,
		256, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (mbuf_pool == NULL) {
		rte_exit(EXIT_FAILURE, "Could not create mbuf pool\n");
	}

	ng_init_port(mbuf_pool);

	if (protocol_parser_init() < 0) {
        rte_exit(EXIT_FAILURE, "Failed to initialize protocol parser\n");
    }

	if (protocol_handler_init() < 0) {
        rte_exit(EXIT_FAILURE, "Failed to initialize protocol handler\n");
    }

    // if (arp_table_init())
    // {
    //     rte_exit(EXIT_FAILURE, "Failed to initialize arp table\n");
    // }

    // 注册所有协议解析器
    register_all_parsers();

    register_all_handlers();
    
    // 注册清理函数
    atexit(protocol_parser_cleanup);

    // 创建应用程序
    create_applications();

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // 启动处理循环
    packet_handler_main_loop(mbuf_pool,gDpdkPortId);


}




