#ifndef UDP_APP_H
#define UDP_APP_H

#include <stdint.h>
#include <stddef.h>
#include "protocols/udp.h"

void udp_application_init(void);


static int udp_helloworld_application(udp_socket_t *sock,
                              uint8_t *data, 
                              uint16_t len,
                              struct proto_context *ctx);


void create_udp_helloworld_application(void);

#endif /* UDP_HELLOWORLD_H */