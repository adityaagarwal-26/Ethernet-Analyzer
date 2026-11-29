
#ifndef ETHERNET_H
#define ETHERNET_H

#include <stdint.h>
#include <stddef.h>

#define ETHERNET_HEADER_SIZE 14

typedef struct {
    uint8_t destination_mac[6];
    uint8_t source_mac[6];
    uint16_t ether_type;
} EthernetHeader;

void parse_ethernet(const uint8_t *packet, size_t length);

#endif
