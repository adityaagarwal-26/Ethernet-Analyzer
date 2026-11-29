
#ifndef FILTER_H
#define FILTER_H

#include <stdint.h>
#include <stddef.h>

typedef enum {
    FILTER_ALL,
    FILTER_TCP,
    FILTER_UDP,
    FILTER_ARP,
    FILTER_IPV4
} PacketFilter;

int packet_matches_filter(
    const uint8_t *packet,
    size_t length,
    PacketFilter filter
);

#endif
