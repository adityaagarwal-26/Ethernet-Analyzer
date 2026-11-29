
#include <stdint.h>
#include <stddef.h>
#include "filter.h"

int packet_matches_filter(
    const uint8_t *packet,
    size_t length,
    PacketFilter filter
) {
    if (filter == FILTER_ALL)
        return 1;

    if (packet == NULL || length < 14)
        return 0;

    uint16_t ether_type =
        ((uint16_t)packet[12] << 8) | packet[13];

    switch (filter) {

        case FILTER_ARP:
            return ether_type == 0x0806;

        case FILTER_IPV4:
            return ether_type == 0x0800;

        case FILTER_TCP:
            return ether_type == 0x0800 &&
                   length >= 34 &&
                   packet[23] == 6;

        case FILTER_UDP:
            return ether_type == 0x0800 &&
                   length >= 34 &&
                   packet[23] == 17;

        case FILTER_ALL:
            return 1;

        default:
            return 0;
    }
}
