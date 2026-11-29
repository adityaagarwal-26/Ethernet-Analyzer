
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "stats.h"

void stats_record_packet(
    AnalyzerStats *stats,
    const uint8_t *packet,
    size_t length
) {
    stats->total_packets++;

    if (packet == NULL || length < 14) {
        stats->malformed_packets++;
        return;
    }

    uint16_t ether_type =
        ((uint16_t)packet[12] << 8) | packet[13];

    if (ether_type == 0x0806) {
        stats->arp_packets++;
    }
    else if (ether_type == 0x0800) {

        stats->ipv4_packets++;

        if (length < 34) {
            stats->malformed_packets++;
            return;
        }

        uint8_t protocol = packet[23];

        if (protocol == 6) {
            stats->tcp_packets++;
        }
        else if (protocol == 17) {
            stats->udp_packets++;
        }
    }
    else {
        stats->other_packets++;
    }
}

void stats_print(const AnalyzerStats *stats) {

    printf("\n\n====================================\n");
    printf("         NETWORK STATISTICS        \n");
    printf("====================================\n");

    printf("Total Packets       : %u\n", stats->total_packets);
    printf("IPv4 Packets        : %u\n", stats->ipv4_packets);
    printf("ARP Packets         : %u\n", stats->arp_packets);
    printf("TCP Packets         : %u\n", stats->tcp_packets);
    printf("UDP Packets         : %u\n", stats->udp_packets);
    printf("Other Ethernet      : %u\n", stats->other_packets);
    printf("Malformed/Short     : %u\n", stats->malformed_packets);

    printf("====================================\n");
}
