
#ifndef STATS_H
#define STATS_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    unsigned int total_packets;
    unsigned int ipv4_packets;
    unsigned int arp_packets;
    unsigned int tcp_packets;
    unsigned int udp_packets;
    unsigned int other_packets;
    unsigned int malformed_packets;
} AnalyzerStats;

void stats_record_packet(
    AnalyzerStats *stats,
    const uint8_t *packet,
    size_t length
);

void stats_print(const AnalyzerStats *stats);

#endif
