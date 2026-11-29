
#ifndef DIAGNOSTICS_H
#define DIAGNOSTICS_H

#include <stdint.h>
#include <stddef.h>

#define MAX_TRACKED_IPS 256

typedef struct {
    uint32_t ip;
    unsigned int packet_count;
    unsigned int syn_count;
} IPActivity;

typedef struct {
    unsigned int malformed_packets;
    unsigned int truncated_packets;
    unsigned int suspicious_tcp_packets;
    IPActivity ip_activity[MAX_TRACKED_IPS];
    size_t tracked_ip_count;
} Diagnostics;

void diagnostics_init(Diagnostics *diagnostics);

void diagnostics_process_packet(
    Diagnostics *diagnostics,
    const uint8_t *packet,
    size_t length
);

void diagnostics_print(const Diagnostics *diagnostics);

#endif
