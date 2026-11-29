
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>

#include "diagnostics.h"

#define ETH_HEADER_SIZE 14
#define IPV4_MIN_HEADER_SIZE 20
#define TCP_MIN_HEADER_SIZE 20

#define HIGH_TRAFFIC_THRESHOLD 100
#define SYN_THRESHOLD 10

void diagnostics_init(Diagnostics *diagnostics) {
    if (diagnostics == NULL)
        return;

    diagnostics->malformed_packets = 0;
    diagnostics->truncated_packets = 0;
    diagnostics->suspicious_tcp_packets = 0;
    diagnostics->tracked_ip_count = 0;
}

static IPActivity *find_or_add_ip(
    Diagnostics *diagnostics,
    uint32_t ip
) {
    for (size_t i = 0; i < diagnostics->tracked_ip_count; i++) {
        if (diagnostics->ip_activity[i].ip == ip)
            return &diagnostics->ip_activity[i];
    }

    if (diagnostics->tracked_ip_count >= MAX_TRACKED_IPS)
        return NULL;

    IPActivity *entry =
        &diagnostics->ip_activity[diagnostics->tracked_ip_count++];

    entry->ip = ip;
    entry->packet_count = 0;
    entry->syn_count = 0;

    return entry;
}

void diagnostics_process_packet(
    Diagnostics *diagnostics,
    const uint8_t *packet,
    size_t length
) {
    if (diagnostics == NULL || packet == NULL)
        return;

    if (length < ETH_HEADER_SIZE) {
        diagnostics->malformed_packets++;
        diagnostics->truncated_packets++;
        return;
    }

    uint16_t ether_type =
        ((uint16_t)packet[12] << 8) | packet[13];

    if (ether_type != 0x0800)
        return;

    const uint8_t *ip = packet + ETH_HEADER_SIZE;
    size_t ip_length = length - ETH_HEADER_SIZE;

    if (ip_length < IPV4_MIN_HEADER_SIZE) {
        diagnostics->malformed_packets++;
        diagnostics->truncated_packets++;
        return;
    }

    uint8_t version = ip[0] >> 4;
    uint8_t ihl = ip[0] & 0x0F;
    size_t ip_header_length = (size_t)ihl * 4;

    uint16_t total_length =
        ((uint16_t)ip[2] << 8) | ip[3];

    if (version != 4 || ihl < 5 ||
        total_length < ip_header_length) {
        diagnostics->malformed_packets++;
        return;
    }

    if (ip_header_length > ip_length ||
        total_length > ip_length) {
        diagnostics->truncated_packets++;
        return;
    }

    uint32_t source_ip;
    source_ip =
        ((uint32_t)ip[12] << 24) |
        ((uint32_t)ip[13] << 16) |
        ((uint32_t)ip[14] << 8) |
        ip[15];

    IPActivity *activity =
        find_or_add_ip(diagnostics, source_ip);

    if (activity != NULL)
        activity->packet_count++;

    uint16_t fragment_field =
        ((uint16_t)ip[6] << 8) | ip[7];

    uint16_t fragment_offset = fragment_field & 0x1FFF;

    if (fragment_offset != 0)
        return;

    if (ip[9] != 6)
        return;

    const uint8_t *tcp = ip + ip_header_length;
    size_t tcp_length = total_length - ip_header_length;

    if (tcp_length < TCP_MIN_HEADER_SIZE) {
        diagnostics->malformed_packets++;
        return;
    }

    uint8_t tcp_header_length = (tcp[12] >> 4) * 4;

    if (tcp_header_length < TCP_MIN_HEADER_SIZE ||
        tcp_header_length > tcp_length) {
        diagnostics->malformed_packets++;
        return;
    }

    uint8_t flags = tcp[13];

    if ((flags & 0x03) == 0x03 ||
        (flags & 0x06) == 0x06 ||
        flags == 0) {
        diagnostics->suspicious_tcp_packets++;
    }

    if (activity != NULL && (flags & 0x02))
        activity->syn_count++;
}


void diagnostics_print(const Diagnostics *diagnostics) {
    if (diagnostics == NULL)
        return;

    char ip_text[INET_ADDRSTRLEN];

    printf("\n\n====================================\n");
    printf("        NETWORK DIAGNOSTICS         \n");
    printf("====================================\n");

    printf("Malformed Packets       : %u\n",
           diagnostics->malformed_packets);

    printf("Truncated Packets       : %u\n",
           diagnostics->truncated_packets);

    printf("Suspicious TCP Packets  : %u\n",
           diagnostics->suspicious_tcp_packets);

    printf("\n--- High Traffic Sources ---\n");

    int high_traffic_found = 0;

    for (size_t i = 0; i < diagnostics->tracked_ip_count; i++) {
        const IPActivity *entry = &diagnostics->ip_activity[i];

        if (entry->packet_count >= HIGH_TRAFFIC_THRESHOLD) {
            uint32_t address = htonl(entry->ip);

            if (inet_ntop(AF_INET, &address,
                          ip_text, sizeof(ip_text)) != NULL) {
                printf("WARNING: %s generated %u packets\n",
                       ip_text, entry->packet_count);
                high_traffic_found = 1;
            }
        }
    }

    if (!high_traffic_found)
        printf("No high-traffic source detected\n");

    printf("\n--- Repeated TCP SYN Sources ---\n");

    int syn_found = 0;

    for (size_t i = 0; i < diagnostics->tracked_ip_count; i++) {
        const IPActivity *entry = &diagnostics->ip_activity[i];

        if (entry->syn_count >= SYN_THRESHOLD) {
            uint32_t address = htonl(entry->ip);

            if (inet_ntop(AF_INET, &address,
                          ip_text, sizeof(ip_text)) != NULL) {
                printf("WARNING: %s sent %u TCP SYN packets\n",
                       ip_text, entry->syn_count);
                syn_found = 1;
            }
        }
    }

    if (!syn_found)
        printf("No repeated TCP SYN source detected\n");

    printf("\n====================================\n");

    FILE *file = fopen("output/diagnostics.txt", "w");

    if (file == NULL) {
        perror("Could not create diagnostics report");
        return;
    }

    fprintf(file, "NETWORK DIAGNOSTICS REPORT\n");
    fprintf(file, "==========================\n\n");

    fprintf(file, "Malformed Packets      : %u\n",
            diagnostics->malformed_packets);

    fprintf(file, "Truncated Packets      : %u\n",
            diagnostics->truncated_packets);

    fprintf(file, "Suspicious TCP Packets : %u\n",
            diagnostics->suspicious_tcp_packets);

    fprintf(file, "\nHigh Traffic Sources:\n");

    for (size_t i = 0; i < diagnostics->tracked_ip_count; i++) {
        const IPActivity *entry = &diagnostics->ip_activity[i];

        if (entry->packet_count >= HIGH_TRAFFIC_THRESHOLD) {
            uint32_t address = htonl(entry->ip);

            if (inet_ntop(AF_INET, &address,
                          ip_text, sizeof(ip_text)) != NULL) {
                fprintf(file, "%s : %u packets\n",
                        ip_text, entry->packet_count);
            }
        }
    }

    fprintf(file, "\nRepeated TCP SYN Sources:\n");

    for (size_t i = 0; i < diagnostics->tracked_ip_count; i++) {
        const IPActivity *entry = &diagnostics->ip_activity[i];

        if (entry->syn_count >= SYN_THRESHOLD) {
            uint32_t address = htonl(entry->ip);

            if (inet_ntop(AF_INET, &address,
                          ip_text, sizeof(ip_text)) != NULL) {
                fprintf(file, "%s : %u SYN packets\n",
                        ip_text, entry->syn_count);
            }
        }
    }

    fclose(file);

    printf("\nReport saved to output/diagnostics.txt\n");
}
