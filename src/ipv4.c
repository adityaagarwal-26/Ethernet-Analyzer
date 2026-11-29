
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>

#include "ipv4.h"
#include "tcp.h"
#include "udp.h"

void parse_ipv4(const uint8_t *packet, size_t length) {

    if (packet == NULL || length < 20) {
        printf("Invalid or truncated IPv4 header\n");
        return;
    }

    uint8_t version = packet[0] >> 4;
    uint8_t ihl = packet[0] & 0x0F;
    size_t header_length = ihl * 4;

    if (version != 4 || ihl < 5 || header_length > length) {
        printf("Invalid IPv4 header format\n");
        return;
    }

    uint16_t total_length =
        ((uint16_t)packet[2] << 8) | packet[3];

    if (total_length < header_length) {
        printf("Invalid IPv4 total length\n");
        return;
    }

    uint8_t ttl = packet[8];
    uint8_t protocol = packet[9];

    uint16_t fragment_field =
        ((uint16_t)packet[6] << 8) | packet[7];

    uint16_t fragment_offset = fragment_field & 0x1FFF;

    size_t available_length = length;

    if (total_length < available_length) {
        available_length = total_length;
    } else if (total_length > length) {
        printf("Warning: IPv4 packet is truncated in capture\n");
    }

    char source_ip[INET_ADDRSTRLEN];
    char destination_ip[INET_ADDRSTRLEN];

    if (inet_ntop(AF_INET, packet + 12,
                  source_ip, sizeof(source_ip)) == NULL ||
        inet_ntop(AF_INET, packet + 16,
                  destination_ip, sizeof(destination_ip)) == NULL) {
        printf("IP address conversion failed\n");
        return;
    }

    printf("\n========== IPv4 HEADER ==========\n");

    printf("Version          : %u\n", version);
    printf("Header Length    : %zu bytes\n", header_length);
    printf("Total Length     : %u bytes\n", total_length);
    printf("TTL              : %u\n", ttl);
    printf("Source IP        : %s\n", source_ip);
    printf("Destination IP   : %s\n", destination_ip);

    printf("Protocol         : ");

    switch (protocol) {
        case 1:
            printf("ICMP\n");
            break;

        case 6:
            printf("TCP\n");
            break;

        case 17:
            printf("UDP\n");
            break;

        case 89:
            printf("OSPF\n");
            break;

        default:
            printf("Unknown (%u)\n", protocol);
    }

    if (fragment_offset != 0) {
        printf("Fragment         : Non-initial IPv4 fragment; transport parsing skipped\n");
        return;
    }

    size_t transport_length = available_length - header_length;
    const uint8_t *transport_packet = packet + header_length;

    switch (protocol) {
        case 6:
            parse_tcp(transport_packet, transport_length);
            break;

        case 17:
            parse_udp(transport_packet, transport_length);
            break;

        default:
            break;
    }
}
