
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "udp.h"

static uint16_t read_uint16(const uint8_t *data) {
    return ((uint16_t)data[0] << 8) | data[1];
}

void parse_udp(const uint8_t *packet, size_t length) {

    if (packet == NULL || length < 8) {
        printf("Invalid or truncated UDP header\n");
        return;
    }

    uint16_t source_port = read_uint16(packet);
    uint16_t destination_port = read_uint16(packet + 2);
    uint16_t udp_length = read_uint16(packet + 4);
    uint16_t checksum = read_uint16(packet + 6);

    if (udp_length < 8) {
        printf("Invalid UDP length\n");
        return;
    }

    printf("\n========== UDP HEADER ==========\n");

    printf("Source Port      : %u\n", source_port);
    printf("Destination Port : %u\n", destination_port);
    printf("UDP Length       : %u bytes\n", udp_length);
    printf("Checksum         : 0x%04X\n", checksum);

    if (udp_length > length) {
        printf("Warning          : UDP payload is truncated in capture\n");
    }
}
