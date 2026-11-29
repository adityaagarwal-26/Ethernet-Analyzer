
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "tcp.h"

static uint16_t read_uint16(const uint8_t *data) {
    return ((uint16_t)data[0] << 8) | data[1];
}

static uint32_t read_uint32(const uint8_t *data) {
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           data[3];
}

void parse_tcp(const uint8_t *packet, size_t length) {

    if (packet == NULL || length < 20) {
        printf("Invalid or truncated TCP header\n");
        return;
    }

    uint16_t source_port = read_uint16(packet);
    uint16_t destination_port = read_uint16(packet + 2);

    uint32_t sequence_number = read_uint32(packet + 4);
    uint32_t acknowledgment_number = read_uint32(packet + 8);

    uint8_t header_length = (packet[12] >> 4) * 4;
    uint8_t flags = packet[13];

    if (header_length < 20 || header_length > length) {
        printf("Invalid TCP header length\n");
        return;
    }

    printf("\n========== TCP HEADER ==========\n");

    printf("Source Port          : %u\n", source_port);
    printf("Destination Port     : %u\n", destination_port);
    printf("Sequence Number      : %u\n", sequence_number);
    printf("Acknowledgment Number: %u\n", acknowledgment_number);
    printf("Header Length        : %u bytes\n", header_length);

    printf("Flags                : ");

    if (flags & 0x01) printf("FIN ");
    if (flags & 0x02) printf("SYN ");
    if (flags & 0x04) printf("RST ");
    if (flags & 0x08) printf("PSH ");
    if (flags & 0x10) printf("ACK ");
    if (flags & 0x20) printf("URG ");
    if (flags & 0x40) printf("ECE ");
    if (flags & 0x80) printf("CWR ");

    printf("\n");
}
