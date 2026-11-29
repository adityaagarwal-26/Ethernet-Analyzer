
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>
#include "arp.h"

static void print_mac(const uint8_t *mac) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2],
           mac[3], mac[4], mac[5]);
}

void parse_arp(const uint8_t *packet, size_t length) {

    if (packet == NULL || length < 28) {
        printf("Invalid or truncated ARP packet\n");
        return;
    }

    uint16_t hardware_type =
        ((uint16_t)packet[0] << 8) | packet[1];

    uint16_t protocol_type =
        ((uint16_t)packet[2] << 8) | packet[3];

    uint8_t hardware_length = packet[4];
    uint8_t protocol_length = packet[5];

    uint16_t opcode =
        ((uint16_t)packet[6] << 8) | packet[7];

    if (hardware_type != 1 ||
        protocol_type != 0x0800 ||
        hardware_length != 6 ||
        protocol_length != 4) {

        printf("Unsupported ARP format\n");
        return;
    }

    char sender_ip[INET_ADDRSTRLEN];
    char target_ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, packet + 14, sender_ip, sizeof(sender_ip));
    inet_ntop(AF_INET, packet + 24, target_ip, sizeof(target_ip));

    printf("\n========== ARP HEADER ==========\n");

    printf("Hardware Type    : %u (Ethernet)\n", hardware_type);
    printf("Protocol Type    : 0x%04X\n", protocol_type);

    printf("Operation        : ");

    if (opcode == 1)
        printf("ARP Request\n");
    else if (opcode == 2)
        printf("ARP Reply\n");
    else
        printf("Unknown (%u)\n", opcode);

    printf("Sender MAC       : ");
    print_mac(packet + 8);

    printf("\nSender IP        : %s\n", sender_ip);

    printf("Target MAC       : ");
    print_mac(packet + 18);

    printf("\nTarget IP        : %s\n", target_ip);
}
