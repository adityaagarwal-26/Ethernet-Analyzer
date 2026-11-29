
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "ethernet.h"
#include "ipv4.h"
#include "arp.h"

static void print_mac(const uint8_t *mac) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2],
           mac[3], mac[4], mac[5]);
}

void parse_ethernet(const uint8_t *packet, size_t length) {

    if (packet == NULL || length < ETHERNET_HEADER_SIZE) {
        printf("Invalid or truncated Ethernet header\n");
        return;
    }

    EthernetHeader header;

    for (int i = 0; i < 6; i++) {
        header.destination_mac[i] = packet[i];
        header.source_mac[i] = packet[i + 6];
    }

    header.ether_type =
        ((uint16_t)packet[12] << 8) | packet[13];

    printf("\n========== ETHERNET FRAME ==========\n");

    printf("Destination MAC : ");
    print_mac(header.destination_mac);

    printf("\nSource MAC      : ");
    print_mac(header.source_mac);

    printf("\nEtherType       : 0x%04X\n", header.ether_type);

    switch (header.ether_type) {

        case 0x0800:
            printf("Protocol        : IPv4\n");
            parse_ipv4(packet + 14, length - 14);
            break;

        case 0x0806:
            printf("Protocol        : ARP\n");
            parse_arp(packet + 14, length - 14);
            break;

        case 0x86DD:
            printf("Protocol        : IPv6\n");
            break;

        case 0x8100:
            printf("Protocol        : VLAN\n");
            break;

        default:
            printf("Protocol        : Unknown\n");
    }
}
