
#include <stdio.h>
#include <stdint.h>
#include <assert.h>
#include <string.h>

#include "diagnostics.h"

static void create_ipv4_packet(
    uint8_t *packet,
    uint16_t total_length,
    uint8_t protocol
) {
    memset(packet, 0, 64);

    /* Ethernet II: IPv4 */
    packet[12] = 0x08;
    packet[13] = 0x00;

    /* IPv4 header */
    packet[14] = 0x45;
    packet[16] = (uint8_t)((total_length >> 8) & 0xFF);
    packet[17] = (uint8_t)(total_length & 0xFF);
    packet[22] = 64;
    packet[23] = protocol;

    /* Source IP: 192.168.1.10 */
    packet[26] = 192;
    packet[27] = 168;
    packet[28] = 1;
    packet[29] = 10;
}

int main(void) {

    Diagnostics diagnostics;
    uint8_t packet[64];

    /* Test 1: Truncated Ethernet header */
    diagnostics_init(&diagnostics);

    diagnostics_process_packet(&diagnostics, packet, 10);

    assert(diagnostics.malformed_packets == 1);
    assert(diagnostics.truncated_packets == 1);

    printf("Test 1 passed: Truncated Ethernet header\n");

    /* Test 2: Truncated IPv4 header */
    diagnostics_init(&diagnostics);
    memset(packet, 0, sizeof(packet));

    packet[12] = 0x08;
    packet[13] = 0x00;

    diagnostics_process_packet(&diagnostics, packet, 20);

    assert(diagnostics.malformed_packets == 1);
    assert(diagnostics.truncated_packets == 1);

    printf("Test 2 passed: Truncated IPv4 header\n");

    /* Test 3: Invalid IPv4 version */
    diagnostics_init(&diagnostics);
    create_ipv4_packet(packet, 20, 17);
    packet[14] = 0x65;

    diagnostics_process_packet(&diagnostics, packet, 34);

    assert(diagnostics.malformed_packets == 1);

    printf("Test 3 passed: Invalid IPv4 version\n");

    /* Test 4: Truncated IPv4 packet */
    diagnostics_init(&diagnostics);
    create_ipv4_packet(packet, 40, 6);

    diagnostics_process_packet(&diagnostics, packet, 34);

    assert(diagnostics.truncated_packets == 1);

    printf("Test 4 passed: Truncated IPv4 packet\n");

    /* Test 5: Invalid TCP data offset */
    diagnostics_init(&diagnostics);
    create_ipv4_packet(packet, 40, 6);

    packet[14 + 20 + 12] = 0x40;

    diagnostics_process_packet(&diagnostics, packet, 54);

    assert(diagnostics.malformed_packets == 1);

    printf("Test 5 passed: Invalid TCP data offset\n");

    /* Test 6: Suspicious TCP SYN + FIN flags */
    diagnostics_init(&diagnostics);
    create_ipv4_packet(packet, 40, 6);

    packet[14 + 20 + 12] = 0x50;
    packet[14 + 20 + 13] = 0x03;

    diagnostics_process_packet(&diagnostics, packet, 54);

    assert(diagnostics.suspicious_tcp_packets == 1);

    printf("Test 6 passed: Suspicious TCP flags\n");

    printf("\nAll 6 tests passed successfully!\n");

    return 0;
}
