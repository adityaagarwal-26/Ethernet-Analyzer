
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <string.h>
#include "output.h"

#define ETH_HEADER_SIZE 14

static uint16_t read_uint16(const uint8_t *data) {
    return ((uint16_t)data[0] << 8) | data[1];
}

static void format_mac(const uint8_t *mac, char *buffer) {
    snprintf(buffer, 18,
             "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2],
             mac[3], mac[4], mac[5]);
}

int output_init(OutputManager *output) {

    if (output == NULL)
        return -1;

    if (mkdir("output", 0755) != 0) {
        /* Directory may already exist. */
    }

    output->packet_csv = fopen("output/packets.csv", "w");

    if (output->packet_csv == NULL) {
        perror("Could not create packets.csv");
        return -1;
    }

    output->packets_written = 0;

    fprintf(output->packet_csv,
        "Packet Number,Source MAC,Destination MAC,Protocol,"
        "Source IP,Destination IP,Source Port,Destination Port,"
        "Packet Size,TCP Flags\n");

    return 0;
}

void output_write_packet(
    OutputManager *output,
    unsigned int packet_number,
    const uint8_t *packet,
    size_t length
) {

    if (output == NULL || output->packet_csv == NULL ||
        packet == NULL || length < ETH_HEADER_SIZE)
        return;

    char source_mac[18];
    char destination_mac[18];

    char source_ip[INET_ADDRSTRLEN] = "";
    char destination_ip[INET_ADDRSTRLEN] = "";

    char protocol[10] = "OTHER";
    char tcp_flags[30] = "";

    unsigned int source_port = 0;
    unsigned int destination_port = 0;

    format_mac(packet + 6, source_mac);
    format_mac(packet, destination_mac);

    uint16_t ether_type = read_uint16(packet + 12);

    if (ether_type == 0x0806) {
        snprintf(protocol, sizeof(protocol), "ARP");
    }

    else if (ether_type == 0x0800 && length >= 34) {

        const uint8_t *ip = packet + 14;

        uint8_t version = ip[0] >> 4;
        uint8_t ihl = ip[0] & 0x0F;
        size_t ip_header_length = (size_t)ihl * 4;

        uint16_t total_length = read_uint16(ip + 2);

        if (version == 4 && ihl >= 5 &&
            ip_header_length <= length - 14 &&
            total_length >= ip_header_length &&
            total_length <= length - 14) {

            inet_ntop(AF_INET, ip + 12,
                      source_ip, sizeof(source_ip));

            inet_ntop(AF_INET, ip + 16,
                      destination_ip, sizeof(destination_ip));

            uint8_t ip_protocol = ip[9];

            uint16_t fragment_field = read_uint16(ip + 6);
            uint16_t fragment_offset = fragment_field & 0x1FFF;

            const uint8_t *transport = ip + ip_header_length;

            size_t transport_length =
                total_length - ip_header_length;

            if (ip_protocol == 6) {
                snprintf(protocol, sizeof(protocol), "TCP");

                if (fragment_offset == 0 &&
                    transport_length >= 20) {

                    source_port = read_uint16(transport);
                    destination_port = read_uint16(transport + 2);

                    uint8_t flags = transport[13];

                    if (flags & 0x01) strcat(tcp_flags, "FIN ");
                    if (flags & 0x02) strcat(tcp_flags, "SYN ");
                    if (flags & 0x04) strcat(tcp_flags, "RST ");
                    if (flags & 0x08) strcat(tcp_flags, "PSH ");
                    if (flags & 0x10) strcat(tcp_flags, "ACK ");
                    if (flags & 0x20) strcat(tcp_flags, "URG ");
                }
            }

            else if (ip_protocol == 17) {
                snprintf(protocol, sizeof(protocol), "UDP");

                if (fragment_offset == 0 &&
                    transport_length >= 8) {

                    source_port = read_uint16(transport);
                    destination_port = read_uint16(transport + 2);
                }
            }

            else {
                snprintf(protocol, sizeof(protocol), "IPv4");
            }
        }
    }

    fprintf(output->packet_csv,
        "%u,%s,%s,%s,%s,%s,%u,%u,%zu,\"%s\"\n",
        packet_number,
        source_mac,
        destination_mac,
        protocol,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        length,
        tcp_flags
    );

    output->packets_written++;
}

void output_close(OutputManager *output) {

    if (output == NULL)
        return;

    if (output->packet_csv != NULL) {
        fclose(output->packet_csv);
        output->packet_csv = NULL;
    }
}
