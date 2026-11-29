
#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <string.h>

#include "ethernet.h"
#include "filter.h"
#include "stats.h"
#include "diagnostics.h"
#include "output.h"

static int get_filter(int argc, char *argv[], PacketFilter *filter)
{
    if (argc == 2 || (argc == 3 && strcmp(argv[2], "--all") == 0)) {
        *filter = FILTER_ALL;
    }
    else if (argc == 3 && strcmp(argv[2], "--tcp") == 0) {
        *filter = FILTER_TCP;
    }
    else if (argc == 3 && strcmp(argv[2], "--udp") == 0) {
        *filter = FILTER_UDP;
    }
    else if (argc == 3 && strcmp(argv[2], "--arp") == 0) {
        *filter = FILTER_ARP;
    }
    else if (argc == 3 && strcmp(argv[2], "--ipv4") == 0) {
        *filter = FILTER_IPV4;
    }
    else {
        return -1;
    }

    return 0;
}


static void write_reports(
    const AnalyzerStats *stats,
    const Diagnostics *diagnostics,
    unsigned int packet_count,
    unsigned int displayed_count
)
{
    FILE *summary = fopen("output/packet_summary.txt", "w");

    if (summary == NULL) {
        perror("Could not create packet_summary.txt");
        return;
    }

    fprintf(summary, "========== PACKET ANALYSIS SUMMARY ==========\n\n");

    fprintf(summary, "Total packets captured : %u\n", packet_count);
    fprintf(summary, "Packets displayed      : %u\n", displayed_count);
    fprintf(summary, "Total packets recorded : %u\n\n", stats->total_packets);

    fprintf(summary, "Protocol Breakdown\n");
    fprintf(summary, "------------------\n");
    fprintf(summary, "IPv4 packets : %u\n", stats->ipv4_packets);
    fprintf(summary, "ARP packets  : %u\n", stats->arp_packets);
    fprintf(summary, "TCP packets  : %u\n", stats->tcp_packets);
    fprintf(summary, "UDP packets  : %u\n", stats->udp_packets);
    fprintf(summary, "Other packets: %u\n", stats->other_packets);

    fprintf(summary, "\nPacket Issues\n");
    fprintf(summary, "-------------\n");
    fprintf(summary, "Malformed packets : %u\n", stats->malformed_packets);
    fprintf(summary, "Truncated packets : %u\n", diagnostics->truncated_packets);
    fprintf(summary, "Suspicious TCP packets : %u\n",
            diagnostics->suspicious_tcp_packets);

    fprintf(summary, "\n=============================================\n");

    fclose(summary);

    FILE *protocol = fopen("output/protocol_stats.csv", "w");

    if (protocol == NULL) {
        perror("Could not create protocol_stats.csv");
        return;
    }

    fprintf(protocol, "Protocol,Packet Count,Percentage of Total\n");

    unsigned int total = stats->total_packets;

    double ipv4_percentage = total ?
        (double)stats->ipv4_packets * 100.0 / total : 0.0;

    double arp_percentage = total ?
        (double)stats->arp_packets * 100.0 / total : 0.0;

    double tcp_percentage = total ?
        (double)stats->tcp_packets * 100.0 / total : 0.0;

    double udp_percentage = total ?
        (double)stats->udp_packets * 100.0 / total : 0.0;

    double other_percentage = total ?
        (double)stats->other_packets * 100.0 / total : 0.0;

    fprintf(protocol, "IPv4,%u,%.2f%%\n",
            stats->ipv4_packets, ipv4_percentage);

    fprintf(protocol, "ARP,%u,%.2f%%\n",
            stats->arp_packets, arp_percentage);

    fprintf(protocol, "TCP,%u,%.2f%%\n",
            stats->tcp_packets, tcp_percentage);

    fprintf(protocol, "UDP,%u,%.2f%%\n",
            stats->udp_packets, udp_percentage);

    fprintf(protocol, "Other,%u,%.2f%%\n",
            stats->other_packets, other_percentage);

    fclose(protocol);
}


int main(int argc, char *argv[])
{
    if (argc < 2 || argc > 3) {
        printf("Usage: %s <pcap_file> [--all|--tcp|--udp|--arp|--ipv4]\n",
               argv[0]);
        return 1;
    }

    PacketFilter filter;

    if (get_filter(argc, argv, &filter) != 0) {
        fprintf(stderr, "Invalid filter option.\n");
        return 1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_offline(argv[1], errbuf);

    if (handle == NULL) {
        fprintf(stderr, "Could not open PCAP file: %s\n", errbuf);
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Unsupported link-layer type. Ethernet is required.\n");
        pcap_close(handle);
        return 1;
    }

    AnalyzerStats stats = {0};
    Diagnostics diagnostics;
    diagnostics_init(&diagnostics);

    OutputManager output;

    if (output_init(&output) != 0) {
        fprintf(stderr, "Could not initialize output files.\n");
        pcap_close(handle);
        return 1;
    }

    struct pcap_pkthdr *header;
    const u_char *packet;

    unsigned int packet_count = 0;
    unsigned int displayed_count = 0;

    int result;

    printf("\n========== ETHERNET FRAME ANALYZER ==========\n");
    printf("Input file: %s\n", argv[1]);
    printf("=============================================\n");

    while ((result = pcap_next_ex(handle, &header, &packet)) >= 0) {

        if (result == 0) {
            continue;
        }

        packet_count++;

        stats_record_packet(&stats, packet, header->caplen);

        diagnostics_process_packet(
            &diagnostics, packet, header->caplen
        );

        output_write_packet(
            &output, packet_count, packet, header->caplen
        );

        if (!packet_matches_filter(
                packet, header->caplen, filter)) {
            continue;
        }

        displayed_count++;

        printf("\n---------------------------------------------\n");
        printf("Packet Number : %u\n", packet_count);
        printf("Captured Size : %u bytes\n", header->caplen);
        printf("Original Size : %u bytes\n", header->len);
        printf("---------------------------------------------\n");

        parse_ethernet(packet, header->caplen);
    }

    if (result == -1) {
        fprintf(stderr, "\nPCAP read error: %s\n",
                pcap_geterr(handle));
    }

    printf("\n\n========== CAPTURE SUMMARY ==========\n");
    printf("Total packets captured : %u\n", packet_count);
    printf("Packets displayed      : %u\n", displayed_count);
    printf("=====================================\n");

    printf("\n========== PROTOCOL STATISTICS ==========\n");
    stats_print(&stats);

    printf("\n========== NETWORK DIAGNOSTICS ==========\n");
    diagnostics_print(&diagnostics);

    write_reports(
        &stats,
        &diagnostics,
        packet_count,
        displayed_count
    );
    output_close(&output);
    pcap_close(handle);

    printf("\nOutput saved in the output/ directory.\n");

    return result == -1 ? 1 : 0;
}
