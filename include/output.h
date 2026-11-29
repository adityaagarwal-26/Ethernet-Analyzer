
#ifndef OUTPUT_H
#define OUTPUT_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

typedef struct {
    FILE *packet_csv;
    unsigned int packets_written;
} OutputManager;

int output_init(OutputManager *output);

void output_write_packet(
    OutputManager *output,
    unsigned int packet_number,
    const uint8_t *packet,
    size_t length
);

void output_close(OutputManager *output);

#endif
