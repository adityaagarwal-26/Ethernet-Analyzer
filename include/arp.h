
#ifndef ARP_H
#define ARP_H

#include <stdint.h>
#include <stddef.h>

void parse_arp(const uint8_t *packet, size_t length);

#endif
