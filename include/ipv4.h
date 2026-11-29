
#ifndef IPV4_H
#define IPV4_H

#include <stdint.h>
#include <stddef.h>

void parse_ipv4(const uint8_t *packet, size_t length);

#endif
