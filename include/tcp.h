
#ifndef TCP_H
#define TCP_H

#include <stdint.h>
#include <stddef.h>

void parse_tcp(const uint8_t *packet, size_t length);

#endif
