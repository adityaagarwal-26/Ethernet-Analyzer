CC = gcc

CFLAGS = -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 -std=c11 -D_DEFAULT_SOURCE -g -Iinclude

LDFLAGS = -lpcap

TARGET = ethernet_analyzer

SRC = $(wildcard src/*.c)

OBJ = $(SRC:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(OBJ) -o $(TARGET) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(TARGET) $(TEST_TARGET)

rebuild: clean all

TEST_TARGET = tests/test_packets

$(TEST_TARGET): tests/test_packets.c src/diagnostics.c
	$(CC) $(CFLAGS) $^ -o $@

test: $(TEST_TARGET)
	./$(TEST_TARGET)

.PHONY: all clean rebuild test
