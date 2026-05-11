CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Isrc -pedantic
LDFLAGS = -lpcap
TARGET = ipk-L4-scan
SRCS = $(wildcard src/*.c)

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)

c:
	@echo c

NixDevShellName:
	@echo c

test:
	bash tests/test.sh

.PHONY: all clean c NixDevShellName test
