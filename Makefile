CC       = gcc
ASM      = nasm
CFLAGS   = -O2 -Wall -Wextra -std=c11 -D_GNU_SOURCE -fno-pie
ASMFLAGS = -f elf64
LDFLAGS  = -no-pie -lpcap -lpthread

SRCS = main.c capture.c json.c output.c monitor.c wpa2.c
OBJS = $(SRCS:.c=.o) parser.o wpa2_asm.o
BIN  = sniffer

all: $(BIN)

parser.o: parser.asm
	$(ASM) $(ASMFLAGS) -o $@ $<

wpa2_asm.o: wpa2.asm
	$(ASM) $(ASMFLAGS) -o $@ $<

%.o: %.c sniffer.h
	$(CC) $(CFLAGS) -c $< -o $@

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)
	strip $@
	@echo ""
	@echo "Build complete: ./$(BIN)"
	@echo "Run: sudo ./$(BIN) -i <interface> -v"

static: $(OBJS)
	$(CC) $(CFLAGS) -static -o $(BIN) $(OBJS) $(LDFLAGS)
	strip $(BIN)

clean:
	rm -f *.o $(BIN)

.PHONY: all static clean
