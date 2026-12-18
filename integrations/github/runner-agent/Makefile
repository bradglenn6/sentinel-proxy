CLANG ?= clang
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror
BPF_CFLAGS ?= -O2 -g -target bpf

all: runner-agent runner.bpf.o

runner.bpf.o: runner.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

runner-agent: runner-agent.c
	$(CC) $(CFLAGS) $< -o $@ $$(pkg-config --cflags --libs libbpf)

clean:
	rm -f runner-agent runner.bpf.o

.PHONY: all clean
