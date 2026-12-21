ARCH := $(shell uname -m)
BPF_OBJ := bpf/xdp_filter.bpf.o
LOADER := src/loader

all: $(BPF_OBJ) $(LOADER)

$(BPF_OBJ): bpf/xdp_filter.bpf.c
	clang -O2 -g -target bpf -I/usr/include/$(ARCH)-linux-gnu -c $< -o $@

$(LOADER): src/loader.c
	gcc -O2 -Wall $< -o $@ -lbpf

clean:
	rm -f $(BPF_OBJ) $(LOADER)
