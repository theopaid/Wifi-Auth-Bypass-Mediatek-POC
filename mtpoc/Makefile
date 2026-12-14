# Builds the frame injector. It must run as root or carry CAP_NET_RAW:
#   sudo setcap cap_net_raw+ep ./inject        (optional; otherwise run the proofs with sudo)
CFLAGS ?= -O2 -Wall
inject: inject.c
	$(CC) $(CFLAGS) -o $@ $<
sae_state_search: sae_state_search.c
	$(CC) $(CFLAGS) -O3 -std=c11 -pthread -o $@ $<
clean:
	rm -f inject sae_state_search
