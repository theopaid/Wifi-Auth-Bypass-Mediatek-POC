/*
 * inject.c - send one raw 802.11 frame through a monitor-mode interface.
 *
 * Safety rules built into the program (it carries the capability, so they
 * cannot be bypassed by the caller):
 *   - --to <mac> is mandatory and must equal the frame's Address 1;
 *   - group (broadcast/multicast) destinations are refused;
 *   - at most 4096 frames per run, at least 1 ms apart;
 *   - --dry prints what would be sent and sends nothing.
 *
 * Frame input: hex text (spaces/newlines ignored), starting at Frame Control,
 * without FCS. The radiotap header is added here.
 *
 * usage: inject --if IFACE --to aa:bb:cc:dd:ee:ff (--hex FILE | --frame FILE [--frame FILE ...])
 *               [--count N] [--gap-ms N] [--rate-500k N] [--retries N] [--noack] [--dry]
 *        --frame sends a sequence of distinct frames; --hex repeats one frame with --count.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAXF 2400
#define MAX_LIST 512

static int parse_mac(const char *s, uint8_t m[6])
{
	unsigned v[6];
	if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++) {
		if (v[i] > 255)
			return -1;
		m[i] = (uint8_t)v[i];
	}
	return 0;
}

static int read_hex(const char *path, uint8_t *out, int max)
{
	FILE *f = fopen(path, "r");
	int n = 0, c, hi = -1;
	if (!f)
		return -1;
	while ((c = fgetc(f)) != EOF) {
		int d;
		if (c == '#') { /* comment to end of line */
			while ((c = fgetc(f)) != EOF && c != '\n')
				;
			continue;
		}
		if (isspace(c))
			continue;
		if (!isxdigit(c)) {
			fclose(f);
			return -2;
		}
		d = isdigit(c) ? c - '0' : (tolower(c) - 'a' + 10);
		if (hi < 0) {
			hi = d;
		} else {
			if (n >= max) {
				fclose(f);
				return -3;
			}
			out[n++] = (uint8_t)(hi << 4 | d);
			hi = -1;
		}
	}
	fclose(f);
	return hi >= 0 ? -2 : n;
}

int main(int argc, char **argv)
{
	const char *ifn = NULL, *hexf = NULL, *to = NULL;
	int count = 1, gap = 100, rate = 2 /* 1 Mb/s */, retries = 0, noack = 0, dry = 0;
	const char *frame_files[MAX_LIST];
	int frame_files_count = 0;
	uint8_t pkt[MAXF + 16], tomac[6];

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--if") && i + 1 < argc) ifn = argv[++i];
		else if (!strcmp(argv[i], "--to") && i + 1 < argc) to = argv[++i];
		else if (!strcmp(argv[i], "--hex") && i + 1 < argc) hexf = argv[++i];
		else if (!strcmp(argv[i], "--frame") && i + 1 < argc) {
			if (frame_files_count >= MAX_LIST) {
				fprintf(stderr, "refused: at most %d frames per run\n", MAX_LIST);
				return 2;
			}
			frame_files[frame_files_count++] = argv[++i];
		}
		else if (!strcmp(argv[i], "--count") && i + 1 < argc) count = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--gap-ms") && i + 1 < argc) gap = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--rate-500k") && i + 1 < argc) rate = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--retries") && i + 1 < argc) retries = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--noack")) noack = 1;
		else if (!strcmp(argv[i], "--dry")) dry = 1;
		else {
			fprintf(stderr, "unknown or incomplete option %s\n", argv[i]);
			return 2;
		}
	}
	if (!ifn || (!hexf && !frame_files_count) || !to || parse_mac(to, tomac)) {
		fprintf(stderr, "usage: inject --if IFACE --to MAC (--hex FILE | --frame FILE [--frame FILE ...]) "
				"[--count N] [--gap-ms N] [--rate-500k N] [--retries N] [--noack] [--dry]\n");
		return 2;
	}
	if (hexf && frame_files_count) {
		fprintf(stderr, "refused: use either --hex or --frame, not both\n");
		return 2;
	}
	if (hexf) frame_files[frame_files_count++] = hexf;
	if (count < 1 || count > 4096 || (long)count * frame_files_count > 4096 ||
	    gap < 1 || retries < 0 || retries > 15 || rate < 2 || rate > 108) {
		fprintf(stderr, "refused: count 1..4096, gap >= 1 ms, retries 0..15, rate 2..108\n");
		return 2;
	}

	uint8_t (*frames)[MAXF] = calloc((size_t)frame_files_count, MAXF);
	int *lengths = calloc((size_t)frame_files_count, sizeof(int));
	if (!frames || !lengths) {
		perror("calloc");
		free(frames); free(lengths);
		return 1;
	}
	for (int i = 0; i < frame_files_count; i++) {
		int n = read_hex(frame_files[i], frames[i], MAXF);
		if (n < 10) {
			fprintf(stderr, "refused: frame %d: could not read, or shorter than 10 bytes (%d)\n", i + 1, n);
			free(frames); free(lengths);
			return 2;
		}
		if (frames[i][4] & 1) {
			fprintf(stderr, "refused: frame %d: Address 1 is a group address\n", i + 1);
			free(frames); free(lengths);
			return 2;
		}
		if (memcmp(frames[i] + 4, tomac, 6)) {
			fprintf(stderr, "refused: frame %d: Address 1 %02x:%02x:%02x:%02x:%02x:%02x is not the --to address\n",
				i + 1, frames[i][4], frames[i][5], frames[i][6], frames[i][7], frames[i][8], frames[i][9]);
			free(frames); free(lengths);
			return 2;
		}
		lengths[i] = n;
	}

	/* radiotap: rate (bit 2), TX flags (bit 15), data retries (bit 17) */
	uint8_t rt[13] = { 0, 0, 13, 0, 0x04, 0x80, 0x02, 0x00, (uint8_t)rate, 0,
			   (uint8_t)(noack ? 0x08 : 0x00), 0x00, (uint8_t)retries };
	memcpy(pkt, rt, sizeof rt);
	printf("frames %d, count %d, to %s, rate %.1f Mb/s, retries %d%s, gap %d ms\n",
	       frame_files_count, count, to, rate / 2.0, retries, noack ? ", no-ack" : "", gap);
	if (dry) {
		printf("dry run: nothing sent\n");
		free(frames); free(lengths);
		return 0;
	}

	int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (s < 0) {
		perror("socket (needs CAP_NET_RAW)");
		return 1;
	}
	struct ifreq ifr;
	memset(&ifr, 0, sizeof ifr);
	snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", ifn);
	if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) {
		perror("interface");
		return 1;
	}
	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof sll);
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifr.ifr_ifindex;
	sll.sll_protocol = htons(ETH_P_ALL);
	if (bind(s, (struct sockaddr *)&sll, sizeof sll) < 0) {
		perror("bind");
		return 1;
	}
	if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0 && ifr.ifr_hwaddr.sa_family != 803 /* ARPHRD_IEEE80211_RADIOTAP */) {
		fprintf(stderr, "refused: %s is not in monitor mode (link type %d)\n", ifn, ifr.ifr_hwaddr.sa_family);
		return 1;
	}

	int sent = 0, failed = 0;
	for (int repeat = 0; repeat < count && !failed; repeat++) {
		for (int i = 0; i < frame_files_count; i++) {
			int total = (int)sizeof rt + lengths[i];
			memcpy(pkt + sizeof rt, frames[i], (size_t)lengths[i]);
			ssize_t w = write(s, pkt, (size_t)total);
			if (w != total) {
				fprintf(stderr, "write: %s\n", w < 0 ? strerror(errno) : "short");
				failed = 1;
				break;
			}
			sent++;
			struct timespec ts = { gap / 1000, (gap % 1000) * 1000000L };
			nanosleep(&ts, NULL);
		}
	}
	free(frames); free(lengths);
	printf("sent %d\n", sent);
	close(s);
	return !failed && sent == count * frame_files_count ? 0 : 1;
}
