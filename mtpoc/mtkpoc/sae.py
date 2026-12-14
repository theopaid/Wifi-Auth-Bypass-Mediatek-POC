"""The driver's RandomByte generator, and readers for SAE commit frames in a capture.

RandomByte in mt_wifi.ko 7.6.7.1:
    if state == 0: state = jiffies                       (the only seeding)
    byte = 0
    repeat 8 times:
        lsb   = state & 1
        state = state >> 1
        if lsb: state = (state ^ 0x4000002b) | 0x80000000
        byte  = ((byte << 1) | lsb) & 0xff               (the first bit drawn is the most significant bit of the byte)
    store state; return byte

How SAE uses it, group 19:
    rand = 32 consecutive RandomByte() bytes read as a big-endian integer   (redrawn if 0, 1 or >= r)
    mask = the next 32 bytes, same way
    commit-scalar = (rand + mask) mod r
"""
import struct

TAP = 0x4000002b


def random_byte(state):
    """One call of the driver's RandomByte(): returns (byte, new_state). state must be non-zero (0 means 'seed from jiffies')."""
    b = 0
    for _ in range(8):
        lsb = state & 1
        state >>= 1
        if lsb:
            state = (state ^ TAP) | 0x80000000
        b = ((b << 1) | lsb) & 0xff
    return b, state


def stream_from(state, n):
    """n output bytes from 'state', plus the list of register values after each byte (states[i] = register after i+1 bytes)."""
    out = bytearray()
    states = []
    for _ in range(n):
        b, state = random_byte(state)
        out.append(b)
        states.append(state)
    return bytes(out), states


def parse_commit_body(body):
    """SAE commit body as sent by the AP: group(2, little-endian) | scalar(32) | element x(32) y(32) | optional elements."""
    if len(body) < 98:
        raise SystemExit('commit body too short (%d bytes, need at least 98)' % len(body))
    group = struct.unpack('<H', body[:2])[0]
    if group != 19:
        raise SystemExit('commit is for group %d; this checker handles group 19 only' % group)
    return int.from_bytes(body[2:34], 'big'), body[34:98]


def mac(s):
    b = bytes.fromhex(s.replace(':', '').replace('-', ''))
    if len(b) != 6:
        raise SystemExit('bad MAC address %r' % s)
    return b


def pcap_frames(path):
    """Yield (linktype, packet bytes) from a classic pcap or a pcapng file."""
    d = open(path, 'rb').read()
    magic = d[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        e = '<' if magic[0] in (0xd4, 0x4d) else '>'
        link = struct.unpack(e + 'I', d[20:24])[0]
        o = 24
        while o + 16 <= len(d):
            incl = struct.unpack(e + 'I', d[o + 8:o + 12])[0]
            yield link, d[o + 16:o + 16 + incl]
            o += 16 + incl
    elif magic == b'\x0a\x0d\x0d\x0a':
        e = '<' if d[8:12] == b'\x4d\x3c\x2b\x1a' else '>'
        links = []
        o = 0
        while o + 12 <= len(d):
            btype, blen = struct.unpack(e + 'II', d[o:o + 8])
            if blen < 12:
                break
            if btype == 1:
                links.append(struct.unpack(e + 'H', d[o + 8:o + 10])[0])
            elif btype == 6:
                ifid, _, _, cap, _ = struct.unpack(e + 'IIIII', d[o + 8:o + 28])
                yield (links[ifid] if ifid < len(links) else -1), d[o + 28:o + 28 + cap]
            o += blen
    else:
        raise SystemExit('%s: not a pcap or pcapng file' % path)


def ap_commits(path, bssid=None, sta=None):
    """AP-to-station SAE commit frames in the capture: Authentication, algorithm 3, sequence 1, status 0 or 126, addr2 == addr3."""
    out = []
    for n, (link, p) in enumerate(pcap_frames(path), 1):
        if link == 127:                       # radiotap
            if len(p) < 4:
                continue
            p = p[struct.unpack('<H', p[2:4])[0]:]
        elif link != 105:                     # raw 802.11
            continue
        if len(p) < 30 + 98 or p[0] != 0xb0 or (p[1] & 0x40):
            continue
        a1, a2, a3 = p[4:10], p[10:16], p[16:22]
        alg, seq, status = struct.unpack('<HHH', p[24:30])
        if alg != 3 or seq != 1 or status not in (0, 126) or a2 != a3:
            continue
        if bssid and a2 != bssid:
            continue
        if sta and a1 != sta:
            continue
        out.append(dict(pkt=n, sta=a1, bssid=a2, status=status, body=p[30:]))
    return out
