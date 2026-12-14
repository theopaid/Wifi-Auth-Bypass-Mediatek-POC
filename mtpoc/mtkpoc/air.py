"""Send raw 802.11 frames through ./inject and receive the access point's frames through tcpdump.

Sending needs the `inject` program built from inject.c (run as root or with CAP_NET_RAW) and a monitor-mode
interface tuned to the access point's channel. Receiving runs `tcpdump -w -` on the same interface.
Monitor-mode injection does not acknowledge the access point's frames, so the access point retransmits them;
duplicates are expected and harmless.
"""
import argparse, os, queue, struct, subprocess, sys, tempfile, threading, time
from . import dot11 as d

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def injector_supports_batch(path):
    """True when `path` is an executable injector with the multi-frame --frame interface."""
    if not os.path.isfile(path) or not os.access(path, os.X_OK): return False
    try:
        r = subprocess.run([path], capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return False
    return '--frame' in (r.stdout + r.stderr)


def now(): return time.strftime('%H:%M:%S', time.gmtime()) + '.%03d' % (time.time() % 1 * 1000)
def say(*a): print(now(), *a, flush=True)


def base_parser(doc, ssid=True, sta_default='02:00:00:00:01:01'):
    p = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--iface', required=True, help='monitor-mode interface tuned to the AP channel')
    p.add_argument('--bssid', required=True, help='BSSID of the network under test')
    if ssid: p.add_argument('--ssid', required=True, help='SSID of that network')
    p.add_argument('--sta', default=sta_default, help='station address to send from (default %(default)s)')
    p.add_argument('--inject', default=os.path.join(HERE, 'inject'), help='path of the inject program')
    p.add_argument('--inject-rate', type=int, default=2, metavar='N',
                   help='injection rate in 500 kbit/s units (default %(default)s; 2 = 1 Mbit/s)')
    p.add_argument('--tcpdump', default=os.environ.get('TCPDUMP', 'tcpdump'), help='tcpdump binary used for receiving')
    p.add_argument('--dry-run', action='store_true', help='print the frames, send nothing')
    return p


def radiotap_has_fcs(p):
    """True if the radiotap Flags field says the frame is followed by its 4-byte FCS."""
    try:
        present = struct.unpack_from('<I', p, 4)[0]
        if not present & 2: return False
        off, word = 8, present
        while word & 0x80000000:                    # further present words precede the fields
            word = struct.unpack_from('<I', p, off)[0]; off += 4
        if present & 1: off = ((off + 7) & ~7) + 8  # TSFT: 8 bytes, 8-byte aligned
        return bool(p[off] & 0x10)
    except (struct.error, IndexError):
        return False


class Air:
    def __init__(self, args):
        self.iface, self.bssid, self.dry = args.iface, d.mac(args.bssid), args.dry_run
        self.inject_bin, self.tcpdump = args.inject, args.tcpdump
        self.capture_clients = getattr(args, 'capture_clients', False)
        self.tx_rate = getattr(args, 'inject_rate', 2)
        self.q = queue.Queue(); self.proc = None; self.last_beacon = None; self.beacons = 0
        self.beacon_info = {}; self.last_deauth = None; self.deauths = {}; self.tx_bssids = {self.bssid}
        self.tmp = tempfile.mkdtemp(prefix='mtkpoc-')
        self.batch_inject = None; self.batch_required = False; self._batch_warned = False
        self.stats = dict(tx_frames=0, tx_batches=0, rx_frames=0, rx_beacons=0, rx_data=0,
                          rx_protected=0, rx_eapol=0, rx_deauth=0)
        self._stats_lock = threading.Lock()

    def stats_snapshot(self):
        with self._stats_lock: return dict(self.stats)

    def _bump(self, **counts):
        with self._stats_lock:
            for key, value in counts.items(): self.stats[key] += value

    def require_batch(self):
        """Require the low-latency multi-frame injector; fail before transmitting if it is stale."""
        self.batch_required = True
        if self.dry: return
        if self.injector_batch_support(): return
        raise SystemExit(
            '%s does not support multi-frame --frame injection. The zero-key PoC needs it to fit a candidate '
            'burst into the AP\'s one-second nonce window. Rebuild the current injector with '
            '`make -B -C %s`, or pass `--inject %s`.' % (self.inject_bin, HERE, os.path.join(HERE, 'inject')))

    def injector_batch_support(self):
        if self.batch_inject is None: self.batch_inject = injector_supports_batch(self.inject_bin)
        return self.batch_inject

    # ---- transmit ----
    def allow_tx(self, bssid):
        self.tx_bssids.add(bssid)

    def send(self, frame, what='', bssid=None):
        bssid = self.bssid if bssid is None else bssid
        if bssid not in self.tx_bssids: raise SystemExit('refusing to send: BSSID is not enabled for this run')
        if frame[4:10] != bssid: raise SystemExit('refusing to send: Address 1 is not the selected BSSID')
        if self.dry:
            print('DRY-RUN %-34s %s' % (what, frame.hex())); return True
        path = self._write_frame('f.hex', frame)
        r = self._inject([path], bssid, gap_ms=1, legacy=True)
        if r.returncode: raise SystemExit('inject failed: ' + (r.stderr or r.stdout).strip())
        self._bump(tx_frames=1, tx_batches=1)
        return True

    def send_many(self, frames, what='', bssid=None, gap_ms=1):
        """Send frames in order with one injector process.

        An old injector can still be used by the simple proofs, but the fallback is loud. The zero-key PoC calls
        require_batch(), because one process per frame cannot fit inside the AP's nonce lifetime.
        """
        frames = list(frames)
        bssid = self.bssid if bssid is None else bssid
        if bssid not in self.tx_bssids: raise SystemExit('refusing to send: BSSID is not enabled for this run')
        for frame in frames:
            if frame[4:10] != bssid: raise SystemExit('refusing to send: Address 1 is not the selected BSSID')
        if not frames: return True
        if len(frames) == 1: return self.send(frames[0], what, bssid)
        if self.dry:
            for i, frame in enumerate(frames):
                print('DRY-RUN %-34s %s' % ('%s [%d/%d]' % (what, i + 1, len(frames)), frame.hex()))
            return True
        if not self.injector_batch_support():
            if self.batch_required: self.require_batch()
            if not self._batch_warned:
                say('WARNING: %s has no multi-frame --frame support; falling back to one process per frame. '
                    'Rebuild with `make -B -C %s` for batched injection.' % (self.inject_bin, HERE))
                self._batch_warned = True
            for frame in frames: self.send(frame, what, bssid)
            return True
        paths = [self._write_frame('f%d.hex' % i, frame) for i, frame in enumerate(frames)]
        r = self._inject(paths, bssid, gap_ms=gap_ms, legacy=False)
        if r.returncode and 'unknown or incomplete option' in (r.stderr or r.stdout):
            self.batch_inject = False
            if self.batch_required: self.require_batch()
            for frame in frames: self.send(frame, what, bssid)
            return True
        if r.returncode: raise SystemExit('inject failed: ' + (r.stderr or r.stdout).strip())
        self._bump(tx_frames=len(frames), tx_batches=1)
        return True

    def _write_frame(self, name, frame):
        path = os.path.join(self.tmp, name)
        with open(path, 'w') as f: f.write(' '.join('%02x' % b for b in frame) + '\n')
        return path

    def _inject(self, paths, bssid, gap_ms, legacy):
        cmd = [self.inject_bin, '--if', self.iface, '--to', d.macs(bssid)]
        for path in paths: cmd += ['--hex' if legacy else '--frame', path]
        cmd += ['--count', '1', '--gap-ms', str(gap_ms), '--rate-500k', str(self.tx_rate)]
        return subprocess.run(cmd, capture_output=True, text=True)

    # ---- receive ----
    def listen(self, *extra_bssids):
        """Start receiving the selected BSS; capture_clients also includes client-to-AP frames."""
        if self.dry or self.proc: return
        bssids = [self.bssid] + [b for b in extra_bssids if b != self.bssid]
        if self.capture_clients:
            filt = ' or '.join('(wlan addr2 %s or wlan addr1 %s)' % (d.macs(b), d.macs(b)) for b in bssids)
        else:
            filt = ' or '.join('wlan addr2 ' + d.macs(b) for b in bssids)
        self.proc = subprocess.Popen([self.tcpdump, '-i', self.iface, '--immediate-mode', '-U', '-w', '-', filt],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        threading.Thread(target=self._reader, daemon=True).start()
        time.sleep(1.0)
        if self.proc.poll() is not None: raise SystemExit('tcpdump exited; is the interface in monitor mode and are you allowed to capture?')

    def _reader(self):
        f = self.proc.stdout; h = f.read(24)
        if len(h) < 24: return
        magic = h[:4]
        if magic == b'\xd4\xc3\xb2\xa1': endian, scale = '<', 1000000
        elif magic == b'\x4d\x3c\xb2\xa1': endian, scale = '<', 1000000000
        elif magic == b'\xa1\xb2\xc3\xd4': endian, scale = '>', 1000000
        elif magic == b'\xa1\xb2\x3c\x4d': endian, scale = '>', 1000000000
        else: return
        link = struct.unpack(endian + 'I', h[20:24])[0]
        while True:
            rh = f.read(16)
            if len(rh) < 16: return
            sec, frac, n = struct.unpack(endian + 'III', rh[:12]); p = f.read(n)
            if len(p) < n: return
            if link == 127 and len(p) >= 8:
                has_fcs = radiotap_has_fcs(p)
                p = p[struct.unpack('<H', p[2:4])[0]:]                                 # strip radiotap
                if has_fcs and len(p) >= 28: p = p[:-4]      # frames are handled without FCS (CCMP MIC is last)
            if len(p) < 24: continue
            wall_to_mono = time.monotonic() - time.time()
            mono = sec + frac / scale + wall_to_mono
            is_data = p[0] & 0x0c == 0x08
            is_beacon = p[0] == 0x80
            is_deauth = p[0] in (0xa0, 0xc0) and p[10:16] == self.bssid
            is_protected = is_data and bool(p[1] & 0x40)
            is_eapol = is_data and not is_protected and d.eapol_key_of(p) is not None
            self._bump(rx_frames=1, rx_beacons=int(is_beacon), rx_data=int(is_data),
                       rx_protected=int(is_protected), rx_eapol=int(is_eapol), rx_deauth=int(is_deauth))
            if p[0] == 0x80:
                wall = mono - wall_to_mono; self.last_beacon = wall; self.beacons += 1
                tsf = d.beacon_tsf(p)
                if tsf is not None: self.beacon_info[p[10:16]] = (mono, wall, tsf)
                continue
            if is_deauth:
                self.last_deauth = (mono, d.reason_of(p), p[4:10])
                self.deauths[p[4:10]] = (mono, d.reason_of(p))
            self.q.put((mono, p))

    def deauth_mark(self, sta):
        """Last AP-to-STA deauthentication seen for `sta`, or None."""
        return self.deauths.get(sta)

    def wait_timed(self, pred, timeout=2.0, since=None):
        """First matching frame as (frame, pred result, monotonic receive time), or (None, None, None).

        Frames received before the monotonic timestamp `since` are ignored.
        """
        if self.dry: return None, None, None
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0: return None, None, None
            try: mono, p = self.q.get(timeout=left)
            except queue.Empty: return None, None, None
            if since is not None and mono < since: continue
            v = pred(p)
            if v is not None and v is not False: return p, v, mono

    def wait(self, pred, timeout=2.0):
        """First received frame for which pred(frame) is true (not None/False); returns (frame, pred result) or (None, None)."""
        p, v, _ = self.wait_timed(pred, timeout)
        return p, v

    def to(self, sta, fn):
        """Predicate: frame addressed to `sta` for which fn(frame) is not None."""
        return lambda p: fn(p) if p[4:10] == sta else None

    def watch_beacons(self, seconds):
        """Report whether the access point keeps beaconing for `seconds`. Returns the age of the last beacon at the end."""
        if self.dry: return None
        end = time.time() + seconds
        while time.time() < end:
            time.sleep(1)
            age = None if self.last_beacon is None else time.time() - self.last_beacon
            say('last beacon %s' % ('never seen' if age is None else '%.1f s ago' % age))
        return None if self.last_beacon is None else time.time() - self.last_beacon

    def close(self):
        if self.proc: self.proc.terminate()


def open_auth(air, sta, seq=1, bssid=None):
    """Open System authentication; returns the status code from the access point (None if no answer seen)."""
    bssid = air.bssid if bssid is None else bssid
    sent = time.monotonic()
    air.send(d.auth(bssid, sta, seq=seq), 'authentication (open system)', bssid=bssid)
    _, v, _ = air.wait_timed(air.to(sta, d.auth_fields), 1.0, since=sent)
    return None if v is None else v[2]


def associate(air, sta, ssid, elements, capab=0x1431, seq=2, what='association request', bssid=None, want=None):
    """Send one association request; return (status, AID) from the freshest matching response.

    If `want` is given, responses that do not satisfy it are skipped until the timeout. The last response seen is
    returned, so a refused request still reports its actual status.
    """
    bssid = air.bssid if bssid is None else bssid
    sent = time.monotonic()
    air.send(d.assoc_req(bssid, sta, ssid, elements, capab=capab, seq=seq), what, bssid=bssid)
    end, last = time.monotonic() + 1.5, None
    while True:
        left = end - time.monotonic()
        if left <= 0: return last
        _, v, _ = air.wait_timed(air.to(sta, d.assoc_resp_fields), left, since=sent)
        if v is None: return last
        last = v
        if want is None or want(v): return v


def wait_eapol(air, sta, want, timeout=3.0):
    """Wait for an unencrypted EAPOL-Key frame from the access point whose Key Information satisfies want(info)."""
    def pred(p):
        k = d.eapol_key_of(p)
        return k if k and want(k['info']) else None
    _, k = air.wait(air.to(sta, pred), timeout)
    return k
