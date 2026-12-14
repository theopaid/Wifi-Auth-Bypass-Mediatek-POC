"""NIST P-256 (IANA group 19) arithmetic in plain Python, for the offline SAE check only (not constant time)."""
# ---- P-256 ----
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
R = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
A_ = P - 3
B_ = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def on_curve(Pt): x, y = Pt; return (y * y - (x * x * x + A_ * x + B_)) % P == 0
def padd(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0: return None
    if p1 == p2: l = (3 * x1 * x1 + A_) * pow(2 * y1, P - 2, P) % P
    else: l = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (l * l - x1 - x2) % P
    return (x3, (l * (x1 - x3) - y1) % P)
def pmul(k, Pt):
    r = None
    while k:
        if k & 1: r = padd(r, Pt)
        Pt = padd(Pt, Pt); k >>= 1
    return r
def pneg(Pt): return (Pt[0], (-Pt[1]) % P)


def eparse(b): return (int.from_bytes(b[:32], 'big'), int.from_bytes(b[32:64], 'big'))
