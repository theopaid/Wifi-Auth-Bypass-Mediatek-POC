"""802.11 frame builders and parsers for the proof-of-concept scripts. Frames start at Frame Control and carry no FCS."""
import struct

LLC_EAPOL = bytes.fromhex('aaaa03000000888e')
RATES = bytes.fromhex('010882848b960c121824' '32043048606c')                    # Supported Rates + Extended Supported Rates
HT_CAP = bytes.fromhex('2d1aef0917ffff0000000000000000000000000000000000000000000000')
EXT_CAP = bytes.fromhex('7f080400080000000040')
WMM = bytes.fromhex('dd070050f202000100')
TAIL = HT_CAP + EXT_CAP + WMM
WSC_MIN = bytes.fromhex('dd040050f204')                                           # WPS vendor element, empty body
WSC_SHORT = bytes.fromhex('dd0e0050f204104a000110103a000101')                     # Version 1.0, Request Type 1
WSC_LONG = bytes.fromhex('dd1d0050f204104a000110103a0001001008000231481047001000000000000000000000000000000000')

AKM_PSK, AKM_SAE, AKM_OWE, AKM_8021X = 2, 8, 18, 1
PMF_CAPABLE, PMF_REQUIRED = 0x0080, 0x00c0


def mac(s):
    s = s.replace(':', '').replace('-', '')
    if len(s) != 12: raise ValueError('bad MAC address: %r' % s)
    return bytes.fromhex(s)


def macs(b): return ':'.join('%02x' % x for x in b)


def rsn(akms, caps=0):
    """RSN element: group CCMP, pairwise CCMP, the given AKM suite list (00-0f-ac:n), RSN capabilities."""
    if isinstance(akms, int): akms = [akms]
    body = bytes.fromhex('0100' '000fac04' '0100' '000fac04') + struct.pack('<H', len(akms))
    body += b''.join(bytes.fromhex('000fac') + bytes([a]) for a in akms) + struct.pack('<H', caps)
    return bytes([0x30, len(body)]) + body


def hdr(fc, a1, a2, a3, seq=0):
    return struct.pack('<HH', fc, 0) + a1 + a2 + a3 + struct.pack('<H', (seq & 0xfff) << 4)


def auth(bssid, sta, alg=0, tseq=1, status=0, body=b'', seq=1):
    return hdr(0x00b0, bssid, sta, bssid, seq) + struct.pack('<HHH', alg, tseq, status) + body


def assoc_req(bssid, sta, ssid, elements, capab=0x1431, listen=10, seq=2):
    return hdr(0x0000, bssid, sta, bssid, seq) + struct.pack('<HH', capab, listen) + bytes([0, len(ssid)]) + ssid + RATES + elements


def action(bssid, sta, category, body, seq=11):
    return hdr(0x00d0, bssid, sta, bssid, seq) + bytes([category]) + body


def deauth(bssid, sta, reason=3, seq=9):
    return hdr(0x00c0, bssid, sta, bssid, seq) + struct.pack('<H', reason)


def data_to_ap(bssid, sta, da, ethertype, payload, seq=10):
    """Unencrypted To-DS data frame (Protected bit clear)."""
    return hdr(0x0108, bssid, sta, da, seq) + bytes.fromhex('aaaa03000000') + struct.pack('>H', ethertype) + payload


def arp_payload(sta, sender_ip, target_ip):
    return bytes.fromhex('0001080006040001') + sta + bytes(sender_ip) + bytes(6) + bytes(target_ip)


def arp_request(bssid, sta, sender_ip, target_ip, seq=0x20):
    return data_to_ap(bssid, sta, b'\xff' * 6, 0x0806, arp_payload(sta, sender_ip, target_ip), seq)


def eapol_start(bssid, sta, seq=8):
    return data_to_ap(bssid, sta, bssid, 0x888e, bytes([2, 1, 0, 0]), seq)


def eapol_key(info, replay, nonce=bytes(32), keydata=b'', mic=bytes(16), ver=1, desc=2):
    body = struct.pack('>BHH', desc, info, 0) + replay + nonce + bytes(16) + bytes(8) + bytes(8) + mic + struct.pack('>H', len(keydata)) + keydata
    return struct.pack('>BBH', ver, 3, len(body)) + body


def set_mic(eapol, mic): return eapol[:81] + mic + eapol[97:]


def parse_eapol_key(e):
    """e = EAPOL PDU starting at the protocol-version byte."""
    if len(e) < 99 or e[1] != 3: return None
    n = 4 + struct.unpack('>H', e[2:4])[0]
    return dict(raw=e[:n], info=struct.unpack('>H', e[5:7])[0], replay=e[9:17], nonce=e[17:49], mic=e[81:97],
                kdlen=struct.unpack('>H', e[97:99])[0])


# ---- parsing of received frames ----
def is_mgmt(p, subtype): return len(p) >= 24 and p[0] == (subtype << 4)


def auth_fields(p):
    """(algorithm, transaction sequence, status) of an Authentication frame, or None."""
    if not is_mgmt(p, 11) or len(p) < 30: return None
    return struct.unpack('<HHH', p[24:30])


def assoc_resp_fields(p):
    """(status, AID) of an Association Response, or None."""
    if not is_mgmt(p, 1) or len(p) < 30: return None
    return struct.unpack('<H', p[26:28])[0], struct.unpack('<H', p[28:30])[0] & 0x3fff


def reason_of(p):
    """Reason code of a Deauthentication/Disassociation frame, or None."""
    if not (is_mgmt(p, 12) or is_mgmt(p, 10)) or len(p) < 26: return None
    return struct.unpack('<H', p[24:26])[0]


def eapol_key_of(p):
    """Parsed EAPOL-Key of an unencrypted data frame, or None."""
    if len(p) < 24 or (p[0] & 0x0c) != 0x08 or (p[1] & 0x40): return None
    i = p.find(LLC_EAPOL, 24, 40)
    return parse_eapol_key(p[i + 8:]) if i > 0 else None


def beacon_tsf(p):
    """Beacon timestamp (TSF, microseconds) from a management frame, or None."""
    if len(p) < 32 or p[0] != 0x80: return None
    return struct.unpack('<Q', p[24:32])[0]
