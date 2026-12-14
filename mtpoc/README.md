# Proofs of concept

For use only against equipment you own or are authorised to test. Scripts 05 and 06 reboot the access point.

## Requirements

- Linux, Python 3.8 or newer (standard library only), `tcpdump`, a C compiler.
- A Wi-Fi adapter that supports monitor mode with frame injection, set to monitor mode and tuned to the access
  point's channel, for example:
  ```bash
  iw dev wlan0 set type monitor && ip link set wlan0 up && iw dev wlan0 set channel 6
  ```
- `make` builds `./inject`. Run the scripts as root, or give `inject` and `tcpdump` the capability `cap_net_raw`.

## Quick start

```bash
make
sudo python3 run.py
```

`run.py` lists the networks heard on the current channel, lets you select one, and offers the scripts that apply to
it. Where a script needs a real client it prompts ("connect a device now", "disconnect it") and detects the client
from the air. The two crash scripts ask for a typed confirmation. `--scan-only` lists networks and transmits nothing.

Every script can also be run directly. Each has `--help` with the frame sequence and the expected result, and
`--dry-run`, which prints the frames and transmits nothing. All frames are addressed to the BSSID given on the
command line (in 02 also to the `--clock-bssid` network, if one is given); the injector refuses anything else and refuses broadcast destinations.

## Over the air

| Script | What it shows | Needs | Reboots AP |
|---|---|---|---|
| `01_wps_ie_assoc_bypass.py` | a WPS element in the association request skips the RSN check | nothing | no |
| `02_zero_pmk_wps_path.py` | the 4-way handshake completes with a key of all zeros; ping and DHCP lease over the session | `--arp SENDER_IP TARGET_IP`; `--wpa2` or `--mixed-mode` on networks that offer WPA2 | no |
| `02_zero_pmk_wps_path.py --four-address VICTIM` | a 4-address frame from that session removes another client | a connected client to remove | no |
| `03_stale_sae_zero_pmk.py` | a WPA3 client's earlier login is reused after it left | MAC address of a client that logged in earlier and is not connected | no |
| `04_preauth_plaintext_data.py` | unencrypted data is accepted before the handshake | a network with WPA2-PSK enabled | no |
| `05_owe_null_deref_crash.py` | NULL pointer dereference from an OWE request | `--confirm-crash` | **yes** |
| `06_msg4_null_deref_crash.py` | NULL pointer dereference from a message 3 sent to the AP | a network with WPA2-PSK enabled, `--confirm-crash` | **yes** |
| `07_auth_frame_client_removal.py` | one Authentication frame removes a connected client | a connected client to remove | no |
| `08_four_address_client_removal.py` | one 4-address frame from a sender without a key removes a connected client | a connected client to remove | no |
| `09_pmf_category_bit.py` | an unprotected action frame is accepted in the name of a PMF client | a connected WPA3 client, which stays connected | no |

Most results are read from the air: association status codes, handshake messages, beacons stopping, the protected
reply in 09, the encrypted ARP, ICMP and DHCP replies in 02. Two are read on the router: `04` and the `--arp` step of
`01` succeed when the access point's ARP table has learned the test address. The scripts print the command to use.

### 02: the zero-key handshake

The access point never transmits its message 1 on this path, so the script predicts the nonce. It first recovers
the AP's tick counter, either from an ordinary message 1 (to any real client, or to itself with `--clock-join` on a
WPA2 network) or, failing that, from the beacon timestamp plus `--boot-to-bss`. It then sends message 2 and
message 4 for each candidate nonce, followed by an ARP request encrypted with that candidate's key. A reply that
decrypts under the same key is the result. After that it pings the AP and requests a DHCP lease over the session
(`--no-ping`, `--no-dhcp`), under the host name given with `--dhcp-hostname`. `--hold SECONDS` keeps the lease
online afterwards, so the router's client list shows it.

The script does not configure the host's network interface and is not a tunnel.

## Offline

Standard-library Python; run with `python3 -I`. Nothing is transmitted.

`sae_state_search.py --pcap login.pcap` takes a passive capture of one complete WPA3 login, recovers the driver's
`RandomByte` register from the AP's commit, and derives that login's PMK. It builds its C helper
(`sae_state_search.c`) on first use and searches all 2^32 states in seconds. From `run.py`, select the WPA3 network
and the state-search entry, then connect a device when prompted; `python3 run.py --offline` does the same from an
existing capture.

`sae_pmk_from_capture.py` is the second half of that: it derives the PMK from a known register value and the capture.
