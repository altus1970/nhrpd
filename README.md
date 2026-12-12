# nhrpd

**Lightweight, privilege-separated RFC 2332 NHRP and multipoint GRE (mGRE) daemon for BSD systems with Cisco DMVPN Phase 1–3 and MPLS-over-GRE support.**

`nhrpd` enables NetBSD, OpenBSD, and FreeBSD routers to build dynamic multipoint GRE overlays and interoperate directly with Cisco IOS/IOS-XE DMVPN networks without requiring kernel mGRE modules or heavyweight routing suites.

---

## Key Features

* **RFC 2332 NHRP Control Plane:** Supports dynamic Hub registration (`REGISTER_REQ`/`REP`), spoke-to-spoke NBMA resolution (`RESOLUTION_REQ`/`REP`), and Client Information Entries (CIE).
* **Cisco DMVPN Phase 1–3 Interoperability:**
  * **Phase 2:** Direct spoke-to-spoke tunnel resolution for overlay `/32` endpoints.
  * **Phase 3:** Hub `Traffic Indication` redirects and longest-prefix match (LPM) caching for direct spoke-to-spoke shortcuts to behind-spoke LAN subnets (`-s <lan_cidr>`).
  * **Cisco NHRP Authentication (`-a <key>`):** Supports Cisco Type 9 cleartext authentication TLVs (`ip nhrp authentication <key>`).
  * **NAT / IPsec NAT-T Mode (`-n`):** Allows outer source IPs to differ from inner NHRP `src_nbma` addresses when spokes sit behind NAT.
* **Built-In Data Plane & MPLS-over-GRE:** Handles IPv4 encapsulation (`0x0800`), multicast replication (for OSPF/RIP/BGP discovery), and MPLS label stack forwarding (`0x8847`) in user space.
* **Privilege-Separated Security:** Configures `/dev/tunX` and overlay routes at startup, binds its raw `IPPROTO_GRE` socket, then enters a per-interface `chroot` (`/var/chroot/nhrpd-tunX`) and drops privileges to `nobody` before processing network traffic.

---

## Building from Source

On NetBSD, OpenBSD, or FreeBSD:

```sh
cc -O2 -Wall -Wextra -o nhrpd nhrpd.c
```

Install the binary and manual page manually (or use the `pkgsrc` package):
For OpenBSD and FreeBSD
```sh
install -m 0755 nhrpd /usr/local/sbin/nhrpd
install -m 0644 nhrpd.8 /usr/local/man/man8/nhrpd.8
```
For NetBSD
```sh
install -m 0755 nhrpd /usr/pkg/sbin/nhrpd
install -m 0644 nhrpd.8 /usr/pkg/man/man8/nhrpd.8
```
---

## Quick Start Examples

Create the empty chroot directory for the tunnel interface before running manually (the `pkgsrc` `rc.d` script creates this automatically):

```sh
mkdir -p /var/chroot/nhrpd-tun0
```

### 1. DMVPN Hub
Run on `tun0` with outer WAN (NBMA) IP `10.0.0.10`, overlay tunnel IP `10.255.255.1/24`, and Cisco NHRP auth key `cisco123`:

```sh
nhrpd -a cisco123 hub tun0 10.0.0.10 10.255.255.1/24
```

### 2. DMVPN Phase 3 Spoke
Run on `tun0` with outer WAN IP `10.0.0.20`, overlay IP `10.255.255.2/24`, Hub NBMA `10.0.0.10`, Hub overlay `10.255.255.1`, and behind-spoke LAN `192.168.10.0/24`:

```sh
nhrpd -a cisco123 -s 192.168.10.0/24 spoke tun0 10.0.0.20 10.255.255.2/24 10.0.0.10 10.255.255.1
```

---

## NetBSD `/etc/rc.conf` Service Configuration

When installed via `pkgsrc` (with `/usr/pkg/share/examples/rc.d/nhrpd` copied to `/etc/rc.d/nhrpd`), enable `nhrpd` at boot:

### Single Tunnel Instance
```sh
nhrpd=YES
nhrpd_flags="-a cisco123 -s 192.168.10.0/24 \
    spoke tun0 10.0.0.20 10.255.255.2/24 10.0.0.10 10.255.255.1"
```

### Multiple Tunnel Instances (Dual-Hub)
```sh
nhrpd=YES
nhrpd_interfaces="tun0 tun1"
nhrpd_tun0_flags="-a cisco123 \
    spoke tun0 10.0.0.20 10.255.1.2/24 10.0.0.10 10.255.1.1"
nhrpd_tun1_flags="-a cisco123 \
    spoke tun1 10.0.0.20 10.255.2.2/24 10.0.0.11 10.255.2.1"
```

---

## Cisco IOS / IOS-XE Hub Interoperability

To connect BSD spokes to a Cisco DMVPN Hub, configure the Cisco `Tunnel` interface in multipoint GRE mode **without** a `tunnel key` (as `nhrpd` uses standard 4-byte GRE headers):

```text
interface Tunnel0
 ip address 10.255.255.1 255.255.255.0
 no ip redirects
 ip nhrp authentication cisco123
 ip nhrp map multicast dynamic
 ip nhrp network-id 100
 ip nhrp redirect
 tunnel source GigabitEthernet0/0
 tunnel mode gre multipoint
 tunnel protection ipsec profile DMVPN-PROFILE
```

---

## Security & Encryption Notes

* **IPsec Transport Mode:** `nhrpd` sends raw GRE (IP protocol 47). Cisco Type 9 authentication (`-a`) uses a cleartext shared secret intended only to prevent misconfigured tunnels from cross-registering. Always protect WAN deployments with IPsec transport mode (`racoon`, `iked`, or `strongSwan`) covering protocol `47` (GRE).
* **Firewall Rules:** Ensure host firewalls (`pf` or `npf`) allow IP protocol `47` (GRE) between peer NBMA addresses, plus UDP `500` and `4500` when using IPsec.

---

## Documentation

Full operational details, log prefixes, and caveats are documented in the manual page:

```sh
man 8 nhrpd
```

---

## Credits & License

* **Author & Maintainer:** Chris Branton (`https://github.com/altus1970/nhrpd`)
* **Acknowledgments:** Core C implementation and manual page developed with assistance from Google Gemini.
* **License:** Released under the **2-Clause BSD License**. See [`LICENSE`](LICENSE) for details.
