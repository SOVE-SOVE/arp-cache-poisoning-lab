# ARP Cache Poisoning Attack Lab

Hands-on demonstration of ARP cache poisoning and Man-in-the-Middle (MITM)
attacks, based on the [SEED Labs](https://seedsecuritylabs.org/Labs_20.04/Networking/ARP_Attack/)
Docker-based lab environment. Built for personal cybersecurity practice.

ARP (Address Resolution Protocol) maps IP addresses to MAC addresses on a
local network -- but it was designed with **zero authentication**. Any host
can claim any IP-to-MAC mapping, and other hosts just believe it. This repo
walks through exploiting that, step by step, from a single poisoned cache
entry all the way to actively rewriting live plaintext traffic in transit.

## Environment

- **Base**: SEED Ubuntu 20.04, run as a cloud VM (Microsoft Azure)
- **Lab setup**: Docker + `docker-compose` (3 lightweight containers instead of full VMs)
- **Attack tooling**: [Scapy](https://scapy.net/) for hand-crafting and sending raw packets

| Container | IP | Role |
|---|---|---|
| Host A | `10.9.0.5` | Victim 1 — Telnet client |
| Host B | `10.9.0.6` | Victim 2 — Telnet server |
| Host M | `10.9.0.105` | Attacker |

All three containers sit on a single isolated Docker bridge network
(`net-10.9.0.0/24`), fully separated from any real network.

## Setup

```bash
git clone <this-repo>
cd arp-lab
docker-compose up -d
docker ps   # confirm all 3 containers (A, B, M) are Up
```

Scripts are run **inside** the relevant container via `docker exec`, e.g.:

```bash
docker exec -it M-10.9.0.105 /bin/bash
python3 scripts/task1A_arp_request.py
```

## Task 1 — Poisoning a Single Victim

Goal: trick **Host A** into believing **Host B's IP** (`10.9.0.6`) maps to
**Host M's MAC** address, using three different techniques.

| Script | Technique | How it works |
|---|---|---|
| [`task1A_arp_request.py`](scripts/task1A_arp_request.py) | ARP Request | Some hosts opportunistically cache info from *any* ARP packet, even an unsolicited request |
| [`task1B_arp_reply.py`](scripts/task1B_arp_reply.py) | ARP Reply | An unsolicited reply, no request needed first — the more common real-world variant |
| [`task1C_gratuitous_arp.py`](scripts/task1C_gratuitous_arp.py) | Gratuitous ARP | Broadcast to the whole LAN at once, not just the targeted host |

All three achieved the same result. **All three succeeded.**

![Task 1.C terminal output](screenshots/task1c-arp-tables.png)
*docker-compose bringing up all 3 containers, `task1C.py` executing, and Host A / Host B ARP tables being checked.*

Checked with `arp -n` on Host A before/after each attack — its cache entry
for `10.9.0.6` flipped from Host B's real MAC to Host M's MAC every time.

## Task 2 — Full Man-in-the-Middle

Goal: escalate from a one-way poison into a genuine MITM position, then use
it to both **read** and **tamper with** a live Telnet session between A and B.

### 2.1 — Two-way poisoning

[`task2_mitm_poison.py`](scripts/task2_mitm_poison.py) poisons **both**
directions at once — A believes B is at M's MAC, and B believes A is at M's
MAC. With `net.ipv4.ip_forward=1` enabled on Host M, it silently relays
traffic in both directions, so the Telnet session between A and B stays
alive and functional with neither side noticing anything's wrong.

![Both hosts poisoned](screenshots/mitm-both-poisoned.png)
*Confirming both Host A and Host B's ARP tables now point to Host M's MAC (`02:42:0a:09:00:69`).*

### 2.2 — Passive sniffing

With the MITM position live, `tcpdump -A -n port 23` on Host M shows the
**entire Telnet session in plaintext** — commands, output, and (if
present) login credentials — because Telnet has no encryption at all.

### 2.3 — Active tampering

To prove a MITM position allows more than passive reading:

1. Kernel forwarding was turned **off** (`sysctl -w net.ipv4.ip_forward=0`) — this immediately broke the Telnet session, confirming Host M really was the only path between A and B.
2. [`task2_intercept_tamper.py`](scripts/task2_intercept_tamper.py) was run instead — a custom Scapy sniff-and-resend script that intercepts every Telnet packet, replaces every lowercase `e` with `z`, recalculates checksums, and manually forwards the altered packet on.

Typing `echo test message here` on Host A's Telnet session returned:

```
zcho tzst mzssagz hzrz
```

![Tampered packet capture](screenshots/tampered-packet-capture.png)
*Live packet capture showing the altered Telnet payload in transit through Host M.*

Every `e` was rewritten in real time. Neither Host A nor Host B had any way
to know the data had been altered mid-transmission.

## Key Takeaways

- **ARP has no authentication.** Any host can announce any IP-to-MAC mapping and it will be trusted. This is a protocol-level flaw, not a misconfiguration.
- **Three completely different packet types achieved the identical result** — proof the vulnerability is structural, not tied to one specific technique.
- **A MITM position isn't just "can see the traffic."** Once you control the forwarding, you can rewrite data live, and both endpoints keep behaving as if nothing happened.
- **Encryption (e.g. SSH instead of Telnet) would stop the passive-sniffing half of this** — but encryption alone doesn't guarantee tamper-resistance. That requires a separate integrity check (e.g. a MAC/HMAC), which is a distinct security property from confidentiality.

## Real-World Mitigations

- **Dynamic ARP Inspection (DAI)** — switch-level validation of ARP packets against a trusted binding table (usually built from DHCP snooping)
- **Static ARP entries** — hardcoding critical mappings (e.g. default gateway) so they can't be overwritten, though this doesn't scale
- **Port security** — restricting which MAC addresses are allowed on a given switch port
- **VLAN segmentation** — ARP poisoning is confined to a single broadcast domain, so segmentation limits blast radius
- **Encrypted + integrity-checked protocols** — SSH over Telnet, HTTPS over HTTP — doesn't prevent the poisoning itself, but removes the payoff

## Disclaimer

Built entirely inside an isolated Docker network for personal learning.
None of this was run against real devices or networks. ARP poisoning is
illegal to use against systems you don't own or have explicit permission
to test.
