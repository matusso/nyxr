# Passive discovery

`nyxr listen` and `nyxr history --import-pcap` learn hosts, services and
network devices from traffic that is already on the wire. Neither transmits a
packet. Both run the same analyzer (`internal/passive`), so a live session and
a later import of the same capture store the same claims.

```sh
sudo nyxr listen --interface eth0 --timeout 30m      # live; Ctrl-C stops early
nyxr history --import-pcap span-port.pcapng --capture-interface eth0
nyxr history --topology                              # link-layer neighbors
nyxr history --identities                            # names, clues, topology per asset
```

Run `listen` on a SPAN/mirror port or a TAP to see more than broadcast and
your own traffic. A plain access port still sees ARP, DHCP, mDNS, LLMNR,
NBNS, SSDP, spanning tree, CDP/LLDP and the other link-local protocols below.

## What is learned

Every claim is stored as an observation with `state: observed` and probe
`<protocol>-passive`, separate from active `open`/`responsive` results.
Claims about a port (a SYN-ACK, a server banner) use kind `service`.

### Link layer and VLANs

| Source | Learned |
| --- | --- |
| 802.1Q / 802.1ad (QinQ) tags | VLAN, outer VLAN, 802.1p priority on every sighting |
| LLDP (IEEE 802.1AB) | chassis, port, system name/description, capabilities, management address; 802.1 port VLAN and VLAN names; 802.3 aggregation and max frame size |
| LLDP-MED (ANSI/TIA-1057) | device class, network policy (voice VLAN, priority, DSCP), hardware/firmware/software revision, serial, manufacturer, model |
| CDP (Cisco) | device ID, port, platform, software version, capabilities, management address, native VLAN, voice VLAN, VTP domain, duplex, MTU, PoE |
| FDP (Foundry/Brocade/Ruckus) | device ID, port, platform, version, address |
| EDP (Extreme) | system name, slot:port, software version, VLANs with names and addresses |
| SONMP (Nortel/Avaya) | management address, segment, chassis type |
| MNDP (MikroTik) | identity, version, platform, board, uptime, interface, address |
| Ubiquiti discovery (UDP 10001) | hostname, model, firmware, SSID, uptime, address |
| STP / RSTP / MSTP / PVST+ | bridge and root bridge IDs, path cost, port role and state, MST region and revision, PVST VLAN, topology changes |
| LACP (802.3ad) | actor and partner system, key, port and state |
| DTP (Cisco) | trunk negotiation enabled on the port (VLAN-hopping exposure) |
| VTP (Cisco) | domain, revision, last updater |
| 802.1X EAPOL | port authentication present, authenticator/supplicant, EAP method |
| PROFINET, MACsec, PTP, EFM OAM | presence on the segment |

These are stored as passive links (`nyxr history --topology`, the topology
timeline and the identity graph), with the protocol and every decoded
attribute. A neighbor that advertises a management address also becomes a
host observation on that address with its platform and software.

### Network layer and control plane

| Source | Learned |
| --- | --- |
| ARP (RFC 826, RFC 5227) | IPv4-to-MAC bindings, gratuitous ARP, an address claimed by a new MAC (`arp.conflict`), VRRP/HSRP/GLBP virtual MACs |
| IPv6 ND (RFC 4861) | routers with prefixes, MTU, RDNSS and M/O flags; neighbor bindings; duplicate address detection |
| IGMP / MLDv2 | queriers and the multicast groups a host joins |
| HSRP v1/v2, VRRP v2/v3, GLBP | first-hop redundancy routers, group, priority, state, virtual address, weak or default authentication |
| OSPFv2/v3, EIGRP, RIP, PIM, BGP OPEN | routers, router ID, area, AS, DR/BDR, cleartext OSPF authentication |
| IP-in-IP, 6in4, GRE, ERSPAN, ESP, VXLAN | tunnel endpoints; VXLAN inner frames are analyzed with their VNI |
| DSCP EF | voice endpoints |

### Transport and applications

| Source | Learned |
| --- | --- |
| TCP SYN | p0f-style signature (initial TTL, hop distance, options layout, window, quirks), OS hint |
| TCP SYN-ACK | the port accepts connections (confidence 85), server signature |
| TCP timestamps (RFC 7323) | timestamp clock rate |
| Several SYN stacks from one address | `nat.suspected` |
| DHCPv4 (RFC 2131/2132) | hostname, FQDN (option 81), vendor class, option 55 fingerprint, relay circuit/remote ID (option 82, the switch port), leases; servers with router, DNS, NTP, domain, TFTP, boot file, WPAD; more than one server (`dhcp.servers_seen`) |
| DHCPv6 (RFC 8415) | DUID and MAC, FQDN, ORO fingerprint, vendor class, assigned addresses, servers |
| DNS, mDNS/DNS-SD, LLMNR | name-to-address records, responders naming themselves, DNS-SD services, device model and firmware from TXT records; LLMNR clients |
| NetBIOS name service | computer and workgroup/domain names, domain controllers and file servers; NBNS clients |
| SSDP / UPnP | server string, location, device UUID |
| WS-Discovery | device types, service addresses, ONVIF scopes |
| SSH | server and client banners, HASSH and HASSHServer |
| HTTP | server and X-Powered-By; client User-Agent; requested host on the server |
| TLS | JA3, JA4 and JA3S, negotiated version and cipher, SNI and ALPN on the server, TLS 1.2 leaf certificate |
| NTLM challenge (SMB, HTTP, any TCP) | DNS and NetBIOS computer and domain names, OS build |
| SIP | User-Agent and Server software |
| SNMP | agents and trap senders, version, SNMPv3 engine ID, boots and uptime; v1/v2c cleartext community |
| NTP | servers, stratum, reference; mode 6/7 responders |
| Syslog | sender hostname, collector |
| NetFlow / IPFIX / sFlow, RADIUS | exporters and collectors, NAS and servers |
| FTP/SMTP/POP3/IMAP greetings, MySQL | server banner or version |
| QUIC | servers and version |

Names learned passively (`host.name`) and UPnP UUIDs become `hostname` and
`upnp_uuid` identity clues. Clues are weak relations; a passive claim never
merges two assets.

## Privacy and secrets

The analyzer never stores credentials or user identities: community strings,
passwords, cookies, `Authorization` headers, EAP identities, NTLM user names,
SIP addresses of record and syslog message bodies are not read. It records
only that a cleartext secret was present (`snmp.community_cleartext`,
`ospf.auth: cleartext`, `hsrp.auth`). A TLS SNI or HTTP host is attached to
the server, never to the client, so no claim says which client visited which
site.

## Limits

- There is no TCP reassembly: a TLS, HTTP or NTLM message split across
  segments is missed. TLS 1.3 certificates are encrypted and stay unavailable.
- The OS hint covers a few widely documented SYN layouts and is confidence
  40. It is not a classification.
- A client and server are told apart by port order, so a flow between two
  ephemeral ports can be attributed to the wrong side.
- Facts are reported once per analyzer run and neighbor hellos at most twice
  a minute (LLDP keeps every frame because each renews its TTL). Source
  sightings are kept once per address, MAC and VLAN per capture minute.
- One import or session stops after 1,000,000 frames. Analyzer state is
  bounded at 65,536 entries per table and stops learning when full.
- JA4+ methods other than JA4 (JA4S, JA4H, JA4X, …) use a non-BSD licence and
  are not implemented.
