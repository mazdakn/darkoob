# Linux L3 packet capture (AF_PACKET -> filter -> .pcap) without tcpdump/libpcap.
#
# Validate:
#   darkoob validate examples/packet_capture.star
#
# Run (requires CAP_NET_RAW / root for AF_PACKET):
#   darkoob run examples/packet_capture.star \
#     --var iface=eth0 \
#     --var pcap=/tmp/capture.pcap

cap = io.afpacket(
    "cap",
    iface = var("iface", "any"),
    snaplen = 65535,
)

flt = transform.filter(
    "only_udp_or_icmp",
    default_action = "drop",
    rules = [
        rule(name = "allow-udp", proto = "udp", action = "accept"),
        rule(name = "allow-icmp", proto = ["icmp", "icmpv6"], action = "accept"),
    ],
)

out = io.pcap(
    "out",
    path = var("pcap", "/tmp/capture.pcap"),
    link_type = "raw",
    sync = True,
)

chain("capture", input = cap, transforms = [flt], output = out)
