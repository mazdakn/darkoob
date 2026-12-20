# Offline .pcap replay and filtering (zero sockets, no root required).
#
# Replays packets from an existing .pcap file through transform.filter and
# writes surviving packets to an output .pcap file, exiting cleanly at EOF.
#
# Validate:
#   darkoob validate examples/pcap_replay_filter.star
#
# Run:
#   darkoob run examples/pcap_replay_filter.star \
#     --var in=/tmp/input.pcap \
#     --var out=/tmp/filtered.pcap

src = io.pcap_reader(
    "src",
    path = var("in", "/tmp/input.pcap"),
    realtime = False,
)

flt = transform.filter(
    "filter",
    default_action = "accept",
    rules = [
        rule(name = "drop-forbidden", payload = "forbidden", action = "drop"),
    ],
)

out = io.pcap(
    "out",
    path = var("out", "/tmp/filtered.pcap"),
    link_type = "raw",
    sync = True,
)

chain("replay", input = src, transforms = [flt], output = out)
