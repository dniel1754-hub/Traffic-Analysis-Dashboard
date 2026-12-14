# =============================================================================
# flow_analysis.py - Splitting a capture into flows (Assignment 2, Section 11)
# =============================================================================
# A FLOW is one conversation between two endpoints, identified by its 5-tuple:
#     (protocol, IP A, port A, IP B, port B)
# Both directions belong to the SAME flow: A->B and B->A are one conversation,
# so the key is built from the two endpoints in a fixed (sorted) order.
#
# One extra rule for TCP: the same 5-tuple can be reused for a NEW connection
# after the old one ended (Windows did exactly this in our scenario 3: five
# SYN attempts from the same client port). A SYN that arrives after the
# previous flow with that 5-tuple ended (FIN or RST) starts a new flow - this
# matches how Wireshark numbers tcp.stream.
#
# Client / server (so the direction of every packet is known):
#   1. TCP: the side that sent the first SYN (without ACK) is the client.
#   2. No SYN in the capture (it started mid-connection): the side with the
#      higher port is the client - clients use temporary (ephemeral) ports,
#      servers listen on fixed, lower ports.
#   3. Equal ports: the sender of the first packet is the client.
# The rule that was used is stored with the flow and shown in the dashboard.
# =============================================================================

from dataclasses import dataclass, field

from scapy.all import IP, IPv6, TCP, UDP

# Direction values (Section 12 asks for a direction per packet)
CLIENT_TO_SERVER = 1
SERVER_TO_CLIENT = -1

# How the client was identified (shown to the user)
RULE_SYN = "sent the first SYN"
RULE_PORT = "has the higher (ephemeral) port - no SYN was captured"
RULE_FIRST_PACKET = "sent the first packet - same ports on both sides"


@dataclass
class FlowPacket:
    """One packet of a flow, as plain data (Scapy objects are not cached)."""
    frame: int            # Frame number in the capture (starts at 1, like Wireshark)
    epoch: float          # Capture time in seconds
    size: int             # Whole frame length in bytes (Wireshark "Length")
    src_ip: str
    src_port: int
    payload_len: int      # Bytes above TCP/UDP (TCP "Len=")
    tcp_flags: str        # e.g. "SA" for SYN+ACK, "" for UDP
    payload: bytes        # The payload itself (used later by application-layer features)
    direction: int = 0    # CLIENT_TO_SERVER / SERVER_TO_CLIENT, filled when the flow is complete


@dataclass
class Flow:
    flow_id: int
    protocol: str                     # "TCP" or "UDP"
    client_ip: str = ""
    client_port: int = 0
    server_ip: str = ""
    server_port: int = 0
    client_rule: str = ""             # Which rule identified the client
    first_destination: tuple = ()     # (ip, port) the first packet was sent to
    packets: list = field(default_factory=list)
    ended: bool = False               # TCP: a FIN or RST was seen

    @property
    def packet_count(self):
        return len(self.packets)

    @property
    def start_epoch(self):
        return self.packets[0].epoch

    @property
    def end_epoch(self):
        return self.packets[-1].epoch

    @property
    def duration(self):
        return self.end_epoch - self.start_epoch

    @property
    def label(self):
        """Short text for lists, e.g. 'Flow 2: TCP 127.0.0.1:64499 -> 127.0.0.1:5555 (11 packets)'."""
        return (f"Flow {self.flow_id}: {self.protocol} {self.client_ip}:{self.client_port} -> "
                f"{self.server_ip}:{self.server_port} ({self.packet_count} packets)")


def read_endpoints(packet):
    """
    Returns (protocol, src_ip, src_port, dst_ip, dst_port, transport_layer),
    or None for packets that are not TCP/UDP over IPv4/IPv6 (ARP, ICMP, ...).
    """
    if packet.haslayer(IP):
        ip_layer = packet[IP]
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
    else:
        return None
    for protocol, layer_class in (("TCP", TCP), ("UDP", UDP)):
        if packet.haslayer(layer_class):
            layer = packet[layer_class]
            return protocol, ip_layer.src, layer.sport, ip_layer.dst, layer.dport, layer
    return None


def flow_key(protocol, ip_a, port_a, ip_b, port_b):
    """The same key for both directions: the two endpoints in sorted order."""
    return (protocol,) + tuple(sorted([(ip_a, port_a), (ip_b, port_b)]))


def is_syn_only(flags):
    return "S" in flags and "A" not in flags


def choose_client(flow):
    """Fills client/server and the rule used (see the rules at the top of this file)."""
    first = flow.packets[0]
    first_sender = (first.src_ip, first.src_port)
    # Both endpoints of the flow; if only one side ever sent, the other one is where it sent to
    endpoints = {(p.src_ip, p.src_port) for p in flow.packets} | {flow.first_destination}

    syn = next((p for p in flow.packets if is_syn_only(p.tcp_flags)), None)
    if syn is not None:
        client, rule = (syn.src_ip, syn.src_port), RULE_SYN
    else:
        other = next(iter(endpoints - {first_sender}), first_sender)
        if other[1] != first_sender[1]:
            client, rule = max(first_sender, other, key=lambda end: end[1]), RULE_PORT
        else:
            client, rule = first_sender, RULE_FIRST_PACKET

    server = next(iter(endpoints - {client}), client)
    flow.client_ip, flow.client_port = client
    flow.server_ip, flow.server_port = server
    flow.client_rule = rule


def extract_flows(packets):
    """
    Splits Scapy packets into flows.
    Returns (flows, skipped) - skipped is the number of packets that are not
    TCP/UDP (they belong to no flow).
    """
    flows, open_flows, skipped = [], {}, 0

    for packet_index, packet in enumerate(packets):
        endpoints = read_endpoints(packet)
        if endpoints is None:
            skipped += 1
            continue
        protocol, src_ip, src_port, dst_ip, dst_port, layer = endpoints
        tcp_flags = str(layer.flags) if protocol == "TCP" else ""
        payload = bytes(layer.payload)

        key = flow_key(protocol, src_ip, src_port, dst_ip, dst_port)
        flow = open_flows.get(key)
        # A new SYN on a 5-tuple whose connection already ended = a new connection
        if flow is None or (flow.ended and is_syn_only(tcp_flags)):
            flow = Flow(flow_id=len(flows) + 1, protocol=protocol, first_destination=(dst_ip, dst_port))
            flows.append(flow)
            open_flows[key] = flow

        flow.packets.append(FlowPacket(
            frame=packet_index + 1,
            epoch=float(packet.time),
            size=len(packet),
            src_ip=src_ip,
            src_port=src_port,
            payload_len=len(payload),
            tcp_flags=tcp_flags,
            payload=payload,
        ))
        if "F" in tcp_flags or "R" in tcp_flags:
            flow.ended = True

    for flow in flows:
        choose_client(flow)
        for flow_packet in flow.packets:
            from_client = (flow_packet.src_ip, flow_packet.src_port) == (flow.client_ip, flow.client_port)
            flow_packet.direction = CLIENT_TO_SERVER if from_client else SERVER_TO_CLIENT

    return flows, skipped
