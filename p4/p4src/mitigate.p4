#include <core.p4>
#include <v1model.p4>

const bit<32> METER_GREEN = 0;
const bit<32> METER_RED = 2;

const bit<2> MITIGATION_NONE = 0;
const bit<2> MITIGATION_LOW = 1;
const bit<2> MITIGATION_MEDIUM = 2;
const bit<2> MITIGATION_HIGH = 3;

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

struct headers {
    ethernet_t ethernet;
    ipv4_t     ipv4;
}

struct metadata {
    bit<1>  dropped;
    bit<2>  mitigation_level;
    bit<32> meter_color;
}

parser ParserImpl(packet_in packet,
                  out headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

control VerifyChecksumImpl(inout headers hdr, inout metadata meta) {
    apply { }
}

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    meter(1024, MeterType.packets) ldos_meter;

    action drop_packet() {
        meta.dropped = 1;
        mark_to_drop(standard_metadata);
    }

    action set_port(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action set_mitigation(bit<2> level, bit<32> meter_index) {
        meta.mitigation_level = level;
        ldos_meter.execute_meter(meter_index, meta.meter_color);
    }

    table mitigation_table {
        key = {
            hdr.ipv4.srcAddr: lpm;
        }
        actions = {
            set_mitigation;
            drop_packet;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    table ipv4_forward {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            set_port;
            drop_packet;
        }
        size = 1024;
        default_action = drop_packet();
    }

    apply {
        meta.dropped = 0;
        meta.mitigation_level = MITIGATION_NONE;
        meta.meter_color = METER_GREEN;

        if (hdr.ipv4.isValid()) {
            mitigation_table.apply();

            if (meta.mitigation_level == MITIGATION_HIGH) {
                drop_packet();
            } else if (meta.mitigation_level == MITIGATION_MEDIUM &&
                       meta.meter_color != METER_GREEN) {
                drop_packet();
            } else if (meta.mitigation_level == MITIGATION_LOW &&
                       meta.meter_color == METER_RED) {
                drop_packet();
            }

            if (meta.dropped == 0) {
                ipv4_forward.apply();
            }
        } else {
            mark_to_drop(standard_metadata);
        }
    }
}

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

control ComputeChecksumImpl(inout headers hdr, inout metadata meta) {
    apply { }
}

control DeparserImpl(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
    }
}

V1Switch(
    ParserImpl(),
    VerifyChecksumImpl(),
    MyIngress(),
    MyEgress(),
    ComputeChecksumImpl(),
    DeparserImpl()
) main;
