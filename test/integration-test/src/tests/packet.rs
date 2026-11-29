use aya::{
    Ebpf, TestRunOptions, TestRunResult,
    programs::{SchedClassifier, TestRun, Xdp},
    util::KernelVersion,
};
use network_types::{eth::EthHdr, ip::Ipv6Hdr, udp::UdpHdr};
use rstest::rstest;

const HEADERS_LEN: usize = EthHdr::LEN + Ipv6Hdr::LEN + UdpHdr::LEN;
const PAYLOAD: &[u8] = b"packet slices";

// Use explicit wire bytes so the test also checks byte order independently of
// wincode and network-types. Swapping endpoints preserves the UDP checksum.
fn packet() -> Vec<u8> {
    let mut packet = Vec::new();
    // Ethernet: destination, source, IPv6 EtherType.
    packet.extend_from_slice(&[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x86, 0xdd]);
    // IPv6: version/traffic class/flow label, payload length, UDP, hop limit.
    packet.extend_from_slice(&[
        0x60,
        0,
        0,
        0,
        0,
        (UdpHdr::LEN + PAYLOAD.len()) as u8,
        17,
        64,
    ]);
    packet.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    packet.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    // UDP: source/destination ports, length, checksum.
    packet.extend_from_slice(&[
        0x12,
        0x34,
        0xab,
        0xcd,
        0,
        (UdpHdr::LEN + PAYLOAD.len()) as u8,
        0x56,
        0x78,
    ]);
    assert_eq!(packet.len(), HEADERS_LEN);
    packet.extend_from_slice(PAYLOAD);
    packet
}

#[rstest]
#[case::xdp(true, 2, 1)]
#[case::tc(false, 0, 2)]
#[test_attr(test_log::test)]
fn packet_roundtrip(#[case] xdp: bool, #[case] pass: u32, #[case] drop: u32) {
    if KernelVersion::current().unwrap() < KernelVersion::new(5, 8, 0) {
        eprintln!("skipping test - XDP packet output requires Linux 5.8 or newer");
        return;
    }

    let mut bpf = Ebpf::load(crate::PACKET).unwrap();
    if xdp {
        let prog: &mut Xdp = bpf.program_mut("packet_xdp").unwrap().try_into().unwrap();
        prog.load().unwrap();
        check_packets(prog, pass, drop, EthHdr::LEN);
    } else {
        let prog: &mut SchedClassifier = bpf.program_mut("packet_tc").unwrap().try_into().unwrap();
        prog.load().unwrap();
        check_packets(prog, pass, drop, EthHdr::LEN + Ipv6Hdr::LEN);
    }
}

fn check_packets<P>(prog: &P, pass: u32, drop: u32, min_len: usize)
where
    P: for<'a> TestRun<Opts<'a> = TestRunOptions<'a>, Result = TestRunResult>,
{
    let original = packet();
    // XDP covers truncated IPv6 and UDP headers. For TC, keep a complete IPv6
    // header for the kernel's skb setup and truncate the UDP header instead.
    for len in min_len..=original.len() {
        let data_in = &original[..len];
        let mut data_out = vec![0; original.len()];
        let result = prog
            .test_run(TestRunOptions {
                data_in: Some(data_in),
                data_out: Some(&mut data_out),
                ..Default::default()
            })
            .unwrap_or_else(|err| panic!("packet length {len}: {err}"));

        assert_eq!(result.data_size_out as usize, len);
        let data_out = &data_out[..len];
        if len < HEADERS_LEN {
            assert_eq!(result.return_value, drop, "packet length {len}");
            assert_eq!(data_out, data_in);
            continue;
        }
        assert_eq!(result.return_value, pass, "packet length {len}");

        let eth: EthHdr = wincode::deserialize(data_out).unwrap();
        assert_eq!(eth.dst_addr, [2, 0, 0, 0, 0, 2]);
        assert_eq!(eth.src_addr, [2, 0, 0, 0, 0, 1]);
        let ip: Ipv6Hdr = wincode::deserialize(&data_out[EthHdr::LEN..]).unwrap();
        assert_eq!(ip.src_addr[15], 2);
        assert_eq!(ip.dst_addr[15], 1);
        let udp: UdpHdr = wincode::deserialize(&data_out[EthHdr::LEN + Ipv6Hdr::LEN..]).unwrap();
        assert_eq!(udp.src_port(), 0xabcd);
        assert_eq!(udp.dst_port(), 0x1234);

        let mut expected = data_in.to_vec();
        expected[..12].rotate_left(6);
        expected[EthHdr::LEN + 8..EthHdr::LEN + Ipv6Hdr::LEN].rotate_left(16);
        expected[EthHdr::LEN + Ipv6Hdr::LEN..HEADERS_LEN - 4].rotate_left(2);
        assert_eq!(data_out, expected);
    }
}
