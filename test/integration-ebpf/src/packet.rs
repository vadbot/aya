#![no_std]
#![no_main]

#[cfg(not(test))]
extern crate ebpf_panic;

// network-types 0.2.0's wincode support currently requires little endian.
#[cfg(target_endian = "little")]
mod packet {
    use core::mem;

    use aya_ebpf::{
        bindings::{TC_ACT_OK, TC_ACT_SHOT, xdp_action},
        macros::{classifier, xdp},
        programs::{DirectPacketAccessMut, TcContext, XdpContext},
    };
    use network_types::{eth::EthHdr, ip::Ipv6Hdr, udp::UdpHdr};

    #[xdp]
    fn packet_xdp(ctx: XdpContext) -> u32 {
        match swap_endpoints(ctx) {
            Ok(()) => xdp_action::XDP_PASS,
            Err(()) => xdp_action::XDP_DROP,
        }
    }

    #[classifier]
    fn packet_tc(ctx: TcContext) -> i32 {
        match swap_endpoints(ctx) {
            Ok(()) => TC_ACT_OK,
            Err(()) => TC_ACT_SHOT,
        }
    }

    #[inline(always)]
    fn swap_endpoints(mut ctx: impl DirectPacketAccessMut) -> Result<(), ()> {
        let packet = ctx
            .packet(0..EthHdr::LEN + Ipv6Hdr::LEN + UdpHdr::LEN)
            .ok_or(())?;
        let mut eth: EthHdr = wincode::deserialize(packet).map_err(|_| ())?;
        let mut ip: Ipv6Hdr =
            wincode::deserialize(packet.get(EthHdr::LEN..).ok_or(())?).map_err(|_| ())?;
        let mut udp: UdpHdr =
            wincode::deserialize(packet.get(EthHdr::LEN + Ipv6Hdr::LEN..).ok_or(())?)
                .map_err(|_| ())?;

        mem::swap(&mut eth.src_addr, &mut eth.dst_addr);
        mem::swap(&mut ip.src_addr, &mut ip.dst_addr);
        mem::swap(&mut udp.src, &mut udp.dst);

        let packet = ctx
            .packet_mut(0..EthHdr::LEN + Ipv6Hdr::LEN + UdpHdr::LEN)
            .ok_or(())?;
        wincode::serialize_into(&mut *packet, &eth).map_err(|_| ())?;
        wincode::serialize_into(packet.get_mut(EthHdr::LEN..).ok_or(())?, &ip).map_err(|_| ())?;
        wincode::serialize_into(
            packet.get_mut(EthHdr::LEN + Ipv6Hdr::LEN..).ok_or(())?,
            &udp,
        )
        .map_err(|_| ())?;
        Ok(())
    }
}
