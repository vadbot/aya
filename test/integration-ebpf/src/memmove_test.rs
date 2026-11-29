#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::{BPF_F_NO_PREALLOC, xdp_action},
    macros::{map, xdp},
    maps::HashMap,
    programs::{DirectPacketAccess as _, DirectPacketAccessMut as _, XdpContext},
};
#[cfg(not(test))]
extern crate ebpf_panic;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::Ipv6Hdr,
};

struct Value {
    pub orig_ip: [u8; 16],
}

#[map]
static RULES: HashMap<u8, Value> = HashMap::<u8, Value>::with_max_entries(1, BPF_F_NO_PREALLOC);

#[xdp]
fn do_dnat(ctx: XdpContext) -> u32 {
    try_do_dnat(ctx).unwrap_or(xdp_action::XDP_DROP)
}

fn try_do_dnat(mut ctx: XdpContext) -> Result<u32, ()> {
    let index = 0;
    if let Some(nat) = unsafe { RULES.get(&index) } {
        let offset = mem::offset_of!(EthHdr, ether_type);
        let hproto = ctx.packet(offset..offset + size_of::<u16>()).ok_or(())?;
        if u16::from_ne_bytes(hproto.try_into().map_err(|_| ())?) == u16::from(EtherType::Ipv6) {
            let ip_hdr = ctx
                .packet_mut(EthHdr::LEN..EthHdr::LEN + Ipv6Hdr::LEN)
                .ok_or(())?;
            let offset = mem::offset_of!(Ipv6Hdr, dst_addr);
            ip_hdr[offset..offset + nat.orig_ip.len()].copy_from_slice(&nat.orig_ip);
        }
    }
    Ok(xdp_action::XDP_PASS)
}
