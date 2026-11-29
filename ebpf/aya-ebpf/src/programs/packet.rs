use core::{ops::Range, ptr, slice};

use super::{
    FlowDissectorContext, SkBuffContext, SkMsgContext, SkReuseportContext, TcContext, XdpContext,
};

/// A context that supports direct access to packet data.
///
/// Only the linear portion of the packet is directly accessible. For fragmented
/// packets, this can be shorter than the total packet length. In particular,
/// [`TcContext::pull_data`] can be used to make more of an skb accessible.
///
/// The kernel verifier checks packet accesses, including packet range checks.
/// Helpers that modify or reallocate the packet invalidate existing packet
/// slices; obtain a new slice after calling such a helper.
///
/// Direct access also depends on the program type. For example, a
/// [`SkBuffContext`] used by a socket filter does not support direct access,
/// and the verifier rejects programs that attempt it.
pub trait DirectPacketAccess {
    /// Returns a range of the directly accessible packet bytes.
    ///
    /// Offsets are relative to the context's `data` pointer. Returns `None` if
    /// the range is reversed or extends beyond `data_end`.
    ///
    /// Prefer constant offsets and lengths so the kernel verifier can establish
    /// bounds for every packet access. The returned slice can be passed directly
    /// to a packet parser or deserializer.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use aya_ebpf::programs::{DirectPacketAccess as _, XdpContext};
    ///
    /// fn ether_type(ctx: &XdpContext) -> Option<u16> {
    ///     let ethernet = ctx.packet(0..14)?;
    ///     Some(u16::from_be_bytes([ethernet[12], ethernet[13]]))
    /// }
    /// ```
    fn packet(&self, range: Range<usize>) -> Option<&[u8]>;
}

/// A context that supports writing directly to packet data.
///
/// As with [`DirectPacketAccess`], only the linear portion of the packet is
/// accessible. Writing packet bytes does not update protocol checksums.
pub trait DirectPacketAccessMut: DirectPacketAccess {
    /// Returns a range of the directly accessible packet bytes for modification.
    ///
    /// The range is checked as in [`DirectPacketAccess::packet`].
    fn packet_mut(&mut self, range: Range<usize>) -> Option<&mut [u8]>;
}

macro_rules! impl_direct_packet_access {
    ($($context:ty),* $(,)?) => {
        $(
            impl DirectPacketAccess for $context {
                #[inline(always)]
                fn packet(&self, range: Range<usize>) -> Option<&[u8]> {
                    let start = self.data();
                    if range.start > range.end || start.checked_add(range.end)? > self.data_end() {
                        return None;
                    }
                    if range.is_empty() {
                        return Some(&[]);
                    }
                    // SAFETY: The kernel provides initialized packet data in
                    // this range, and the verifier checks access to it. The
                    // borrow ties the slice lifetime to the context.
                    Some(unsafe {
                        slice::from_raw_parts(
                            ptr::with_exposed_provenance(start + range.start),
                            range.end - range.start,
                        )
                    })
                }
            }
        )*
    };
}

impl_direct_packet_access!(
    FlowDissectorContext,
    SkBuffContext,
    SkMsgContext,
    SkReuseportContext,
    TcContext,
    XdpContext,
);

macro_rules! impl_direct_packet_access_mut {
    ($($context:ty),* $(,)?) => {
        $(
            impl DirectPacketAccessMut for $context {
                #[inline(always)]
                fn packet_mut(&mut self, range: Range<usize>) -> Option<&mut [u8]> {
                    let start = self.data();
                    if range.start > range.end || start.checked_add(range.end)? > self.data_end() {
                        return None;
                    }
                    if range.is_empty() {
                        return Some(&mut []);
                    }
                    // SAFETY: As for `packet`, with an exclusive borrow of
                    // the context for the lifetime of the mutable slice.
                    Some(unsafe {
                        slice::from_raw_parts_mut(
                            ptr::with_exposed_provenance_mut(start + range.start),
                            range.end - range.start,
                        )
                    })
                }
            }
        )*
    };
}

impl_direct_packet_access_mut!(SkBuffContext, SkMsgContext, TcContext, XdpContext);

#[cfg(test)]
mod tests {
    use core::{mem, ptr};

    use super::{DirectPacketAccess as _, DirectPacketAccessMut as _};
    use crate::{bindings::sk_msg_md, programs::SkMsgContext};

    #[test]
    fn packet_ranges() {
        let mut bytes = [1u8, 2, 3, 4];
        // All fields of sk_msg_md are integers, pointers, or unions of them.
        let mut msg: sk_msg_md = unsafe { mem::zeroed() };
        msg.__bindgen_anon_1.data = bytes.as_mut_ptr().cast();
        msg.__bindgen_anon_2.data_end = bytes.as_mut_ptr().wrapping_add(bytes.len()).cast();
        let mut ctx = SkMsgContext::new(ptr::from_mut(&mut msg));

        assert_eq!(ctx.packet(0..4), Some([1, 2, 3, 4].as_slice()));
        assert_eq!(ctx.packet(1..3), Some([2, 3].as_slice()));
        assert_eq!(ctx.packet(4..4), Some([].as_slice()));
        assert_eq!(ctx.packet(0..5), None);
        assert_eq!(ctx.packet(5..5), None);
        let start = 3;
        let end = 1;
        assert_eq!(ctx.packet(start..end), None);
        assert_eq!(ctx.packet(0..usize::MAX), None);

        assert_eq!(ctx.packet_mut(0..5), None);
        assert_eq!(ctx.packet_mut(start..end), None);
        assert_eq!(ctx.packet_mut(0..usize::MAX), None);
        assert_eq!(ctx.packet_mut(4..4), Some([].as_mut_slice()));
        ctx.packet_mut(1..3).unwrap().copy_from_slice(&[5, 6]);
        assert_eq!(bytes, [1, 5, 6, 4]);
    }

    #[test]
    fn empty_packet() {
        let mut msg: sk_msg_md = unsafe { mem::zeroed() };
        let mut ctx = SkMsgContext::new(ptr::from_mut(&mut msg));
        assert_eq!(ctx.packet(0..0), Some([].as_slice()));
        assert_eq!(ctx.packet_mut(0..0), Some([].as_mut_slice()));
        assert_eq!(ctx.packet(0..1), None);
        assert_eq!(ctx.packet_mut(0..1), None);
    }
}
