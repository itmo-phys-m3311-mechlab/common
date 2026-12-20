use core::net::Ipv4Addr;

/// Network IO; implementor **takes** packets.
pub trait TakePacket {
    type Error;

    fn take(
        &self,
        to: Ipv4Addr,
        data: &[u8],
    ) -> impl Future<Output = Result<(), Self::Error>>;
}
