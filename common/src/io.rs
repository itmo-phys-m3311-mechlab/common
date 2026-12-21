use core::{fmt::Debug, net::Ipv4Addr};

/// Network IO; implementor **takes** packets.
pub trait TakePacket: Sync + Send {
    type Error: Debug + defmt::Format;

    fn take(&self, to: Ipv4Addr, data: &[u8]) -> impl Future<Output = Result<(), Self::Error>> + Send;
}
