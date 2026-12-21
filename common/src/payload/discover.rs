use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, little_endian::U32};

#[repr(C)]
#[derive(Unaligned, FromBytes, IntoBytes, KnownLayout, Immutable, defmt::Format)]
pub struct DiscoverServer {
    /// Making the whole packet 16 bytes long.
    pub padding: [u8; 4],
}

impl super::Payload for DiscoverServer {
    const KIND: u32 = 0;
}
impl super::ServerPayload for DiscoverServer {}

#[repr(C)]
#[derive(Unaligned, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct DiscoverClient {
    /// ID of the device.
    pub id: U32,
    /// Kind of the device if is not connected yet, or 0 otherwise.
    pub kind: U32,
    /// Making the whole packet 32 bytes long.
    pub padding: [u8; 12],
}

impl defmt::Format for DiscoverClient {
    fn format(&self, fmt: defmt::Formatter) {
        defmt::write!(
            fmt,
            "DiscoverClient {{ id: {}, kind: {}, padding: {} }}",
            self.id.get(),
            self.kind.get(),
            self.padding
        )
    }
}

impl super::Payload for DiscoverClient {
    const KIND: u32 = 0;
}
impl super::ClientPayload for DiscoverClient {}
