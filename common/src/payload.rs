use defmt::Format;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Used for discovering clients in the network.
pub mod discover;

/// Data sent between server and client.
pub trait Payload: Unaligned + FromBytes + IntoBytes + KnownLayout + Immutable + Format {
    /// Numeric [kind of packets](crate::packet::Packet::kind) with this payload.
    const KIND: u32;
}

/// Data sent by server to clients.
pub trait ServerPayload: Payload {}

/// Data sent by clients to server.
pub trait ClientPayload: Payload {}
