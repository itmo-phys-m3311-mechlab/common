//! Packets sent between server and devices.
//!
//! # Structure
//! | Name | Type | Description |
//! |-|-|-|
//! | `pid` | `u32` | Packet unique ID |
//! | `kind` | `u32` | Type of data |
//! | `data` | `[u8]` | Payload |
//! | `hash` | `u32` | CRC32 over all previous fields |
//!
//! Total size must be a non-zero multiple of 16 bytes.

use core::{
    borrow::{Borrow, BorrowMut},
    fmt,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, little_endian::U32};

use crate::{
    cipher::{AesDecrypt, AesEncrypt, Crc},
    payload::Payload,
};

/// After receiving a packet [with ID](Packet::pid) `N`, next packet must have
/// pid in range `(N;N+this]`.
pub const MAX_PID_LAG: u32 = 16384;

/// [Packet kinds](Packet::kind) in range [0; this) are reserved for common
/// packets and should not be used for specific device types.
pub const RESERVED_KINDS: u32 = 4096;

/// Tries to update packet ID. On error returns current value, unchanged.
pub fn check_pid(old: &AtomicU32, got: u32) -> Result<(), u32> {
    old.try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
        let lag = got.wrapping_sub(old);
        if lag == 0 || lag > MAX_PID_LAG {
            None
        } else {
            Some(got)
        }
    })
    .map(|_| ())
}

/// Owned packet with static layout.
#[repr(C)]
#[derive(Unaligned, FromBytes, IntoBytes, KnownLayout, Immutable, Debug, Clone, Copy)]
pub struct PacketBuf<P> {
    /// Packet unique ID.
    pub pid: U32,
    /// Type of data.
    pub kind: U32,
    /// Payload.
    pub payload: P,
    /// CRC32 over all previous fields.
    pub hash: U32,
}

impl<P: Payload> defmt::Format for PacketBuf<P> {
    fn format(&self, fmt: defmt::Formatter) {
        defmt::write!(
            fmt,
            "PacketBuf {{ pid: {}, kind: {}, payload: {}, hash: {} }}",
            self.pid.get(),
            self.kind.get(),
            self.payload,
            self.hash.get(),
        )
    }
}

impl<P: Payload> PacketBuf<P> {
    /// Creates a new packet with given payload.
    pub fn new(pid: u32, payload: P) -> Self {
        const { assert!(size_of::<P>() % 16 == 4) }
        Self {
            pid: pid.into(),
            kind: P::KIND.into(),
            payload,
            hash: Default::default(),
        }
    }
}

impl<P: Payload> Borrow<[u8]> for PacketBuf<P> {
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<P: Payload> BorrowMut<[u8]> for PacketBuf<P> {
    fn borrow_mut(&mut self) -> &mut [u8] {
        self.as_mut_bytes()
    }
}

impl<P: Payload> Into<Packet<Self>> for PacketBuf<P> {
    fn into(self) -> Packet<Self> {
        Packet(self)
    }
}

impl<P: Payload> Deref for PacketBuf<P> {
    type Target = Packet<Self>;

    fn deref(&self) -> &Self::Target {
        // SAFETY: transmuting into transparent wrappe
        unsafe { core::mem::transmute(self) }
    }
}

impl<P: Payload> DerefMut for PacketBuf<P> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: transmuting into transparent wrappe
        unsafe { core::mem::transmute(self) }
    }
}

/// Packet with dynamic (but still verified) layout.
#[repr(transparent)]
#[derive(Unaligned, FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy)]
pub struct Packet<B: ?Sized>(B);

impl<B: ?Sized + Borrow<[u8]>> Deref for Packet<B> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.borrow()
    }
}

impl<B: ?Sized + BorrowMut<[u8]>> DerefMut for Packet<B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.borrow_mut()
    }
}

impl<B: ?Sized + Borrow<[u8]>> fmt::Debug for Packet<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("pid", self.pid())
            .field("kind", self.kind())
            .field("payload", &self.payload())
            .field("hash", self.hash())
            .finish()
    }
}

impl<B: ?Sized + Borrow<[u8]>> defmt::Format for Packet<B> {
    fn format(&self, fmt: defmt::Formatter) {
        defmt::write!(
            fmt,
            "Packet {{ pid: {}, kind: {}, payload: {}, hash: {} }}",
            self.pid().get(),
            self.kind().get(),
            self.payload(),
            self.hash().get(),
        )
    }
}

#[derive(Debug, defmt::Format)]
pub enum DecodeError {
    InvalidSize(usize),
    InvalidHash { stored: u32, actual: u32 },
}

impl<B: ?Sized + Borrow<[u8]>> Packet<B> {
    /// Packet unique ID.
    pub fn pid(&self) -> &U32 {
        let ptr = self.0.borrow().as_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { &*ptr }
    }

    /// Type of data.
    pub fn kind(&self) -> &U32 {
        let ptr = self.0.borrow().as_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { &*ptr.add(1) }
    }

    /// Payload.
    pub fn payload(&self) -> &[u8] {
        let data = self.0.borrow();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { data.get_unchecked(8..data.len().unchecked_sub(4)) }
    }

    /// CRC32 over all previous fields.
    pub fn hash(&self) -> &U32 {
        let ptr = self.0.borrow().as_ptr_range().end.cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { &*ptr.sub(1) }
    }
}

impl<B: ?Sized + BorrowMut<[u8]>> Packet<B> {
    /// Packet unique ID.
    pub fn pid_mut(&mut self) -> &mut U32 {
        let ptr = self.0.borrow_mut().as_mut_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { &mut *ptr }
    }

    /// Type of data.
    pub fn kind_mut(&mut self) -> &mut U32 {
        let ptr = self.0.borrow_mut().as_mut_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { &mut *ptr.add(1) }
    }

    /// Payload.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let data = self.0.borrow_mut();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { data.get_unchecked_mut(8..data.len().unchecked_sub(4)) }
    }

    /// CRC32 over all previous fields.
    pub fn hash_mut(&mut self) -> &mut U32 {
        let ptr = self.0.borrow_mut().as_mut_ptr_range().end.cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { &mut *ptr.sub(1) }
    }
}

impl<B: BorrowMut<[u8]>> Packet<B> {
    /// Decodes a packet, decrypting and validating hash.
    pub fn decode(
        mut from: B,
        mut aes: impl AesDecrypt,
        mut crc: impl Crc,
    ) -> Result<Self, DecodeError> {
        let buf = from.borrow_mut();

        match buf.as_chunks_mut::<16>() {
            ([], []) => return Err(DecodeError::InvalidSize(0)),
            (blocks, []) => aes.run_cbc(blocks),
            _ => return Err(DecodeError::InvalidSize(buf.len())),
        };

        // SAFETY: buffer was checked to be at least 16 bytes long
        let (data, hash) = unsafe { buf.split_at_unchecked(buf.len().unchecked_sub(4)) };
        // SAFETY: hash is a valid 4 bytes as created just above
        let stored = unsafe { hash.as_ptr().cast::<u32>().read_unaligned() };
        let actual = crc.get(data);
        if stored != actual {
            return Err(DecodeError::InvalidHash { stored, actual });
        }
        Ok(Self(from))
    }

    /// Encodes a packet, generating hash and encrypting.
    pub fn encode(mut self, mut aes: impl AesEncrypt, mut crc: impl Crc) -> B {
        let buf = self.0.borrow_mut();

        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        let (data, hash) = unsafe { buf.split_at_mut_unchecked(buf.len().unchecked_sub(4)) };
        let hash = hash.as_mut_ptr().cast::<u32>();
        // SAFETY: hash is a valid 4 bytes as created just above
        unsafe { hash.write_unaligned(crc.get(data)) };

        // SAFETY: as per type invariant, buffer must be in 16-byte chunks
        aes.run_cbc(unsafe { buf.as_chunks_unchecked_mut::<16>() });
        self.0
    }
}
