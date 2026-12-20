use core::{borrow::{Borrow, BorrowMut}, sync::atomic::{AtomicU32, Ordering}};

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

/// Packets sent between server and devices.
///
/// # Structure
/// | Name | Type | Description |
/// |-|-|-|
/// | [`pid`](`Self::pid`) | `u32` | Packet unique ID |
/// | [`kind`](`Self::kind`) | `u32` | Type of data |
/// | [`data`](`Self::data`) | `[u8]` | Payload |
/// | `hash` | `u32` | CRC32 over all previous fields |
///
/// Total size must be a non-zero multiple of 16 bytes.
pub struct Packet<B>(B);

impl<B: Borrow<[u8]>> Packet<B> {
    pub fn new(from: B) -> Option<Self> {
        let len = from.borrow().len();
        if len == 0 || len % 16 != 0 {
            return None;
        }
        Some(Self(from))
    }

    pub fn pid(&self) -> &U32 {
        let ptr = self.0.borrow().as_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { ptr.as_ref_unchecked() }
    }

    pub fn kind(&self) -> &U32 {
        let ptr = self.0.borrow().as_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { ptr.add(1).as_ref_unchecked() }
    }

    pub fn data(&self) -> &[u8] {
        let data = self.0.borrow();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe {
            let end = data.len().unchecked_sub(4);
            data.get_unchecked(8..end)
        }
    }
}

impl<B: BorrowMut<[u8]>> Packet<B> {
    pub fn decode(mut from: B, mut aes: impl AesDecrypt, mut crc: impl Crc) -> Option<Self> {
        let buf = from.borrow_mut();
        let (blocks, rem) = buf.as_chunks_mut::<16>();
        if blocks.is_empty() || !rem.is_empty() {
            return None;
        }
        aes.run_cbc(blocks);

        // SAFETY: buffer was checked to be at least 16 bytes long
        let (data, hash) = unsafe { buf.split_at_unchecked(buf.len().unchecked_sub(4)) };
        // SAFETY: hash is a valid 4 bytes as created just above
        let hash = unsafe { hash.as_ptr().cast::<u32>().read_unaligned() };

        if crc.get(data) != hash {
            return None;
        }
        Some(Self(from))
    }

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

    pub fn pid_mut(&mut self) -> &mut U32 {
        let ptr = self.0.borrow_mut().as_mut_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { ptr.as_mut_unchecked() }
    }

    pub fn kind_mut(&mut self) -> &mut U32 {
        let ptr = self.0.borrow_mut().as_mut_ptr().cast::<U32>();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe { ptr.add(1).as_mut_unchecked() }
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        let data = self.0.borrow_mut();
        // SAFETY: as per type invariant, buffer must be at least 16 bytes long
        unsafe {
            let end = data.len().unchecked_sub(4);
            data.get_unchecked_mut(8..end)
        }
    }
}

/// Owned version of a [Packet] with a known layout.
#[repr(C)]
#[derive(Unaligned, FromBytes, IntoBytes, KnownLayout, Immutable, Default)]
pub struct OwnedPacket<P> {
    pub pid: U32,
    pub kind: U32,
    pub payload: P,
    pub hash: U32,
}

impl<P: Payload> OwnedPacket<P> {
    pub fn new(pid: u32, payload: P) -> Self {
        Self {
            pid: pid.into(),
            kind: P::KIND.into(),
            payload,
            hash: Default::default(),
        }
    }

    pub fn as_packet(&self) -> Packet<&[u8]> {
        unsafe { Packet::new(Self::as_bytes(self)).unwrap_unchecked() }
    }

    pub fn as_packet_mut(&mut self) -> Packet<&mut [u8]> {
        unsafe { Packet::new(Self::as_mut_bytes(self)).unwrap_unchecked() }
    }
}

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
