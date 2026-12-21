#![no_std]

extern crate alloc;

use core::{
    borrow::Borrow,
    fmt,
    net::Ipv4Addr,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use common::{
    cipher::{Aes, Crc},
    io::TakePacket,
    packet::{DecodeError, Packet, PacketBuf, check_pid},
    payload::{
        Payload, ServerPayload,
        discover::{DiscoverClient, DiscoverServer},
    },
};
use conc_util::sync::RwLock;
use defmt::{info, trace};
use zerocopy::FromBytes;

pub struct Server<C: ConnectionManagerNew, S: TakePacket, A: Aes, CRC: Crc, H: Fn() -> CRC>
where
    H::Output: Crc,
{
    /// To send UDP packets
    pub send: S,
    /// Manage connections
    pub manager: C::Output<Arc<Self>>,
    /// AES suite
    aes: A,
    /// CRC suite
    hash: H,
    /// Unique ID of server's packets
    pid: AtomicU32,
    data: RwLock<ServerData<<C::Output<Arc<Self>> as ConnectionManager<Arc<Self>>>::Output>>,
}

pub trait ServerHandle {
    type Error: fmt::Debug + defmt::Format;

    fn send<P: ServerPayload>(
        &self,
        to: Ipv4Addr,
        payload: P,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

struct ServerData<C> {
    /// Connected devices
    pub connections: BTreeMap<u32, C>,
    /// Current device IDs for addresses
    pub device_ids: BTreeMap<Ipv4Addr, u32>,
    /// How many discoveries were done, used to check if client is live
    pub discover_count: u8,
}

/// Protocol status of a given connection.
pub struct ConnectionStatus<H> {
    /// Current address
    ip: Ipv4Addr,
    /// Last received packet ID
    pid: AtomicU32,
    /// The last replied discovery, used to check if client is live
    discover_count: u8,
    /// Reference to server to send packets back
    server: H,
}

impl<H: ServerHandle> ConnectionStatus<H> {
    /// Send a packet to the device.
    pub async fn take<P: ServerPayload>(&self, payload: P) -> Result<(), H::Error> {
        self.server.send(self.ip, payload).await
    }
}

pub trait ConnectionManager<H: ServerHandle> {
    type Error: fmt::Debug + defmt::Format;
    type Output: Connection<H>;

    /// Create connection to a new client.
    fn acquire(
        &self,
        id: u32,
        kind: u32,
        status: ConnectionStatus<H>,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>>;

    /// Removes stale connection from a client.
    fn release(&self, id: u32, stale: Self::Output) -> impl Future<Output = ()>;
}

pub trait ConnectionManagerNew {
    type Output<H: ServerHandle>: ConnectionManager<H>;

    fn new<H: ServerHandle>(self) -> Self::Output<H>;
}

/// Connection to a single client.
pub trait Connection<H: ServerHandle>: Sized {
    type TakeError: fmt::Debug + defmt::Format;

    /// Connection status, used by protocol implementation.
    fn status(&self) -> impl Future<Output = impl Deref<Target = ConnectionStatus<H>>>;

    /// Connection status, used by protocol implementation.
    fn status_mut(&mut self) -> impl Future<Output = impl DerefMut<Target = ConnectionStatus<H>>>;

    /// Handle a packet sent by device.
    fn take(&self, kind: u32, data: &mut [u8])
    -> impl Future<Output = Result<(), Self::TakeError>>;
}

pub enum ServerTakeError<H: ServerHandle, C: ConnectionManager<H>> {
    /// Invalid [packet](Packet) format
    InvalidPacket { from: Ipv4Addr, error: DecodeError },
    /// Invalid [client discover](DiscoverClient) format
    InvalidDiscover,
    /// Receiving non-discovery data from unknown IP
    UnconnectedIp { from: Ipv4Addr },
    /// Repeated packet ID from known device
    InvalidPid { id: u32, old: u32, got: u32 },
    /// Could not initialize [new connection](Connection::new).
    ConnectionNew { from: Ipv4Addr, error: C::Error },
    /// Could not [take packet](Connection::take).
    ConnectionTake {
        id: u32,
        error: <C::Output as Connection<H>>::TakeError,
    },
}

impl<H: ServerHandle, C: ConnectionManager<H>> fmt::Debug for ServerTakeError<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPacket { from, error } => f
                .debug_struct("InvalidPacket")
                .field("from", from)
                .field("error", error)
                .finish(),
            Self::InvalidDiscover => write!(f, "InvalidDiscover"),
            Self::UnconnectedIp { from } => {
                f.debug_struct("UnconnectedIp").field("from", from).finish()
            }
            Self::InvalidPid { id, old, got } => f
                .debug_struct("InvalidPid")
                .field("id", id)
                .field("old", old)
                .field("got", got)
                .finish(),
            Self::ConnectionNew { from, error } => f
                .debug_struct("ConnectionNew")
                .field("from", from)
                .field("error", error)
                .finish(),
            Self::ConnectionTake { id, error } => f
                .debug_struct("ConnectionTake")
                .field("id", id)
                .field("error", error)
                .finish(),
        }
    }
}

impl<H: ServerHandle, C: ConnectionManager<H>> defmt::Format for ServerTakeError<H, C> {
    fn format(&self, fmt: defmt::Formatter) {
        match self {
            ServerTakeError::InvalidPacket { from, error } => {
                defmt::write!(fmt, "InvalidPacket {{ from: {}, error: {} }}", from, error)
            }
            ServerTakeError::InvalidDiscover => defmt::write!(fmt, "InvalidDiscover"),
            ServerTakeError::UnconnectedIp { from } => {
                defmt::write!(fmt, "UnconnectedIp {{ from: {} }}", from)
            }
            ServerTakeError::InvalidPid { id, old, got } => defmt::write!(
                fmt,
                "InvalidPid {{ id: {}, old: {}, got: {} }}",
                id,
                old,
                got
            ),
            ServerTakeError::ConnectionNew { from, error } => {
                defmt::write!(fmt, "ConnectionNew {{ from: {}, error: {} }}", from, error)
            }
            ServerTakeError::ConnectionTake { id, error } => {
                defmt::write!(fmt, "ConnectionTake {{ id: {}, error: {} }}", id, error)
            }
        }
    }
}

impl<S: TakePacket, A: Aes, CRC: Crc, H: Fn() -> CRC, C: ConnectionManagerNew>
    Server<C, S, A, CRC, H>
{
    /// Initializes a new server.
    pub fn new(send: S, manager: C, aes: A, hash: H) -> Self {
        Self {
            send,
            manager: manager.new::<Arc<Self>>(),
            aes,
            hash,
            pid: AtomicU32::new(0),
            data: RwLock::new(ServerData {
                connections: BTreeMap::new(),
                device_ids: BTreeMap::new(),
                discover_count: 0,
            }),
        }
    }

    /// Handles raw packet coming from some device.
    pub async fn take(
        self: &Arc<Self>,
        from: Ipv4Addr,
        data: &mut [u8],
    ) -> Result<(), ServerTakeError<Arc<Self>, C::Output<Arc<Self>>>> {
        trace!("Got packet from {}: {}", from, data);
        let mut packet = match Packet::decode(data, self.aes.decrypt(), (self.hash)()) {
            Ok(ok) => ok,
            Err(error) => return Err(ServerTakeError::InvalidPacket { from, error }),
        };

        // usual packets go to underlying connection
        if packet.kind().get() != DiscoverClient::KIND {
            trace!("Packet from {} is: {}", from, packet);
            let data = self.data.read();

            let id = *data
                .device_ids
                .get(&from)
                .ok_or(ServerTakeError::UnconnectedIp { from })?;
            let conn = data
                .connections
                .get(&id)
                .expect("Mismatch between device IDs and connections");

            let got = packet.pid().get();
            check_pid(&conn.status().await.pid, got)
                .map_err(|old| ServerTakeError::InvalidPid { id, old, got })?;

            return conn
                .take(packet.kind().get(), packet.payload_mut())
                .await
                .map_err(|error| ServerTakeError::ConnectionTake { id, error });
        }

        let pid = packet.pid().get();
        let discover = DiscoverClient::mut_from_bytes(packet.payload_mut())
            .map_err(|_| ServerTakeError::InvalidDiscover)?;
        let id = discover.id.get();
        trace!("Packet from {} is: {}", from, discover);

        let mut data = self.data.write();
        let ServerData {
            connections,
            device_ids,
            discover_count,
        } = &mut *data;

        // establish new connection
        if discover.kind.get() != 0 {
            info!("Device {} new at {}", id, from);
            let status = ConnectionStatus {
                ip: from,
                pid: pid.into(),
                discover_count: *discover_count,
                server: self.clone(),
            };
            let conn = self
                .manager
                .acquire(id, discover.kind.get(), status)
                .await
                .map_err(|error| ServerTakeError::ConnectionNew { from, error })?;
            connections.insert(id, conn);
            device_ids.insert(from, id);
            return Ok(());
        }

        // refresh existing connection
        let conn = connections
            .get_mut(&id)
            .expect("Mismatch between device IDs and connections");

        let mut conn_status = conn.status_mut().await;
        check_pid(&conn_status.pid, pid).map_err(|old| ServerTakeError::InvalidPid {
            id,
            old,
            got: pid,
        })?;

        conn_status.discover_count = *discover_count;
        // migrate to a new IP
        let old_ip = core::mem::replace(&mut conn_status.ip, from);
        if old_ip != from {
            info!("Device {} move from {} to {}", id, old_ip, from);
            device_ids.remove(&old_ip);
            device_ids.insert(from, id);
        }

        Ok(())
    }

    /// Sends a discovery packet to verify all live connections.
    pub async fn discover(self: &Arc<Self>) -> Result<(), S::Error> {
        let mut data = self.data.write();
        let ServerData {
            device_ids,
            discover_count,
            connections,
        } = &mut *data;

        for id in connections.keys().copied().collect::<Vec<_>>() {
            // SAFETY: reference to `connection` is held the entire time,
            // nobody could delete keys we just fetched
            let conn = unsafe { connections.get(&id).unwrap_unchecked() };
            let status = conn.status().await;
            if status.discover_count != *discover_count {
                info!("Device {} clear at {}", id, status.ip);
                device_ids.remove(&status.ip);
                drop(status);
                // SAFETY: same as above
                let conn = unsafe { connections.remove(&id).unwrap_unchecked() };
                self.manager.release(id, conn).await;
            }
        }

        *discover_count = discover_count.wrapping_add(1);
        drop(data);

        let discover = DiscoverServer { padding: [0; 4] };
        self.send(Ipv4Addr::BROADCAST, discover).await
    }
}

impl<S: TakePacket, A: Aes, CRC: Crc, H: Fn() -> CRC, C: ConnectionManagerNew> ServerHandle
    for Arc<Server<C, S, A, CRC, H>>
{
    type Error = S::Error;

    async fn send<P: ServerPayload>(&self, to: Ipv4Addr, payload: P) -> Result<(), S::Error> {
        let pid = self.pid.fetch_add(1, Ordering::SeqCst);
        let packet = PacketBuf::new(pid, payload);
        trace!("Sending packet to client at {}: {}", to, packet);

        let encode = Into::<Packet<_>>::into(packet).encode(self.aes.encrypt(), (self.hash)());
        self.send.take(to, encode.borrow()).await
    }
}
