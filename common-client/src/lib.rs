#![no_std]

use core::{
    borrow::Borrow,
    fmt,
    net::Ipv4Addr,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

use alloc::sync::Arc;
use common::{
    cipher::{Aes, Crc},
    io::TakePacket,
    packet::{DecodeError, Packet, PacketBuf, check_pid},
    payload::{
        ClientPayload, Payload,
        discover::{DiscoverClient, DiscoverServer},
    },
};
use conc_util::sync::RwLock;
use defmt::{info, trace};
use zerocopy::FromBytes;

extern crate alloc;

pub struct Client<C: NewConnection, S: TakePacket, A: Aes, CRC: Crc, H: Fn() -> CRC + Send + Sync> {
    /// To send UDP packets
    pub send: S,
    /// To create new connections.
    pub new_conn: C,
    /// AES suite
    aes: A,
    /// CRC suite
    hash: H,
    /// Unique ID of client's packets
    pid: AtomicU32,
    /// ID of this device's type.
    kind: u32,
    /// ID of this device.
    id: u32,
    /// Connected server
    connection: RwLock<Option<C::Output<Arc<Self>>>>,
}

pub trait ClientHandle: Clone + Send + Sync {
    type Error: fmt::Debug + defmt::Format;

    fn send<P: ClientPayload + Send>(
        self,
        to: Ipv4Addr,
        payload: P,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

pub trait NewConnection: Send + Sync {
    type Error<H: ClientHandle>: fmt::Debug + defmt::Format;
    type Output<H: ClientHandle>: Connection<H>;

    /// Create connection to a server.
    fn new<H: ClientHandle>(
        &self,
        status: ConnectionStatus<H>,
    ) -> impl Future<Output = Result<Self::Output<H>, Self::Error<H>>>;
}

pub trait Connection<H: ClientHandle>: Sized + Send + Sync {
    type TakeError: fmt::Debug + defmt::Format;

    /// Connection status, used by protocol implementation.
    fn status(&self) -> impl Future<Output = impl Deref<Target = ConnectionStatus<H>>>;

    /// Connection status, used by protocol implementation.
    fn status_mut(&mut self) -> impl Future<Output = impl DerefMut<Target = ConnectionStatus<H>>>;

    /// Handle a packet sent by a server.
    fn take(&self, kind: u32, data: &mut [u8])
    -> impl Future<Output = Result<(), Self::TakeError>>;
}

/// Protocol status of a connection.
pub struct ConnectionStatus<H> {
    /// Current address
    ip: Ipv4Addr,
    /// Last received packet ID
    pid: AtomicU32,
    /// Whether server send discovery last time
    discovered: bool,
    /// Reference to client to send packets back
    client: H,
}

impl<H: ClientHandle> ConnectionStatus<H> {
    /// Send a packet to the server.
    pub async fn take<P: ClientPayload + Send>(&self, payload: P) -> Result<(), H::Error> {
        self.client.clone().send(self.ip, payload).await
    }
}

pub enum ClientTakeError<H: ClientHandle, C: NewConnection> {
    /// Invalid [packet](Packet) format
    InvalidPacket { from: Ipv4Addr, error: DecodeError },
    /// Invalid [server discover](DiscoverServer) format
    InvalidDiscover,
    /// Receiving non-discovery data without being connected
    NotConnected { from: Ipv4Addr },
    /// Repeated packet ID from known server
    InvalidPid { old: u32, got: u32 },
    /// Could not initialize [new connection](Connection::new).
    ConnectionNew { from: Ipv4Addr, error: C::Error<H> },
    /// Could not [take packet](Connection::take).
    ConnectionTake(<C::Output<H> as Connection<H>>::TakeError),
    /// Could not send reply to a server discovery
    DiscoverReply(H::Error),
}

impl<H: ClientHandle, C: NewConnection> fmt::Debug for ClientTakeError<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPacket { from, error } => f
                .debug_struct("InvalidPacket")
                .field("from", from)
                .field("error", error)
                .finish(),
            Self::InvalidDiscover => write!(f, "InvalidDiscover"),
            Self::NotConnected { from } => {
                f.debug_struct("NotConnected").field("from", from).finish()
            }
            Self::InvalidPid { old, got } => f
                .debug_struct("InvalidPid")
                .field("old", old)
                .field("got", got)
                .finish(),
            Self::ConnectionNew { from, error } => f
                .debug_struct("ConnectionNew")
                .field("from", from)
                .field("error", error)
                .finish(),
            Self::ConnectionTake(arg0) => f.debug_tuple("ConnectionTake").field(arg0).finish(),
            Self::DiscoverReply(arg0) => f.debug_tuple("DiscoverReply").field(arg0).finish(),
        }
    }
}

impl<H: ClientHandle, C: NewConnection> defmt::Format for ClientTakeError<H, C> {
    fn format(&self, fmt: defmt::Formatter) {
        match self {
            ClientTakeError::InvalidPacket { from, error } => {
                defmt::write!(fmt, "InvalidPacket {{ from: {}, error: {} }}", from, error)
            }
            ClientTakeError::InvalidDiscover => defmt::write!(fmt, "InvalidDiscover"),
            ClientTakeError::NotConnected { from } => {
                defmt::write!(fmt, "NotConnected {{ from: {} }}", from)
            }
            ClientTakeError::InvalidPid { old, got } => {
                defmt::write!(fmt, "InvalidPid {{ old: {}, got: {} }}", old, got)
            }
            ClientTakeError::ConnectionNew { from, error } => {
                defmt::write!(fmt, "ConnectionNew {{ from: {}, error: {} }}", from, error)
            }
            ClientTakeError::ConnectionTake(take) => defmt::write!(fmt, "ConnectionTake({})", take),
            ClientTakeError::DiscoverReply(reply) => defmt::write!(fmt, "DiscoverReply({})", reply),
        }
    }
}

impl<S: TakePacket, A: Aes, CRC: Crc, H: Fn() -> CRC + Send + Sync, C: NewConnection> Client<C, S, A, CRC, H> {
    /// Initializes a new client.
    pub fn new(kind: u32, id: u32, send: S, new_conn: C, aes: A, hash: H) -> Self {
        Self {
            send,
            new_conn,
            aes,
            hash,
            pid: AtomicU32::new(0),
            kind,
            id,
            connection: RwLock::new(None),
        }
    }

    /// Handles raw packet coming from some host.
    pub async fn take(
        self: &Arc<Self>,
        from: Ipv4Addr,
        data: &mut [u8],
    ) -> Result<(), ClientTakeError<Arc<Self>, C>> {
        trace!("Got packet from {}: {}", from, data);
        let mut packet = match Packet::decode(data, self.aes.decrypt(), (self.hash)()) {
            Ok(ok) => ok,
            Err(error) => return Err(ClientTakeError::InvalidPacket { from, error }),
        };

        // usual packets go to underlying connection
        if packet.kind().get() != DiscoverServer::KIND {
            trace!("Packet from {} is: {}", from, packet);

            let connection = self.connection.read();
            let Some(conn) = connection.as_ref() else {
                return Err(ClientTakeError::NotConnected { from });
            };

            let got = packet.pid().get();
            check_pid(&conn.status().await.pid, got)
                .map_err(|old| ClientTakeError::InvalidPid { old, got })?;

            return conn
                .take(packet.kind().get(), packet.payload_mut())
                .await
                .map_err(ClientTakeError::ConnectionTake);
        }

        DiscoverServer::mut_from_bytes(packet.payload_mut())
            .map_err(|_| ClientTakeError::InvalidDiscover)?;

        let mut connection = self.connection.write();
        // establish new connection
        let Some(conn) = connection.as_mut() else {
            info!("Server connected from {}", from);
            let status = ConnectionStatus {
                ip: from,
                pid: packet.pid().get().into(),
                discovered: true,
                client: self.clone(),
            };

            let reply = DiscoverClient {
                id: self.id.into(),
                kind: self.kind.into(),
                padding: [0; 12],
            };
            self.clone()
                .send(from, reply)
                .await
                .map_err(ClientTakeError::DiscoverReply)?;

            let conn = self
                .new_conn
                .new(status)
                .await
                .map_err(|error| ClientTakeError::ConnectionNew { from, error })?;

            *connection = Some(conn);
            drop(connection);

            return Ok(());
        };

        // refresh existing connection
        trace!("Packet is discover refresh");
        let mut conn_status = conn.status_mut().await;

        let got = packet.pid().get();
        check_pid(&conn_status.pid, got).map_err(|old| ClientTakeError::InvalidPid { old, got })?;

        conn_status.discovered = true;
        if from != conn_status.ip {
            info!("Server moved from {} to {}", conn_status.ip, from);
            conn_status.ip = from;
        }
        drop(conn_status);
        let reply = DiscoverClient {
            id: self.id.into(),
            kind: 0.into(),
            padding: [0; 12],
        };
        drop(connection);

        self.clone()
            .send(from, reply)
            .await
            .map_err(ClientTakeError::DiscoverReply)
    }

    /// Ensures that connection with server is live.
    pub async fn discover(&self) {
        let mut lock = self.connection.write();
        if let Some(conn) = lock.as_mut() {
            let mut conn_status = conn.status_mut().await;
            if !core::mem::replace(&mut conn_status.discovered, false) {
                info!("Server disconnected from {}", conn_status.ip);
                drop(conn_status);
                lock.take();
            }
        }
    }

    /// Borrows current connection.
    pub fn connection(&self) -> impl Deref<Target = Option<C::Output<impl ClientHandle>>> {
        self.connection.read()
    }

    /// Borrows current connection mutably.
    pub fn connection_mut(&self) -> impl DerefMut<Target = Option<C::Output<impl ClientHandle>>> {
        self.connection.write()
    }
}

impl<S: TakePacket, A: Aes, CRC: Crc, H: Fn() -> CRC + Send + Sync, C: NewConnection> ClientHandle
    for Arc<Client<C, S, A, CRC, H>>
{
    type Error = S::Error;

    async fn send<P: ClientPayload + Send>(self, to: Ipv4Addr, payload: P) -> Result<(), S::Error> {
        let pid = self.pid.fetch_add(1, Ordering::SeqCst);
        let packet = PacketBuf::new(pid, payload);
        trace!("Sending packet to server at {}: {}", to, packet);

        let encode = Into::<Packet<_>>::into(packet).encode(self.aes.encrypt(), (self.hash)());
        self.send.take(to, encode.borrow()).await
    }
}
