use core::fmt;

use solana_address::{Address, address};

/// Canonical Aura tip accounts shared with the Aura API client.
pub use aura_api_client::consts::AURA_FEE_PUBKEYS;

pub const AURA_MIN_TIP: u64 = 1_000_000; // 0.001 SOL
pub const AURA_REVERT_MIN_TIP: u64 = 1_000_000; // 0.001 SOL
pub const AURA_REVERT_ONLY_MIN_TIP: u64 = 100_000_000; // 0.1 SOL
pub const AURA_MIN_PFEE: u64 = 10_000;

pub const API_KEY_BYTES: usize = 32;
pub const MAX_TRANSACTION_BYTES: usize = 1_232;
pub const MAX_PACKET_BYTES: usize = API_KEY_BYTES + MAX_TRANSACTION_BYTES;

/// A validated Aura transaction-submission UDP datagram.
///
/// Wire format: `[api_key: 32 raw pubkey bytes][wincode transaction bytes]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuraTxnPacket<'a> {
    pub api_key: Address,
    pub transaction: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    MissingApiKey,
    EmptyTransaction,
    TransactionTooLarge { len: usize },
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingApiKey => write!(f, "Aura UDP packet is shorter than the 32-byte API key"),
            Self::EmptyTransaction => write!(f, "Aura UDP transaction is empty"),
            Self::TransactionTooLarge { len } => write!(
                f,
                "Aura UDP transaction is {len} bytes; maximum is {MAX_TRANSACTION_BYTES}"
            ),
        }
    }
}

impl std::error::Error for PacketError {}

#[inline]
pub fn decode_packet(packet: &[u8]) -> Result<AuraTxnPacket<'_>, PacketError> {
    if packet.len() < API_KEY_BYTES {
        return Err(PacketError::MissingApiKey);
    }
    let transaction = &packet[API_KEY_BYTES..];
    if transaction.is_empty() {
        return Err(PacketError::EmptyTransaction);
    }
    if transaction.len() > MAX_TRANSACTION_BYTES {
        return Err(PacketError::TransactionTooLarge {
            len: transaction.len(),
        });
    }

    let mut key = [0; API_KEY_BYTES];
    key.copy_from_slice(&packet[..API_KEY_BYTES]);
    Ok(AuraTxnPacket {
        api_key: Address::new_from_array(key),
        transaction,
    })
}

#[inline]
pub fn encode_packet<'a>(
    api_key: &Address,
    transaction: &[u8],
    output: &'a mut [u8; MAX_PACKET_BYTES],
) -> Result<&'a [u8], PacketError> {
    if transaction.is_empty() {
        return Err(PacketError::EmptyTransaction);
    }
    if transaction.len() > MAX_TRANSACTION_BYTES {
        return Err(PacketError::TransactionTooLarge {
            len: transaction.len(),
        });
    }

    output[..API_KEY_BYTES].copy_from_slice(api_key.as_ref());
    let len = API_KEY_BYTES + transaction.len();
    output[API_KEY_BYTES..len].copy_from_slice(transaction);
    Ok(&output[..len])
}

#[cfg(feature = "client")]
mod udp_client {
    use core::fmt;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};

    use solana_address::Address;
    use solana_transaction::versioned::VersionedTransaction;

    use crate::{API_KEY_BYTES, MAX_PACKET_BYTES, PacketError, encode_packet};

    /// Connected, allocation-free-on-byte-send Aura UDP client.
    ///
    /// The hostname is resolved once by [`Self::connect`]. The hot path only
    /// copies the API-key prefix and transaction into one stack packet and
    /// calls `send()` on the connected UDP socket.
    pub struct AuraTxnClient {
        socket: UdpSocket,
        api_key: Address,
        peer: SocketAddr,
    }

    impl AuraTxnClient {
        pub fn connect(endpoint: impl ToSocketAddrs, api_key: Address) -> io::Result<Self> {
            let mut last_error = None;
            let peers = endpoint.to_socket_addrs()?;
            for peer in peers {
                let bind = match peer.ip() {
                    IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let socket = match UdpSocket::bind(bind) {
                    Ok(socket) => socket,
                    Err(error) => {
                        last_error = Some(error);
                        continue;
                    }
                };
                match socket.connect(peer) {
                    Ok(()) => {
                        socket.set_nonblocking(true)?;
                        return Ok(Self {
                            socket,
                            api_key,
                            peer,
                        });
                    }
                    Err(error) => last_error = Some(error),
                }
            }

            Err(last_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "Aura UDP endpoint resolved to no addresses",
                )
            }))
        }

        #[inline]
        pub const fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        #[inline]
        pub const fn api_key(&self) -> &Address {
            &self.api_key
        }

        /// Send already serialized `VersionedTransaction` bytes.
        ///
        /// Success means the local kernel accepted one complete datagram; Aura
        /// UDP is fire-and-forget and returns no remote acknowledgement.
        #[inline]
        pub fn send_transaction_bytes(&self, transaction: &[u8]) -> Result<(), SendError> {
            let mut storage = [0; MAX_PACKET_BYTES];
            let packet = encode_packet(&self.api_key, transaction, &mut storage)?;
            self.send_packet(packet)
        }

        /// Serialize directly into the stack-backed datagram, without a
        /// temporary heap allocation.
        #[inline]
        pub fn send_transaction(
            &self,
            transaction: &VersionedTransaction,
        ) -> Result<(), SendError> {
            let mut storage = [0; MAX_PACKET_BYTES];
            storage[..API_KEY_BYTES].copy_from_slice(self.api_key.as_ref());
            let remaining = {
                let mut destination = &mut storage[API_KEY_BYTES..];
                wincode::serialize_into(&mut destination, transaction)
                    .map_err(SendError::Serialize)?;
                destination.len()
            };
            let packet_len = MAX_PACKET_BYTES - remaining;
            self.send_packet(&storage[..packet_len])
        }

        #[inline]
        fn send_packet(&self, packet: &[u8]) -> Result<(), SendError> {
            let sent = self.socket.send(packet)?;
            if sent != packet.len() {
                return Err(SendError::ShortDatagram {
                    expected: packet.len(),
                    sent,
                });
            }
            Ok(())
        }
    }

    #[derive(Debug)]
    pub enum SendError {
        Packet(PacketError),
        Serialize(wincode::WriteError),
        Io(io::Error),
        ShortDatagram { expected: usize, sent: usize },
    }

    impl fmt::Display for SendError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Packet(error) => error.fmt(f),
                Self::Serialize(error) => write!(f, "serialize Aura transaction: {error}"),
                Self::Io(error) => write!(f, "send Aura UDP datagram: {error}"),
                Self::ShortDatagram { expected, sent } => {
                    write!(f, "Aura UDP socket sent {sent} of {expected} bytes")
                }
            }
        }
    }

    impl std::error::Error for SendError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Packet(error) => Some(error),
                Self::Serialize(error) => Some(error),
                Self::Io(error) => Some(error),
                Self::ShortDatagram { .. } => None,
            }
        }
    }

    impl From<PacketError> for SendError {
        #[inline]
        fn from(error: PacketError) -> Self {
            Self::Packet(error)
        }
    }

    impl From<io::Error> for SendError {
        #[inline]
        fn from(error: io::Error) -> Self {
            Self::Io(error)
        }
    }

    pub use AuraTxnClient as Client;
}

#[cfg(feature = "client")]
pub use udp_client::{AuraTxnClient, Client, SendError};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip_is_raw_key_then_transaction() {
        let key = Address::new_from_array([7; 32]);
        let transaction = [1, 2, 3, 4];
        let mut storage = [0; MAX_PACKET_BYTES];
        let packet = encode_packet(&key, &transaction, &mut storage).unwrap();

        assert_eq!(&packet[..32], &[7; 32]);
        assert_eq!(&packet[32..], transaction);
        assert_eq!(
            decode_packet(packet).unwrap(),
            AuraTxnPacket {
                api_key: key,
                transaction: &transaction,
            }
        );
    }

    #[test]
    fn packet_bounds_are_exact() {
        let key = Address::new_from_array([1; 32]);
        let mut storage = [0; MAX_PACKET_BYTES];
        assert_eq!(
            encode_packet(&key, &[], &mut storage),
            Err(PacketError::EmptyTransaction)
        );
        assert!(encode_packet(&key, &[0; MAX_TRANSACTION_BYTES], &mut storage).is_ok());
        assert_eq!(
            encode_packet(&key, &[0; MAX_TRANSACTION_BYTES + 1], &mut storage),
            Err(PacketError::TransactionTooLarge {
                len: MAX_TRANSACTION_BYTES + 1,
            })
        );
        assert_eq!(decode_packet(&[0; 31]), Err(PacketError::MissingApiKey));
        assert_eq!(decode_packet(&[0; 32]), Err(PacketError::EmptyTransaction));
        assert_eq!(
            decode_packet(&[0; MAX_PACKET_BYTES + 1]),
            Err(PacketError::TransactionTooLarge {
                len: MAX_TRANSACTION_BYTES + 1,
            })
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn connected_client_sends_one_complete_datagram() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let key = Address::new_from_array([9; 32]);
        let client = AuraTxnClient::connect(receiver.local_addr().unwrap(), key).unwrap();

        client.send_transaction_bytes(&[4, 5, 6]).unwrap();

        let mut packet = [0; MAX_PACKET_BYTES + 1];
        let (len, _) = receiver.recv_from(&mut packet).unwrap();
        assert_eq!(decode_packet(&packet[..len]).unwrap().api_key, key);
        assert_eq!(&packet[32..len], &[4, 5, 6]);
    }

    #[cfg(feature = "client")]
    #[test]
    fn typed_send_serializes_directly_into_the_datagram() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let key = Address::new_from_array([10; 32]);
        let client = AuraTxnClient::connect(receiver.local_addr().unwrap(), key).unwrap();
        let transaction = solana_transaction::versioned::VersionedTransaction::default();

        client.send_transaction(&transaction).unwrap();

        let expected = wincode::serialize(&transaction).unwrap();
        let mut packet = [0; MAX_PACKET_BYTES + 1];
        let (len, _) = receiver.recv_from(&mut packet).unwrap();
        assert_eq!(decode_packet(&packet[..len]).unwrap().transaction, expected);
    }
}
