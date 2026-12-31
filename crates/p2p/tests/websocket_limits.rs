//! Check the vendored WebSocket receive limit through the normal handshake.
//! The inner transport uses only memory channels, without DNS or sockets.

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::StreamExt;
use libp2p::core::transport::{DialOpts, ListenerId, MemoryTransport, PortUse, TransportError, TransportEvent};
use libp2p::core::{Endpoint, Transport};
use libp2p::websocket::framed::{Config, Data, Incoming};
use libp2p::Multiaddr;

/// The WebSocket dialer parses a TCP address for its handshake. Connect
/// its byte stream to the test's memory listener instead.
struct MemoryDial(Multiaddr);

impl Transport for MemoryDial {
    type Output = <MemoryTransport as Transport>::Output;
    type Error = <MemoryTransport as Transport>::Error;
    type ListenerUpgrade = <MemoryTransport as Transport>::ListenerUpgrade;
    type Dial = <MemoryTransport as Transport>::Dial;

    fn dial(&mut self, _: Multiaddr, opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        MemoryTransport::default().dial(self.0.clone(), opts)
    }

    fn listen_on(&mut self, _: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn remove_listener(&mut self, _: ListenerId) -> bool {
        false
    }

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn dialed_websocket_honors_its_configured_receive_limit() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut listener = Config::new(MemoryTransport::default());
        listener.listen_on(ListenerId::next(), "/memory/0/ws".parse().unwrap()).unwrap();
        let event = poll_fn(|cx| Pin::new(&mut listener).poll(cx)).await;
        let mut memory = event.into_new_address().unwrap();
        memory.pop().unwrap(); // Strip the WebSocket suffix for the inner transport.

        let mut dialer = Config::new(MemoryDial(memory));
        dialer.set_max_data_size(4);
        let opts = DialOpts { role: Endpoint::Dialer, port_use: PortUse::New };
        let dial = dialer.dial("/dns/peer.invalid/tcp/80/ws".parse().unwrap(), opts).unwrap();
        dialer.set_max_data_size(8); // Only subsequent dials use the new limit.
        let accept = async {
            let event = poll_fn(|cx| Pin::new(&mut listener).poll(cx)).await;
            let (upgrade, _) = event.into_incoming().unwrap();
            upgrade.await.unwrap()
        };
        let (client, mut server) = tokio::join!(dial, accept);
        let mut client = client.unwrap();

        server.send_data(b"four".to_vec()).await.unwrap();
        assert!(matches!(
            client.next().await.unwrap().unwrap(),
            Incoming::Data(Data::Binary(data)) if data.as_slice() == b"four"
        ));
        server.send_data(b"four!".to_vec()).await.unwrap();
        let err = client.next().await.unwrap().unwrap_err();
        // Check that the frame limit itself was applied, even before message assembly.
        assert!(err.to_string().contains("payload too large"), "{err}");
    })
    .await
    .expect("in-memory WebSocket exchange timed out");
}
