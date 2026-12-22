// Copyright 2020 Sigma Prime Pty Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use asynchronous_codec::Framed;
use futures::{StreamExt, future::Either, prelude::*};
use libp2p_core::{PeerId, upgrade::DeniedUpgrade};
use libp2p_swarm::{
    Stream,
    handler::{
        ConnectionEvent, ConnectionHandler, ConnectionHandlerEvent, DialUpgradeError,
        FullyNegotiatedInbound, FullyNegotiatedOutbound, StreamUpgradeError, SubstreamProtocol,
    },
};
use web_time::Instant;

use crate::{
    MessageId, SendClass, ValidationError,
    protocol::{GossipsubCodec, ProtocolConfig},
    queue::Queue,
    rpc_proto::proto,
    types::{PeerKind, RawMessage, RpcIn, RpcOut},
};

/// The event emitted by the Handler. This informs the behaviour of various events created
/// by the handler.
#[derive(Debug)]
pub enum HandlerEvent {
    /// A GossipsubRPC message has been received. This also contains a list of invalid messages (if
    /// any) that were received.
    Message {
        /// The GossipsubRPC message excluding any invalid messages.
        rpc: RpcIn,
        /// Any invalid messages that were received in the RPC, along with the associated
        /// validation error.
        invalid_messages: Vec<(RawMessage, ValidationError)>,
    },
    /// An inbound or outbound substream has been established with the peer and this informs over
    /// which protocol. This message only occurs once per connection.
    PeerKind(PeerKind),
    /// A message to be published was dropped because it could not be sent in time.
    MessageDropped(RpcOut),
    /// 6529validator patch: a published message waiting for its pace was
    /// dropped because the peer said it doesn't want it (its IDONTWANT,
    /// [`HandlerIn::Unwanted`]). It was never counted against the pace.
    MessageUnwanted(RpcOut),
    /// 6529validator patch: the handler reached its stream-attempt cap ([`MAX_SUBSTREAM_ATTEMPTS`]
    /// opens since traffic last came on a stream open [`ATTEMPTS_FORGIVEN_AFTER`]) and disabled
    /// itself; the behaviour closes the connection. Once per connection.
    SubstreamAttemptsExceeded {
        /// Whether the inbound count reached the cap (else the outbound).
        inbound: bool,
    },
    /// 6529validator patch: reading the inbound stream failed (not the remote's EOF), and the
    /// stream was dropped.
    InboundReadError {
        /// Whether an RPC was over one of the decode limits (else another read error).
        decode_limit: bool,
    },
}

/// A message sent from the behaviour to the handler.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum HandlerIn {
    /// The peer has joined the mesh.
    JoinedMesh,
    /// The peer has left the mesh.
    LeftMesh,
    /// 6529validator patch: the peer sent an IDONTWANT for these messages.
    /// The behaviour removed their queued copies; a copy that waits for its
    /// pace in this handler, out of the queue's reach, is dropped before it
    /// asks the pace again.
    Unwanted(Vec<MessageId>),
}

/// The maximum number of inbound or outbound substreams attempts we allow.
///
/// Gossipsub is supposed to have a single long-lived inbound and outbound substream. On failure we
/// attempt to recreate these. This imposes an upper bound of new substreams before we consider the
/// connection faulty and disable the handler. This also prevents against potential substream
/// creation loops.
const MAX_SUBSTREAM_ATTEMPTS: usize = 5;

/// 6529validator patch: traffic on a stream open this long forgives the connection's earlier
/// stream attempts in its direction (an idle stream forgives at its next message). Upstream
/// counts every attempt for the connection's life, so a Tor circuit's stalls, each costing one
/// stream negotiation timeout, added up over days until gossip went off on a connection that
/// worked (11 November).
pub(crate) const ATTEMPTS_FORGIVEN_AFTER: Duration = Duration::from_secs(60);

#[allow(clippy::large_enum_variant)]
pub enum Handler {
    Enabled(EnabledHandler),
    Disabled(DisabledHandler),
}

/// Protocol Handler that manages a single long-lived substream with a peer.
pub struct EnabledHandler {
    /// Remote `PeerId` for this `ConnectionHandler`.
    peer_id: PeerId,

    /// Upgrade configuration for the gossipsub protocol.
    listen_protocol: ProtocolConfig,

    /// The single long-lived outbound substream.
    outbound_substream: Option<OutboundSubstreamState>,

    /// The single long-lived inbound substream.
    inbound_substream: Option<InboundSubstreamState>,

    /// Queue of dispatched Rpc messages to send.
    message_queue: Queue,

    /// Flag indicating that an outbound substream is being established to prevent duplicate
    /// requests.
    outbound_substream_establishing: bool,

    /// The number of outbound substreams we have requested.
    outbound_substream_attempts: usize,

    /// The number of inbound substreams that have been created by the peer.
    inbound_substream_attempts: usize,

    /// The type of peer this handler is associated to.
    peer_kind: Option<PeerKind>,

    /// Keeps track on whether we have sent the peer kind to the behaviour.
    // NOTE: Use this flag rather than checking the substream count each poll.
    peer_kind_sent: bool,

    last_io_activity: Instant,

    /// 6529validator patch: when the current outbound and inbound streams were negotiated.
    outbound_since: Option<Instant>,
    inbound_since: Option<Instant>,

    /// Keeps track of whether this connection is for a peer in the mesh. This is used to make
    /// decisions about the keep alive state for this connection.
    in_mesh: bool,

    /// 6529validator patch: the pace of published and forwarded messages,
    /// and the one waiting for it, with its class.
    pace: Option<crate::config::SendPaceRef>,
    paced: Option<(RpcOut, SendClass, crate::config::PaceDelay)>,
    /// 6529validator patch: paced messages dropped on the peer's IDONTWANT,
    /// to report to the behaviour.
    unwanted: Vec<RpcOut>,
}

pub enum DisabledHandler {
    /// If the peer doesn't support the gossipsub protocol we do not immediately disconnect.
    /// Rather, we disable the handler and prevent any incoming or outgoing substreams from being
    /// established.
    ProtocolUnsupported {
        /// Keeps track on whether we have sent the peer kind to the behaviour.
        peer_kind_sent: bool,
    },
    /// The maximum number of inbound or outbound substream attempts have happened and thereby the
    /// handler has been disabled.
    MaxSubstreamAttempts {
        /// 6529validator patch: whether the inbound count reached the cap.
        inbound: bool,
        /// 6529validator patch: whether the behaviour was told; true from the start when it
        /// is not to be told (upstream's silence).
        reported: bool,
    },
}

/// State of the inbound substream, opened either by us or by the remote.
enum InboundSubstreamState {
    /// Waiting for a message from the remote. The idle state for an inbound substream.
    WaitingInput(Framed<Stream, GossipsubCodec>),
    /// The substream is being closed.
    Closing(Framed<Stream, GossipsubCodec>),
    /// An error occurred during processing.
    Poisoned,
}

/// State of the outbound substream, opened either by us or by the remote.
enum OutboundSubstreamState {
    /// Waiting for the user to send a message. The idle state for an outbound substream.
    WaitingOutput(Framed<Stream, GossipsubCodec>),
    /// Waiting to send a message to the remote.
    PendingSend(Framed<Stream, GossipsubCodec>, Box<proto::Rpc>),
    /// Waiting to flush the substream so that the data arrives to the remote.
    PendingFlush(Framed<Stream, GossipsubCodec>),
    /// An error occurred during processing.
    Poisoned,
}

impl Handler {
    /// Builds a new [`Handler`].
    pub(crate) fn new(
        peer_id: PeerId,
        protocol_config: ProtocolConfig,
        message_queue: Queue,
    ) -> Self {
        let pace = protocol_config.send_pace.clone();
        Handler::Enabled(EnabledHandler {
            peer_id,
            listen_protocol: protocol_config,
            inbound_substream: None,
            outbound_substream: None,
            outbound_substream_establishing: false,
            outbound_substream_attempts: 0,
            inbound_substream_attempts: 0,
            message_queue,
            peer_kind: None,
            peer_kind_sent: false,
            last_io_activity: Instant::now(),
            outbound_since: None,
            inbound_since: None,
            in_mesh: false,
            pace,
            paced: None,
            unwanted: Vec::new(),
        })
    }
}

/// Whether `message`, of `class` if published, is past its time in the
/// queue (the waker set if not).
///
/// 6529validator patch: with a pace, an own publish never is. A forward's
/// time, and an IWANT reply's, was set by its class when it was queued.
fn expired(message: &mut RpcOut, class: Option<SendClass>, paced: bool, cx: &mut Context<'_>) -> bool {
    if paced && matches!(class, Some(SendClass::OwnFirst | SendClass::Own)) {
        return false;
    }
    match message {
        RpcOut::Publish { timeout, .. } => Pin::new(timeout).poll(cx).is_ready(),
        _ => false,
    }
}

impl EnabledHandler {
    fn on_fully_negotiated_inbound(
        &mut self,
        (substream, peer_kind): (Framed<Stream, GossipsubCodec>, PeerKind),
    ) {
        // update the known kind of peer
        if self.peer_kind.is_none() {
            self.peer_kind = Some(peer_kind);
        }

        // new inbound substream. Replace the current one, if it exists.
        tracing::trace!("New inbound substream request");
        self.inbound_substream = Some(InboundSubstreamState::WaitingInput(substream));
        self.inbound_since = Some(Instant::now());
    }

    fn on_fully_negotiated_outbound(
        &mut self,
        FullyNegotiatedOutbound { protocol, .. }: FullyNegotiatedOutbound<
            <Handler as ConnectionHandler>::OutboundProtocol,
        >,
    ) {
        let (substream, peer_kind) = protocol;

        // update the known kind of peer
        if self.peer_kind.is_none() {
            self.peer_kind = Some(peer_kind);
        }

        assert!(
            self.outbound_substream.is_none(),
            "Established an outbound substream with one already available"
        );
        self.outbound_substream = Some(OutboundSubstreamState::WaitingOutput(substream));
        self.outbound_since = Some(Instant::now());
    }

    /// 6529validator patch: whether traffic now on a stream open since `since` forgives the
    /// earlier attempts in its direction: once it has been open `attempts_forgiven_after`.
    fn forgives(&self, since: Option<Instant>) -> bool {
        self.listen_protocol
            .attempts_forgiven_after
            .is_some_and(|after| since.is_some_and(|t| t.elapsed() >= after))
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<
        ConnectionHandlerEvent<
            <Handler as ConnectionHandler>::OutboundProtocol,
            (),
            <Handler as ConnectionHandler>::ToBehaviour,
        >,
    > {
        if !self.peer_kind_sent
            && let Some(peer_kind) = self.peer_kind.as_ref()
        {
            self.peer_kind_sent = true;
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                HandlerEvent::PeerKind(*peer_kind),
            ));
        }

        // 6529validator patch: a paced message the peer said it doesn't
        // want, dropped, is reported.
        if let Some(message) = self.unwanted.pop() {
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                HandlerEvent::MessageUnwanted(message),
            ));
        }

        // determine if we need to create the outbound stream
        // 6529validator patch: a message waiting for its pace needs one too,
        // if the stream it was to go on failed.
        if (!self.message_queue.is_empty() || self.paced.is_some())
            && self.outbound_substream.is_none()
            && !self.outbound_substream_establishing
        {
            self.outbound_substream_establishing = true;
            return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol: SubstreamProtocol::new(self.listen_protocol.clone(), ()),
            });
        }

        // process outbound stream
        loop {
            match self
                .outbound_substream
                .replace(OutboundSubstreamState::Poisoned)
            {
                // outbound idle state
                Some(OutboundSubstreamState::WaitingOutput(substream)) => {
                    // 6529validator patch: a published message waiting for its
                    // pace asks it again once its wait is over. Until then
                    // control messages and subscriptions go out, and so does
                    // an own publish of a class ahead of it: the waiting
                    // message goes back to the front of its lane. A forward
                    // that waits is dropped once its time in the queue,
                    // counted from when it was queued, is up.
                    let next = match self.paced.take() {
                        Some((mut message, class, mut wait)) => {
                            match self.message_queue.poll_pop_ahead_of(cx, Some(class)) {
                                Poll::Ready((ahead, ahead_class)) => {
                                    if ahead_class.is_some() {
                                        self.message_queue.put_back(message, class);
                                    } else {
                                        self.paced = Some((message, class, wait));
                                    }
                                    Poll::Ready((ahead, ahead_class))
                                }
                                Poll::Pending if expired(&mut message, Some(class), true, cx) => {
                                    self.outbound_substream =
                                        Some(OutboundSubstreamState::WaitingOutput(substream));
                                    return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                                        HandlerEvent::MessageDropped(message),
                                    ));
                                }
                                Poll::Pending => match wait.as_mut().poll(cx) {
                                    Poll::Ready(()) => Poll::Ready((message, Some(class))),
                                    Poll::Pending => {
                                        self.paced = Some((message, class, wait));
                                        Poll::Pending
                                    }
                                },
                            }
                        }
                        None => self.message_queue.poll_pop(cx),
                    };
                    if let Poll::Ready((mut message, class)) = next {
                        tracing::debug!(peer=%self.peer_id, ?message, "Sending gossipsub message");
                        if expired(&mut message, class, self.pace.is_some(), cx) {
                            // Inform the behaviour and end the poll.
                            self.outbound_substream =
                                Some(OutboundSubstreamState::WaitingOutput(substream));
                            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                                HandlerEvent::MessageDropped(message),
                            ));
                        }
                        // 6529validator patch: the pace, until it lets the
                        // message go.
                        if let (Some(pace), Some(class), RpcOut::Publish { message: raw, .. }) =
                            (&self.pace, class, &message)
                        {
                            let bytes = raw.data.len() + raw.topic.as_str().len();
                            let wait = pace.0.wait(&self.peer_id, bytes, class);
                            if !wait.is_zero() {
                                let mut delay = pace.0.delay(wait);
                                // Registers the waker.
                                let _ = delay.as_mut().poll(cx);
                                self.paced = Some((message, class, delay));
                                self.outbound_substream =
                                    Some(OutboundSubstreamState::WaitingOutput(substream));
                                continue;
                            }
                        }
                        self.outbound_substream = Some(OutboundSubstreamState::PendingSend(
                            substream,
                            Box::new(message.into_protobuf()),
                        ));
                        continue;
                    }

                    self.outbound_substream =
                        Some(OutboundSubstreamState::WaitingOutput(substream));
                    break;
                }
                Some(OutboundSubstreamState::PendingSend(mut substream, message)) => {
                    match Sink::poll_ready(Pin::new(&mut substream), cx) {
                        Poll::Ready(Ok(())) => {
                            match Sink::start_send(Pin::new(&mut substream), *message) {
                                Ok(()) => {
                                    self.outbound_substream =
                                        Some(OutboundSubstreamState::PendingFlush(substream))
                                }
                                Err(e) => {
                                    tracing::debug!(
                                        "Failed to send message on outbound stream: {e}"
                                    );
                                    self.outbound_substream = None;
                                    break;
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            tracing::debug!("Failed to send message on outbound stream: {e}");
                            self.outbound_substream = None;
                            break;
                        }
                        Poll::Pending => {
                            self.outbound_substream =
                                Some(OutboundSubstreamState::PendingSend(substream, message));
                            break;
                        }
                    }
                }
                Some(OutboundSubstreamState::PendingFlush(mut substream)) => {
                    match Sink::poll_flush(Pin::new(&mut substream), cx) {
                        Poll::Ready(Ok(())) => {
                            self.last_io_activity = Instant::now();
                            if self.forgives(self.outbound_since) {
                                self.outbound_substream_attempts = 0;
                            }
                            self.outbound_substream =
                                Some(OutboundSubstreamState::WaitingOutput(substream))
                        }
                        Poll::Ready(Err(e)) => {
                            tracing::debug!("Failed to flush outbound stream: {e}");
                            self.outbound_substream = None;
                            break;
                        }
                        Poll::Pending => {
                            self.outbound_substream =
                                Some(OutboundSubstreamState::PendingFlush(substream));
                            break;
                        }
                    }
                }
                None => {
                    self.outbound_substream = None;
                    break;
                }
                Some(OutboundSubstreamState::Poisoned) => {
                    unreachable!("Error occurred during outbound stream processing")
                }
            }
        }

        // Handle inbound messages.
        loop {
            match self
                .inbound_substream
                .replace(InboundSubstreamState::Poisoned)
            {
                // inbound idle state
                Some(InboundSubstreamState::WaitingInput(mut substream)) => {
                    match substream.poll_next_unpin(cx) {
                        Poll::Ready(Some(Ok(message))) => {
                            self.last_io_activity = Instant::now();
                            if self.forgives(self.inbound_since) {
                                self.inbound_substream_attempts = 0;
                            }
                            self.inbound_substream =
                                Some(InboundSubstreamState::WaitingInput(substream));
                            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(message));
                        }
                        Poll::Ready(Some(Err(error))) => {
                            tracing::debug!("Failed to read from inbound stream: {error}");
                            let decode_limit =
                                crate::protocol::is_rpc_limit(&std::io::Error::from(error));
                            if self.listen_protocol.reset_on_read_error {
                                // 6529validator patch: drop the stream unclosed, so that the
                                // muxer resets it and the peer's next write fails; the peer
                                // then opens another, which counts toward its cap. Closed
                                // with a FIN, yamux 0.14 takes the peer's later writes
                                // silently, and its gossip on this connection goes nowhere.
                                // Frames already read past the bad one go with the stream,
                                // as they did with upstream's FIN; gossip gets those
                                // messages again by IHAVE and IWANT.
                                drop(substream);
                                self.inbound_substream = None;
                            } else {
                                // Close this side of the stream. If the
                                // peer is still around, they will re-establish their
                                // outbound stream i.e. our inbound stream.
                                self.inbound_substream =
                                    Some(InboundSubstreamState::Closing(substream));
                            }
                            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                                HandlerEvent::InboundReadError { decode_limit },
                            ));
                        }
                        // peer closed the stream
                        Poll::Ready(None) => {
                            tracing::debug!("Inbound stream closed by remote");
                            self.inbound_substream =
                                Some(InboundSubstreamState::Closing(substream));
                        }
                        Poll::Pending => {
                            self.inbound_substream =
                                Some(InboundSubstreamState::WaitingInput(substream));
                            break;
                        }
                    }
                }
                Some(InboundSubstreamState::Closing(mut substream)) => {
                    match Sink::poll_close(Pin::new(&mut substream), cx) {
                        Poll::Ready(res) => {
                            if let Err(e) = res {
                                // Don't close the connection but just drop the inbound substream.
                                // In case the remote has more to send, they will open up a new
                                // substream.
                                tracing::debug!("Inbound substream error while closing: {e}");
                            }
                            self.inbound_substream = None;
                            break;
                        }
                        Poll::Pending => {
                            self.inbound_substream =
                                Some(InboundSubstreamState::Closing(substream));
                            break;
                        }
                    }
                }
                None => {
                    self.inbound_substream = None;
                    break;
                }
                Some(InboundSubstreamState::Poisoned) => {
                    unreachable!("Error occurred during inbound stream processing")
                }
            }
        }

        Poll::Pending
    }
}

impl ConnectionHandler for Handler {
    type FromBehaviour = HandlerIn;
    type ToBehaviour = HandlerEvent;
    type InboundOpenInfo = ();
    type InboundProtocol = either::Either<ProtocolConfig, DeniedUpgrade>;
    type OutboundOpenInfo = ();
    type OutboundProtocol = ProtocolConfig;

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        match self {
            Handler::Enabled(handler) => {
                SubstreamProtocol::new(either::Either::Left(handler.listen_protocol.clone()), ())
            }
            Handler::Disabled(_) => {
                SubstreamProtocol::new(either::Either::Right(DeniedUpgrade), ())
            }
        }
    }

    fn on_behaviour_event(&mut self, message: HandlerIn) {
        match self {
            Handler::Enabled(handler) => match message {
                HandlerIn::JoinedMesh => {
                    handler.in_mesh = true;
                }
                HandlerIn::LeftMesh => {
                    handler.in_mesh = false;
                }
                // 6529validator patch: drop the copy waiting for its pace if
                // the peer doesn't want it; it has cost the pace nothing. The
                // queue is cleared of the IDs again here too, so nothing the
                // connection still holds for them outlives the notice (the
                // behaviour cleared it once and queues no copy after).
                HandlerIn::Unwanted(ids) => {
                    handler.message_queue.remove_data_messages(&ids);
                    if let Some((RpcOut::Publish { message_id, .. }, ..)) = &handler.paced
                        && ids.contains(message_id)
                        && let Some((message, ..)) = handler.paced.take()
                    {
                        handler.unwanted.push(message);
                    }
                }
            },
            Handler::Disabled(_) => {
                tracing::debug!(?message, "Handler is disabled. Dropping message");
            }
        }
    }

    fn connection_keep_alive(&self) -> bool {
        matches!(self, Handler::Enabled(h) if h.in_mesh)
    }

    #[tracing::instrument(level = "trace", name = "ConnectionHandler::poll", skip(self, cx))]
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Self::ToBehaviour>> {
        match self {
            Handler::Enabled(handler) => handler.poll(cx),
            Handler::Disabled(DisabledHandler::ProtocolUnsupported { peer_kind_sent }) => {
                if !*peer_kind_sent {
                    *peer_kind_sent = true;
                    return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                        HandlerEvent::PeerKind(PeerKind::NotSupported),
                    ));
                }

                Poll::Pending
            }
            Handler::Disabled(DisabledHandler::MaxSubstreamAttempts { inbound, reported }) => {
                if !*reported {
                    *reported = true;
                    return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                        HandlerEvent::SubstreamAttemptsExceeded { inbound: *inbound },
                    ));
                }
                Poll::Pending
            }
        }
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>,
    ) {
        match self {
            Handler::Enabled(handler) => {
                if event.is_inbound() {
                    handler.inbound_substream_attempts += 1;

                    if handler.inbound_substream_attempts == MAX_SUBSTREAM_ATTEMPTS {
                        // 6529validator patch: at debug (upstream warns). A peer tripping the
                        // cap in a loop would drive the log; the behaviour reports each trip,
                        // and the host logs it once a peer a minute.
                        tracing::debug!(
                            "The maximum number of inbound substreams attempts has been exceeded"
                        );
                        let reported = !handler.listen_protocol.report_attempts_exceeded;
                        *self = Handler::Disabled(DisabledHandler::MaxSubstreamAttempts {
                            inbound: true,
                            reported,
                        });
                        return;
                    }
                }

                if event.is_outbound() {
                    handler.outbound_substream_establishing = false;

                    handler.outbound_substream_attempts += 1;

                    if handler.outbound_substream_attempts == MAX_SUBSTREAM_ATTEMPTS {
                        // 6529validator patch: at debug, as the inbound one.
                        tracing::debug!(
                            "The maximum number of outbound substream attempts has been exceeded"
                        );
                        let reported = !handler.listen_protocol.report_attempts_exceeded;
                        *self = Handler::Disabled(DisabledHandler::MaxSubstreamAttempts {
                            inbound: false,
                            reported,
                        });
                        return;
                    }
                }

                match event {
                    ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound {
                        protocol,
                        ..
                    }) => match protocol {
                        Either::Left(protocol) => handler.on_fully_negotiated_inbound(protocol),
                        Either::Right(v) => libp2p_core::util::unreachable(v),
                    },
                    ConnectionEvent::FullyNegotiatedOutbound(fully_negotiated_outbound) => {
                        handler.on_fully_negotiated_outbound(fully_negotiated_outbound)
                    }
                    ConnectionEvent::DialUpgradeError(DialUpgradeError {
                        error: StreamUpgradeError::Timeout,
                        ..
                    }) => {
                        tracing::debug!("Dial upgrade error: Protocol negotiation timeout");
                    }
                    ConnectionEvent::DialUpgradeError(DialUpgradeError {
                        error: StreamUpgradeError::Apply(e),
                        ..
                    }) => libp2p_core::util::unreachable(e),
                    ConnectionEvent::DialUpgradeError(DialUpgradeError {
                        error: StreamUpgradeError::NegotiationFailed,
                        ..
                    }) => {
                        // The protocol is not supported
                        tracing::debug!(
                            "The remote peer does not support gossipsub on this connection"
                        );
                        *self = Handler::Disabled(DisabledHandler::ProtocolUnsupported {
                            peer_kind_sent: false,
                        });
                    }
                    ConnectionEvent::DialUpgradeError(DialUpgradeError {
                        error: StreamUpgradeError::Io(e),
                        ..
                    }) => {
                        tracing::debug!("Protocol negotiation failed: {e}")
                    }
                    _ => {}
                }
            }
            Handler::Disabled(_) => {}
        }
    }
}
