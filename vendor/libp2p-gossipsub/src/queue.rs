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
    collections::{HashMap, VecDeque},
    pin::Pin,
    sync::{Arc, Mutex, atomic::AtomicUsize},
    task::{Context, Poll, Waker},
};

use crate::{MessageId, SendClass, types::RpcOut};

const CONTROL_MSGS_LIMIT: usize = 20_000;

/// An async priority queue used to dispatch messages from the `NetworkBehaviour`
/// Provides a clean abstraction over high-priority (unbounded), control (bounded),
/// and non priority (bounded) message queues.
///
/// 6529validator patch: with a send pace, six more lanes: IHAVE and IWANT
/// in `gossip`, popped with the control messages; then the node's own
/// publishes in `own_first` and `own`, a rack's forwards to the other racks
/// on a topic the pace puts first in `rack_first`, other forwards on such a
/// topic in `forward_first`, IWANT replies on such a topic to a kept home in
/// `kept_first` and to any other peer in `asked_first`, all before
/// `non_priority`. Each is bounded at the queue's capacity, `rack_first`,
/// `forward_first`, `kept_first` and `asked_first` at their own
/// ([`Queue::with_first_capacity`]).
#[derive(Debug)]
pub(crate) struct Queue {
    /// High-priority unbounded queue (Subscribe, Unsubscribe)
    pub(crate) priority: Shared,
    /// Control messages bounded queue (Graft, Prune, IDontWant)
    pub(crate) control: Shared,
    /// 6529validator patch: IHAVE and IWANT, with a send pace.
    pub(crate) gossip: Shared,
    /// 6529validator patch: with a send pace, published messages of class
    /// `OwnFirst`, `Own` and `ForwardFirst`.
    pub(crate) own_first: Shared,
    pub(crate) own: Shared,
    pub(crate) rack_first: Shared,
    pub(crate) forward_first: Shared,
    pub(crate) kept_first: Shared,
    pub(crate) asked_first: Shared,
    /// Low-priority bounded queue (Publish, Forward, IHave, IWant)
    pub(crate) non_priority: Shared,
    /// The id of the current reference of the counter.
    pub(crate) id: usize,
    /// The total number of references for the queue.
    pub(crate) count: Arc<AtomicUsize>,
}

impl Queue {
    /// Create a new `Queue` with `capacity`.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            priority: Shared::new(),
            control: Shared::with_capacity(CONTROL_MSGS_LIMIT),
            gossip: Shared::with_capacity(capacity),
            own_first: Shared::with_capacity(capacity),
            own: Shared::with_capacity(capacity),
            rack_first: Shared::with_capacity(capacity),
            forward_first: Shared::with_capacity(capacity),
            kept_first: Shared::with_capacity(capacity),
            asked_first: Shared::with_capacity(capacity),
            non_priority: Shared::with_capacity(capacity),
            id: 1,
            count: Arc::new(AtomicUsize::new(1)),
        }
    }

    /// 6529validator patch: a `Queue` of `capacity` whose `rack_first`,
    /// `forward_first`, `kept_first` and `asked_first` lanes hold `first`
    /// each.
    pub(crate) fn with_first_capacity(capacity: usize, first: usize) -> Self {
        let mut queue = Self::new(capacity);
        queue.rack_first = Shared::with_capacity(first);
        queue.forward_first = Shared::with_capacity(first);
        queue.kept_first = Shared::with_capacity(first);
        queue.asked_first = Shared::with_capacity(first);
        queue
    }

    /// Try to push a message to the Queue, return Err if the queue is full,
    /// which will only happen for control and non priority messages.
    pub(crate) fn try_push(&mut self, message: RpcOut) -> Result<(), Box<RpcOut>> {
        match message {
            RpcOut::Extensions(_)
            | RpcOut::Subscribe { .. }
            | RpcOut::SubscribeMany(_)
            | RpcOut::Unsubscribe(_) => {
                self.priority
                    .try_push(message)
                    .expect("Shared is unbounded");
                Ok(())
            }
            RpcOut::Graft(_) | RpcOut::Prune(_) | RpcOut::IDontWant(_) => {
                self.control.try_push(message)
            }
            RpcOut::Publish { .. }
            | RpcOut::IHave(_)
            | RpcOut::TestExtension
            | RpcOut::IWant(_) => self.non_priority.try_push(message),
            #[cfg(feature = "partial-messages")]
            RpcOut::PartialMessage(_) => self.non_priority.try_push(message),
        }
    }

    /// 6529validator patch: with a send pace, push `message`: an IHAVE or
    /// an IWANT to the gossip lane, a published message of `class` to its
    /// lane, anything else where [`Self::try_push`] puts it.
    pub(crate) fn try_push_paced(
        &mut self,
        message: RpcOut,
        class: Option<SendClass>,
    ) -> Result<(), Box<RpcOut>> {
        match (&message, class) {
            (RpcOut::IHave(_) | RpcOut::IWant(_), _) => self.gossip.try_push(message),
            (RpcOut::Publish { .. }, Some(SendClass::OwnFirst)) => self.own_first.try_push(message),
            (RpcOut::Publish { .. }, Some(SendClass::Own)) => self.own.try_push(message),
            (RpcOut::Publish { .. }, Some(SendClass::RackFirst)) => self.rack_first.try_push(message),
            (RpcOut::Publish { .. }, Some(SendClass::ForwardFirst)) => {
                self.forward_first.try_push(message)
            }
            (RpcOut::Publish { .. }, Some(SendClass::KeptFirst)) => self.kept_first.try_push(message),
            (RpcOut::Publish { .. }, Some(SendClass::AskedFirst)) => self.asked_first.try_push(message),
            _ => self.try_push(message),
        }
    }

    /// Remove pending low priority Publish and Forward messages.
    /// Returns the number of messages removed.
    pub(crate) fn remove_data_messages(&mut self, message_ids: &[MessageId]) -> usize {
        if message_ids.is_empty() {
            return 0;
        }

        // 6529validator patch: look the IDs up in a set. Scanning the list
        // for every queued message made one IDONTWANT of n IDs cost n times
        // the queue's length.
        let message_ids: std::collections::HashSet<&MessageId> = message_ids.iter().collect();
        let mut count = 0;
        // 6529validator patch: the other published lanes too.
        for lane in [
            &mut self.own_first,
            &mut self.own,
            &mut self.rack_first,
            &mut self.forward_first,
            &mut self.kept_first,
            &mut self.asked_first,
            &mut self.non_priority,
        ] {
            lane.retain(|message| match message {
                RpcOut::Publish { message_id, .. } if message_ids.contains(message_id) => {
                    count += 1;
                    false
                }
                _ => true,
            });
        }
        count
    }

    /// Pop an element from the queue.
    ///
    /// 6529validator patch: with the class of a published message: IHAVE
    /// and IWANT come with the control messages, then the own publishes and
    /// the forwards put first, before the rest.
    pub(crate) fn poll_pop(&mut self, cx: &mut Context) -> Poll<(RpcOut, Option<SendClass>)> {
        self.poll_pop_ahead_of(cx, None)
    }

    /// 6529validator patch: pop what goes before a published message of
    /// class `held` that waits for its pace (everything if none): priority,
    /// control and gossip messages, then published messages of a class
    /// ahead of it.
    pub(crate) fn poll_pop_ahead_of(
        &mut self,
        cx: &mut Context,
        held: Option<SendClass>,
    ) -> Poll<(RpcOut, Option<SendClass>)> {
        // First we try the priority messages, then the control messages,
        // then IHAVE and IWANT.
        for lane in [&mut self.priority, &mut self.control, &mut self.gossip] {
            if let Poll::Ready(rpc) = Pin::new(lane).poll_pop(cx) {
                return Poll::Ready((rpc, None));
            }
        }

        // Then the published lanes, and finally the non priority messages.
        let lanes = [
            (&mut self.own_first, SendClass::OwnFirst),
            (&mut self.own, SendClass::Own),
            (&mut self.rack_first, SendClass::RackFirst),
            (&mut self.forward_first, SendClass::ForwardFirst),
            (&mut self.kept_first, SendClass::KeptFirst),
            (&mut self.asked_first, SendClass::AskedFirst),
            (&mut self.non_priority, SendClass::Forward),
        ];
        for (lane, class) in lanes {
            if held.is_some_and(|held| class >= held) {
                break;
            }
            if let Poll::Ready(rpc) = Pin::new(lane).poll_pop(cx) {
                let class = matches!(rpc, RpcOut::Publish { .. }).then_some(class);
                return Poll::Ready((rpc, class));
            }
        }

        Poll::Pending
    }

    /// 6529validator patch: a published message of `class` that waited for
    /// its pace goes back to the front of its lane, for one ahead of it.
    pub(crate) fn put_back(&mut self, message: RpcOut, class: SendClass) {
        match class {
            SendClass::OwnFirst => self.own_first.push_front(message),
            SendClass::Own => self.own.push_front(message),
            SendClass::RackFirst => self.rack_first.push_front(message),
            SendClass::ForwardFirst => self.forward_first.push_front(message),
            SendClass::KeptFirst => self.kept_first.push_front(message),
            SendClass::AskedFirst => self.asked_first.push_front(message),
            SendClass::Forward => self.non_priority.push_front(message),
        }
    }

    /// Check if the queue is empty.
    pub(crate) fn is_empty(&self) -> bool {
        if !self.priority.is_empty() {
            return false;
        }

        if !self.control.is_empty() {
            return false;
        }

        // 6529validator patch: the paced lanes.
        if !self.gossip.is_empty()
            || !self.own_first.is_empty()
            || !self.own.is_empty()
            || !self.rack_first.is_empty()
            || !self.forward_first.is_empty()
            || !self.kept_first.is_empty()
            || !self.asked_first.is_empty()
        {
            return false;
        }

        if !self.non_priority.is_empty() {
            return false;
        }

        true
    }

    /// Returns the length of the priority queue.
    #[cfg(feature = "metrics")]
    pub(crate) fn priority_len(&self) -> usize {
        self.priority.len() + self.control.len()
    }

    /// Returns the length of the non priority queue.
    #[cfg(feature = "metrics")]
    pub(crate) fn non_priority_len(&self) -> usize {
        self.gossip.len()
            + self.own_first.len()
            + self.own.len()
            + self.rack_first.len()
            + self.forward_first.len()
            + self.kept_first.len()
            + self.asked_first.len()
            + self.non_priority.len()
    }

    /// Attempts to pop a message from the queue.
    /// returns None if the queue is empty.
    #[cfg(test)]
    pub(crate) fn try_pop(&mut self) -> Option<RpcOut> {
        // Try priority first
        self.priority
            .try_pop()
            // Then control messages
            .or_else(|| self.control.try_pop())
            // 6529validator patch: then the paced lanes
            .or_else(|| self.gossip.try_pop())
            .or_else(|| self.own_first.try_pop())
            .or_else(|| self.own.try_pop())
            .or_else(|| self.rack_first.try_pop())
            .or_else(|| self.forward_first.try_pop())
            .or_else(|| self.kept_first.try_pop())
            .or_else(|| self.asked_first.try_pop())
            // Finally non priority
            .or_else(|| self.non_priority.try_pop())
    }
}

impl Clone for Queue {
    fn clone(&self) -> Self {
        let new_id = self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let share = |lane: &Shared| Shared {
            inner: lane.inner.clone(),
            capacity: lane.capacity,
            id: new_id,
        };
        Self {
            priority: share(&self.priority),
            control: share(&self.control),
            gossip: share(&self.gossip),
            own_first: share(&self.own_first),
            own: share(&self.own),
            rack_first: share(&self.rack_first),
            forward_first: share(&self.forward_first),
            kept_first: share(&self.kept_first),
            asked_first: share(&self.asked_first),
            non_priority: share(&self.non_priority),
            id: self.id,
            count: self.count.clone(),
        }
    }
}

/// The internal shared part of the queue,
/// that allows for shallow copies of the queue among each connection of the remote.
#[derive(Debug)]
pub(crate) struct Shared {
    inner: Arc<Mutex<SharedInner>>,
    capacity: Option<usize>,
    id: usize,
}

impl Shared {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SharedInner {
                queue: VecDeque::new(),
                pending_pops: Default::default(),
            })),
            capacity: Some(capacity),
            id: 1,
        }
    }

    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SharedInner {
                queue: VecDeque::new(),
                pending_pops: Default::default(),
            })),
            capacity: None,
            id: 1,
        }
    }

    /// Pop an element from the queue.
    pub(crate) fn poll_pop(self: std::pin::Pin<&mut Self>, cx: &mut Context) -> Poll<RpcOut> {
        let mut guard = self.inner.lock().expect("lock to not be poisoned");
        match guard.queue.pop_front() {
            Some(t) => Poll::Ready(t),
            None => {
                guard
                    .pending_pops
                    .entry(self.id)
                    .or_insert(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    pub(crate) fn try_push(&mut self, message: RpcOut) -> Result<(), Box<RpcOut>> {
        let mut guard = self.inner.lock().expect("lock to not be poisoned");
        if self
            .capacity
            .is_some_and(|capacity| guard.queue.len() >= capacity)
        {
            return Err(Box::new(message));
        }

        guard.queue.push_back(message);
        // Wake pending registered pops.
        for (_, s) in guard.pending_pops.drain() {
            s.wake();
        }

        Ok(())
    }

    /// 6529validator patch: put a message popped from this queue back at
    /// its front, past its capacity if need be.
    pub(crate) fn push_front(&mut self, message: RpcOut) {
        let mut guard = self.inner.lock().expect("lock to not be poisoned");
        guard.queue.push_front(message);
        for (_, s) in guard.pending_pops.drain() {
            s.wake();
        }
    }

    /// Retain only the elements specified by the predicate.
    /// In other words, remove all elements e for which f(&e) returns false. The elements are
    /// visited in unsorted (and unspecified) order. Returns the cleared messages.
    pub(crate) fn retain<F: FnMut(&RpcOut) -> bool>(&mut self, f: F) {
        let mut shared = self.inner.lock().expect("lock to not be poisoned");
        shared.queue.retain(f);
    }

    /// Check if the queue is empty.
    pub(crate) fn is_empty(&self) -> bool {
        let guard = self.inner.lock().expect("lock to not be poisoned");
        guard.queue.len() == 0
    }

    /// Returns the length of the queue.
    #[cfg(feature = "metrics")]
    pub(crate) fn len(&self) -> usize {
        let guard = self.inner.lock().expect("lock to not be poisoned");
        guard.queue.len()
    }

    /// Attempts to pop an message from the queue.
    /// returns None if the queue is empty.
    #[cfg(test)]
    pub(crate) fn try_pop(&mut self) -> Option<RpcOut> {
        let mut guard = self.inner.lock().expect("lock to not be poisoned");
        guard.queue.pop_front()
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().expect("lock to not be poisoned");
        guard.pending_pops.remove(&self.id);
    }
}

/// The shared stated by the `NetworkBehaviour`s and the `ConnectionHandler`s.
#[derive(Debug)]
struct SharedInner {
    queue: VecDeque<RpcOut>,
    pending_pops: HashMap<usize, Waker>,
}
