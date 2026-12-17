// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Bounded, sequenced event log that the supervisor reads with a cursor.
//!
//! Reading after a sequence acknowledges it, and a read without a cursor
//! resumes after the last acknowledged sequence, so a replacement supervisor
//! does not report events its predecessor read.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

/// Encoded size one response stays under, half the control message limit.
pub const MAX_READ_BYTES: usize = 512 * 1024;

/// An event kept in an [`EventLog`].
pub trait LoggedEvent: Clone {
    fn sequence(&self) -> u64;
    fn set_sequence(&mut self, sequence: u64);
    /// An upper bound on the event's encoded size.
    fn encoded_size(&self) -> usize;
}

pub struct EventLog<T> {
    capacity: usize,
    state: Mutex<State<T>>,
    changed: Condvar,
}

struct State<T> {
    events: VecDeque<T>,
    next_sequence: u64,
    /// The highest sequence a reader has read past.
    acknowledged: u64,
    closed: bool,
}

impl<T: LoggedEvent> EventLog<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Mutex::new(State {
                events: VecDeque::new(),
                next_sequence: 1,
                acknowledged: 0,
                closed: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// Append `event` with the next sequence, evicting the oldest event when
    /// the log is full.
    pub fn push(&self, mut event: T) {
        let mut state = self.lock();
        event.set_sequence(state.next_sequence);
        state.next_sequence += 1;
        if state.events.len() == self.capacity {
            state.events.pop_front();
        }
        state.events.push_back(event);
        drop(state);
        self.changed.notify_all();
    }

    /// Up to `max` events after `after` that fit the response budget, and how
    /// many events after `after` were evicted. Reading after a sequence
    /// acknowledges it; `None` reads after the last acknowledged sequence.
    /// Waits up to `wait` when there is nothing to return.
    pub fn read(&self, after: Option<u64>, max: usize, wait: Duration) -> (Vec<T>, u64) {
        let mut state = self.lock();
        let after = match after {
            Some(after) => {
                let read = after.min(state.next_sequence - 1);
                state.acknowledged = state.acknowledged.max(read);
                after
            }
            None => state.acknowledged,
        };
        let (state, _) = self
            .changed
            .wait_timeout_while(state, wait, |state| {
                !state.closed && state.next_sequence <= after.saturating_add(1)
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = state
            .events
            .front()
            .map_or(state.next_sequence, LoggedEvent::sequence);
        let lost = first.saturating_sub(after.saturating_add(1));
        let mut budget = MAX_READ_BYTES;
        let events = state
            .events
            .iter()
            .filter(|event| event.sequence() > after)
            .take(max)
            .enumerate()
            .take_while(|(index, event)| {
                let size = event.encoded_size();
                let fits = *index == 0 || size <= budget;
                budget = budget.saturating_sub(size);
                fits
            })
            .map(|(_, event)| event.clone())
            .collect();
        (events, lost)
    }

    /// Wake pending reads and stop later ones from waiting.
    pub fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// Whether [`Self::close`] was called.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State<T>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
