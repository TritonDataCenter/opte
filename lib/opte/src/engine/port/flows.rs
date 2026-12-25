// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Copyright 2026 Edgecast Cloud LLC.

//! Copying a stateful layer's flows from one [`Port`] to another.
//!
//! A replacement port built from the same rules starts with no flows, so a
//! peer that speaks next on an established connection is refused. These
//! calls carry the layer's allowances, and the TCP state that decides how
//! long they last, while the old port keeps passing traffic: arm the
//! journal, page through [`Port::export_flows`], then repeat
//! [`Port::export_changed_flows`] until little is left, and once more with
//! traffic stopped.
//!
//! The UFT is not carried. It holds compiled transforms, and the first
//! packet each way rebuilds it.

use super::*;
use crate::api::TcpFlowStateDump;
use alloc::collections::BTreeSet;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering::Relaxed;
use opte_api::Protocol;

/// A flow a layer allows, by the ID it has on the guest's side.
#[derive(Debug)]
pub struct FlowRecord {
    pub flow_out: InnerFlowId,
    /// How long ago the flow last carried a packet.
    pub idle_ms: u64,
    pub tcp: Option<TcpFlowRecord>,
}

#[derive(Debug)]
pub struct TcpFlowRecord {
    pub state: TcpFlowStateDump,
    pub inbound_ufid: Option<InnerFlowId>,
    pub idle_ms: u64,
    pub segs_in: u64,
    pub segs_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// What changed since the journal was last read.
#[derive(Debug, Default)]
pub struct FlowChanges {
    pub flows: Vec<FlowRecord>,
    /// Flows the layer no longer has. All of them, whatever `max` was: a
    /// flow left in the copy would admit what this port refuses.
    pub gone: Vec<InnerFlowId>,
    /// Some removals were not noted, so the copy must drop every flow it
    /// has before it takes these.
    pub start_over: bool,
    /// Changes left in the journal.
    pub remaining: usize,
    /// Changes the journal had no room for.
    pub missed: u64,
}

/// Flows whose entries changed while a copy is under way.
///
/// Its lock is a leaf: it is taken under the port and TCP entry locks, and
/// takes none itself.
pub(super) struct FlowJournal {
    armed: AtomicBool,
    keys: KMutex<JournalKeys>,
}

struct JournalKeys {
    changed: BTreeSet<InnerFlowId>,
    cap: usize,
    missed: u64,
}

impl JournalKeys {
    fn insert(&mut self, flow: InnerFlowId) {
        if self.changed.len() < self.cap {
            self.changed.insert(flow);
        } else if !self.changed.contains(&flow) {
            self.missed += 1;
        }
    }
}

impl FlowJournal {
    pub(super) fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            keys: KMutex::new(JournalKeys {
                changed: BTreeSet::new(),
                cap: 0,
                missed: 0,
            }),
        }
    }

    #[inline(always)]
    pub(super) fn record(&self, flow_out: &InnerFlowId) {
        if self.armed.load(Relaxed) {
            self.keys.lock().insert(*flow_out);
        }
    }
}

impl<N: NetworkImpl> Port<N> {
    /// Start noting which of `layer`'s flows change, up to `cap` of them.
    pub fn start_flow_journal(&self, layer: &str, cap: usize) -> Result<()> {
        // The writer excludes packets, so every later change is noted.
        let mut data = self.data.write();
        data.layer_mut(layer)?.set_flow_journal(Some(cap));
        *self.journal.keys.lock() =
            JournalKeys { changed: BTreeSet::new(), cap, missed: 0 };
        self.journal.armed.store(true, Relaxed);
        Ok(())
    }

    /// Stop noting changes and forget those noted.
    pub fn stop_flow_journal(&self, layer: &str) -> Result<()> {
        let mut data = self.data.write();
        self.journal.armed.store(false, Relaxed);
        self.journal.keys.lock().changed.clear();
        data.layer_mut(layer)?.set_flow_journal(None);
        Ok(())
    }

    /// Up to `max` of `layer`'s flows, in ID order, starting after `after`.
    /// A page shorter than `max` is the last.
    pub fn export_flows(
        &self,
        layer: &str,
        after: Option<&InnerFlowId>,
        max: usize,
    ) -> Result<Vec<FlowRecord>> {
        let data = self.data.read();
        let now = Moment::now();
        Ok(data
            .layer(layer)?
            .flows_out_after(after, max)
            .into_iter()
            .map(|(id, active)| data.flow_record(id, active, now))
            .collect())
    }

    /// Take every removal, and up to `max` other changes, from the journal.
    pub fn export_changed_flows(
        &self,
        layer: &str,
        max: usize,
    ) -> Result<FlowChanges> {
        let mut data = self.data.write();
        let noted = data.layer_mut(layer)?.take_flow_journal();
        let data = &*data;
        let source = data.layer(layer)?;
        let now = Moment::now();

        // The port lock keeps every other user of the journal out, so what
        // is taken here can be put back.
        let (mut changed, missed) = {
            let mut journal = self.journal.keys.lock();
            for flow in noted.added {
                journal.insert(flow);
            }
            (
                core::mem::take(&mut journal.changed),
                core::mem::take(&mut journal.missed),
            )
        };
        let mut out = FlowChanges {
            start_over: noted.overflowed,
            missed: noted.missed + missed,
            ..Default::default()
        };
        for flow in noted.removed {
            changed.remove(&flow);
            out.gone.push(flow);
        }
        changed.retain(|id| match source.flow_out_active(id) {
            Some(active) if out.flows.len() < max => {
                out.flows.push(data.flow_record(*id, active, now));
                false
            }
            Some(_) => true,
            None => {
                out.gone.push(*id);
                false
            }
        });
        out.remaining = changed.len();
        self.journal.keys.lock().changed = changed;
        Ok(out)
    }

    /// Install a flow exported from another port, replacing what this port
    /// has for it.
    ///
    /// The caller answers for the flow being one this port's rules would
    /// allow.
    ///
    /// # Errors
    ///
    /// [`OpteError::MaxCapacity`] if the layer or the TCP table is full;
    /// nothing is evicted. [`OpteError::System`] if the record could not
    /// have come from a port.
    pub fn import_flow(&self, layer: &str, record: &FlowRecord) -> Result<()> {
        const EINVAL: i32 = 22;
        let invalid = |msg: &str| OpteError::System {
            errno: EINVAL,
            msg: msg.to_string(),
        };

        let flow_out = record.flow_out;
        if flow_out == FLOW_ID_DEFAULT {
            return Err(invalid("flow has no ID"));
        }
        let is_tcp = flow_out.protocol() == Protocol::TCP;
        let tcp = match &record.tcp {
            Some(_) if !is_tcp => {
                return Err(invalid("TCP state on another protocol"));
            }
            Some(tcp) => {
                let state = TcpFlowState::from_dump(&tcp.state)
                    .ok_or_else(|| invalid("TCP state is not usable"))?;
                Some((tcp, state))
            }
            None => None,
        };

        let now = Moment::now();
        let mut data = self.data.write();
        if tcp.is_some()
            && data.tcp_flows.get(&flow_out).is_none()
            && data.tcp_flows.num_flows() >= data.tcp_flows.get_limit().get()
        {
            let limit = data.tcp_flows.get_limit().get();
            return Err(OpteError::MaxCapacity(u64::from(limit)));
        }

        let (lft_in, lft_out) = data
            .layer_mut(layer)?
            .import_flow(flow_out, now.earlier_by_millis(record.idle_ms))?;

        if let Some(old) = data.tcp_flows.remove(&flow_out) {
            let old: Arc<dyn FlowEntryInfo> = old;
            lft_out.remove_child(&old);
        }
        if let Some((tcp, tcp_state)) = tcp {
            let entry = data.tcp_flows.add_unchecked(
                flow_out,
                TcpFlowEntryState {
                    inner: KMutex::new(TcpFlowEntryStateInner {
                        outbound_ufid: flow_out,
                        inbound_ufid: tcp.inbound_ufid,
                        tcp_state,
                        segs_in: tcp.segs_in,
                        segs_out: tcp.segs_out,
                        bytes_in: tcp.bytes_in,
                        bytes_out: tcp.bytes_out,
                        inbound_parents: vec![Arc::clone(&lft_in)],
                        outbound_parents: vec![Arc::clone(&lft_out)],
                    }),
                },
            );
            entry.set_last_hit(now.earlier_by_millis(tcp.idle_ms));
            // The pair shares one list of children.
            let entry: Arc<dyn FlowEntryInfo> = entry;
            lft_out.push_child(&entry);
        }
        self.stats.vals.tcp_flows.set(u64::from(data.tcp_flows.num_flows()));
        Ok(())
    }

    /// Remove every flow of `layer`, and all TCP state.
    pub fn forget_all_flows(&self, layer: &str) -> Result<()> {
        let mut data = self.data.write();
        data.layer_mut(layer)?.clear_flows();
        data.tcp_flows.clear();
        self.stats.vals.tcp_flows.set(0);
        Ok(())
    }

    /// Remove a flow the exporting port no longer has.
    pub fn forget_flow(
        &self,
        layer: &str,
        flow_out: &InnerFlowId,
    ) -> Result<()> {
        let mut data = self.data.write();
        data.layer_mut(layer)?.remove_flow(flow_out);
        data.tcp_flows.remove(flow_out);
        self.stats.vals.tcp_flows.set(u64::from(data.tcp_flows.num_flows()));
        Ok(())
    }
}

impl PortData {
    fn layer(&self, name: &str) -> Result<&Layer> {
        self.layers
            .iter()
            .find(|l| l.name() == name)
            .ok_or_else(|| OpteError::LayerNotFound(name.to_string()))
    }

    fn layer_mut(&mut self, name: &str) -> Result<&mut Layer> {
        self.layers
            .iter_mut()
            .find(|l| l.name() == name)
            .ok_or_else(|| OpteError::LayerNotFound(name.to_string()))
    }

    fn flow_record(
        &self,
        flow_out: InnerFlowId,
        active: Moment,
        now: Moment,
    ) -> FlowRecord {
        let tcp = self.tcp_flows.get(&flow_out).map(|entry| {
            let inner = entry.state().inner.lock();
            TcpFlowRecord {
                state: inner.tcp_state.into(),
                inbound_ufid: inner.inbound_ufid,
                idle_ms: now.delta_as_millis(entry.last_hit()),
                segs_in: inner.segs_in,
                segs_out: inner.segs_out,
                bytes_in: inner.bytes_in,
                bytes_out: inner.bytes_out,
            }
        });
        FlowRecord { flow_out, idle_ms: now.delta_as_millis(active), tcp }
    }
}
