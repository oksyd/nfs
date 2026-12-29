//! Forechannel slot bookkeeping for ordered multi-connection reads.
use super::client::{response_bind_conn_to_session, response_read, response_revoked_lock_status};
use super::proto::*;
use crate::{Error, Result};

pub(super) const MAX_SLOTS: u32 = 32;

#[derive(Debug, Default)]
pub(super) struct Slots {
    // Slot zero is owned by the ordinary compound path.
    next: Vec<u32>,
    // Keep counters for temporarily unavailable slots until session teardown.
    highest: usize,
}

impl Slots {
    pub(super) fn new(requested: u32, granted: u32) -> Self {
        let highest = requested.min(granted).saturating_sub(1) as usize;
        Self {
            next: vec![1; highest],
            highest,
        }
    }
    pub(super) fn count(&self) -> usize {
        self.highest + 1
    }

    // An ordinary compound (including OPEN) can change the session window
    // before a parallel transfer is even started.
    pub(super) fn observe(&mut self, response: &CompoundResponse) {
        if let Some(OperationResult::Sequence {
            status: Status::Ok,
            result: Some(seq),
        }) = response.results.first()
        {
            self.highest = self
                .next
                .len()
                .min(seq.target_highest_slot_id.min(seq.highest_slot_id) as usize);
        }
    }

    pub(super) fn plan(
        &self,
        session: SessionId,
        primary: u32,
        (handle, stateid): (&FileHandle, StateId),
        offset: u64,
        remaining: u64,
        size: u32,
    ) -> Vec<Read> {
        let count = (self.count() as u64).min(remaining.div_ceil(size.into())) as usize;
        let mut reads = Vec::with_capacity(count);
        for index in 0..count {
            let skip = index as u64 * u64::from(size);
            reads.push(Read {
                seq: SequenceArgs {
                    session_id: session,
                    sequence_id: if index == 0 {
                        primary
                    } else {
                        self.next[index - 1]
                    },
                    slot_id: index as u32,
                    highest_slot_id: (count - 1) as u32,
                    cache_this: false,
                },
                handle: handle.clone(),
                stateid,
                offset: offset + skip,
                count: (remaining - skip).min(size.into()) as u32,
            });
        }
        reads
    }

    // Process all SEQUENCE results before consuming any payload. A later
    // READ can succeed even when a preceding READ returned EOF or short data.
    pub(super) fn collect(
        &mut self,
        primary: &mut u32,
        reads: &[Read],
        replies: Vec<Result<CompoundResponse>>,
    ) -> Result<Batch> {
        if replies.len() != reads.len() {
            return Err(Error::Protocol("missing parallel RPC reply".into()));
        }
        let mut batch = Batch::default();
        let mut target = self.highest;
        let mut contiguous = true;
        for (read, reply) in reads.iter().zip(replies) {
            let reply = reply?;
            let Some(OperationResult::Sequence {
                result: Some(seq),
                status: Status::Ok,
            }) = reply.results.first()
            else {
                reply.ensure_ok()?;
                return Err(Error::Protocol("missing SEQUENCE reply".into()));
            };
            if seq.session_id != read.seq.session_id
                || seq.sequence_id != read.seq.sequence_id
                || seq.slot_id != read.seq.slot_id
                || seq.highest_slot_id < seq.slot_id
            {
                return Err(Error::Protocol("mismatched parallel SEQUENCE reply".into()));
            }
            let next = seq.sequence_id.wrapping_add(1);
            if seq.slot_id == 0 {
                *primary = next;
            } else {
                self.next[seq.slot_id as usize - 1] = next;
            }
            target = target.min(seq.target_highest_slot_id.min(seq.highest_slot_id) as usize);
            batch.revoked |= response_revoked_lock_status(&reply).is_some();
            reply.ensure_ok()?;
            let (eof, bytes) = response_read(&reply, read.count)?;
            if contiguous {
                contiguous = !eof && bytes.len() == read.count as usize;
                batch.eof = eof;
                batch.data.extend_from_slice(&bytes);
            }
        }
        self.highest = target;
        Ok(batch)
    }
}
#[derive(Default)]
pub(super) struct Batch {
    pub data: Vec<u8>,
    pub eof: bool,
    pub revoked: bool,
}
pub(super) struct Read {
    seq: SequenceArgs,
    handle: FileHandle,
    stateid: StateId,
    offset: u64,
    count: u32,
}
impl Read {
    pub(super) fn ops(&self) -> Vec<Operation> {
        vec![
            Operation::Sequence(self.seq.clone()),
            Operation::PutFh(self.handle.clone()),
            Operation::Read {
                stateid: self.stateid,
                offset: self.offset,
                count: self.count,
            },
        ]
    }
}
pub(super) fn bind(session_id: SessionId) -> Vec<Operation> {
    vec![Operation::BindConnToSession(BindConnToSessionArgs {
        session_id,
        direction: ChannelDirFromClient::Fore,
        use_conn_in_rdma_mode: false,
    })]
}
pub(super) fn verify(session_id: SessionId, response: &CompoundResponse) -> Result<()> {
    response.ensure_ok()?;
    let bound = response_bind_conn_to_session(response)?;
    if bound.session_id != session_id
        || bound.direction != ChannelDirFromServer::Fore
        || bound.use_conn_in_rdma_mode
    {
        return Err(Error::Protocol("invalid NFSv4 forechannel binding".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_read_advances_all_slots_and_resumes_at_first_gap() -> Result<()> {
        let handle = FileHandle::new(vec![1])?;
        let mut slots = Slots::new(3, 3);
        let mut primary = 4;
        let reads = slots.plan([7; 16], primary, (&handle, StateId::anonymous()), 0, 12, 4);
        let replies: Vec<Result<CompoundResponse>> = reads
            .iter()
            .map(|r| {
                Ok(CompoundResponse {
                    status: Status::Ok,
                    tag: String::new(),
                    results: vec![
                        OperationResult::Sequence {
                            status: Status::Ok,
                            result: Some(SequenceResult {
                                session_id: r.seq.session_id,
                                sequence_id: r.seq.sequence_id,
                                slot_id: r.seq.slot_id,
                                highest_slot_id: 2,
                                target_highest_slot_id: 1,
                                status_flags: 0,
                            }),
                        },
                        OperationResult::Read {
                            status: Status::Ok,
                            eof: r.seq.slot_id == 2,
                            data: if r.seq.slot_id == 1 {
                                vec![1]
                            } else {
                                vec![2; 4]
                            },
                        },
                    ],
                })
            })
            .collect();
        let mut single = replies[0].as_ref().unwrap().clone();
        let batch = slots.collect(&mut primary, &reads, replies)?;
        assert_eq!(batch.data, [2, 2, 2, 2, 1]);
        assert!(!batch.eof);
        assert_eq!((primary, slots.count()), (5, 2));
        let next = slots.plan([7; 16], primary, (&handle, StateId::anonymous()), 5, 7, 4);
        assert_eq!(
            (
                next[0].offset,
                next[1].offset,
                next[1].count,
                next[1].seq.sequence_id
            ),
            (5, 9, 3, 2)
        );
        let Some(OperationResult::Sequence {
            result: Some(seq), ..
        }) = single.results.first_mut()
        else {
            unreachable!()
        };
        seq.target_highest_slot_id = 0;
        slots.observe(&single);
        assert_eq!(slots.count(), 1);
        let Some(OperationResult::Sequence {
            result: Some(seq), ..
        }) = single.results.first_mut()
        else {
            unreachable!()
        };
        seq.target_highest_slot_id = 12;
        slots.observe(&single);
        let expanded = slots.plan([7; 16], primary, (&handle, StateId::anonymous()), 0, 12, 4);
        assert_eq!(expanded.len(), 3);
        assert_eq!(expanded[2].seq.sequence_id, 2);
        Ok(())
    }
}
