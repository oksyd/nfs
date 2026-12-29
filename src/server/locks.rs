//! Shared advisory lock ranges for the NFSv4 and NLM protocols.
use std::collections::HashSet;

const MAX_RANGES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Owner {
    Nfs4 {
        client: u64,
        owner: Vec<u8>,
    },
    Nlm {
        host: String,
        owner: Vec<u8>,
        pid: i32,
    },
}

/// Inclusive range; `end == u64::MAX` denotes the open-ended EOF sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Range {
    pub start: u64,
    pub end: u64,
}
impl Range {
    pub fn new(offset: u64, length: u64) -> Result<Self, LockError> {
        if length == 0 || offset == u64::MAX {
            return Err(LockError::Range);
        }
        let end = if length == u64::MAX {
            u64::MAX
        } else {
            offset
                .checked_add(length - 1)
                .filter(|end| *end != u64::MAX)
                .ok_or(LockError::Range)?
        };
        Ok(Self { start: offset, end })
    }
    pub fn length(self) -> u64 {
        if self.end == u64::MAX {
            u64::MAX
        } else {
            self.end - self.start + 1
        }
    }
    fn overlaps(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Conflict {
    pub owner: Owner,
    pub write: bool,
    pub range: Range,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LockError {
    Range,
    Resources,
    Denied(Conflict),
}
#[derive(Debug, Clone)]
struct Lock {
    node: u64,
    owner: Owner,
    write: bool,
    range: Range,
}
#[derive(Default, Clone)]
pub(super) struct Manager {
    ranges: Vec<Lock>,
}
impl Manager {
    pub fn test(&self, node: u64, owner: &Owner, write: bool, range: Range) -> Option<Conflict> {
        self.ranges
            .iter()
            .find(|entry| {
                entry.node == node
                    && entry.owner != *owner
                    && (write || entry.write)
                    && entry.range.overlaps(range)
            })
            .map(|entry| Conflict {
                owner: entry.owner.clone(),
                write: entry.write,
                range: entry.range,
            })
    }
    pub fn lock(
        &mut self,
        node: u64,
        owner: Owner,
        write: bool,
        range: Range,
    ) -> Result<(), LockError> {
        if let Some(conflict) = self.test(node, &owner, write, range) {
            return Err(LockError::Denied(conflict));
        }
        let mut ranges = self.without(node, &owner, range);
        ranges.push(Lock {
            node,
            owner: owner.clone(),
            write,
            range,
        });
        // POSIX range replacement can split one prior lock. Coalesce adjacent
        // ranges of the same owner and type before enforcing the resource cap.
        let mut own: Vec<_> = ranges
            .iter()
            .filter(|entry| entry.node == node && entry.owner == owner)
            .cloned()
            .collect();
        own.sort_by_key(|entry| entry.range.start);
        let mut merged: Vec<Lock> = Vec::new();
        for entry in own {
            if let Some(last) = merged.last_mut()
                && last.write == entry.write
                && entry.range.start <= last.range.end.saturating_add(1)
            {
                last.range.end = last.range.end.max(entry.range.end);
            } else {
                merged.push(entry);
            }
        }
        ranges.retain(|entry| entry.node != node || entry.owner != owner);
        if ranges.len() + merged.len() > MAX_RANGES {
            return Err(LockError::Resources);
        }
        ranges.extend(merged);
        self.ranges = ranges;
        Ok(())
    }
    pub fn unlock(&mut self, node: u64, owner: &Owner, range: Range) -> Result<(), LockError> {
        let next = self.without(node, owner, range);
        if next.len() > MAX_RANGES {
            return Err(LockError::Resources);
        }
        self.ranges = next;
        Ok(())
    }
    /// Snapshots one owner's ranges for an NLM grant awaiting acknowledgement.
    pub fn owner_ranges(&self, node: u64, owner: &Owner) -> Vec<(Range, bool)> {
        self.ranges
            .iter()
            .filter(|entry| entry.node == node && entry.owner == *owner)
            .map(|entry| (entry.range, entry.write))
            .collect()
    }
    /// Atomically replaces only this owner's portion of `range`, preserving
    /// unrelated owners/ranges even if restoring the snapshot fails.
    pub fn replace_owner_range(
        &mut self,
        node: u64,
        owner: &Owner,
        range: Range,
        previous: &[(Range, bool)],
    ) -> Result<(), LockError> {
        let mut replacement = self.clone();
        replacement.unlock(node, owner, range)?;
        for &(old, write) in previous {
            if old.overlaps(range) {
                replacement.lock(
                    node,
                    owner.clone(),
                    write,
                    Range {
                        start: old.start.max(range.start),
                        end: old.end.min(range.end),
                    },
                )?;
            }
        }
        *self = replacement;
        Ok(())
    }
    fn without(&self, node: u64, owner: &Owner, range: Range) -> Vec<Lock> {
        let mut next = Vec::with_capacity(self.ranges.len() + 1);
        for entry in &self.ranges {
            if entry.node != node || entry.owner != *owner || !entry.range.overlaps(range) {
                next.push(entry.clone());
                continue;
            }
            if entry.range.start < range.start {
                let mut left = entry.clone();
                left.range.end = range.start - 1;
                next.push(left);
            }
            if entry.range.end > range.end {
                let mut right = entry.clone();
                right.range.start = range.end + 1;
                next.push(right);
            }
        }
        next
    }
    pub fn has_owner(&self, node: u64, owner: &Owner) -> bool {
        self.ranges
            .iter()
            .any(|entry| entry.node == node && entry.owner == *owner)
    }
    pub fn release_owner(&mut self, node: Option<u64>, owner: &Owner) {
        self.ranges
            .retain(|entry| (node.is_some_and(|node| entry.node != node)) || entry.owner != *owner);
    }
    pub fn retain_nfs4_clients(&mut self, clients: &HashSet<u64>) {
        self.ranges.retain(|entry| match &entry.owner {
            Owner::Nfs4 { client, .. } => clients.contains(client),
            Owner::Nlm { .. } => true,
        });
    }
    pub fn release_nlm_host(&mut self, host: &str) {
        self.ranges.retain(
            |entry| !matches!(&entry.owner, Owner::Nlm { host: value, .. } if value == host),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn owner(id: u64) -> Owner {
        Owner::Nfs4 {
            client: id,
            owner: vec![id as u8],
        }
    }
    fn range(start: u64, length: u64) -> Range {
        Range::new(start, length).unwrap()
    }
    #[test]
    fn overlapping_shared_and_exclusive_ranges_and_protocols_conflict() {
        let mut locks = Manager::default();
        locks.lock(1, owner(1), false, range(10, 20)).unwrap();
        locks.lock(1, owner(2), false, range(15, 20)).unwrap();
        let nlm = Owner::Nlm {
            host: "host".into(),
            owner: vec![3],
            pid: 3,
        };
        assert!(matches!(
            locks.lock(1, nlm.clone(), true, range(29, 1)),
            Err(LockError::Denied(_))
        ));
        locks.lock(1, nlm, true, range(35, 1)).unwrap();
        locks.lock(2, owner(2), true, range(10, 20)).unwrap();
    }

    #[test]
    fn pending_upgrade_rollback_restores_only_its_range_atomically() {
        let mut locks = Manager::default();
        locks.lock(1, owner(1), false, range(0, 100)).unwrap();
        let previous = locks.owner_ranges(1, &owner(1));
        locks.lock(1, owner(1), true, range(20, 20)).unwrap();
        locks.lock(1, owner(1), true, range(200, 10)).unwrap();
        locks
            .replace_owner_range(1, &owner(1), range(20, 20), &previous)
            .unwrap();
        assert!(locks.test(1, &owner(2), false, range(0, 100)).is_none());
        assert!(locks.test(1, &owner(2), true, range(20, 20)).is_some());
        assert!(locks.test(1, &owner(2), false, range(200, 10)).is_some());
        locks.lock(1, owner(2), false, range(20, 20)).unwrap();
        assert!(
            locks
                .replace_owner_range(1, &owner(1), range(20, 20), &[(range(20, 20), true)])
                .is_err()
        );
        assert!(locks.test(1, &owner(2), true, range(20, 20)).is_some());
    }
    #[test]
    fn partial_unlock_and_conversion_split_then_merge_without_losing_tails() {
        let mut locks = Manager::default();
        locks.lock(1, owner(1), true, range(0, 100)).unwrap();
        locks.lock(1, owner(1), false, range(25, 50)).unwrap();
        assert!(locks.test(1, &owner(2), false, range(0, 25)).is_some());
        assert!(locks.test(1, &owner(2), false, range(25, 50)).is_none());
        assert!(locks.test(1, &owner(2), false, range(75, 25)).is_some());
        locks.unlock(1, &owner(1), range(20, 60)).unwrap();
        assert!(locks.test(1, &owner(2), true, range(20, 60)).is_none());
        locks.lock(1, owner(1), true, range(20, 60)).unwrap();
        assert_eq!(locks.ranges.len(), 1);
        assert_eq!(locks.ranges[0].range, range(0, 100));
    }
    #[test]
    fn eof_unlock_and_expiration_are_bounded_and_preserve_other_protocols() {
        assert_eq!(Range::new(1, 0), Err(LockError::Range));
        assert_eq!(Range::new(u64::MAX - 1, 3), Err(LockError::Range));
        let mut locks = Manager::default();
        locks.lock(1, owner(1), true, range(0, u64::MAX)).unwrap();
        locks.unlock(1, &owner(1), range(10, u64::MAX)).unwrap();
        assert_eq!(locks.ranges[0].range, range(0, 10));
        let nlm = Owner::Nlm {
            host: "host".into(),
            owner: vec![],
            pid: 0,
        };
        locks
            .lock(2, nlm.clone(), true, range(0, u64::MAX))
            .unwrap();
        locks.retain_nfs4_clients(&HashSet::new());
        assert!(locks.has_owner(2, &nlm));
        assert_eq!(locks.ranges.len(), 1);
        locks.release_nlm_host("host");
        assert!(locks.ranges.is_empty());
    }
}
