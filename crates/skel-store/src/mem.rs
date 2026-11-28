//! An in-memory store with fault injection, for tests (SPEC-002 section 11):
//! lost writes, stale reads and swapped objects.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::{Backend, Candidate, Caps, Hash, MAX_OBJECT, StoreError, hash};

/// Faults to inject. All off by default.
#[derive(Debug, Default, Clone, Copy)]
pub struct Faults {
    /// `put` reports success but keeps nothing.
    pub lose_writes: bool,
    /// `read_pointer` returns the pointer before the last swap.
    pub stale_pointer: bool,
}

#[derive(Debug, Default)]
struct Inner {
    objects: BTreeMap<Hash, Vec<u8>>,
    pointer: Option<Vec<u8>>,
    previous: Option<Vec<u8>>,
    candidates: BTreeMap<(u64, String), Vec<u8>>,
}

#[derive(Debug, Default)]
pub struct MemStore {
    inner: Mutex<Inner>,
    pub faults: Mutex<Faults>,
}

impl MemStore {
    pub fn new() -> MemStore {
        MemStore::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn faults(&self) -> Faults {
        *self.faults.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replaces an object's bytes without renaming it (a hostile store).
    pub fn tamper(&self, name: &Hash, bytes: Vec<u8>) {
        self.lock().objects.insert(*name, bytes);
    }
}

impl Backend for MemStore {
    fn caps(&self) -> Caps {
        Caps {
            cas: true,
            delete: true,
            versioning: false,
        }
    }

    fn put(&self, bytes: &[u8]) -> Result<Hash, StoreError> {
        if bytes.len() > MAX_OBJECT {
            return Err(StoreError::TooLarge);
        }
        let name = hash(bytes);
        if !self.faults().lose_writes {
            self.lock().objects.insert(name, bytes.to_vec());
        }
        Ok(name)
    }

    fn get(&self, name: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        match self.lock().objects.get(name) {
            None => Ok(None),
            Some(b) if hash(b) == *name => Ok(Some(b.clone())),
            Some(_) => Err(StoreError::HashMismatch),
        }
    }

    fn list(&self) -> Result<Vec<Hash>, StoreError> {
        Ok(self.lock().objects.keys().copied().collect())
    }

    fn delete(&self, name: &Hash) -> Result<(), StoreError> {
        self.lock().objects.remove(name);
        Ok(())
    }

    fn read_pointer(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let g = self.lock();
        Ok(if self.faults().stale_pointer {
            g.previous.clone()
        } else {
            g.pointer.clone()
        })
    }

    fn cas_pointer(&self, old: Option<&[u8]>, new: &[u8]) -> Result<(), StoreError> {
        let mut g = self.lock();
        if g.pointer.as_deref() != old {
            return Err(StoreError::Conflict);
        }
        g.previous = g.pointer.replace(new.to_vec());
        Ok(())
    }

    fn put_candidate(&self, c: &Candidate) -> Result<(), StoreError> {
        self.lock()
            .candidates
            .insert((c.seq, c.device.clone()), c.bytes.clone());
        Ok(())
    }

    fn candidates(&self) -> Result<Vec<Candidate>, StoreError> {
        Ok(self
            .lock()
            .candidates
            .iter()
            .map(|((seq, device), bytes)| Candidate {
                device: device.clone(),
                seq: *seq,
                bytes: bytes.clone(),
            })
            .collect())
    }

    fn prune_candidates(&self, seq: u64) -> Result<(), StoreError> {
        self.lock().candidates.retain(|(s, _), _| *s > seq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_and_faults() {
        let s = MemStore::new();
        s.cas_pointer(None, b"p1").unwrap();
        assert!(matches!(
            s.cas_pointer(None, b"p2"),
            Err(StoreError::Conflict)
        ));
        s.cas_pointer(Some(b"p1"), b"p2").unwrap();
        s.faults.lock().unwrap().stale_pointer = true;
        assert_eq!(s.read_pointer().unwrap().unwrap(), b"p1");
        s.faults.lock().unwrap().lose_writes = true;
        let h = s.put(b"x").unwrap();
        assert_eq!(s.get(&h).unwrap(), None);
        s.faults.lock().unwrap().lose_writes = false;
        let h = s.put(b"x").unwrap();
        s.tamper(&h, b"y".to_vec());
        assert!(matches!(s.get(&h), Err(StoreError::HashMismatch)));
    }
}
