use std::sync::Arc;

use crate::error::{NativeError, NativeResult};

struct HandleSlot<T> {
    generation: u32,
    value: Option<Arc<T>>,
}

/// Generation-protected handle storage shared by stateful FFI services.
///
/// Destroy remains idempotent until the same slot is reused. Once reused, the
/// generation changes and stale handles are rejected.
pub(crate) struct HandleTable<T> {
    max_entries: usize,
    slots: Vec<HandleSlot<T>>,
}

impl<T> HandleTable<T> {
    pub(crate) const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            slots: Vec::new(),
        }
    }

    pub(crate) fn insert(&mut self, value: Arc<T>) -> NativeResult<u64> {
        if let Some((index, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.value.is_none() && slot.generation < u32::MAX)
        {
            slot.generation += 1;
            slot.value = Some(value);
            return encode_handle(index, slot.generation);
        }
        if self.slots.len() >= self.max_entries {
            return Err(NativeError::InvalidLength);
        }
        self.slots.push(HandleSlot {
            generation: 1,
            value: Some(value),
        });
        encode_handle(self.slots.len() - 1, 1)
    }

    /// Returns whether a subsequent insert can succeed without mutating the
    /// table. Callers that need to compose this table with another durable
    /// publication can hold their table lock across the preflight and insert
    /// so a full or exhausted-generation table cannot leave the other
    /// aggregate half-published.
    pub(crate) fn can_insert(&self) -> bool {
        self.slots.len() < self.max_entries
            || self
                .slots
                .iter()
                .any(|slot| slot.value.is_none() && slot.generation < u32::MAX)
    }

    pub(crate) fn get(&self, handle: u64) -> NativeResult<Arc<T>> {
        let (index, generation) = decode_handle(handle)?;
        let slot = self.slots.get(index).ok_or(NativeError::InvalidHandle)?;
        if slot.generation != generation {
            return Err(NativeError::InvalidHandle);
        }
        slot.value.clone().ok_or(NativeError::InvalidHandle)
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &Arc<T>> {
        self.slots.iter().filter_map(|slot| slot.value.as_ref())
    }

    pub(crate) fn destroy(&mut self, handle: u64) -> NativeResult {
        let (index, generation) = decode_handle(handle)?;
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(NativeError::InvalidHandle)?;
        if slot.generation != generation {
            return Err(NativeError::InvalidHandle);
        }
        slot.value = None;
        Ok(())
    }
}

fn encode_handle(index: usize, generation: u32) -> NativeResult<u64> {
    let index = u32::try_from(index + 1).map_err(|_| NativeError::InvalidHandle)?;
    Ok((u64::from(generation) << 32) | u64::from(index))
}

fn decode_handle(handle: u64) -> NativeResult<(usize, u32)> {
    let raw_index = handle as u32;
    let generation = (handle >> 32) as u32;
    if raw_index == 0 || generation == 0 {
        return Err(NativeError::InvalidHandle);
    }
    Ok(((raw_index - 1) as usize, generation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_handle_after_its_slot_is_reused() {
        let mut table = HandleTable::new(1);
        let first = table.insert(Arc::new(7_u32)).unwrap();
        table.destroy(first).unwrap();
        table.destroy(first).unwrap();
        let second = table.insert(Arc::new(9_u32)).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.get(first).err(), Some(NativeError::InvalidHandle));
        assert_eq!(*table.get(second).unwrap(), 9);
    }

    #[test]
    fn retires_a_slot_instead_of_wrapping_its_generation() {
        let mut table = HandleTable::new(2);
        table.slots.push(HandleSlot {
            generation: u32::MAX,
            value: None,
        });

        let handle = table.insert(Arc::new(11_u32)).unwrap();

        assert_eq!(decode_handle(handle).unwrap(), (1, 1));
        assert_eq!(*table.get(handle).unwrap(), 11);
    }

    #[test]
    fn fails_closed_when_every_slot_has_exhausted_its_generation() {
        let mut table = HandleTable::new(1);
        table.slots.push(HandleSlot {
            generation: u32::MAX,
            value: None,
        });

        assert_eq!(
            table.insert(Arc::new(13_u32)),
            Err(NativeError::InvalidLength)
        );
    }
}
