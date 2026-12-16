# Wipeable volatile OpenMLS storage

`provider.rs` adapts the stable `StorageProvider<CURRENT_VERSION>` methods and
row labels from `openmls_memory_storage` 0.6.0 (OpenMLS Authors, MIT). The source
matches the project's OpenMLS 0.9.0 and storage-trait 0.6.0 dependencies. Attribution is retained
in `LICENSE-MIT`; disabled draft-protocol and upstream test logging paths are
not included.

Keys, JSON row values, serialized list elements, snapshot clones and partial
serialization output use zeroizing owners. A bounded writer wipes old buffers
before growing them. Replacement, removal, failed list decoding and storage
destruction release erased buffers. Lock poisoning returns an explicit error.
Proposal deletion applies the row label and schema-version suffix, including
the queued-proposal row when clearing its reference list.

The stable JSON schema remains the upstream version-1 schema. Each serialized
key/value is limited to 4 MiB; the provider snapshot independently limits
accepted row count and total persisted bytes. Future OpenMLS upgrades must
review this trait adapter, labels and snapshot validation together.

This is volatile storage with an explicit wipe contract. It does not lock
pages or prevent OS swap, memory dumps, allocator/CPU copies, or copies owned
by upstream crypto objects. The OpenMLS crypto dependencies retain their own
zeroization contracts. No serialized secret is shown through `Debug`.
