//! Passwords and factors remain opaque. Only explicit key-file exports return bytes.
mod config;
mod device;
mod engine;
mod ffi;
mod jobs;
mod mapping;
mod recovery;
mod sampling;

#[cfg(test)]
mod tests;

use std::sync::Mutex;

// Admission is process-wide, including recovery KDF operations. Never queue
// arbitrary attacker-controlled work or allocate several Argon2 workspaces.
static WORK: Mutex<()> = Mutex::new(());
