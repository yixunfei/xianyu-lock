#[cfg(target_os = "windows")]
mod checkpoint_host;
#[cfg(target_os = "windows")]
mod device_key_host;

#[cfg(target_os = "windows")]
mod windows_probe {
    use std::{env, path::PathBuf, process::ExitCode};

    use cipher_vault_crypto_core::secure_communication::durable_checkpoint_store::{
        initialize_native_durable_provider, recover_native_durable_provider,
    };

    use crate::checkpoint_host::{
        ProcessFault, configure_process_fault, read_anchor, register_windows_dpapi_host,
        write_initial_anchor,
    };
    use crate::device_key_host::register_windows_device_key_host;

    const DIRECT_ANCHOR_BYTES: usize = 136;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Mode {
        Initialize,
        Recover,
        Inspect,
        HoldWrite,
        DirectWrite,
        DirectRead,
        CrashCoordinator(ProcessFault),
        CrashDirect(ProcessFault),
    }

    struct Arguments {
        mode: Mode,
        database_path: PathBuf,
        direct_storage_key: Option<[u8; 32]>,
    }

    pub fn main() -> ExitCode {
        match run() {
            Ok(message) => {
                println!("PASS {message}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("FAIL {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn run() -> Result<String, String> {
        let arguments = parse_arguments(env::args().skip(1))?;
        register_windows_dpapi_host()?;
        register_windows_device_key_host()?;
        match arguments.mode {
            Mode::Initialize => initialize(arguments),
            Mode::Recover => recover(arguments),
            Mode::Inspect => inspect(arguments),
            Mode::HoldWrite => hold_write(arguments),
            Mode::DirectWrite => direct_write(arguments),
            Mode::DirectRead => direct_read(arguments),
            Mode::CrashCoordinator(fault) => crash(arguments, fault),
            Mode::CrashDirect(fault) => crash_direct(arguments, fault),
        }
    }

    fn initialize(arguments: Arguments) -> Result<String, String> {
        let coordinator = initialize_native_durable_provider(&arguments.database_path)
            .map_err(|error| format!("initialize failed: {error}"))?;
        let receipt = coordinator
            .begin_transaction()
            .map_err(|error| format!("begin failed: {error}"))?
            .commit()
            .map_err(|error| format!("commit failed: {error}"))?;
        if receipt.generation() != 1 {
            return Err(format!(
                "initial commit generation is {}, expected 1",
                receipt.generation()
            ));
        }
        drop(coordinator);

        let reopened = recover_native_durable_provider(&arguments.database_path)
            .map_err(|error| format!("same-process recovery failed: {error}"))?;
        let generation = reopened
            .provider()
            .generation()
            .map_err(|error| format!("generation read failed: {error}"))?;
        if generation != 1 || reopened.checkpoint().committed() != receipt {
            return Err("same-process DPAPI/SQLCipher receipt mismatch".to_owned());
        }
        Ok("mode=initialize before=0 after=1 same_process_recovery=1".to_owned())
    }

    fn recover(arguments: Arguments) -> Result<String, String> {
        let coordinator = recover_native_durable_provider(&arguments.database_path)
            .map_err(|error| format!("cross-process recovery failed: {error}"))?;
        let before = coordinator
            .provider()
            .generation()
            .map_err(|error| format!("generation read failed: {error}"))?;
        let receipt = coordinator
            .begin_transaction()
            .map_err(|error| format!("begin failed: {error}"))?
            .commit()
            .map_err(|error| format!("commit failed: {error}"))?;
        if receipt.generation() != before + 1 {
            return Err("cross-process commit generation did not advance by one".to_owned());
        }
        Ok(format!(
            "mode=recover before={before} after={} cross_process_recovery=1",
            receipt.generation()
        ))
    }

    fn inspect(arguments: Arguments) -> Result<String, String> {
        let coordinator = recover_native_durable_provider(&arguments.database_path)
            .map_err(|error| format!("inspection recovery failed: {error}"))?;
        let generation = coordinator
            .provider()
            .generation()
            .map_err(|error| format!("generation read failed: {error}"))?;
        let action = format!("{:?}", coordinator.recovery_action());
        if !matches!(
            action.as_str(),
            "Current" | "ClearUncommittedPending" | "PromoteCommittedPending"
        ) {
            return Err(format!("unexpected recovery action: {action}"));
        }
        Ok(format!(
            "mode=inspect generation={generation} action={action}"
        ))
    }

    fn crash(arguments: Arguments, fault: ProcessFault) -> Result<String, String> {
        let coordinator = recover_native_durable_provider(&arguments.database_path)
            .map_err(|error| format!("pre-crash recovery failed: {error}"))?;
        configure_process_fault(fault)?;
        let result = coordinator
            .begin_transaction()
            .map_err(|error| format!("begin failed: {error}"))?
            .commit();
        Err(format!(
            "configured process fault returned without terminating: {result:?}"
        ))
    }

    fn hold_write(arguments: Arguments) -> Result<String, String> {
        let coordinator = recover_native_durable_provider(&arguments.database_path)
            .map_err(|error| format!("lock-holder recovery failed: {error}"))?;
        let transaction = coordinator
            .begin_transaction()
            .map_err(|error| format!("lock-holder begin failed: {error}"))?;
        let ready = arguments.database_path.with_extension("ready");
        std::fs::write(&ready, b"write-lock-held")
            .map_err(|error| format!("lock-holder readiness failed: {error}"))?;
        std::thread::sleep(std::time::Duration::from_secs(20));
        transaction
            .abort()
            .map_err(|error| format!("abort failed: {error}"))?;
        let _ = std::fs::remove_file(ready);
        Ok("mode=hold-write aborted=1".to_owned())
    }

    fn direct_payload() -> [u8; DIRECT_ANCHOR_BYTES] {
        let mut payload = [0_u8; DIRECT_ANCHOR_BYTES];
        payload[..8].copy_from_slice(b"CVTPRC01");
        for (index, byte) in payload.iter_mut().enumerate().skip(8) {
            *byte = ((index * 29 + 0x53) & 0xff) as u8;
        }
        payload
    }

    fn direct_write(arguments: Arguments) -> Result<String, String> {
        let mut payload = direct_payload();
        let storage_key = arguments
            .direct_storage_key
            .ok_or_else(|| "direct checkpoint key is missing".to_owned())?;
        let result = write_initial_anchor(&storage_key, &payload);
        payload.fill(0);
        result?;
        Ok("mode=direct-write payload=committed".to_owned())
    }

    fn direct_read(arguments: Arguments) -> Result<String, String> {
        let mut expected = direct_payload();
        let storage_key = arguments
            .direct_storage_key
            .ok_or_else(|| "direct checkpoint key is missing".to_owned())?;
        let mut actual = read_anchor(&storage_key)?;
        let matches = actual == expected;
        actual.fill(0);
        expected.fill(0);
        if !matches {
            return Err("direct anchor payload mismatch".to_owned());
        }
        Ok("mode=direct-read payload=committed".to_owned())
    }

    fn crash_direct(arguments: Arguments, fault: ProcessFault) -> Result<String, String> {
        configure_process_fault(fault)?;
        let mut payload = direct_payload();
        let storage_key = arguments
            .direct_storage_key
            .ok_or_else(|| "direct checkpoint key is missing".to_owned())?;
        let result = write_initial_anchor(&storage_key, &payload);
        payload.fill(0);
        Err(format!(
            "configured direct-store fault returned without terminating: {result:?}"
        ))
    }

    fn parse_arguments(arguments: impl IntoIterator<Item = String>) -> Result<Arguments, String> {
        let mut arguments = arguments.into_iter();
        let mode = match arguments.next().as_deref() {
            Some("initialize") => Mode::Initialize,
            Some("recover") => Mode::Recover,
            Some("inspect") => Mode::Inspect,
            Some("hold-write") => Mode::HoldWrite,
            Some("direct-write") => Mode::DirectWrite,
            Some("direct-read") => Mode::DirectRead,
            Some("crash-after-pending") => Mode::CrashCoordinator(ProcessFault::AfterPending),
            Some("crash-before-promote") => Mode::CrashCoordinator(ProcessFault::BeforePromote),
            Some("crash-after-promote") => Mode::CrashCoordinator(ProcessFault::AfterPromote),
            Some("crash-pending-slot-open") => Mode::CrashCoordinator(ProcessFault::SlotOpen(1)),
            Some("crash-pending-slot-partial") => {
                Mode::CrashCoordinator(ProcessFault::SlotPartialWrite(1))
            }
            Some("crash-pending-slot-flush") => Mode::CrashCoordinator(ProcessFault::SlotFlush(1)),
            Some("crash-pending-slot-rename") => {
                Mode::CrashCoordinator(ProcessFault::SlotRename(1))
            }
            Some("crash-promote-slot-partial") => {
                Mode::CrashCoordinator(ProcessFault::SlotPartialWrite(2))
            }
            Some("crash-promote-slot-flush") => Mode::CrashCoordinator(ProcessFault::SlotFlush(2)),
            Some("crash-promote-slot-rename") => {
                Mode::CrashCoordinator(ProcessFault::SlotRename(2))
            }
            Some("crash-direct-count-partial") => {
                Mode::CrashDirect(ProcessFault::SlotPartialWrite(1))
            }
            Some("crash-direct-count-marker") => Mode::CrashDirect(ProcessFault::SlotRename(1)),
            Some("crash-direct-anchor-marker") => Mode::CrashDirect(ProcessFault::SlotRename(3)),
            Some("crash-direct-anchor-publish") => Mode::CrashDirect(ProcessFault::SlotRename(4)),
            _ => {
                return Err(
                    "usage: <mode> <absolute-database-path> [64-hex-direct-checkpoint-key]"
                        .to_owned(),
                );
            }
        };
        let database_path = PathBuf::from(
            arguments
                .next()
                .ok_or_else(|| "database path is missing".to_owned())?,
        );
        if !database_path.is_absolute() {
            return Err("database path must be absolute".to_owned());
        }
        let direct_storage_key = if matches!(
            mode,
            Mode::DirectWrite | Mode::DirectRead | Mode::CrashDirect(_)
        ) {
            Some(parse_storage_key(&arguments.next().ok_or_else(|| {
                "direct checkpoint key is missing".to_owned()
            })?)?)
        } else {
            None
        };
        if arguments.next().is_some() {
            return Err("unexpected trailing argument".to_owned());
        }
        Ok(Arguments {
            mode,
            database_path,
            direct_storage_key,
        })
    }

    fn parse_storage_key(value: &str) -> Result<[u8; 32], String> {
        if value.len() != 64 || !value.bytes().all(|value| value.is_ascii_hexdigit()) {
            return Err("storage key must contain exactly 64 hexadecimal characters".to_owned());
        }
        let mut output = [0_u8; 32];
        for (index, byte) in output.iter_mut().enumerate() {
            let offset = index * 2;
            *byte = u8::from_str_radix(&value[offset..offset + 2], 16)
                .map_err(|_| "storage key contains invalid hexadecimal".to_owned())?;
        }
        Ok(output)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn storage_key_parser_requires_exact_hex() {
            assert_eq!(parse_storage_key(&"a5".repeat(32)).unwrap(), [0xa5; 32]);
            assert!(parse_storage_key(&"a5".repeat(31)).is_err());
            assert!(parse_storage_key(&format!("{}zz", "a5".repeat(31))).is_err());
        }

        #[test]
        fn arguments_require_an_absolute_database_path() {
            assert!(
                parse_arguments(["initialize".to_owned(), "relative.sqlite3".to_owned(),]).is_err()
            );
        }

        #[test]
        fn product_modes_reject_caller_key_material() {
            let database = std::env::temp_dir().join("device-bound.sqlite3");
            assert!(
                parse_arguments([
                    "initialize".to_owned(),
                    database.display().to_string(),
                    "11".repeat(32),
                ])
                .is_err()
            );
            assert!(
                parse_arguments(["recover".to_owned(), database.display().to_string()]).is_ok()
            );
        }
    }
}

#[cfg(target_os = "windows")]
fn main() -> std::process::ExitCode {
    windows_probe::main()
}

#[cfg(not(target_os = "windows"))]
fn main() -> std::process::ExitCode {
    eprintln!("FAIL this probe only runs on Windows");
    std::process::ExitCode::FAILURE
}
