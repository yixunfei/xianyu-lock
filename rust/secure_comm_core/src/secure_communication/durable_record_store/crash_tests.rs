//! Abrupt process termination against real slots and OS locks. The separate
//! file anchor is a test fixture, not a platform or power-loss guarantee.
use super::*;
use std::cell::RefCell;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

thread_local! {
    static STOP: RefCell<Option<(PathBuf, String)>> = const { RefCell::new(None) };
}

pub(super) fn checkpoint(phase: &str) {
    STOP.with(|stop| {
        let state = stop.borrow();
        let Some((root, selected)) = state.as_ref() else {
            return;
        };
        if selected != phase {
            return;
        }
        fs::write(root.join("ready"), phase).unwrap();
        // The parent must kill this process. A watchdog exit is a test failure.
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(99);
    });
}

struct DiskAnchor(PathBuf);

impl RollbackAnchorStore for DiskAnchor {
    fn read_anchor(&mut self) -> SecureResult<Option<RollbackAnchorV1>> {
        match fs::read(&self.0) {
            Ok(bytes) => RollbackAnchorV1::decode(&bytes).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(map_io(error)),
        }
    }

    fn compare_and_write_anchor(
        &mut self,
        expected: Option<&RollbackAnchorV1>,
        replacement: &RollbackAnchorV1,
    ) -> SecureResult {
        if self.read_anchor()?.as_ref() != expected {
            return Err(SecureCommunicationError::Conflict);
        }
        let mut file = File::create(&self.0).map_err(map_io)?;
        file.write_all(&replacement.encode()?).map_err(map_io)?;
        file.sync_all().map_err(map_io)
    }
}

fn open(root: &Path) -> SecureResult<DurableEncryptedRecordStore<DiskAnchor>> {
    DurableEncryptedRecordStore::open_with_limits(
        root.join("catalog"),
        StorageRootKey::from_bytes([71; 32])?,
        DiskAnchor(root.join("anchor")),
        DurableStoreLimits {
            max_records: 17,
            max_bytes: 16 * 1024 * 1024 + 4096,
        },
    )
}

fn replace(store: &mut DurableEncryptedRecordStore<DiskAnchor>, value: &[u8]) {
    store
        .replace_domain(RecordDomain::DeliveryState, [([1; 16], value)])
        .unwrap();
}

#[test]
fn child_process() {
    let Ok(root) = std::env::var("CVT_CATALOG_CRASH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let phase = std::env::var("CVT_CATALOG_CRASH_PHASE").unwrap();
    let initialize = std::env::var("CVT_CATALOG_CRASH_INITIAL").is_ok();
    if initialize {
        STOP.with(|stop| *stop.borrow_mut() = Some((root.clone(), phase)));
        let _store = open(&root).unwrap();
    } else {
        let mut store = open(&root).unwrap();
        STOP.with(|stop| *stop.borrow_mut() = Some((root.clone(), phase)));
        replace(&mut store, b"accepted-exact-ciphertext");
    }
    panic!("Crash checkpoint was not reached");
}

struct Worker(Child);
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(root: &Path, phase: &str, initialize: bool) -> Worker {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "secure_communication::durable_record_store::crash_tests::child_process",
            "--nocapture",
        ])
        .env("CVT_CATALOG_CRASH_ROOT", root)
        .env("CVT_CATALOG_CRASH_PHASE", phase)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if initialize {
        command.env("CVT_CATALOG_CRASH_INITIAL", "1");
    }
    let mut worker = Worker(command.spawn().unwrap());
    let until = Instant::now() + Duration::from_secs(10);
    while !root.join("ready").exists() {
        assert!(
            worker.0.try_wait().unwrap().is_none(),
            "Child exited before checkpoint {phase}"
        );
        assert!(Instant::now() < until, "Checkpoint timeout: {phase}");
        std::thread::sleep(Duration::from_millis(10));
    }
    worker
}

fn crash_case(phase: &str, initialize: bool) {
    let root = super::tests::TempDirectory::new();
    if !initialize {
        let mut store = open(&root.0).unwrap();
        replace(&mut store, b"earlier");
        replace(&mut store, b"pending-exact-ciphertext");
    }
    let mut worker = start(&root.0, phase, initialize);
    assert!(matches!(
        open(&root.0),
        Err(SecureCommunicationError::Conflict)
    ));
    worker.0.kill().unwrap();
    let status = worker.0.wait().unwrap();
    assert!(!status.success());
    assert_ne!(
        status.code(),
        Some(99),
        "Watchdog is not a successful crash test"
    );
    let reopened = open(&root.0);
    if initialize && phase != "anchor_committed" {
        assert!(matches!(
            reopened,
            Err(SecureCommunicationError::RollbackDetected)
        ));
    } else {
        let mut store = reopened.unwrap();
        if !initialize {
            let expected: &[u8] = if phase == "anchor_committed" {
                b"accepted-exact-ciphertext"
            } else {
                b"pending-exact-ciphertext"
            };
            assert_eq!(
                &**store.get(RecordDomain::DeliveryState, &[1; 16]).unwrap(),
                expected
            );
        }
        // A killed process releases the real OS lock; subsequent CAS works.
        replace(&mut store, b"next-safe-publication");
    }
}

macro_rules! phase_test {
    ($name:ident, $phase:literal, $initial:literal) => {
        #[test]
        fn $name() {
            crash_case($phase, $initial);
        }
    };
}
phase_test!(kill_after_pending_create, "pending_created", false);
phase_test!(kill_after_pending_write, "pending_written", false);
phase_test!(kill_after_file_sync, "file_synced", false);
phase_test!(
    kill_after_pending_directory_sync,
    "pending_directory_synced",
    false
);
phase_test!(kill_after_slot_replace, "slot_replaced", false);
phase_test!(
    kill_after_slot_directory_sync,
    "slot_directory_synced",
    false
);
phase_test!(kill_after_anchor_commit, "anchor_committed", false);
phase_test!(initial_kill_after_pending_create, "pending_created", true);
phase_test!(initial_kill_after_slot_replace, "slot_replaced", true);
phase_test!(initial_kill_after_anchor_commit, "anchor_committed", true);
