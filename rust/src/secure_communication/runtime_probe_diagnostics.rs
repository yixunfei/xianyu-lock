//! Opt-in, bounded native readiness diagnostics. Never formats provider errors
//! (which may contain paths), identity values, keys or payloads.

use crate::error::NativeResult;
use std::io::Write;

pub(super) fn trace<T>(stage: &'static str, result: NativeResult<T>) -> NativeResult<T> {
    record(
        stage,
        i64::from(result.as_ref().err().map_or(0, |error| error.code())),
    );
    result
}

pub(super) fn record(stage: &'static str, code: i64) {
    let Some(directory) = std::env::var_os("CVT_COMMUNICATION_NATIVE_DIAGNOSTICS_DIR") else {
        return;
    };
    let directory = std::path::Path::new(&directory);
    if !directory.is_absolute() {
        return;
    }
    let path = directory.join("native-readiness.jsonl");
    if std::fs::metadata(&path).is_ok_and(|metadata| metadata.len() >= 128 * 1024) {
        return;
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{{\"stage\":\"{stage}\",\"code\":{code}}}");
    }
}
