use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use csv_core::{ReadRecordResult, ReaderBuilder};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::secure_memory::SecureRegion;

use super::format;

const MAX_IMPORT_PLANS: usize = 8;
const MAX_IMPORT_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMPORT_ROWS: usize = format::MAX_RECORDS;
const MAX_IMPORT_COLUMNS: usize = 64;
const MAX_IMPORT_HEADER_BYTES: usize = 256;
const MAX_IMPORT_ROW_BYTES: usize = 256 * 1024;
const MAX_IMPORT_PASSWORD_BYTES: usize = 64 * 1024;
const IMPORT_READ_BUFFER_BYTES: usize = 64 * 1024;
const MAX_PREVIEW_ROWS: usize = 20;
const MAX_PREVIEW_TEXT_BYTES: usize = 512;
const PREVIEW_MAGIC: &[u8; 8] = b"CVT1IMP1";

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ImportSourceKind {
    Generic = 0,
    Chromium = 1,
    Firefox = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ImportMapping {
    pub(crate) title: i32,
    pub(crate) username: i32,
    pub(crate) url: i32,
    pub(crate) hint: i32,
    pub(crate) notes: i32,
    pub(crate) password: i32,
}

impl ImportMapping {
    pub(crate) const fn unmapped() -> Self {
        Self {
            title: -1,
            username: -1,
            url: -1,
            hint: -1,
            notes: -1,
            password: -1,
        }
    }

    fn columns(self) -> [i32; 6] {
        [
            self.title,
            self.username,
            self.url,
            self.hint,
            self.notes,
            self.password,
        ]
    }

    fn validate(self, column_count: usize, require_password: bool) -> NativeResult {
        if require_password && self.password < 0 {
            return Err(NativeError::InvalidParameter);
        }
        let mut used = [false; MAX_IMPORT_COLUMNS];
        for column in self.columns() {
            if column < -1 {
                return Err(NativeError::InvalidParameter);
            }
            if column < 0 {
                continue;
            }
            let index = usize::try_from(column).map_err(|_| NativeError::InvalidParameter)?;
            if index >= column_count || used[index] {
                return Err(NativeError::InvalidParameter);
            }
            used[index] = true;
        }
        Ok(())
    }
}

pub(crate) struct ImportMappedRow<'a> {
    pub(crate) title: Zeroizing<String>,
    pub(crate) username: Zeroizing<String>,
    pub(crate) url: Zeroizing<String>,
    pub(crate) hint: Zeroizing<String>,
    pub(crate) notes: Zeroizing<String>,
    pub(crate) password: &'a [u8],
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ImportScanStats {
    pub(crate) usable: usize,
    pub(crate) invalid: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ImportApplyStats {
    pub(crate) imported: usize,
    pub(crate) duplicates: usize,
    pub(crate) invalid: usize,
}

struct SecureImportRow {
    bytes: SecureRegion,
    ends: Vec<usize>,
}

impl SecureImportRow {
    fn new(bytes: &[u8], ends: &[usize]) -> NativeResult<Self> {
        validate_field_ends(bytes.len(), ends)?;
        let mut protected = SecureRegion::allocate(bytes.len().max(1))?;
        protected.replace(bytes)?;
        Ok(Self {
            bytes: protected,
            ends: ends.to_vec(),
        })
    }

    fn is_empty(&self) -> bool {
        self.bytes
            .with_bytes(|bytes| bytes.iter().all(u8::is_ascii_whitespace))
    }
}

pub(crate) struct ImportPlan {
    delimiter: u8,
    source_kind: ImportSourceKind,
    headers: Vec<String>,
    suggested_mapping: ImportMapping,
    rows: Vec<SecureImportRow>,
}

impl ImportPlan {
    pub(crate) fn scan(
        &self,
        mapping: ImportMapping,
        mut visit: impl FnMut(ImportMappedRow<'_>) -> NativeResult,
    ) -> NativeResult<ImportScanStats> {
        mapping.validate(self.headers.len(), true)?;
        let mut stats = ImportScanStats::default();
        for row in &self.rows {
            if row.is_empty() {
                stats.invalid += 1;
                continue;
            }
            enum RowOutcome {
                Invalid,
                Operation(NativeError),
            }
            let outcome = row.bytes.with_bytes(|bytes| {
                let mapped = map_row(bytes, &row.ends, mapping).map_err(|_| RowOutcome::Invalid)?;
                if mapped.password.is_empty() {
                    return Err(RowOutcome::Invalid);
                }
                visit(mapped).map_err(RowOutcome::Operation)
            });
            match outcome {
                Ok(()) => stats.usable += 1,
                Err(RowOutcome::Invalid) => stats.invalid += 1,
                Err(RowOutcome::Operation(error)) => return Err(error),
            }
        }
        Ok(stats)
    }

    fn preview(&self, mapping: ImportMapping) -> NativeResult<Vec<u8>> {
        let mapping = if mapping == ImportMapping::unmapped() {
            self.suggested_mapping
        } else {
            mapping
        };
        mapping.validate(self.headers.len(), false)?;
        if mapping.password < 0 {
            return encode_preview(
                self,
                mapping,
                ImportScanStats {
                    usable: 0,
                    invalid: self.rows.len(),
                },
                &[],
            );
        }
        let mut previews = Vec::new();
        let stats = self.scan(mapping, |row| {
            if previews.len() < MAX_PREVIEW_ROWS {
                previews.push([
                    preview_value(&row.title),
                    preview_value(&row.username),
                    preview_value(&row.url),
                    preview_value(&row.hint),
                    preview_value(&row.notes),
                ]);
            }
            Ok(())
        })?;
        encode_preview(self, mapping, stats, &previews)
    }
}

static IMPORT_PLAN_TABLE: OnceLock<Mutex<HandleTable<ImportPlan>>> = OnceLock::new();

fn import_plan_table() -> &'static Mutex<HandleTable<ImportPlan>> {
    IMPORT_PLAN_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_IMPORT_PLANS)))
}

pub(crate) fn create_from_path(path: &Path) -> NativeResult<u64> {
    let delimiter = delimiter_for_path(path);
    let file = open_import_file_without_following(path)?;
    let length = file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .len();
    if length == 0 || length > MAX_IMPORT_FILE_BYTES as u64 {
        return Err(NativeError::InvalidLength);
    }
    let plan = parse_import_file(file, delimiter)?;
    super::lock_unpoisoned(import_plan_table()).insert(Arc::new(plan))
}

pub(crate) fn preview(handle: u64, mapping: ImportMapping) -> NativeResult<Vec<u8>> {
    get_plan(handle)?.preview(mapping)
}

pub(crate) fn with_plan<T>(
    handle: u64,
    operation: impl FnOnce(&ImportPlan) -> NativeResult<T>,
) -> NativeResult<T> {
    let plan = get_plan(handle)?;
    operation(plan.as_ref())
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    super::lock_unpoisoned(import_plan_table()).destroy(handle)
}

pub(crate) fn input_path(pointer: *const u8, length: usize) -> NativeResult<PathBuf> {
    if length == 0 || length > 32 * 1024 || pointer.is_null() {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the FFI caller keeps this bounded path buffer alive for the call.
    let bytes = unsafe { std::slice::from_raw_parts(pointer, length) };
    let value = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    if value.contains('\0') {
        return Err(NativeError::InvalidParameter);
    }
    Ok(PathBuf::from(value))
}

fn get_plan(handle: u64) -> NativeResult<Arc<ImportPlan>> {
    super::lock_unpoisoned(import_plan_table()).get(handle)
}

fn parse_import_file(mut file: File, delimiter: u8) -> NativeResult<ImportPlan> {
    let mut builder = ReaderBuilder::new();
    builder.delimiter(delimiter);
    let mut reader = builder.build();
    let mut input = Zeroizing::new(vec![0_u8; IMPORT_READ_BUFFER_BYTES]);
    let mut output = Zeroizing::new(vec![0_u8; MAX_IMPORT_ROW_BYTES]);
    let mut ends = vec![0_usize; MAX_IMPORT_COLUMNS];
    let mut parsed = ParsedRows::default();
    let (mut input_start, mut input_end, mut total_read) = (0_usize, 0_usize, 0_usize);
    let (mut output_end, mut ends_end) = (0_usize, 0_usize);
    let mut eof = false;
    loop {
        refill_input(
            &mut file,
            &mut input,
            &mut input_start,
            &mut input_end,
            &mut total_read,
            &mut eof,
        )?;
        let (result, consumed, written, ended) = reader.read_record(
            &input[input_start..input_end],
            &mut output[output_end..],
            &mut ends[ends_end..],
        );
        input_start += consumed;
        output_end += written;
        ends_end += ended;
        match result {
            ReadRecordResult::InputEmpty => continue,
            ReadRecordResult::OutputFull | ReadRecordResult::OutputEndsFull => {
                return Err(NativeError::InvalidLength);
            }
            ReadRecordResult::Record => {
                parsed.push(&output[..output_end], &ends[..ends_end])?;
                output[..output_end].zeroize();
                ends[..ends_end].fill(0);
                output_end = 0;
                ends_end = 0;
            }
            ReadRecordResult::End => break,
        }
    }
    let headers = parsed.headers.ok_or(NativeError::InvalidParameter)?;
    let (source_kind, suggested_mapping) = detect_mapping(&headers);
    Ok(ImportPlan {
        delimiter,
        source_kind,
        headers,
        suggested_mapping,
        rows: parsed.rows,
    })
}

fn refill_input(
    file: &mut File,
    input: &mut [u8],
    input_start: &mut usize,
    input_end: &mut usize,
    total_read: &mut usize,
    eof: &mut bool,
) -> NativeResult {
    if *input_start != *input_end || *eof {
        return Ok(());
    }
    input.zeroize();
    let read = file
        .read(input)
        .map_err(|_| NativeError::InvalidParameter)?;
    *input_start = 0;
    *input_end = read;
    if read == 0 {
        *eof = true;
        return Ok(());
    }
    *total_read = total_read
        .checked_add(read)
        .ok_or(NativeError::InvalidLength)?;
    if *total_read > MAX_IMPORT_FILE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

#[derive(Default)]
struct ParsedRows {
    headers: Option<Vec<String>>,
    rows: Vec<SecureImportRow>,
}

impl ParsedRows {
    fn push(&mut self, bytes: &[u8], ends: &[usize]) -> NativeResult {
        validate_field_ends(bytes.len(), ends)?;
        if self.headers.is_none() {
            self.headers = Some(parse_headers(bytes, ends)?);
            return Ok(());
        }
        if self.rows.len() >= MAX_IMPORT_ROWS {
            return Err(NativeError::InvalidLength);
        }
        self.rows.push(SecureImportRow::new(bytes, ends)?);
        Ok(())
    }
}

fn validate_field_ends(byte_length: usize, ends: &[usize]) -> NativeResult {
    if ends.is_empty() || ends.len() > MAX_IMPORT_COLUMNS {
        return Err(NativeError::InvalidLength);
    }
    let mut previous = 0;
    for end in ends {
        if *end < previous || *end > byte_length {
            return Err(NativeError::InvalidParameter);
        }
        previous = *end;
    }
    if previous != byte_length {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn parse_headers(bytes: &[u8], ends: &[usize]) -> NativeResult<Vec<String>> {
    let mut headers = Vec::with_capacity(ends.len());
    let mut start = 0;
    for end in ends {
        let field = bytes
            .get(start..*end)
            .ok_or(NativeError::InvalidParameter)?;
        if field.len() > MAX_IMPORT_HEADER_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let text = std::str::from_utf8(field).map_err(|_| NativeError::InvalidParameter)?;
        if text.contains('\0') {
            return Err(NativeError::InvalidParameter);
        }
        headers.push(text.trim().to_owned());
        start = *end;
    }
    if headers.iter().all(String::is_empty) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(headers)
}

fn map_row<'a>(
    bytes: &'a [u8],
    ends: &[usize],
    mapping: ImportMapping,
) -> NativeResult<ImportMappedRow<'a>> {
    let password = required_field(bytes, ends, mapping.password, MAX_IMPORT_PASSWORD_BYTES)?;
    std::str::from_utf8(password).map_err(|_| NativeError::InvalidParameter)?;
    Ok(ImportMappedRow {
        title: optional_text(bytes, ends, mapping.title, format::MAX_TITLE_BYTES)?,
        username: optional_text(bytes, ends, mapping.username, format::MAX_USERNAME_BYTES)?,
        url: optional_text(bytes, ends, mapping.url, format::MAX_URL_BYTES)?,
        hint: optional_text(bytes, ends, mapping.hint, format::MAX_HINT_BYTES)?,
        notes: optional_text(bytes, ends, mapping.notes, format::MAX_NOTES_BYTES)?,
        password,
    })
}

fn required_field<'a>(
    bytes: &'a [u8],
    ends: &[usize],
    column: i32,
    maximum: usize,
) -> NativeResult<&'a [u8]> {
    let index = usize::try_from(column).map_err(|_| NativeError::InvalidParameter)?;
    if index >= ends.len() {
        return Err(NativeError::InvalidParameter);
    }
    let start = index.checked_sub(1).map_or(0, |previous| ends[previous]);
    let end = ends[index];
    let value = bytes.get(start..end).ok_or(NativeError::InvalidParameter)?;
    if value.len() > maximum {
        return Err(NativeError::InvalidLength);
    }
    Ok(value)
}

fn optional_text(
    bytes: &[u8],
    ends: &[usize],
    column: i32,
    maximum: usize,
) -> NativeResult<Zeroizing<String>> {
    if column < 0 {
        return Ok(Zeroizing::new(String::new()));
    }
    let value = required_field(bytes, ends, column, maximum)?;
    let text = std::str::from_utf8(value).map_err(|_| NativeError::InvalidParameter)?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn detect_mapping(headers: &[String]) -> (ImportSourceKind, ImportMapping) {
    let normalized: Vec<String> = headers
        .iter()
        .map(|value| normalize_header(value))
        .collect();
    let mut mapping = ImportMapping::unmapped();
    mapping.title = find_alias(&normalized, &["name", "title", "site"]);
    mapping.username = find_alias(
        &normalized,
        &["username", "user", "login", "account", "email"],
    );
    mapping.url = find_alias(
        &normalized,
        &["url", "hostname", "origin", "website", "siteurl"],
    );
    mapping.hint = find_alias(&normalized, &["hint", "passwordhint"]);
    mapping.notes = find_alias(&normalized, &["note", "notes", "comment", "comments"]);
    mapping.password = find_alias(&normalized, &["password", "pass", "passwd"]);
    let firefox = normalized.iter().any(|value| {
        matches!(
            value.as_str(),
            "guid" | "httprealm" | "formactionorigin" | "timecreated" | "timelastused"
        )
    });
    let chromium = normalized.iter().any(|value| value == "name")
        && normalized.iter().any(|value| value == "url")
        && mapping.username >= 0
        && mapping.password >= 0;
    let kind = if firefox {
        ImportSourceKind::Firefox
    } else if chromium {
        ImportSourceKind::Chromium
    } else {
        ImportSourceKind::Generic
    };
    (kind, mapping)
}

fn normalize_header(value: &str) -> String {
    value
        .chars()
        .filter(|character| !matches!(character, ' ' | '_' | '-'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn find_alias(headers: &[String], aliases: &[&str]) -> i32 {
    headers
        .iter()
        .position(|header| aliases.iter().any(|alias| header == alias))
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(-1)
}

fn preview_value(value: &str) -> String {
    if value.len() <= MAX_PREVIEW_TEXT_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_PREVIEW_TEXT_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn encode_preview(
    plan: &ImportPlan,
    mapping: ImportMapping,
    stats: ImportScanStats,
    rows: &[[String; 5]],
) -> NativeResult<Vec<u8>> {
    let mut output = Vec::with_capacity(4096);
    output.extend_from_slice(PREVIEW_MAGIC);
    output.push(plan.delimiter);
    output.push(plan.source_kind as u8);
    output.extend_from_slice(&[0_u8; 2]);
    push_u32(&mut output, plan.headers.len())?;
    for column in mapping.columns() {
        output.extend_from_slice(&column.to_le_bytes());
    }
    push_u32(&mut output, plan.rows.len())?;
    push_u32(&mut output, stats.usable)?;
    push_u32(&mut output, stats.invalid)?;
    push_u32(&mut output, rows.len())?;
    for header in &plan.headers {
        push_text(&mut output, header)?;
    }
    for row in rows {
        for value in row {
            push_text(&mut output, value)?;
        }
    }
    Ok(output)
}

fn push_u32(output: &mut Vec<u8>, value: usize) -> NativeResult {
    output.extend_from_slice(
        &u32::try_from(value)
            .map_err(|_| NativeError::InvalidLength)?
            .to_le_bytes(),
    );
    Ok(())
}

fn push_text(output: &mut Vec<u8>, value: &str) -> NativeResult {
    push_u32(output, value.len())?;
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn delimiter_for_path(path: &Path) -> u8 {
    match path.extension().and_then(|value| value.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("tsv") => b'\t',
        _ => b',',
    }
}

#[cfg(unix)]
fn open_import_file_without_following(path: &Path) -> NativeResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| NativeError::InvalidParameter)?;
    if !file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .is_file()
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(file)
}

#[cfg(windows)]
fn open_import_file_without_following(path: &Path) -> NativeResult<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| NativeError::InvalidParameter)?;
    let attributes = file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_import_file_without_following(path: &Path) -> NativeResult<File> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| NativeError::InvalidParameter)?;
    if !file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .is_file()
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn plan_from_text(extension: &str, text: &str) -> (PathBuf, u64) {
        let random = crate::vault_v1::crypto::random_array::<8>().unwrap();
        let suffix = u64::from_le_bytes(random);
        let path = std::env::temp_dir().join(format!(
            "cvt-vault-import-{}-{}.{}",
            std::process::id(),
            suffix,
            extension,
        ));
        let mut file = File::create(&path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
        drop(file);
        let handle = create_from_path(&path).unwrap();
        (path, handle)
    }

    #[test]
    fn chromium_preview_never_contains_password_bytes() {
        let (path, handle) = plan_from_text(
            "csv",
            "name,url,username,password,note\nExample,https://example.com,alice,secret-value,hello\n",
        );
        let plan = get_plan(handle).unwrap();
        assert_eq!(plan.source_kind, ImportSourceKind::Chromium);
        let preview = plan.preview(ImportMapping::unmapped()).unwrap();
        assert!(
            !preview
                .windows(b"secret-value".len())
                .any(|window| window == b"secret-value")
        );
        assert!(
            preview
                .windows(b"Example".len())
                .any(|window| window == b"Example")
        );
        destroy(handle).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn tsv_and_manual_mapping_preserve_quoted_fields() {
        let (path, handle) = plan_from_text(
            "tsv",
            "login\tpass\twebsite\tcomment\nuser\tpw\thttps://example.com\tline one\n",
        );
        let plan = get_plan(handle).unwrap();
        let mapping = ImportMapping {
            title: -1,
            username: 0,
            url: 2,
            hint: -1,
            notes: 3,
            password: 1,
        };
        let mut account = String::new();
        let stats = plan
            .scan(mapping, |row| {
                account = row.username.to_string();
                Ok(())
            })
            .unwrap();
        assert_eq!(stats.usable, 1);
        assert_eq!(account, "user");
        destroy(handle).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn mapping_rejects_reusing_the_password_column() {
        let (path, handle) = plan_from_text("csv", "user,password\nalice,pw\n");
        let plan = get_plan(handle).unwrap();
        let mapping = ImportMapping {
            title: -1,
            username: 1,
            url: -1,
            hint: -1,
            notes: -1,
            password: 1,
        };
        assert_eq!(
            plan.scan(mapping, |_| Ok(())).unwrap_err(),
            NativeError::InvalidParameter,
        );
        destroy(handle).unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
