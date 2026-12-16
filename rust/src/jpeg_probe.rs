use std::slice;

use libjpeg_turbo_rs::{JpegCoefficients, read_coefficients};

use crate::error::{NativeError, NativeResult};

const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_IMAGE_PIXELS: u64 = 24_000_000;
const MAX_COEFFICIENT_BYTES: u64 = 96 * 1024 * 1024;
const MAX_MARKER_SEGMENTS: u32 = 4096;
const MAX_PROGRESSIVE_SCANS: u32 = 256;

const PROCESS_BASELINE: u32 = 1;
const PROCESS_PROGRESSIVE: u32 = 2;
const SUBSAMPLING_GRAYSCALE: u32 = 1;
const SUBSAMPLING_444: u32 = 2;
const SUBSAMPLING_422: u32 = 3;
const SUBSAMPLING_420: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProbeError {
    Invalid,
    Unsupported,
    ResourceLimit,
}

type ProbeResult<T> = Result<T, ProbeError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum JpegProcess {
    Baseline,
    Progressive,
}

impl JpegProcess {
    const fn id(self) -> u32 {
        match self {
            Self::Baseline => PROCESS_BASELINE,
            Self::Progressive => PROCESS_PROGRESSIVE,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum JpegSubsampling {
    Grayscale,
    S444,
    S422,
    S420,
}

impl JpegSubsampling {
    const fn id(self) -> u32 {
        match self {
            Self::Grayscale => SUBSAMPLING_GRAYSCALE,
            Self::S444 => SUBSAMPLING_444,
            Self::S422 => SUBSAMPLING_422,
            Self::S420 => SUBSAMPLING_420,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FrameComponent {
    id: u8,
    h_sampling: u8,
    v_sampling: u8,
    quant_table_index: u8,
}

impl Default for FrameComponent {
    fn default() -> Self {
        Self {
            id: 0,
            h_sampling: 1,
            v_sampling: 1,
            quant_table_index: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FrameFacts {
    width: u16,
    height: u16,
    process: JpegProcess,
    component_count: u8,
    components: [FrameComponent; 3],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JpegProbe {
    frame: FrameFacts,
    subsampling: JpegSubsampling,
    marker_count: u32,
    scan_count: u32,
    quant_table_count: u32,
    metadata_marker_count: u32,
    has_jfif: bool,
    estimated_block_count: u64,
    estimated_coefficient_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct JpegCapacity {
    total_block_count: u64,
    luma_block_count: u64,
    nonzero_ac_count: u64,
    luma_nonzero_ac_count: u64,
    luma_shrinkage_safe_ac_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JpegProbeOutput {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) component_count: u32,
    pub(crate) process_id: u32,
    pub(crate) subsampling_id: u32,
    pub(crate) marker_count: u32,
    pub(crate) scan_count: u32,
    pub(crate) quant_table_count: u32,
    pub(crate) metadata_marker_count: u32,
    pub(crate) has_jfif: u32,
    pub(crate) estimated_block_count: u64,
    pub(crate) estimated_coefficient_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JpegCapacityOutput {
    pub(crate) total_block_count: u64,
    pub(crate) luma_block_count: u64,
    pub(crate) nonzero_ac_count: u64,
    pub(crate) luma_nonzero_ac_count: u64,
    pub(crate) luma_shrinkage_safe_ac_count: u64,
}

pub(crate) fn probe_ffi(
    input: *const u8,
    input_len: usize,
    output: *mut JpegProbeOutput,
) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let input = checked_input(input, input_len)?;
    let probe = probe(input).map_err(map_probe_error)?;
    // SAFETY: output was checked for null and the FFI contract requires
    // writable storage for one JpegProbeOutput.
    unsafe { output.write(JpegProbeOutput::from(probe)) };
    Ok(())
}

pub(crate) fn scan_capacity_ffi(
    input: *const u8,
    input_len: usize,
    output: *mut JpegCapacityOutput,
) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let input = checked_input(input, input_len)?;
    let capacity = scan_capacity(input).map_err(map_probe_error)?;
    // SAFETY: output was checked for null and the FFI contract requires
    // writable storage for one JpegCapacityOutput.
    unsafe { output.write(JpegCapacityOutput::from(capacity)) };
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_probe(
    input: *const u8,
    input_len: usize,
    output: *mut JpegProbeOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| probe_ffi(input, input_len, output))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_coefficient_capacity_scan(
    input: *const u8,
    input_len: usize,
    output: *mut JpegCapacityOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| scan_capacity_ffi(input, input_len, output))
}

fn checked_input<'a>(input: *const u8, input_len: usize) -> NativeResult<&'a [u8]> {
    if input.is_null() {
        return Err(NativeError::NullPointer);
    }
    if input_len == 0 || input_len > MAX_INPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller promises a readable allocation of input_len bytes;
    // the length was bounded before constructing the slice.
    Ok(unsafe { slice::from_raw_parts(input, input_len) })
}

fn map_probe_error(error: ProbeError) -> NativeError {
    match error {
        ProbeError::Invalid => NativeError::InvalidParameter,
        ProbeError::Unsupported => NativeError::UnsupportedAlgorithm,
        ProbeError::ResourceLimit => NativeError::InvalidLength,
    }
}

impl From<JpegProbe> for JpegProbeOutput {
    fn from(value: JpegProbe) -> Self {
        Self {
            width: u32::from(value.frame.width),
            height: u32::from(value.frame.height),
            component_count: u32::from(value.frame.component_count),
            process_id: value.frame.process.id(),
            subsampling_id: value.subsampling.id(),
            marker_count: value.marker_count,
            scan_count: value.scan_count,
            quant_table_count: value.quant_table_count,
            metadata_marker_count: value.metadata_marker_count,
            has_jfif: u32::from(value.has_jfif),
            estimated_block_count: value.estimated_block_count,
            estimated_coefficient_bytes: value.estimated_coefficient_bytes,
        }
    }
}

impl From<JpegCapacity> for JpegCapacityOutput {
    fn from(value: JpegCapacity) -> Self {
        Self {
            total_block_count: value.total_block_count,
            luma_block_count: value.luma_block_count,
            nonzero_ac_count: value.nonzero_ac_count,
            luma_nonzero_ac_count: value.luma_nonzero_ac_count,
            luma_shrinkage_safe_ac_count: value.luma_shrinkage_safe_ac_count,
        }
    }
}

fn probe(input: &[u8]) -> ProbeResult<JpegProbe> {
    if input.len() < 4 || input.len() > MAX_INPUT_BYTES || input[..2] != [0xff, 0xd8] {
        return Err(ProbeError::Invalid);
    }
    MarkerScanner::new(input).scan()
}

fn scan_capacity(input: &[u8]) -> ProbeResult<JpegCapacity> {
    let probe = probe(input)?;
    let coefficients = read_coefficients(input).map_err(|_| ProbeError::Invalid)?;
    validate_coefficients(&probe, &coefficients)?;
    Ok(count_capacity(&coefficients))
}

pub(crate) fn read_validated_coefficients(input: &[u8]) -> NativeResult<JpegCoefficients> {
    read_validated_coefficients_with_mode(input).map(|(coefficients, _)| coefficients)
}

pub(crate) fn validate_coefficient_budget(input: &[u8], max_output_bytes: usize) -> NativeResult {
    let probe = probe(input).map_err(map_probe_error)?;
    if probe.estimated_coefficient_bytes > max_output_bytes as u64 {
        return Err(NativeError::BufferTooSmall);
    }
    Ok(())
}

pub(crate) fn read_validated_coefficients_with_mode(
    input: &[u8],
) -> NativeResult<(JpegCoefficients, bool)> {
    let probe = probe(input).map_err(map_probe_error)?;
    let coefficients = read_coefficients(input).map_err(|_| NativeError::InvalidParameter)?;
    validate_coefficients(&probe, &coefficients).map_err(map_probe_error)?;
    Ok((
        coefficients,
        matches!(probe.frame.process, JpegProcess::Progressive),
    ))
}

struct MarkerScanner<'a> {
    input: &'a [u8],
    position: usize,
    marker_count: u32,
    scan_count: u32,
    quant_table_mask: u8,
    metadata_marker_count: u32,
    has_jfif: bool,
    adobe_transform: Option<u8>,
    frame: Option<FrameFacts>,
}

impl<'a> MarkerScanner<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            position: 2,
            marker_count: 0,
            scan_count: 0,
            quant_table_mask: 0,
            metadata_marker_count: 0,
            has_jfif: false,
            adobe_transform: None,
            frame: None,
        }
    }

    fn scan(mut self) -> ProbeResult<JpegProbe> {
        loop {
            let marker = self.read_marker_code()?;
            self.marker_count = self
                .marker_count
                .checked_add(1)
                .ok_or(ProbeError::ResourceLimit)?;
            if self.marker_count > MAX_MARKER_SEGMENTS {
                return Err(ProbeError::ResourceLimit);
            }
            match marker {
                0xd9 => return self.finish(),
                0xd8 | 0x01 | 0xd0..=0xd7 => return Err(ProbeError::Invalid),
                0xc0 => self.read_frame(JpegProcess::Baseline)?,
                0xc2 => self.read_frame(JpegProcess::Progressive)?,
                0xc1 | 0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                    return Err(ProbeError::Unsupported);
                }
                0xcc => return Err(ProbeError::Unsupported),
                0xdb => self.read_quantization_tables()?,
                0xda => self.read_scan()?,
                0xe0..=0xef | 0xfe => self.read_application_or_comment(marker)?,
                _ => {
                    self.read_segment_body()?;
                }
            }
        }
    }

    fn read_marker_code(&mut self) -> ProbeResult<u8> {
        if self.input.get(self.position) != Some(&0xff) {
            return Err(ProbeError::Invalid);
        }
        while self.input.get(self.position) == Some(&0xff) {
            self.position += 1;
        }
        let marker = *self.input.get(self.position).ok_or(ProbeError::Invalid)?;
        self.position += 1;
        if marker == 0x00 {
            return Err(ProbeError::Invalid);
        }
        Ok(marker)
    }

    fn read_segment_body(&mut self) -> ProbeResult<&'a [u8]> {
        let length = self.read_u16(self.position)? as usize;
        if length < 2 {
            return Err(ProbeError::Invalid);
        }
        let body_start = self.position.checked_add(2).ok_or(ProbeError::Invalid)?;
        let end = self
            .position
            .checked_add(length)
            .ok_or(ProbeError::Invalid)?;
        let body = self.input.get(body_start..end).ok_or(ProbeError::Invalid)?;
        self.position = end;
        Ok(body)
    }

    fn read_frame(&mut self, process: JpegProcess) -> ProbeResult<()> {
        if self.frame.is_some() {
            return Err(ProbeError::Invalid);
        }
        let body = self.read_segment_body()?;
        if body.len() < 9 || body[0] != 8 {
            return Err(if body.first() == Some(&8) {
                ProbeError::Invalid
            } else {
                ProbeError::Unsupported
            });
        }
        let height = u16::from_be_bytes([body[1], body[2]]);
        let width = u16::from_be_bytes([body[3], body[4]]);
        let component_count = body[5];
        if width == 0 || height == 0 || !matches!(component_count, 1 | 3) {
            return Err(ProbeError::Unsupported);
        }
        if body.len() != 6 + usize::from(component_count) * 3 {
            return Err(ProbeError::Invalid);
        }
        let pixels = u64::from(width) * u64::from(height);
        if pixels > MAX_IMAGE_PIXELS {
            return Err(ProbeError::ResourceLimit);
        }
        let components = parse_frame_components(body, component_count)?;
        self.frame = Some(FrameFacts {
            width,
            height,
            process,
            component_count,
            components,
        });
        Ok(())
    }

    fn read_quantization_tables(&mut self) -> ProbeResult<()> {
        let body = self.read_segment_body()?;
        let mut position = 0;
        while position < body.len() {
            let info = body[position];
            position += 1;
            let precision = info >> 4;
            let table_index = info & 0x0f;
            if precision != 0 || table_index > 3 {
                return Err(ProbeError::Unsupported);
            }
            let table = body
                .get(position..position + 64)
                .ok_or(ProbeError::Invalid)?;
            if table.contains(&0) {
                return Err(ProbeError::Invalid);
            }
            position += 64;
            self.quant_table_mask |= 1 << table_index;
        }
        Ok(())
    }

    fn read_scan(&mut self) -> ProbeResult<()> {
        let frame = self.frame.ok_or(ProbeError::Invalid)?;
        let body = self.read_segment_body()?;
        validate_scan_header(body, &frame)?;
        self.scan_count = self
            .scan_count
            .checked_add(1)
            .ok_or(ProbeError::ResourceLimit)?;
        if self.scan_count > MAX_PROGRESSIVE_SCANS {
            return Err(ProbeError::ResourceLimit);
        }
        self.skip_entropy_data()
    }

    fn read_application_or_comment(&mut self, marker: u8) -> ProbeResult<()> {
        let body = self.read_segment_body()?;
        let is_jfif = marker == 0xe0 && body.starts_with(b"JFIF\0");
        let is_adobe = marker == 0xee && body.starts_with(b"Adobe");
        if is_jfif {
            self.has_jfif = true;
        } else if is_adobe {
            let transform = *body.get(11).ok_or(ProbeError::Invalid)?;
            if self.adobe_transform.replace(transform).is_some() {
                return Err(ProbeError::Invalid);
            }
        } else {
            self.metadata_marker_count = self
                .metadata_marker_count
                .checked_add(1)
                .ok_or(ProbeError::ResourceLimit)?;
        }
        Ok(())
    }

    fn skip_entropy_data(&mut self) -> ProbeResult<()> {
        while self.position < self.input.len() {
            if self.input[self.position] != 0xff {
                self.position += 1;
                continue;
            }
            let marker_start = self.position;
            while self.input.get(self.position) == Some(&0xff) {
                self.position += 1;
            }
            let marker = *self.input.get(self.position).ok_or(ProbeError::Invalid)?;
            self.position += 1;
            if marker == 0x00 || matches!(marker, 0xd0..=0xd7) {
                continue;
            }
            self.position = marker_start;
            return Ok(());
        }
        Err(ProbeError::Invalid)
    }

    fn finish(self) -> ProbeResult<JpegProbe> {
        if self.position != self.input.len() {
            return Err(ProbeError::Invalid);
        }
        let frame = self.frame.ok_or(ProbeError::Invalid)?;
        validate_scan_count(frame.process, self.scan_count)?;
        validate_quantization_references(&frame, self.quant_table_mask)?;
        validate_color_space(&frame, self.adobe_transform)?;
        let subsampling = classify_subsampling(&frame)?;
        let (estimated_block_count, estimated_coefficient_bytes) =
            estimate_coefficient_allocation(&frame)?;
        Ok(JpegProbe {
            frame,
            subsampling,
            marker_count: self.marker_count,
            scan_count: self.scan_count,
            quant_table_count: self.quant_table_mask.count_ones(),
            metadata_marker_count: self.metadata_marker_count,
            has_jfif: self.has_jfif,
            estimated_block_count,
            estimated_coefficient_bytes,
        })
    }

    fn read_u16(&self, position: usize) -> ProbeResult<u16> {
        let bytes = self
            .input
            .get(position..position + 2)
            .ok_or(ProbeError::Invalid)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
}

fn parse_frame_components(body: &[u8], count: u8) -> ProbeResult<[FrameComponent; 3]> {
    let mut output = [FrameComponent::default(); 3];
    let mut seen_ids = [false; 256];
    for (index, target) in output.iter_mut().take(usize::from(count)).enumerate() {
        let offset = 6 + index * 3;
        let id = body[offset];
        let sampling = body[offset + 1];
        let h_sampling = sampling >> 4;
        let v_sampling = sampling & 0x0f;
        let quant_table_index = body[offset + 2];
        if seen_ids[usize::from(id)]
            || !(1..=4).contains(&h_sampling)
            || !(1..=4).contains(&v_sampling)
            || quant_table_index > 3
        {
            return Err(ProbeError::Invalid);
        }
        seen_ids[usize::from(id)] = true;
        *target = FrameComponent {
            id,
            h_sampling,
            v_sampling,
            quant_table_index,
        };
    }
    Ok(output)
}

fn validate_scan_header(body: &[u8], frame: &FrameFacts) -> ProbeResult<()> {
    let count = usize::from(*body.first().ok_or(ProbeError::Invalid)?);
    if count == 0 || count > usize::from(frame.component_count) || body.len() != 1 + count * 2 + 3 {
        return Err(ProbeError::Invalid);
    }
    let mut seen = [false; 256];
    for index in 0..count {
        let id = body[1 + index * 2];
        let selectors = body[2 + index * 2];
        if seen[usize::from(id)]
            || !frame.components[..usize::from(frame.component_count)]
                .iter()
                .any(|component| component.id == id)
            || selectors >> 4 > 3
            || selectors & 0x0f > 3
        {
            return Err(ProbeError::Invalid);
        }
        seen[usize::from(id)] = true;
    }
    let spectral_start = body[1 + count * 2];
    let spectral_end = body[2 + count * 2];
    let approximation = body[3 + count * 2];
    validate_scan_parameters(
        frame.process,
        count,
        spectral_start,
        spectral_end,
        approximation,
    )
}

fn validate_scan_parameters(
    process: JpegProcess,
    component_count: usize,
    spectral_start: u8,
    spectral_end: u8,
    approximation: u8,
) -> ProbeResult<()> {
    if process == JpegProcess::Baseline {
        return if spectral_start == 0
            && spectral_end == 63
            && approximation == 0
            && component_count > 0
        {
            Ok(())
        } else {
            Err(ProbeError::Invalid)
        };
    }
    let high = approximation >> 4;
    let low = approximation & 0x0f;
    if spectral_start > spectral_end
        || spectral_end > 63
        || (spectral_start == 0 && spectral_end != 0)
        || (spectral_start > 0 && component_count != 1)
        || high > 13
        || low > 13
        || (high != 0 && high != low + 1)
    {
        return Err(ProbeError::Invalid);
    }
    Ok(())
}

fn validate_scan_count(process: JpegProcess, scan_count: u32) -> ProbeResult<()> {
    match process {
        JpegProcess::Baseline if scan_count == 1 => Ok(()),
        JpegProcess::Progressive if (2..=MAX_PROGRESSIVE_SCANS).contains(&scan_count) => Ok(()),
        _ => Err(ProbeError::Invalid),
    }
}

fn validate_quantization_references(frame: &FrameFacts, table_mask: u8) -> ProbeResult<()> {
    if table_mask == 0 {
        return Err(ProbeError::Invalid);
    }
    for component in &frame.components[..usize::from(frame.component_count)] {
        if table_mask & (1 << component.quant_table_index) == 0 {
            return Err(ProbeError::Invalid);
        }
    }
    Ok(())
}

fn validate_color_space(frame: &FrameFacts, adobe_transform: Option<u8>) -> ProbeResult<()> {
    let components = &frame.components[..usize::from(frame.component_count)];
    if frame.component_count == 1 {
        return if components[0].id == 1 && adobe_transform.is_none() {
            Ok(())
        } else {
            Err(ProbeError::Unsupported)
        };
    }
    let standard_ids = components
        .iter()
        .map(|component| component.id)
        .eq([1, 2, 3]);
    if !standard_ids || adobe_transform.is_some_and(|transform| transform != 1) {
        return Err(ProbeError::Unsupported);
    }
    Ok(())
}

fn classify_subsampling(frame: &FrameFacts) -> ProbeResult<JpegSubsampling> {
    let components = &frame.components[..usize::from(frame.component_count)];
    if components.len() == 1 {
        return if (components[0].h_sampling, components[0].v_sampling) == (1, 1) {
            Ok(JpegSubsampling::Grayscale)
        } else {
            Err(ProbeError::Unsupported)
        };
    }
    if components[1..]
        .iter()
        .any(|component| (component.h_sampling, component.v_sampling) != (1, 1))
    {
        return Err(ProbeError::Unsupported);
    }
    match (components[0].h_sampling, components[0].v_sampling) {
        (1, 1) => Ok(JpegSubsampling::S444),
        (2, 1) => Ok(JpegSubsampling::S422),
        (2, 2) => Ok(JpegSubsampling::S420),
        _ => Err(ProbeError::Unsupported),
    }
}

fn estimate_coefficient_allocation(frame: &FrameFacts) -> ProbeResult<(u64, u64)> {
    let components = &frame.components[..usize::from(frame.component_count)];
    let max_h = u64::from(
        components
            .iter()
            .map(|component| component.h_sampling)
            .max()
            .ok_or(ProbeError::Invalid)?,
    );
    let max_v = u64::from(
        components
            .iter()
            .map(|component| component.v_sampling)
            .max()
            .ok_or(ProbeError::Invalid)?,
    );
    let mcus_x = u64::from(frame.width).div_ceil(max_h * 8);
    let mcus_y = u64::from(frame.height).div_ceil(max_v * 8);
    let mut blocks = 0_u64;
    for component in components {
        blocks = blocks
            .checked_add(
                mcus_x
                    .checked_mul(mcus_y)
                    .and_then(|value| value.checked_mul(u64::from(component.h_sampling)))
                    .and_then(|value| value.checked_mul(u64::from(component.v_sampling)))
                    .ok_or(ProbeError::ResourceLimit)?,
            )
            .ok_or(ProbeError::ResourceLimit)?;
    }
    let bytes = blocks
        .checked_mul(64 * 2)
        .ok_or(ProbeError::ResourceLimit)?;
    if bytes > MAX_COEFFICIENT_BYTES {
        return Err(ProbeError::ResourceLimit);
    }
    Ok((blocks, bytes))
}

fn validate_coefficients(probe: &JpegProbe, coefficients: &JpegCoefficients) -> ProbeResult<()> {
    let frame = probe.frame;
    if coefficients.width != frame.width
        || coefficients.height != frame.height
        || coefficients.effective_precision() != 8
        || coefficients.components.len() != usize::from(frame.component_count)
        || coefficients.quant_tables.len() != probe.quant_table_count as usize
    {
        return Err(ProbeError::Invalid);
    }
    for (actual, expected) in coefficients
        .components
        .iter()
        .zip(&frame.components[..usize::from(frame.component_count)])
    {
        let block_count = actual
            .blocks_x
            .checked_mul(actual.blocks_y)
            .ok_or(ProbeError::ResourceLimit)?;
        if actual.blocks.len() != block_count
            || actual.component_id != expected.id
            || actual.h_sampling != expected.h_sampling
            || actual.v_sampling != expected.v_sampling
            || usize::from(actual.quant_table_index) >= coefficients.quant_tables.len()
        {
            return Err(ProbeError::Invalid);
        }
    }
    Ok(())
}

fn count_capacity(coefficients: &JpegCoefficients) -> JpegCapacity {
    let mut result = JpegCapacity {
        total_block_count: 0,
        luma_block_count: 0,
        nonzero_ac_count: 0,
        luma_nonzero_ac_count: 0,
        luma_shrinkage_safe_ac_count: 0,
    };
    for (component_index, component) in coefficients.components.iter().enumerate() {
        result.total_block_count += component.blocks.len() as u64;
        if component_index == 0 {
            result.luma_block_count = component.blocks.len() as u64;
        }
        for block in &component.blocks {
            for coefficient in &block[1..] {
                if *coefficient == 0 {
                    continue;
                }
                result.nonzero_ac_count += 1;
                if component_index == 0 {
                    result.luma_nonzero_ac_count += 1;
                    result.luma_shrinkage_safe_ac_count +=
                        u64::from(coefficient.unsigned_abs() > 1);
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use libjpeg_turbo_rs::{
        PixelFormat, Subsampling, compress, compress_progressive, read_coefficients,
        write_coefficients_optimized, write_coefficients_progressive,
    };
    use zune_jpeg::JpegDecoder;

    use super::*;

    const WIDTH: usize = 64;
    const HEIGHT: usize = 48;

    #[test]
    fn probes_and_scans_supported_sampling_and_processes() {
        for (subsampling, expected) in [
            (Subsampling::S444, JpegSubsampling::S444),
            (Subsampling::S422, JpegSubsampling::S422),
            (Subsampling::S420, JpegSubsampling::S420),
        ] {
            let baseline = encode_rgb(false, subsampling);
            let progressive = encode_rgb(true, subsampling);
            assert_supported(&baseline, JpegProcess::Baseline, expected);
            assert_supported(&progressive, JpegProcess::Progressive, expected);
        }

        let grayscale_pixels: Vec<u8> =
            rgb_pixels().chunks_exact(3).map(|pixel| pixel[0]).collect();
        let grayscale = compress(
            &grayscale_pixels,
            WIDTH,
            HEIGHT,
            PixelFormat::Grayscale,
            82,
            Subsampling::S444,
        )
        .expect("grayscale fixture");
        assert_supported(
            &grayscale,
            JpegProcess::Baseline,
            JpegSubsampling::Grayscale,
        );
    }

    #[test]
    fn coefficient_round_trip_preserves_critical_parameters_and_strips_metadata() {
        for progressive in [false, true] {
            let encoded = encode_rgb(progressive, Subsampling::S420);
            let source = insert_app1(&encoded, b"Exif\0\0private-camera-identifier");
            let source_probe = probe(&source).expect("strict source probe");
            assert_eq!(source_probe.metadata_marker_count, 1);

            let mut coefficients = read_coefficients(&source).expect("read coefficients");
            let original_quantization = coefficients.quant_tables.clone();
            let original_sampling: Vec<_> = coefficients
                .components
                .iter()
                .map(|component| (component.h_sampling, component.v_sampling))
                .collect();
            let (block_index, coefficient_index, changed_value) =
                change_one_mid_frequency_coefficient(&mut coefficients);
            let output = if progressive {
                write_coefficients_progressive(&coefficients, None)
                    .expect("write progressive coefficients")
            } else {
                write_coefficients_optimized(&coefficients).expect("write baseline coefficients")
            };

            let output_probe = probe(&output).expect("strict output probe");
            assert_eq!(output_probe.frame.process, source_probe.frame.process);
            assert_eq!(output_probe.metadata_marker_count, 0);
            assert!(
                !output
                    .windows(b"private-camera-identifier".len())
                    .any(|window| window == b"private-camera-identifier")
            );
            let reread = read_coefficients(&output).expect("read rewritten coefficients");
            assert_eq!(reread.width, WIDTH as u16);
            assert_eq!(reread.height, HEIGHT as u16);
            assert_eq!(reread.quant_tables, original_quantization);
            assert_eq!(
                reread
                    .components
                    .iter()
                    .map(|component| (component.h_sampling, component.v_sampling))
                    .collect::<Vec<_>>(),
                original_sampling,
            );
            assert_eq!(
                reread.components[0].blocks[block_index][coefficient_index],
                changed_value,
            );
            JpegDecoder::new(Cursor::new(output.as_slice()))
                .decode()
                .expect("independent decoder accepts rewritten JPEG");
        }
    }

    #[test]
    fn rejects_non_8_bit_lossless_arithmetic_and_unsupported_sampling() {
        let baseline = encode_rgb(false, Subsampling::S420);
        let sof = find_sof(&baseline);

        let mut twelve_bit = baseline.clone();
        twelve_bit[sof + 4] = 12;
        assert_eq!(probe(&twelve_bit), Err(ProbeError::Unsupported));

        let mut lossless = baseline.clone();
        lossless[sof + 1] = 0xc3;
        assert_eq!(probe(&lossless), Err(ProbeError::Unsupported));

        let mut arithmetic = baseline.clone();
        arithmetic[sof + 1] = 0xc9;
        assert_eq!(probe(&arithmetic), Err(ProbeError::Unsupported));

        let mut rgb_component_ids = baseline.clone();
        rgb_component_ids[sof + 10] = b'R';
        rgb_component_ids[sof + 13] = b'G';
        rgb_component_ids[sof + 16] = b'B';
        let sos = rgb_component_ids
            .windows(2)
            .position(|bytes| bytes == [0xff, 0xda])
            .expect("generated JPEG SOS");
        rgb_component_ids[sos + 5] = b'R';
        rgb_component_ids[sos + 7] = b'G';
        rgb_component_ids[sos + 9] = b'B';
        assert_eq!(probe(&rgb_component_ids), Err(ProbeError::Unsupported));

        let unsupported = encode_rgb(false, Subsampling::S440);
        assert_eq!(probe(&unsupported), Err(ProbeError::Unsupported));
    }

    #[test]
    fn rejects_malformed_trailing_and_over_budget_inputs_before_coefficient_decode() {
        let baseline = encode_rgb(false, Subsampling::S420);
        let mut malformed = insert_app1(&baseline, b"x");
        malformed[4] = 0;
        malformed[5] = 1;
        assert_eq!(probe(&malformed), Err(ProbeError::Invalid));

        let mut trailing = baseline.clone();
        trailing.push(0);
        assert_eq!(probe(&trailing), Err(ProbeError::Invalid));

        let sof = find_sof(&baseline);
        let mut oversized_geometry = baseline.clone();
        oversized_geometry[sof + 5..sof + 9].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(probe(&oversized_geometry), Err(ProbeError::ResourceLimit));

        let mut oversized_coefficients = encode_rgb(false, Subsampling::S444);
        let sof_444 = find_sof(&oversized_coefficients);
        oversized_coefficients[sof_444 + 5..sof_444 + 9].copy_from_slice(&[0x0f, 0xa0, 0x17, 0x70]);
        assert_eq!(
            probe(&oversized_coefficients),
            Err(ProbeError::ResourceLimit)
        );

        let mut marker_bomb = Vec::with_capacity(baseline.len() + 4 * 4097);
        marker_bomb.extend_from_slice(&baseline[..2]);
        for _ in 0..=MAX_MARKER_SEGMENTS {
            marker_bomb.extend_from_slice(&[0xff, 0xfe, 0x00, 0x02]);
        }
        marker_bomb.extend_from_slice(&baseline[2..]);
        assert_eq!(probe(&marker_bomb), Err(ProbeError::ResourceLimit));
    }

    #[test]
    fn ffi_contract_reports_stable_facts_and_rejects_bad_pointers() {
        let input = encode_rgb(false, Subsampling::S422);
        let mut probe_output = JpegProbeOutput::default();
        assert_eq!(
            probe_ffi(input.as_ptr(), input.len(), &mut probe_output),
            Ok(())
        );
        assert_eq!(probe_output.process_id, PROCESS_BASELINE);
        assert_eq!(probe_output.subsampling_id, SUBSAMPLING_422);
        assert!(probe_output.estimated_coefficient_bytes > 0);

        let mut capacity_output = JpegCapacityOutput::default();
        assert_eq!(
            scan_capacity_ffi(input.as_ptr(), input.len(), &mut capacity_output),
            Ok(())
        );
        assert!(capacity_output.luma_shrinkage_safe_ac_count > 0);
        assert_eq!(
            probe_ffi(std::ptr::null(), input.len(), &mut probe_output),
            Err(NativeError::NullPointer)
        );
        assert_eq!(
            probe_ffi(input.as_ptr(), input.len(), std::ptr::null_mut()),
            Err(NativeError::NullPointer)
        );
    }

    fn assert_supported(
        input: &[u8],
        expected_process: JpegProcess,
        expected_subsampling: JpegSubsampling,
    ) {
        let facts = probe(input).expect("supported JPEG probe");
        assert_eq!(facts.frame.process, expected_process);
        assert_eq!(facts.subsampling, expected_subsampling);
        assert_eq!(facts.frame.width, WIDTH as u16);
        assert_eq!(facts.frame.height, HEIGHT as u16);
        let capacity = scan_capacity(input).expect("coefficient capacity scan");
        assert!(capacity.total_block_count > 0);
        assert!(capacity.luma_nonzero_ac_count > 0);
        assert!(capacity.luma_shrinkage_safe_ac_count > 0);
    }

    fn encode_rgb(progressive: bool, subsampling: Subsampling) -> Vec<u8> {
        let pixels = rgb_pixels();
        let result = if progressive {
            compress_progressive(&pixels, WIDTH, HEIGHT, PixelFormat::Rgb, 82, subsampling)
        } else {
            compress(&pixels, WIDTH, HEIGHT, PixelFormat::Rgb, 82, subsampling)
        };
        result.expect("RGB fixture")
    }

    fn rgb_pixels() -> Vec<u8> {
        let mut pixels = Vec::with_capacity(WIDTH * HEIGHT * 3);
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let noise = ((x * 37 + y * 73 + x * y * 3) & 0xff) as u8;
                pixels.extend_from_slice(&[
                    noise,
                    noise.rotate_left(3).wrapping_add((x * 5) as u8),
                    noise.rotate_right(2).wrapping_add((y * 7) as u8),
                ]);
            }
        }
        pixels
    }

    fn insert_app1(jpeg: &[u8], payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len() + 2).expect("test APP1 length");
        let mut output = Vec::with_capacity(jpeg.len() + payload.len() + 4);
        output.extend_from_slice(&jpeg[..2]);
        output.extend_from_slice(&[0xff, 0xe1]);
        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(payload);
        output.extend_from_slice(&jpeg[2..]);
        output
    }

    fn find_sof(jpeg: &[u8]) -> usize {
        jpeg.windows(2)
            .position(|bytes| bytes == [0xff, 0xc0] || bytes == [0xff, 0xc2])
            .expect("generated JPEG SOF")
    }

    fn change_one_mid_frequency_coefficient(
        coefficients: &mut JpegCoefficients,
    ) -> (usize, usize, i16) {
        for (block_index, block) in coefficients.components[0].blocks.iter_mut().enumerate() {
            for (coefficient_index, coefficient) in block.iter_mut().enumerate().take(41).skip(5) {
                let value = *coefficient;
                if value.unsigned_abs() <= 1 || matches!(value, i16::MIN | i16::MAX) {
                    continue;
                }
                *coefficient += if value > 0 { 1 } else { -1 };
                return (block_index, coefficient_index, *coefficient);
            }
        }
        panic!("generated JPEG must contain one usable mid-frequency coefficient");
    }
}
