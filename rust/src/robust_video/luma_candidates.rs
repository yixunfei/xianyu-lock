//! Deterministic raw-frame candidate selection for robust-video profile 1.
//!
//! The selector observes only the visible 8-bit luma samples of two matching
//! YUV420 frames. It does not mutate samples, schedule coded bits, implement
//! QIM, synchronize GOPs, parse MP4, or claim resistance to transcoding.

use crate::robust_video_wire::RobustVideoCarrierFacts;

pub const LUMA_CELL_EDGE: u32 = 16;
pub const LUMA_CELL_PIXELS: u32 = LUMA_CELL_EDGE * LUMA_CELL_EDGE;
pub const LUMA_CELL_MARGIN: u32 = 1;
pub const MAX_LUMA_DIMENSION: u32 = 4096;
pub const MAX_LUMA_PIXELS: u64 = 4096 * 2160;
pub const MAX_LUMA_STRIDE: usize = 8192;

pub const MIN_MEAN_LUMA: u8 = 24;
pub const MAX_MEAN_LUMA: u8 = 231;
pub const CLIPPED_LUMA_LOW: u8 = 8;
pub const CLIPPED_LUMA_HIGH: u8 = 247;
pub const MAX_CLIPPED_PIXELS_PER_CELL: u16 = 16;
pub const MIN_VARIANCE: u16 = 144;
pub const MIN_EDGE_ACTIVITY: u8 = 6;
pub const MIN_DYNAMIC_RANGE: u8 = 32;
pub const MAX_LOCAL_MOTION_MEAN: u8 = 12;

pub const GLOBAL_CHANGED_PIXEL_DELTA: u8 = 32;
pub const SCENE_CUT_MOTION_MEAN: u8 = 28;
pub const SCENE_CUT_CHANGED_BASIS_POINTS: u16 = 4000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LumaCandidateError {
    InvalidDimensions,
    InvalidStride,
    InvalidLength,
    GeometryMismatch,
    ResourceLimit,
    CounterOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaPlane<'a> {
    width: u32,
    height: u32,
    stride: usize,
    samples: &'a [u8],
}

impl<'a> LumaPlane<'a> {
    pub const fn new(width: u32, height: u32, stride: usize, samples: &'a [u8]) -> Self {
        Self {
            width,
            height,
            stride,
            samples,
        }
    }

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    pub const fn stride(&self) -> usize {
        self.stride
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LumaFrameDisposition {
    ReferenceUnavailable,
    SceneCut,
    Scanned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaGlobalMotionFacts {
    pub mean_absolute_delta: u8,
    pub changed_basis_points: u16,
    pub scene_cut: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LumaCandidateRejections {
    pub exposure: u32,
    pub clipping: u32,
    pub variance: u32,
    pub edge_activity: u32,
    pub dynamic_range: u32,
    pub local_motion: u32,
}

impl LumaCandidateRejections {
    pub const fn total(&self) -> u32 {
        self.exposure
            + self.clipping
            + self.variance
            + self.edge_activity
            + self.dynamic_range
            + self.local_motion
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaCandidateScanStats {
    pub complete_cell_columns: u32,
    pub complete_cell_rows: u32,
    pub interior_cells: u32,
    pub ignored_border_cells: u32,
    pub incomplete_right_pixels: u8,
    pub incomplete_bottom_pixels: u8,
    pub considered_cells: u32,
    pub admitted_cells: u32,
    pub rejections: LumaCandidateRejections,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaCandidate {
    /// Dense row-major ordinal among admitted candidates in this frame.
    pub ordinal: u32,
    /// Row-major ordinal in the complete-cell grid, including ignored borders.
    pub grid_ordinal: u32,
    pub cell_column: u32,
    pub cell_row: u32,
    pub x: u32,
    pub y: u32,
    pub mean_luma: u8,
    pub variance: u16,
    pub edge_activity: u8,
    pub dynamic_range: u8,
    pub clipped_pixels: u16,
    pub motion_mean: u8,
}

#[derive(Debug, Eq, PartialEq)]
pub struct LumaCandidateScan {
    pub width: u32,
    pub height: u32,
    pub disposition: LumaFrameDisposition,
    pub global_motion: Option<LumaGlobalMotionFacts>,
    pub stats: LumaCandidateScanStats,
    candidates: Vec<LumaCandidate>,
}

impl LumaCandidateScan {
    pub fn candidates(&self) -> &[LumaCandidate] {
        &self.candidates
    }

    /// Fixed row-major signal domain covering every interior grid cell.
    ///
    /// Candidate admission may change after transcoding. Scheduling over this
    /// geometry-only domain keeps those changes as erasures instead of shifting
    /// every later symbol to a different cell.
    pub const fn signal_domain_count(&self) -> u32 {
        self.stats.interior_cells
    }

    pub fn signal_index_for_candidate(&self, candidate_index: usize) -> Option<usize> {
        let candidate = self.candidates.get(candidate_index)?;
        let columns = self
            .stats
            .complete_cell_columns
            .checked_sub(2 * LUMA_CELL_MARGIN)?;
        let row = candidate.cell_row.checked_sub(LUMA_CELL_MARGIN)?;
        let column = candidate.cell_column.checked_sub(LUMA_CELL_MARGIN)?;
        let index = row.checked_mul(columns)?.checked_add(column)?;
        (index < self.stats.interior_cells)
            .then(|| usize::try_from(index).ok())
            .flatten()
    }

    pub fn candidate_index_for_signal_index(&self, signal_index: usize) -> Option<usize> {
        let signal_index = u32::try_from(signal_index).ok()?;
        if signal_index >= self.stats.interior_cells {
            return None;
        }
        let columns = self
            .stats
            .complete_cell_columns
            .checked_sub(2 * LUMA_CELL_MARGIN)?;
        if columns == 0 {
            return None;
        }
        let cell_row = signal_index / columns + LUMA_CELL_MARGIN;
        let cell_column = signal_index % columns + LUMA_CELL_MARGIN;
        let grid_ordinal = cell_row
            .checked_mul(self.stats.complete_cell_columns)?
            .checked_add(cell_column)?;
        self.candidates
            .binary_search_by_key(&grid_ordinal, |candidate| candidate.grid_ordinal)
            .ok()
    }

    pub fn candidate_symbol_count(&self) -> u64 {
        self.candidates.len() as u64
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaCandidateTotals {
    width: u32,
    height: u32,
    pub observed_frames: u32,
    pub eligible_frames: u32,
    pub reference_unavailable_frames: u32,
    pub scene_cut_frames: u32,
    pub candidate_symbols: u64,
}

impl LumaCandidateTotals {
    pub fn new(width: u32, height: u32) -> Result<Self, LumaCandidateError> {
        validate_dimensions(width, height)?;
        Ok(Self {
            width,
            height,
            observed_frames: 0,
            eligible_frames: 0,
            reference_unavailable_frames: 0,
            scene_cut_frames: 0,
            candidate_symbols: 0,
        })
    }

    pub fn record(&mut self, scan: &LumaCandidateScan) -> Result<(), LumaCandidateError> {
        if scan.width != self.width || scan.height != self.height {
            return Err(LumaCandidateError::GeometryMismatch);
        }
        let mut next = *self;
        next.observed_frames = checked_increment(next.observed_frames)?;
        match scan.disposition {
            LumaFrameDisposition::ReferenceUnavailable => {
                next.reference_unavailable_frames =
                    checked_increment(next.reference_unavailable_frames)?;
            }
            LumaFrameDisposition::SceneCut => {
                next.scene_cut_frames = checked_increment(next.scene_cut_frames)?;
            }
            LumaFrameDisposition::Scanned => {
                next.eligible_frames = checked_increment(next.eligible_frames)?;
                next.candidate_symbols = next
                    .candidate_symbols
                    .checked_add(scan.candidate_symbol_count())
                    .ok_or(LumaCandidateError::CounterOverflow)?;
            }
        }
        *self = next;
        Ok(())
    }

    pub const fn carrier_facts(&self, duration_micros: u64) -> RobustVideoCarrierFacts {
        RobustVideoCarrierFacts {
            width: self.width,
            height: self.height,
            duration_micros,
            eligible_frames: self.eligible_frames,
            candidate_symbols: self.candidate_symbols,
        }
    }
}

pub fn scan_luma_candidates(
    current: LumaPlane<'_>,
    previous: Option<LumaPlane<'_>>,
) -> Result<LumaCandidateScan, LumaCandidateError> {
    let current = validate_plane(current)?;
    let grid = grid_facts(current.width, current.height)?;
    let Some(previous) = previous else {
        return Ok(empty_scan(
            current.width,
            current.height,
            grid,
            LumaFrameDisposition::ReferenceUnavailable,
            None,
        ));
    };
    let previous = validate_plane(previous)?;
    validate_matching_geometry(&current, &previous)?;
    let global_motion = global_motion(&current, &previous)?;
    if global_motion.scene_cut {
        return Ok(empty_scan(
            current.width,
            current.height,
            grid,
            LumaFrameDisposition::SceneCut,
            Some(global_motion),
        ));
    }

    let capacity =
        usize::try_from(grid.interior_cells).map_err(|_| LumaCandidateError::ResourceLimit)?;
    let mut candidates = Vec::with_capacity(capacity);
    let mut rejections = LumaCandidateRejections::default();
    scan_interior_cells(&current, &previous, grid, &mut candidates, &mut rejections)?;
    let admitted_cells =
        u32::try_from(candidates.len()).map_err(|_| LumaCandidateError::ResourceLimit)?;
    debug_assert_eq!(grid.interior_cells, admitted_cells + rejections.total());
    Ok(LumaCandidateScan {
        width: current.width,
        height: current.height,
        disposition: LumaFrameDisposition::Scanned,
        global_motion: Some(global_motion),
        stats: scan_stats(grid, grid.interior_cells, admitted_cells, rejections),
        candidates,
    })
}

#[derive(Clone, Copy)]
struct ValidatedPlane<'a> {
    width: u32,
    height: u32,
    stride: usize,
    samples: &'a [u8],
}

#[derive(Clone, Copy)]
struct GridFacts {
    complete_columns: u32,
    complete_rows: u32,
    interior_cells: u32,
    ignored_border_cells: u32,
    incomplete_right_pixels: u8,
    incomplete_bottom_pixels: u8,
}

#[derive(Clone, Copy)]
struct CellMetrics {
    mean_luma: u8,
    variance: u16,
    edge_activity: u8,
    dynamic_range: u8,
    clipped_pixels: u16,
    motion_mean: u8,
}

#[derive(Clone, Copy)]
enum RejectionReason {
    Exposure,
    Clipping,
    Variance,
    EdgeActivity,
    DynamicRange,
    LocalMotion,
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), LumaCandidateError> {
    if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
        return Err(LumaCandidateError::InvalidDimensions);
    }
    let pixels = u64::from(width) * u64::from(height);
    if width > MAX_LUMA_DIMENSION || height > MAX_LUMA_DIMENSION || pixels > MAX_LUMA_PIXELS {
        return Err(LumaCandidateError::ResourceLimit);
    }
    Ok(())
}

fn validate_plane(plane: LumaPlane<'_>) -> Result<ValidatedPlane<'_>, LumaCandidateError> {
    validate_luma_buffer(plane.width, plane.height, plane.stride, plane.samples.len())?;
    Ok(ValidatedPlane {
        width: plane.width,
        height: plane.height,
        stride: plane.stride,
        samples: plane.samples,
    })
}

pub(crate) fn validate_luma_buffer(
    width: u32,
    height: u32,
    stride: usize,
    buffer_len: usize,
) -> Result<(), LumaCandidateError> {
    validate_dimensions(width, height)?;
    let visible_width = usize::try_from(width).map_err(|_| LumaCandidateError::ResourceLimit)?;
    let visible_height = usize::try_from(height).map_err(|_| LumaCandidateError::ResourceLimit)?;
    if stride < visible_width || stride > MAX_LUMA_STRIDE {
        return Err(LumaCandidateError::InvalidStride);
    }
    let expected_len = stride
        .checked_mul(visible_height)
        .ok_or(LumaCandidateError::ResourceLimit)?;
    if buffer_len != expected_len {
        return Err(LumaCandidateError::InvalidLength);
    }
    Ok(())
}

fn validate_matching_geometry(
    current: &ValidatedPlane<'_>,
    previous: &ValidatedPlane<'_>,
) -> Result<(), LumaCandidateError> {
    if current.width != previous.width
        || current.height != previous.height
        || current.stride != previous.stride
    {
        return Err(LumaCandidateError::GeometryMismatch);
    }
    Ok(())
}

fn grid_facts(width: u32, height: u32) -> Result<GridFacts, LumaCandidateError> {
    let complete_columns = width / LUMA_CELL_EDGE;
    let complete_rows = height / LUMA_CELL_EDGE;
    let complete_cells = complete_columns
        .checked_mul(complete_rows)
        .ok_or(LumaCandidateError::ResourceLimit)?;
    let interior_columns = complete_columns.saturating_sub(2 * LUMA_CELL_MARGIN);
    let interior_rows = complete_rows.saturating_sub(2 * LUMA_CELL_MARGIN);
    let interior_cells = interior_columns
        .checked_mul(interior_rows)
        .ok_or(LumaCandidateError::ResourceLimit)?;
    Ok(GridFacts {
        complete_columns,
        complete_rows,
        interior_cells,
        ignored_border_cells: complete_cells - interior_cells,
        incomplete_right_pixels: (width % LUMA_CELL_EDGE) as u8,
        incomplete_bottom_pixels: (height % LUMA_CELL_EDGE) as u8,
    })
}

fn global_motion(
    current: &ValidatedPlane<'_>,
    previous: &ValidatedPlane<'_>,
) -> Result<LumaGlobalMotionFacts, LumaCandidateError> {
    let width = usize::try_from(current.width).map_err(|_| LumaCandidateError::ResourceLimit)?;
    let height = usize::try_from(current.height).map_err(|_| LumaCandidateError::ResourceLimit)?;
    let mut absolute_delta_sum = 0_u64;
    let mut changed_pixels = 0_u64;
    for row in 0..height {
        let start = row * current.stride;
        for column in 0..width {
            let delta = current.samples[start + column].abs_diff(previous.samples[start + column]);
            absolute_delta_sum += u64::from(delta);
            changed_pixels += u64::from(delta >= GLOBAL_CHANGED_PIXEL_DELTA);
        }
    }
    let pixels = u64::from(current.width) * u64::from(current.height);
    let mean_absolute_delta = (absolute_delta_sum / pixels) as u8;
    let changed_basis_points = ((changed_pixels * 10_000) / pixels) as u16;
    let scene_cut = mean_absolute_delta >= SCENE_CUT_MOTION_MEAN
        && changed_basis_points >= SCENE_CUT_CHANGED_BASIS_POINTS;
    Ok(LumaGlobalMotionFacts {
        mean_absolute_delta,
        changed_basis_points,
        scene_cut,
    })
}

fn scan_interior_cells(
    current: &ValidatedPlane<'_>,
    previous: &ValidatedPlane<'_>,
    grid: GridFacts,
    candidates: &mut Vec<LumaCandidate>,
    rejections: &mut LumaCandidateRejections,
) -> Result<(), LumaCandidateError> {
    let last_row = grid.complete_rows.saturating_sub(LUMA_CELL_MARGIN);
    let last_column = grid.complete_columns.saturating_sub(LUMA_CELL_MARGIN);
    for cell_row in LUMA_CELL_MARGIN..last_row {
        for cell_column in LUMA_CELL_MARGIN..last_column {
            let metrics = cell_metrics(current, previous, cell_column, cell_row)?;
            if let Some(reason) = rejection_reason(metrics) {
                record_rejection(rejections, reason)?;
                continue;
            }
            let ordinal =
                u32::try_from(candidates.len()).map_err(|_| LumaCandidateError::ResourceLimit)?;
            let grid_ordinal = cell_row
                .checked_mul(grid.complete_columns)
                .and_then(|value| value.checked_add(cell_column))
                .ok_or(LumaCandidateError::ResourceLimit)?;
            candidates.push(LumaCandidate {
                ordinal,
                grid_ordinal,
                cell_column,
                cell_row,
                x: cell_column * LUMA_CELL_EDGE,
                y: cell_row * LUMA_CELL_EDGE,
                mean_luma: metrics.mean_luma,
                variance: metrics.variance,
                edge_activity: metrics.edge_activity,
                dynamic_range: metrics.dynamic_range,
                clipped_pixels: metrics.clipped_pixels,
                motion_mean: metrics.motion_mean,
            });
        }
    }
    Ok(())
}

fn cell_metrics(
    current: &ValidatedPlane<'_>,
    previous: &ValidatedPlane<'_>,
    cell_column: u32,
    cell_row: u32,
) -> Result<CellMetrics, LumaCandidateError> {
    let origin_x = usize::try_from(cell_column * LUMA_CELL_EDGE)
        .map_err(|_| LumaCandidateError::ResourceLimit)?;
    let origin_y = usize::try_from(cell_row * LUMA_CELL_EDGE)
        .map_err(|_| LumaCandidateError::ResourceLimit)?;
    let edge = LUMA_CELL_EDGE as usize;
    let mut sum = 0_u64;
    let mut sum_squares = 0_u64;
    let mut gradient_sum = 0_u64;
    let mut current_motion_blocks = [0_u64; 4];
    let mut previous_motion_blocks = [0_u64; 4];
    let mut minimum = u8::MAX;
    let mut maximum = u8::MIN;
    let mut clipped_pixels = 0_u16;
    for local_y in 0..edge {
        let row_start = (origin_y + local_y) * current.stride + origin_x;
        for local_x in 0..edge {
            let index = row_start + local_x;
            let sample = current.samples[index];
            sum += u64::from(sample);
            sum_squares += u64::from(sample) * u64::from(sample);
            minimum = minimum.min(sample);
            maximum = maximum.max(sample);
            clipped_pixels += u16::from(sample <= CLIPPED_LUMA_LOW || sample >= CLIPPED_LUMA_HIGH);
            let motion_block = (local_y / 8) * 2 + local_x / 8;
            current_motion_blocks[motion_block] += u64::from(sample);
            previous_motion_blocks[motion_block] += u64::from(previous.samples[index]);
            if local_x > 0 {
                gradient_sum += u64::from(sample.abs_diff(current.samples[index - 1]));
            }
            if local_y > 0 {
                gradient_sum += u64::from(sample.abs_diff(current.samples[index - current.stride]));
            }
        }
    }
    let pixels = u64::from(LUMA_CELL_PIXELS);
    let variance_numerator = sum_squares * pixels - sum * sum;
    let variance = variance_numerator / (pixels * pixels);
    let gradient_edges = 2 * LUMA_CELL_EDGE * (LUMA_CELL_EDGE - 1);
    let motion_sum: u64 = current_motion_blocks
        .iter()
        .zip(previous_motion_blocks.iter())
        .map(|(current, previous)| current.abs_diff(*previous))
        .sum();
    Ok(CellMetrics {
        mean_luma: (sum / pixels) as u8,
        variance: variance as u16,
        edge_activity: (gradient_sum / u64::from(gradient_edges)) as u8,
        dynamic_range: maximum - minimum,
        clipped_pixels,
        motion_mean: (motion_sum / pixels) as u8,
    })
}

fn rejection_reason(metrics: CellMetrics) -> Option<RejectionReason> {
    if metrics.mean_luma < MIN_MEAN_LUMA || metrics.mean_luma > MAX_MEAN_LUMA {
        Some(RejectionReason::Exposure)
    } else if metrics.clipped_pixels > MAX_CLIPPED_PIXELS_PER_CELL {
        Some(RejectionReason::Clipping)
    } else if metrics.variance < MIN_VARIANCE {
        Some(RejectionReason::Variance)
    } else if metrics.edge_activity < MIN_EDGE_ACTIVITY {
        Some(RejectionReason::EdgeActivity)
    } else if metrics.dynamic_range < MIN_DYNAMIC_RANGE {
        Some(RejectionReason::DynamicRange)
    } else if metrics.motion_mean > MAX_LOCAL_MOTION_MEAN {
        Some(RejectionReason::LocalMotion)
    } else {
        None
    }
}

fn record_rejection(
    rejections: &mut LumaCandidateRejections,
    reason: RejectionReason,
) -> Result<(), LumaCandidateError> {
    let counter = match reason {
        RejectionReason::Exposure => &mut rejections.exposure,
        RejectionReason::Clipping => &mut rejections.clipping,
        RejectionReason::Variance => &mut rejections.variance,
        RejectionReason::EdgeActivity => &mut rejections.edge_activity,
        RejectionReason::DynamicRange => &mut rejections.dynamic_range,
        RejectionReason::LocalMotion => &mut rejections.local_motion,
    };
    *counter = checked_increment(*counter)?;
    Ok(())
}

fn checked_increment(value: u32) -> Result<u32, LumaCandidateError> {
    value
        .checked_add(1)
        .ok_or(LumaCandidateError::CounterOverflow)
}

fn empty_scan(
    width: u32,
    height: u32,
    grid: GridFacts,
    disposition: LumaFrameDisposition,
    global_motion: Option<LumaGlobalMotionFacts>,
) -> LumaCandidateScan {
    LumaCandidateScan {
        width,
        height,
        disposition,
        global_motion,
        stats: scan_stats(grid, 0, 0, LumaCandidateRejections::default()),
        candidates: Vec::new(),
    }
}

fn scan_stats(
    grid: GridFacts,
    considered_cells: u32,
    admitted_cells: u32,
    rejections: LumaCandidateRejections,
) -> LumaCandidateScanStats {
    LumaCandidateScanStats {
        complete_cell_columns: grid.complete_columns,
        complete_cell_rows: grid.complete_rows,
        interior_cells: grid.interior_cells,
        ignored_border_cells: grid.ignored_border_cells,
        incomplete_right_pixels: grid.incomplete_right_pixels,
        incomplete_bottom_pixels: grid.incomplete_bottom_pixels,
        considered_cells,
        admitted_cells,
        rejections,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checker_frame(width: u32, height: u32, stride: usize) -> Vec<u8> {
        let mut frame = vec![0x55; stride * height as usize];
        for y in 0..height as usize {
            for x in 0..width as usize {
                frame[y * stride + x] = if (x + y) % 2 == 0 { 64 } else { 192 };
            }
        }
        frame
    }

    fn paint_checker_cell(
        frame: &mut [u8],
        stride: usize,
        cell_column: u32,
        cell_row: u32,
        low: u8,
        high: u8,
    ) {
        let origin_x = cell_column as usize * LUMA_CELL_EDGE as usize;
        let origin_y = cell_row as usize * LUMA_CELL_EDGE as usize;
        for y in 0..LUMA_CELL_EDGE as usize {
            for x in 0..LUMA_CELL_EDGE as usize {
                frame[(origin_y + y) * stride + origin_x + x] =
                    if (x + y) % 2 == 0 { low } else { high };
            }
        }
    }

    fn paint_vertical_step_cell(
        frame: &mut [u8],
        stride: usize,
        cell_column: u32,
        cell_row: u32,
        low: u8,
        high: u8,
    ) {
        let origin_x = cell_column as usize * LUMA_CELL_EDGE as usize;
        let origin_y = cell_row as usize * LUMA_CELL_EDGE as usize;
        for y in 0..LUMA_CELL_EDGE as usize {
            for x in 0..LUMA_CELL_EDGE as usize {
                frame[(origin_y + y) * stride + origin_x + x] = if x < LUMA_CELL_EDGE as usize / 2 {
                    low
                } else {
                    high
                };
            }
        }
    }

    fn scan_pair<'a>(
        width: u32,
        height: u32,
        stride: usize,
        current: &'a [u8],
        previous: &'a [u8],
    ) -> Result<LumaCandidateScan, LumaCandidateError> {
        scan_luma_candidates(
            LumaPlane::new(width, height, stride, current),
            Some(LumaPlane::new(width, height, stride, previous)),
        )
    }

    #[test]
    fn first_frame_is_explicitly_skipped_without_texture_only_fallback() {
        let frame = checker_frame(80, 64, 80);
        let scan = scan_luma_candidates(LumaPlane::new(80, 64, 80, &frame), None).unwrap();
        assert_eq!(scan.disposition, LumaFrameDisposition::ReferenceUnavailable);
        assert_eq!(scan.global_motion, None);
        assert_eq!(scan.stats.interior_cells, 6);
        assert_eq!(scan.stats.considered_cells, 0);
        assert_eq!(scan.candidate_symbol_count(), 0);
    }

    #[test]
    fn flat_frame_has_no_candidates() {
        let current = vec![96; 64 * 64];
        let previous = current.clone();
        let scan = scan_pair(64, 64, 64, &current, &previous).unwrap();
        assert_eq!(scan.disposition, LumaFrameDisposition::Scanned);
        assert_eq!(scan.stats.interior_cells, 4);
        assert_eq!(scan.stats.admitted_cells, 0);
        assert_eq!(scan.stats.rejections.variance, 4);
        assert_eq!(scan.stats.rejections.total(), 4);
    }

    #[test]
    fn row_major_candidate_kat_ignores_border_and_partial_cells() {
        let current = checker_frame(86, 70, 86);
        let previous = current.clone();
        let scan = scan_pair(86, 70, 86, &current, &previous).unwrap();
        let actual: Vec<_> = scan
            .candidates()
            .iter()
            .map(|value| {
                (
                    value.ordinal,
                    value.grid_ordinal,
                    value.x,
                    value.y,
                    value.mean_luma,
                    value.variance,
                    value.edge_activity,
                )
            })
            .collect();
        assert_eq!(
            actual,
            vec![
                (0, 6, 16, 16, 128, 4096, 128),
                (1, 7, 32, 16, 128, 4096, 128),
                (2, 8, 48, 16, 128, 4096, 128),
                (3, 11, 16, 32, 128, 4096, 128),
                (4, 12, 32, 32, 128, 4096, 128),
                (5, 13, 48, 32, 128, 4096, 128),
            ]
        );
        assert_eq!(scan.stats.ignored_border_cells, 14);
        assert_eq!(scan.stats.incomplete_right_pixels, 6);
        assert_eq!(scan.stats.incomplete_bottom_pixels, 6);
    }

    #[test]
    fn local_low_frequency_motion_rejects_only_the_changed_cell() {
        let previous = checker_frame(80, 64, 80);
        let mut current = previous.clone();
        paint_checker_cell(&mut current, 80, 2, 1, 104, 232);
        let scan = scan_pair(80, 64, 80, &current, &previous).unwrap();
        assert_eq!(scan.disposition, LumaFrameDisposition::Scanned);
        assert_eq!(scan.global_motion.unwrap().changed_basis_points, 500);
        assert_eq!(scan.stats.admitted_cells, 5);
        assert_eq!(scan.stats.rejections.local_motion, 1);
        assert!(
            !scan
                .candidates()
                .iter()
                .any(|candidate| candidate.grid_ordinal == 7)
        );
    }

    #[test]
    fn global_high_motion_is_a_scene_cut_and_skips_the_frame() {
        let previous = checker_frame(80, 64, 80);
        let mut current = previous.clone();
        for sample in &mut current {
            *sample = if *sample == 64 { 192 } else { 64 };
        }
        let scan = scan_pair(80, 64, 80, &current, &previous).unwrap();
        assert_eq!(scan.disposition, LumaFrameDisposition::SceneCut);
        assert_eq!(
            scan.global_motion,
            Some(LumaGlobalMotionFacts {
                mean_absolute_delta: 128,
                changed_basis_points: 10_000,
                scene_cut: true,
            })
        );
        assert_eq!(scan.stats.considered_cells, 0);
        assert_eq!(scan.candidate_symbol_count(), 0);
    }

    #[test]
    fn exposure_and_clipping_rejections_have_stable_precedence() {
        let mut current = checker_frame(80, 64, 80);
        paint_checker_cell(&mut current, 80, 1, 1, 8, 16);
        paint_checker_cell(&mut current, 80, 2, 1, 239, 247);
        paint_checker_cell(&mut current, 80, 3, 1, 0, 255);
        let previous = current.clone();
        let scan = scan_pair(80, 64, 80, &current, &previous).unwrap();
        assert_eq!(scan.stats.admitted_cells, 3);
        assert_eq!(scan.stats.rejections.exposure, 2);
        assert_eq!(scan.stats.rejections.clipping, 1);
        assert_eq!(scan.stats.rejections.total(), 3);
    }

    #[test]
    fn texture_rejection_thresholds_have_stable_precedence() {
        let mut current = checker_frame(80, 64, 80);
        paint_checker_cell(&mut current, 80, 1, 1, 120, 136);
        paint_vertical_step_cell(&mut current, 80, 2, 1, 64, 192);
        paint_checker_cell(&mut current, 80, 3, 1, 112, 143);
        let previous = current.clone();
        let scan = scan_pair(80, 64, 80, &current, &previous).unwrap();
        assert_eq!(scan.stats.admitted_cells, 3);
        assert_eq!(scan.stats.rejections.variance, 1);
        assert_eq!(scan.stats.rejections.edge_activity, 1);
        assert_eq!(scan.stats.rejections.dynamic_range, 1);
        assert_eq!(scan.stats.rejections.total(), 3);
    }

    #[test]
    fn local_motion_threshold_is_inclusive_at_twelve() {
        let previous = checker_frame(80, 64, 80);
        let at_limit: Vec<u8> = previous.iter().map(|sample| sample + 12).collect();
        let above_limit: Vec<u8> = previous.iter().map(|sample| sample + 13).collect();
        let accepted = scan_pair(80, 64, 80, &at_limit, &previous).unwrap();
        let rejected = scan_pair(80, 64, 80, &above_limit, &previous).unwrap();
        assert_eq!(accepted.stats.admitted_cells, 6);
        assert_eq!(accepted.candidates()[0].motion_mean, 12);
        assert_eq!(rejected.stats.admitted_cells, 0);
        assert_eq!(rejected.stats.rejections.local_motion, 6);
    }

    #[test]
    fn scene_cut_requires_both_frozen_thresholds() {
        let previous = vec![64; 80 * 64];
        let mut at_threshold = previous.clone();
        at_threshold[..2048].fill(134);
        let scan = scan_pair(80, 64, 80, &at_threshold, &previous).unwrap();
        assert_eq!(
            scan.global_motion,
            Some(LumaGlobalMotionFacts {
                mean_absolute_delta: 28,
                changed_basis_points: 4000,
                scene_cut: true,
            })
        );

        let mut below_changed_ratio = previous.clone();
        below_changed_ratio[..2047].fill(135);
        let below = scan_pair(80, 64, 80, &below_changed_ratio, &previous).unwrap();
        assert_eq!(below.disposition, LumaFrameDisposition::Scanned);
        assert_eq!(below.global_motion.unwrap().changed_basis_points, 3998);
    }

    #[test]
    fn stride_padding_does_not_change_visible_candidate_facts() {
        let tight = checker_frame(80, 64, 80);
        let padded = checker_frame(80, 64, 96);
        let tight_scan = scan_pair(80, 64, 80, &tight, &tight).unwrap();
        let padded_scan = scan_pair(80, 64, 96, &padded, &padded).unwrap();
        assert_eq!(tight_scan.global_motion, padded_scan.global_motion);
        assert_eq!(tight_scan.stats, padded_scan.stats);
        assert_eq!(tight_scan.candidates(), padded_scan.candidates());
    }

    #[test]
    fn malformed_geometry_and_buffers_fail_closed() {
        let valid = checker_frame(80, 64, 80);
        assert_eq!(
            scan_luma_candidates(LumaPlane::new(79, 64, 80, &valid), None),
            Err(LumaCandidateError::InvalidDimensions)
        );
        assert_eq!(
            scan_luma_candidates(LumaPlane::new(80, 64, 79, &valid), None),
            Err(LumaCandidateError::InvalidStride)
        );
        assert_eq!(
            scan_luma_candidates(LumaPlane::new(80, 64, 80, &valid[..valid.len() - 1]), None),
            Err(LumaCandidateError::InvalidLength)
        );
        let padded = checker_frame(80, 64, 96);
        assert_eq!(
            scan_luma_candidates(
                LumaPlane::new(80, 64, 80, &valid),
                Some(LumaPlane::new(80, 64, 96, &padded)),
            ),
            Err(LumaCandidateError::GeometryMismatch)
        );
    }

    #[test]
    fn dimensions_and_allocations_are_bounded_at_the_frozen_limit() {
        let minimum_current = checker_frame(640, 480, 640);
        let minimum_scan = scan_pair(640, 480, 640, &minimum_current, &minimum_current).unwrap();
        assert_eq!(minimum_scan.candidate_symbol_count(), 1064);

        let current = checker_frame(4096, 2160, 4096);
        let previous = current.clone();
        let scan = scan_pair(4096, 2160, 4096, &current, &previous).unwrap();
        assert_eq!(scan.stats.interior_cells, 33_782);
        assert_eq!(scan.candidate_symbol_count(), 33_782);
        assert_eq!(scan.candidates.len(), scan.stats.interior_cells as usize);
        assert_eq!(
            scan_luma_candidates(LumaPlane::new(4096, 2162, 4096, &[]), None),
            Err(LumaCandidateError::ResourceLimit)
        );
        assert_eq!(
            scan_luma_candidates(LumaPlane::new(4098, 2160, 4098, &[]), None),
            Err(LumaCandidateError::ResourceLimit)
        );
    }

    #[test]
    fn exact_candidate_symbols_aggregate_into_carrier_facts() {
        let current = checker_frame(80, 64, 80);
        let scanned = scan_pair(80, 64, 80, &current, &current).unwrap();
        let first = scan_luma_candidates(LumaPlane::new(80, 64, 80, &current), None).unwrap();
        let mut changed = current.clone();
        for sample in &mut changed {
            *sample = if *sample == 64 { 192 } else { 64 };
        }
        let scene_cut = scan_pair(80, 64, 80, &changed, &current).unwrap();
        let mut totals = LumaCandidateTotals::new(80, 64).unwrap();
        totals.record(&first).unwrap();
        totals.record(&scene_cut).unwrap();
        totals.record(&scanned).unwrap();
        assert_eq!(totals.observed_frames, 3);
        assert_eq!(totals.eligible_frames, 1);
        assert_eq!(totals.reference_unavailable_frames, 1);
        assert_eq!(totals.scene_cut_frames, 1);
        assert_eq!(
            totals.carrier_facts(10_000_000),
            RobustVideoCarrierFacts {
                width: 80,
                height: 64,
                duration_micros: 10_000_000,
                eligible_frames: 1,
                candidate_symbols: 6,
            }
        );
    }

    #[test]
    fn aggregation_overflow_is_transactional() {
        let current = checker_frame(80, 64, 80);
        let scanned = scan_pair(80, 64, 80, &current, &current).unwrap();
        let mut totals = LumaCandidateTotals::new(80, 64).unwrap();
        totals.candidate_symbols = u64::MAX;
        let before = totals;
        assert_eq!(
            totals.record(&scanned),
            Err(LumaCandidateError::CounterOverflow)
        );
        assert_eq!(totals, before);
    }
}
