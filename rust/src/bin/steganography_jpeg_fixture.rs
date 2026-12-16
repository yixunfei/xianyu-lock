use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use libjpeg_turbo_rs::{
    PixelFormat, Subsampling, compress, compress_progressive, read_coefficients,
};

type ToolResult<T> = Result<T, Box<dyn Error>>;

fn main() -> ToolResult<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    match arguments.first().map(String::as_str) {
        Some("generate") => generate_command(&arguments[1..]),
        Some("inspect") => inspect_command(&arguments[1..]),
        _ => Err("usage: steganography_jpeg_fixture <generate|inspect> ...".into()),
    }
}

fn generate_command(arguments: &[String]) -> ToolResult<()> {
    if arguments.len() != 3 {
        return Err("generate requires <output-directory> <width> <height>".into());
    }
    let output_directory = PathBuf::from(&arguments[0]);
    let width = parse_dimension(&arguments[1])?;
    let height = parse_dimension(&arguments[2])?;
    fs::create_dir_all(&output_directory)?;
    for quality in [60_u8, 82, 94] {
        generate_matrix(&output_directory, "noise", width, height, quality)?;
    }
    generate_matrix(&output_directory, "structured", width, height, 82)?;
    Ok(())
}

fn generate_matrix(
    output_directory: &Path,
    texture: &str,
    width: usize,
    height: usize,
    quality: u8,
) -> ToolResult<()> {
    let pixels = fixture_pixels(texture, width, height);
    for progressive in [false, true] {
        for profile in Profile::ALL {
            let bytes = encode_fixture(&pixels, width, height, profile, progressive, quality)?;
            let process = if progressive {
                "progressive"
            } else {
                "baseline"
            };
            let name = format!("{texture}-q{quality}-{process}-{}.jpg", profile.label());
            fs::write(output_directory.join(name), bytes)?;
        }
    }
    Ok(())
}

fn inspect_command(arguments: &[String]) -> ToolResult<()> {
    if arguments.len() != 2 {
        return Err("inspect requires <source-jpeg> <embedded-jpeg>".into());
    }
    let source = read_coefficients(&fs::read(&arguments[0])?)?;
    let embedded = read_coefficients(&fs::read(&arguments[1])?)?;
    let facts = compare_coefficients(&source, &embedded)?;
    println!("{}", facts.to_line());
    Ok(())
}

fn parse_dimension(value: &str) -> ToolResult<usize> {
    let parsed = value.parse::<usize>()?;
    if !(64..=4096).contains(&parsed) {
        return Err("fixture dimensions must be between 64 and 4096".into());
    }
    Ok(parsed)
}

fn fixture_pixels(texture: &str, width: usize, height: usize) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(width * height * 3);
    let mut state = 0x6d2b_79f5_u32;
    for y in 0..height {
        for x in 0..width {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let noise = state as u8;
            if texture == "noise" {
                pixels.extend([
                    noise,
                    state.rotate_left(9) as u8,
                    state.rotate_left(19) as u8,
                ]);
            } else {
                let gradient_x = ((x * 255) / width.max(1)) as u8;
                let gradient_y = ((y * 255) / height.max(1)) as u8;
                let detail = (((x / 12 + y / 10) & 1) * 34) as u8;
                pixels.extend([
                    gradient_x.saturating_add(detail).wrapping_add(noise & 7),
                    gradient_y
                        .saturating_add(detail / 2)
                        .wrapping_add(noise & 3),
                    gradient_x
                        .wrapping_add(gradient_y)
                        .wrapping_add(detail)
                        .wrapping_add(noise & 15),
                ]);
            }
        }
    }
    pixels
}

fn encode_fixture(
    pixels: &[u8],
    width: usize,
    height: usize,
    profile: Profile,
    progressive: bool,
    quality: u8,
) -> ToolResult<Vec<u8>> {
    let grayscale;
    let (input, pixel_format, subsampling) = match profile {
        Profile::Grayscale => {
            grayscale = pixels
                .chunks_exact(3)
                .map(|pixel| pixel[0])
                .collect::<Vec<_>>();
            (
                grayscale.as_slice(),
                PixelFormat::Grayscale,
                Subsampling::S444,
            )
        }
        Profile::Yuv444 => (pixels, PixelFormat::Rgb, Subsampling::S444),
        Profile::Yuv422 => (pixels, PixelFormat::Rgb, Subsampling::S422),
        Profile::Yuv420 => (pixels, PixelFormat::Rgb, Subsampling::S420),
    };
    let encoded = if progressive {
        compress_progressive(input, width, height, pixel_format, quality, subsampling)
    } else {
        compress(input, width, height, pixel_format, quality, subsampling)
    };
    encoded.map_err(Into::into)
}

#[derive(Clone, Copy)]
enum Profile {
    Grayscale,
    Yuv444,
    Yuv422,
    Yuv420,
}

impl Profile {
    const ALL: [Self; 4] = [Self::Grayscale, Self::Yuv444, Self::Yuv422, Self::Yuv420];

    const fn label(self) -> &'static str {
        match self {
            Self::Grayscale => "grayscale",
            Self::Yuv444 => "444",
            Self::Yuv422 => "422",
            Self::Yuv420 => "420",
        }
    }
}

#[derive(Default)]
struct CoefficientComparison {
    all_changed: u64,
    luma_ac_changed: u64,
    pair_stable_changes: u64,
    sign_changes: u64,
    zero_one_transitions: u64,
    parity_before: [u64; 2],
    parity_after: [u64; 2],
    magnitude_before: [u64; 7],
    magnitude_after: [u64; 7],
}

fn compare_coefficients(
    source: &libjpeg_turbo_rs::JpegCoefficients,
    embedded: &libjpeg_turbo_rs::JpegCoefficients,
) -> ToolResult<CoefficientComparison> {
    if source.components.len() != embedded.components.len() {
        return Err("component count changed".into());
    }
    let mut result = CoefficientComparison::default();
    for (component_index, (left, right)) in source
        .components
        .iter()
        .zip(&embedded.components)
        .enumerate()
    {
        if left.blocks.len() != right.blocks.len() {
            return Err("component block geometry changed".into());
        }
        compare_component(component_index, &left.blocks, &right.blocks, &mut result);
    }
    Ok(result)
}

fn compare_component(
    component_index: usize,
    source: &[[i16; 64]],
    embedded: &[[i16; 64]],
    result: &mut CoefficientComparison,
) {
    for (left, right) in source.iter().zip(embedded) {
        for coefficient_index in 0..64 {
            let before = left[coefficient_index];
            let after = right[coefficient_index];
            if before != after {
                result.all_changed += 1;
            }
            if component_index != 0 || coefficient_index == 0 {
                continue;
            }
            record_luma_ac(before, after, result);
        }
    }
}

fn record_luma_ac(before: i16, after: i16, result: &mut CoefficientComparison) {
    let before_magnitude = before.unsigned_abs();
    let after_magnitude = after.unsigned_abs();
    result.parity_before[(before_magnitude & 1) as usize] += 1;
    result.parity_after[(after_magnitude & 1) as usize] += 1;
    result.magnitude_before[magnitude_bin(before_magnitude)] += 1;
    result.magnitude_after[magnitude_bin(after_magnitude)] += 1;
    if before == after {
        return;
    }
    result.luma_ac_changed += 1;
    if before.signum() != after.signum() {
        result.sign_changes += 1;
    }
    if (before_magnitude & !1) == (after_magnitude & !1) {
        result.pair_stable_changes += 1;
    }
    if before_magnitude <= 1 || after_magnitude <= 1 {
        result.zero_one_transitions += 1;
    }
}

const fn magnitude_bin(magnitude: u16) -> usize {
    match magnitude {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        8..=15 => 4,
        16..=31 => 5,
        _ => 6,
    }
}

impl CoefficientComparison {
    fn to_line(&self) -> String {
        format!(
            "allChanged={};lumaAcChanged={};pairStableChanges={};signChanges={};zeroOneTransitions={};parityBefore={},{};parityAfter={},{};magnitudeBefore={};magnitudeAfter={}",
            self.all_changed,
            self.luma_ac_changed,
            self.pair_stable_changes,
            self.sign_changes,
            self.zero_one_transitions,
            self.parity_before[0],
            self.parity_before[1],
            self.parity_after[0],
            self.parity_after[1],
            join_counts(&self.magnitude_before),
            join_counts(&self.magnitude_after),
        )
    }
}

fn join_counts(counts: &[u64]) -> String {
    counts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
