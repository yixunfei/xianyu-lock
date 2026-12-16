use std::fmt;
use std::ops::Range;

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const PROFILE_ID: &str = "tech-status-rewrite-zh-en-v2";
pub const POLICY_ID: &str = "surface_broad";
pub const BUNDLED_RESOURCE_SHA256: [u8; 32] = [
    0xf8, 0xee, 0xc0, 0x61, 0x54, 0x7a, 0x24, 0x5b, 0xab, 0xa5, 0x47, 0x0d, 0xde, 0xeb, 0x42, 0x2a,
    0xdd, 0x3e, 0xf3, 0xab, 0xa8, 0x14, 0x2f, 0x08, 0x90, 0xda, 0xda, 0x1a, 0xcd, 0x65, 0x7e, 0x4b,
];
pub const LONGFORM_PROFILE_ID: &str = "zh-longform-indent-v1";
pub const LONGFORM_POLICY_ID: &str = "ideographic-indent-balanced-experimental";
pub const LONGFORM_RESOURCE_SHA256: [u8; 32] = [
    0x6e, 0x59, 0x1f, 0x58, 0xfc, 0x85, 0xf9, 0x0b, 0x23, 0x6b, 0xf9, 0x70, 0x10, 0xea, 0x40, 0x89,
    0xc7, 0xb2, 0x58, 0xce, 0x5e, 0x34, 0xb9, 0xae, 0xd4, 0xf1, 0x27, 0x0b, 0xbb, 0x35, 0x7c, 0xc1,
];

const MAGIC: &[u8; 8] = b"CVTPR201";
const SCHEMA_VERSION: u32 = 1;
const HEADER_BYTES: usize = 32;
const STATE_BYTES: usize = 28;
const WEIGHT_BYTES: usize = 4;
const MAX_PACK_BYTES: usize = 50 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = 64 * 1024;
const MAX_STATES: usize = 100_000;
const MAX_WEIGHTS: usize = 400_000;
const INTEGER_WEIGHT_SUM: u64 = 1_u64 << 32;

const RESEARCH_SHA256: &str = "606d2bc06969e35035cba9fe702d4ef70d3471179ad556cf7b408252dca5d546";
const PREREGISTRATION_SHA256: &str =
    "3fa01a1d69f0478cef55c285622987d5f06d7de1df89ae1ed55045fb167d672a";
const STATUS_SHA256: &str = "18663d73dec0ceab8d3fe36f5f94062f95e0cdeeec78466d84c1c35c2d34a26d";
const BLIND_REPORT_SHA256: &str =
    "981f20f6a4c1e18f42d033e71a47952dd8a80c23b7d3a202b96c5719f5832b86";
const POLICY_SELECTION_SHA256: &str =
    "d02d8441022f2f001caf0033aa0abee8052b7b36e670ed17123b44dbdd9c5fac";
const LICENSE_AMENDMENT_SHA256: &str =
    "2fab31af0c966db847c54ab0960017998e3d2f68c092e7b77fcba88cb4c05eda";
const GATE_CORRECTION_SHA256: &str =
    "605dc00bb0814e4a25ef1d64d1be2016a63435bd6bba06800eb556bb0da44ea9";
const SOURCE_MANIFEST_BEFORE_SHA256: &str =
    "95b75e7d44a977faad8cc4676881339e0d55b1f46b9e2c1dac483907723919ee";
const SOURCE_MANIFEST_AFTER_SHA256: &str =
    "890d7eefd55c8e15fcb4a03fce624e4ca011ca0b56ed061fd02d985fdbe0f9b1";

static BUNDLED_RESOURCE: &[u8] =
    include_bytes!("../../resources/text_steganography/tech_status_rewrite_zh_en_v2.cvtp");
static LONGFORM_RESOURCE: &[u8] =
    include_bytes!("../../resources/text_steganography/zh_longform_indent_v1.cvtx");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum TextSteganographyProfileId {
    #[default]
    TechnicalStatus = 0,
    ChineseLongform = 1,
}

impl TextSteganographyProfileId {
    pub const fn profile_id(self) -> &'static str {
        match self {
            Self::TechnicalStatus => PROFILE_ID,
            Self::ChineseLongform => LONGFORM_PROFILE_ID,
        }
    }

    pub const fn policy_id(self) -> &'static str {
        match self {
            Self::TechnicalStatus => POLICY_ID,
            Self::ChineseLongform => LONGFORM_POLICY_ID,
        }
    }

    pub(crate) const fn rule_mask(self) -> u32 {
        match self {
            Self::TechnicalStatus => 0b111,
            Self::ChineseLongform => 1 << Rule::Indent as u16,
        }
    }
}

impl TryFrom<u32> for TextSteganographyProfileId {
    type Error = ResourceError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::TechnicalStatus),
            1 => Ok(Self::ChineseLongform),
            _ => Err(ResourceError::Profile),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Rule {
    Boundary = 0,
    Prefix = 1,
    Terminal = 2,
    Indent = 3,
}

impl Rule {
    fn parse(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::Boundary),
            1 => Some(Self::Prefix),
            2 => Some(Self::Terminal),
            3 => Some(Self::Indent),
            _ => None,
        }
    }

    pub(crate) const fn variant_count(self) -> usize {
        match self {
            Self::Boundary | Self::Terminal | Self::Indent => 2,
            Self::Prefix => 4,
        }
    }

    pub(crate) const fn mask(self) -> u32 {
        1_u32 << self as u16
    }

    const fn key_prefix(self) -> u8 {
        match self {
            Self::Boundary => b'B',
            Self::Prefix => b'P',
            Self::Terminal => b'T',
            Self::Indent => b'I',
        }
    }
}

#[derive(Clone)]
pub struct Resource<'a> {
    bytes: &'a [u8],
    storage: ResourceStorage,
    sha256: [u8; 32],
    profile: TextSteganographyProfileId,
}

#[derive(Clone)]
enum ResourceStorage {
    Packed {
        sections: Sections,
        state_count: usize,
    },
    ChineseLongform,
}

impl Resource<'static> {
    pub fn bundled() -> Result<Self, ResourceError> {
        Self::parse(BUNDLED_RESOURCE, BUNDLED_RESOURCE_SHA256)
    }

    pub fn bundled_for(profile: TextSteganographyProfileId) -> Result<Self, ResourceError> {
        match profile {
            TextSteganographyProfileId::TechnicalStatus => Self::bundled(),
            TextSteganographyProfileId::ChineseLongform => Self::bundled_chinese_longform(),
        }
    }

    fn bundled_chinese_longform() -> Result<Self, ResourceError> {
        let actual_sha256: [u8; 32] = Sha256::digest(LONGFORM_RESOURCE).into();
        if actual_sha256 != LONGFORM_RESOURCE_SHA256 {
            return Err(ResourceError::Integrity);
        }
        validate_longform_resource(LONGFORM_RESOURCE)?;
        Ok(Self {
            bytes: LONGFORM_RESOURCE,
            storage: ResourceStorage::ChineseLongform,
            sha256: actual_sha256,
            profile: TextSteganographyProfileId::ChineseLongform,
        })
    }
}

impl<'a> Resource<'a> {
    pub fn parse(bytes: &'a [u8], expected_sha256: [u8; 32]) -> Result<Self, ResourceError> {
        if !(HEADER_BYTES..=MAX_PACK_BYTES).contains(&bytes.len()) {
            return Err(ResourceError::Size);
        }
        let actual_sha256: [u8; 32] = Sha256::digest(bytes).into();
        if actual_sha256 != expected_sha256 {
            return Err(ResourceError::Integrity);
        }
        let header = Header::parse(bytes)?;
        let sections = Sections::parse(bytes.len(), header)?;
        validate_metadata(&bytes[sections.metadata.clone()])?;
        validate_states(bytes, header, &sections)?;
        Ok(Self {
            bytes,
            storage: ResourceStorage::Packed {
                sections,
                state_count: header.state_count,
            },
            sha256: actual_sha256,
            profile: TextSteganographyProfileId::TechnicalStatus,
        })
    }

    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    pub const fn state_count(&self) -> usize {
        match &self.storage {
            ResourceStorage::Packed { state_count, .. } => *state_count,
            ResourceStorage::ChineseLongform => 1,
        }
    }

    pub(crate) const fn policy_rule_mask(&self) -> u32 {
        self.profile.rule_mask()
    }

    pub const fn profile(&self) -> TextSteganographyProfileId {
        self.profile
    }

    pub const fn profile_id(&self) -> &'static str {
        self.profile.profile_id()
    }

    pub const fn policy_id(&self) -> &'static str {
        self.profile.policy_id()
    }

    pub(crate) fn state(&self, key: &str) -> Option<StateView<'a>> {
        if matches!(&self.storage, ResourceStorage::ChineseLongform) {
            return (key == "I").then_some(StateView {
                key: "I",
                weights: [1_u32 << 31, 1_u32 << 31, 0, 0],
                variant_count: 2,
            });
        }
        let ResourceStorage::Packed {
            sections,
            state_count,
        } = &self.storage
        else {
            unreachable!();
        };
        let mut low = 0_usize;
        let mut high = *state_count;
        while low < high {
            let middle = low + (high - low) / 2;
            let state = state_at(self.bytes, sections, middle)
                .expect("resource state was validated during construction");
            match state.key().as_bytes().cmp(key.as_bytes()) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(state),
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StateView<'a> {
    key: &'a str,
    weights: [u32; 4],
    variant_count: usize,
}

impl<'a> StateView<'a> {
    pub(crate) const fn key(self) -> &'a str {
        self.key
    }

    pub(crate) const fn weights_array(self) -> [u32; 4] {
        self.weights
    }

    pub(crate) const fn variant_count(self) -> usize {
        self.variant_count
    }
}

#[derive(Clone, Copy)]
struct Header {
    metadata_bytes: usize,
    state_count: usize,
    weight_count: usize,
    pool_bytes: usize,
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, ResourceError> {
        if bytes.get(..8) != Some(MAGIC.as_slice()) || read_u32(bytes, 8)? != SCHEMA_VERSION {
            return Err(ResourceError::Header);
        }
        let value = Self {
            metadata_bytes: read_u32(bytes, 12)? as usize,
            state_count: read_u32(bytes, 16)? as usize,
            weight_count: read_u32(bytes, 20)? as usize,
            pool_bytes: read_u32(bytes, 24)? as usize,
        };
        if read_u32(bytes, 28)? != 0
            || value.metadata_bytes == 0
            || value.metadata_bytes > MAX_METADATA_BYTES
            || value.state_count == 0
            || value.state_count > MAX_STATES
            || value.weight_count == 0
            || value.weight_count > MAX_WEIGHTS
        {
            return Err(ResourceError::Header);
        }
        Ok(value)
    }
}

#[derive(Clone)]
struct Sections {
    metadata: Range<usize>,
    states_start: usize,
    weights_start: usize,
    pool_start: usize,
}

impl Sections {
    fn parse(total: usize, header: Header) -> Result<Self, ResourceError> {
        let metadata_end = HEADER_BYTES
            .checked_add(header.metadata_bytes)
            .ok_or(ResourceError::Sections)?;
        let weights_start = metadata_end
            .checked_add(
                header
                    .state_count
                    .checked_mul(STATE_BYTES)
                    .ok_or(ResourceError::Sections)?,
            )
            .ok_or(ResourceError::Sections)?;
        let pool_start = weights_start
            .checked_add(
                header
                    .weight_count
                    .checked_mul(WEIGHT_BYTES)
                    .ok_or(ResourceError::Sections)?,
            )
            .ok_or(ResourceError::Sections)?;
        let end = pool_start
            .checked_add(header.pool_bytes)
            .ok_or(ResourceError::Sections)?;
        if end != total {
            return Err(ResourceError::Sections);
        }
        Ok(Self {
            metadata: HEADER_BYTES..metadata_end,
            states_start: metadata_end,
            weights_start,
            pool_start,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Metadata<'a> {
    #[serde(borrow)]
    approved_policy: ApprovedPolicy<'a>,
    blind_report_sha256: &'a str,
    gate_interpretation_correction_sha256: &'a str,
    license_path_amendment_sha256: &'a str,
    phase1_status: &'a str,
    phase1_status_sha256: &'a str,
    policy_selection_sha256: &'a str,
    preregistration_sha256: &'a str,
    product_implementation: &'a str,
    profile_id: &'a str,
    research_resource_sha256: &'a str,
    schema_version: u32,
    source_manifest_after_amendment_sha256: &'a str,
    source_manifest_before_amendment_sha256: &'a str,
    state_selection: &'a str,
    status: &'a str,
    tokenization: &'a str,
    weight_encoding: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovedPolicy<'a> {
    id: &'a str,
    mask: u32,
    original_mask: u32,
    rule_mask: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LongformResourceManifest<'a> {
    magic: &'a str,
    schema: u32,
    profile_id: &'a str,
    policy_id: &'a str,
    status: &'a str,
    #[serde(borrow)]
    rule: LongformRuleManifest<'a>,
    security_claim: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LongformRuleManifest<'a> {
    id: u16,
    name: &'a str,
    canonical: &'a str,
    variants: [&'a str; 2],
    weights: [u32; 2],
}

fn validate_longform_resource(bytes: &[u8]) -> Result<(), ResourceError> {
    let manifest: LongformResourceManifest<'_> =
        serde_json::from_slice(bytes).map_err(|_| ResourceError::Metadata)?;
    let valid = manifest.magic == "CVTXR101"
        && manifest.schema == SCHEMA_VERSION
        && manifest.profile_id == LONGFORM_PROFILE_ID
        && manifest.policy_id == LONGFORM_POLICY_ID
        && manifest.status == "functional-experiment-unreviewed"
        && manifest.rule.id == Rule::Indent as u16
        && manifest.rule.name == "ideographicIndent"
        && manifest.rule.canonical == "U+3000"
        && manifest.rule.variants == ["U+3000", "U+3000 U+3000"]
        && manifest.rule.weights == [1_u32 << 31, 1_u32 << 31]
        && manifest.security_claim == "none; S/G/H not evaluated";
    if !valid {
        return Err(ResourceError::Metadata);
    }
    Ok(())
}

fn validate_metadata(bytes: &[u8]) -> Result<(), ResourceError> {
    let metadata: Metadata<'_> =
        serde_json::from_slice(bytes).map_err(|_| ResourceError::Metadata)?;
    let valid = metadata.schema_version == SCHEMA_VERSION
        && metadata.profile_id == PROFILE_ID
        && metadata.status == "phase-1-v2-gate-passed"
        && metadata.phase1_status == "pass"
        && metadata.product_implementation == "allowed-by-phase-1-v2"
        && metadata.approved_policy.id == POLICY_ID
        && metadata.approved_policy.mask == 1
        && metadata.approved_policy.original_mask == 16
        && metadata.approved_policy.rule_mask == 0b111
        && metadata.research_resource_sha256 == RESEARCH_SHA256
        && metadata.preregistration_sha256 == PREREGISTRATION_SHA256
        && metadata.phase1_status_sha256 == STATUS_SHA256
        && metadata.blind_report_sha256 == BLIND_REPORT_SHA256
        && metadata.policy_selection_sha256 == POLICY_SELECTION_SHA256
        && metadata.license_path_amendment_sha256 == LICENSE_AMENDMENT_SHA256
        && metadata.gate_interpretation_correction_sha256 == GATE_CORRECTION_SHA256
        && metadata.source_manifest_before_amendment_sha256 == SOURCE_MANIFEST_BEFORE_SHA256
        && metadata.source_manifest_after_amendment_sha256 == SOURCE_MANIFEST_AFTER_SHA256
        && metadata.state_selection
            == "surface_broad-qualified-only; policy masks rebound to bit 0"
        && metadata.tokenization == "NFC scalar with typed surface slots"
        && metadata.weight_encoding == "u32 positive weights summing to 2^32";
    if !valid {
        return Err(ResourceError::Metadata);
    }
    Ok(())
}

fn validate_states(bytes: &[u8], header: Header, sections: &Sections) -> Result<(), ResourceError> {
    std::str::from_utf8(&bytes[sections.pool_start..]).map_err(|_| ResourceError::Utf8)?;
    let mut previous_key: Option<&[u8]> = None;
    let mut expected_pool_offset = 0_usize;
    let mut expected_weight = 0_usize;
    let mut has_boundary = false;
    let mut has_global_terminal = false;
    for index in 0..header.state_count {
        let record = raw_state(bytes, sections, index)?;
        if record.key_offset != expected_pool_offset || record.first_weight != expected_weight {
            return Err(ResourceError::State("non-canonical section layout"));
        }
        let key_end = record
            .key_offset
            .checked_add(record.key_bytes)
            .ok_or(ResourceError::Sections)?;
        let weight_end = record
            .first_weight
            .checked_add(record.weight_count)
            .ok_or(ResourceError::Sections)?;
        if key_end > header.pool_bytes || weight_end > header.weight_count {
            return Err(ResourceError::Sections);
        }
        let key = &bytes[sections.pool_start + record.key_offset..sections.pool_start + key_end];
        if !key.is_ascii() || key.is_empty() || previous_key.is_some_and(|previous| previous >= key)
        {
            return Err(ResourceError::State("state keys are not canonical"));
        }
        validate_record(bytes, sections, record, key)?;
        has_boundary |= record.rule == Rule::Boundary;
        has_global_terminal |= record.rule == Rule::Terminal && key == b"T";
        previous_key = Some(key);
        expected_pool_offset = key_end;
        expected_weight = weight_end;
    }
    if expected_pool_offset != header.pool_bytes
        || expected_weight != header.weight_count
        || !has_boundary
        || !has_global_terminal
    {
        return Err(ResourceError::State(
            "resource state coverage is incomplete",
        ));
    }
    Ok(())
}

fn validate_record(
    bytes: &[u8],
    sections: &Sections,
    record: RawState,
    key: &[u8],
) -> Result<(), ResourceError> {
    if record.weight_count != record.rule.variant_count()
        || record.policy_mask != 1
        || record.observations < 20
        || record.source_count < 2
        || key[0] != record.rule.key_prefix()
        || (key.len() > 1 && key[1] != b'|')
    {
        return Err(ResourceError::State(
            "state fields violate the approved profile",
        ));
    }
    let mut sum = 0_u64;
    for index in 0..record.weight_count {
        let weight = read_u32(
            bytes,
            sections.weights_start + (record.first_weight + index) * WEIGHT_BYTES,
        )?;
        if weight == 0 {
            return Err(ResourceError::State("state contains a zero weight"));
        }
        sum += u64::from(weight);
    }
    if sum != INTEGER_WEIGHT_SUM {
        return Err(ResourceError::State("state weights do not sum to 2^32"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct RawState {
    key_offset: usize,
    key_bytes: usize,
    rule: Rule,
    observations: u32,
    source_count: u32,
    policy_mask: u32,
    first_weight: usize,
    weight_count: usize,
}

fn raw_state(bytes: &[u8], sections: &Sections, index: usize) -> Result<RawState, ResourceError> {
    let offset = sections
        .states_start
        .checked_add(
            index
                .checked_mul(STATE_BYTES)
                .ok_or(ResourceError::Sections)?,
        )
        .ok_or(ResourceError::Sections)?;
    Ok(RawState {
        key_offset: read_u32(bytes, offset)? as usize,
        key_bytes: read_u16(bytes, offset + 4)? as usize,
        rule: Rule::parse(read_u16(bytes, offset + 6)?)
            .ok_or(ResourceError::State("unknown rule id"))?,
        observations: read_u32(bytes, offset + 8)?,
        source_count: read_u32(bytes, offset + 12)?,
        policy_mask: read_u32(bytes, offset + 16)?,
        first_weight: read_u32(bytes, offset + 20)? as usize,
        weight_count: read_u32(bytes, offset + 24)? as usize,
    })
}

fn state_at<'a>(
    bytes: &'a [u8],
    sections: &Sections,
    index: usize,
) -> Result<StateView<'a>, ResourceError> {
    let record = raw_state(bytes, sections, index)?;
    let key_start = sections.pool_start + record.key_offset;
    let key_end = key_start + record.key_bytes;
    let key = std::str::from_utf8(&bytes[key_start..key_end]).map_err(|_| ResourceError::Utf8)?;
    let mut weights = [0_u32; 4];
    for (index, slot) in weights.iter_mut().take(record.weight_count).enumerate() {
        *slot = read_u32(
            bytes,
            sections.weights_start + (record.first_weight + index) * WEIGHT_BYTES,
        )?;
    }
    Ok(StateView {
        key,
        weights,
        variant_count: record.weight_count,
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, ResourceError> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or(ResourceError::Sections)?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ResourceError> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or(ResourceError::Sections)?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceError {
    Profile,
    Size,
    Integrity,
    Header,
    Sections,
    Metadata,
    Utf8,
    State(&'static str),
}

impl fmt::Display for ResourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(reason) => write!(formatter, "invalid text resource state: {reason}"),
            other => write!(formatter, "invalid text resource: {other:?}"),
        }
    }
}

impl std::error::Error for ResourceError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_resource_is_evidence_bound_and_zero_copy_addressable() {
        let resource = Resource::bundled().unwrap();
        assert_eq!(18, resource.state_count());
        assert_eq!(&BUNDLED_RESOURCE_SHA256, resource.sha256());
        let terminal = resource.state("T").unwrap();
        assert_eq!([3_885_922_792, 409_044_504, 0, 0], terminal.weights_array());
        assert!(resource.state("P").is_none());
    }

    #[test]
    fn longform_resource_is_separate_and_explicitly_experimental() {
        let resource = Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap();
        assert_eq!(
            TextSteganographyProfileId::ChineseLongform,
            resource.profile()
        );
        assert_eq!(LONGFORM_PROFILE_ID, resource.profile_id());
        assert_eq!(LONGFORM_POLICY_ID, resource.policy_id());
        assert_eq!(&LONGFORM_RESOURCE_SHA256, resource.sha256());
        assert_eq!(1, resource.state_count());
        assert_eq!(
            [1_u32 << 31, 1_u32 << 31, 0, 0],
            resource.state("I").unwrap().weights_array()
        );
        assert!(
            std::str::from_utf8(resource.bytes)
                .unwrap()
                .contains("S/G/H not evaluated")
        );
        assert_eq!(
            Err(ResourceError::Metadata),
            validate_longform_resource(br#"{"magic":"CVTXR101","schema":1,"profileId":"wrong"}"#)
        );
    }

    #[test]
    fn truncated_state_weights_are_rejected_before_distribution_sampling() {
        let mut bytes = BUNDLED_RESOURCE.to_vec();
        let metadata_bytes = read_u32(&bytes, 12).unwrap() as usize;
        let sections = Sections::parse(bytes.len(), Header::parse(&bytes).unwrap()).unwrap();
        let record = (0..Header::parse(&bytes).unwrap().state_count)
            .position(|index| raw_state(&bytes, &sections, index).unwrap().rule == Rule::Boundary)
            .unwrap();
        let offset = HEADER_BYTES + metadata_bytes + record * STATE_BYTES;
        bytes[offset + 24..offset + 28].copy_from_slice(&1_u32.to_le_bytes());
        let digest = Sha256::digest(&bytes).into();
        assert_eq!(
            Err(ResourceError::State(
                "state fields violate the approved profile"
            )),
            Resource::parse(&bytes, digest).map(|_| ())
        );
    }

    #[test]
    fn research_resource_and_tampering_are_rejected() {
        let research = include_bytes!(
            "../../../verification/text_steganography_rewrite_lab/resources/tech_status_rewrite_zh_en_v2.cvtr"
        );
        let research_sha: [u8; 32] = Sha256::digest(research).into();
        assert_eq!(
            Err(ResourceError::Header),
            Resource::parse(research, research_sha).map(|_| ())
        );

        let mut tampered = BUNDLED_RESOURCE.to_vec();
        let metadata_bytes = read_u32(&tampered, 12).unwrap() as usize;
        let state_count = read_u32(&tampered, 16).unwrap() as usize;
        let first_weight = HEADER_BYTES + metadata_bytes + state_count * STATE_BYTES;
        tampered[first_weight] ^= 1;
        assert_eq!(
            Err(ResourceError::Integrity),
            Resource::parse(&tampered, BUNDLED_RESOURCE_SHA256).map(|_| ())
        );
        let tampered_sha: [u8; 32] = Sha256::digest(&tampered).into();
        assert!(matches!(
            Resource::parse(&tampered, tampered_sha),
            Err(ResourceError::State(_))
        ));
    }
}
