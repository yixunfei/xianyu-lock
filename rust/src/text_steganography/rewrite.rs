use std::fmt;

use sha2::{Digest, Sha256};
use unicode_normalization::is_nfc;

use super::resource::{Resource, StateView, TextSteganographyProfileId};
use super::slots::{Slot, SlotError, apply_variant, extract_slots, is_han};

const SURFACE_FINGERPRINT_DOMAIN: &[u8] = b"cvt/text-steganography/surface-fingerprint/v1\0";

pub(crate) struct RewriteModel<'a> {
    resource: Resource<'a>,
}

impl<'a> RewriteModel<'a> {
    pub(crate) const fn new(resource: Resource<'a>) -> Self {
        Self { resource }
    }

    pub(crate) const fn resource(&self) -> &Resource<'a> {
        &self.resource
    }

    pub(crate) fn parse<'text>(
        &self,
        text: &'text str,
    ) -> Result<ParsedCarrier<'text>, CarrierError> {
        validate_text(text, self.resource.profile())?;
        let (canonical, slots) = extract_slots(text, self.resource.profile())?;
        Ok(ParsedCarrier {
            input: text,
            canonical,
            slots,
        })
    }

    pub(crate) fn prepare<'text>(
        &self,
        parsed: ParsedCarrier<'text>,
        selector: u64,
    ) -> PreparedCarrier<'text, 'a> {
        let candidates: Vec<Slot> = parsed
            .slots
            .into_iter()
            .filter(|slot| slot.rule.mask() & self.resource.policy_rule_mask() != 0)
            .collect();
        let selected = if candidates.is_empty() {
            None
        } else {
            let index = (selector % candidates.len() as u64) as usize;
            Some(candidates[index].clone())
        };
        let state = selected.as_ref().and_then(|slot| {
            slot.contexts
                .iter()
                .find_map(|key| self.resource.state(key))
        });
        PreparedCarrier {
            input: parsed.input,
            canonical: parsed.canonical,
            selected,
            state,
        }
    }

    pub(crate) fn capacity_weight(&self, text: &str) -> Result<Option<u32>, CarrierError> {
        let parsed = self.parse(text)?;
        let candidates: Vec<Slot> = parsed
            .slots
            .into_iter()
            .filter(|slot| slot.rule.mask() & self.resource.policy_rule_mask() != 0)
            .collect();
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut worst_weight = 0_u32;
        for slot in candidates {
            // Every candidate is reachable by the keyed selector. If any selected
            // branch lacks a state, no positive conservative capacity is available.
            let Some(state) = slot
                .contexts
                .iter()
                .find_map(|key| self.resource.state(key))
            else {
                return Ok(None);
            };
            let state_max = state.weights_array()[..state.variant_count()]
                .iter()
                .copied()
                .max()
                .ok_or(CarrierError::ParseInstability)?;
            worst_weight = worst_weight.max(state_max);
        }
        Ok(Some(worst_weight))
    }

    pub(crate) fn emit_verified(
        &self,
        prepared: &PreparedCarrier<'_, 'a>,
        selector: u64,
        emitted_variant: usize,
    ) -> Result<String, CarrierError> {
        let selected = prepared
            .selected
            .as_ref()
            .ok_or(CarrierError::ParseInstability)?;
        let expected_state = prepared.state.ok_or(CarrierError::ParseInstability)?;
        let output = apply_variant(prepared.input, selected, emitted_variant)?;
        let parsed = self.parse(&output)?;
        let recovered = self.prepare(parsed, selector);
        let stable = recovered.canonical == prepared.canonical
            && recovered
                .selected
                .as_ref()
                .map(|slot| slot.identity.as_str())
                == Some(selected.identity.as_str())
            && recovered.state.map(StateView::key) == Some(expected_state.key())
            && recovered.selected.as_ref().map(|slot| slot.variant_id) == Some(emitted_variant);
        if !stable {
            return Err(CarrierError::ParseInstability);
        }
        Ok(output)
    }

    pub(crate) fn surface_fingerprint<'text>(
        &self,
        parsed: ParsedCarrier<'text>,
        selector: u64,
        carrier_index: usize,
    ) -> [u8; 32] {
        let candidates: Vec<usize> = parsed
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.rule.mask() & self.resource.policy_rule_mask() != 0)
            .map(|(index, _)| index)
            .collect();
        let selected_index = candidates
            .get((selector % candidates.len().max(1) as u64) as usize)
            .copied()
            .filter(|index| {
                parsed.slots[*index]
                    .contexts
                    .iter()
                    .any(|key| self.resource.state(key).is_some())
            });
        let mut digest = Sha256::new();
        digest.update(SURFACE_FINGERPRINT_DOMAIN);
        digest.update((carrier_index as u64).to_le_bytes());
        append_digest_field(&mut digest, parsed.canonical.as_bytes());
        digest.update((parsed.slots.len() as u32).to_le_bytes());
        for (index, slot) in parsed.slots.iter().enumerate() {
            digest.update((index as u32).to_le_bytes());
            digest.update((slot.rule as u16).to_le_bytes());
            append_digest_field(&mut digest, slot.identity.as_bytes());
            if selected_index == Some(index) {
                digest.update(u64::MAX.to_le_bytes());
            } else {
                digest.update((slot.variant_id as u64).to_le_bytes());
            }
        }
        digest.finalize().into()
    }
}

pub(crate) struct ParsedCarrier<'a> {
    pub(crate) input: &'a str,
    pub(crate) canonical: String,
    slots: Vec<Slot>,
}

pub(crate) struct PreparedCarrier<'text, 'resource> {
    pub(crate) input: &'text str,
    pub(crate) canonical: String,
    pub(crate) selected: Option<Slot>,
    pub(crate) state: Option<StateView<'resource>>,
}

fn append_digest_field(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u32).to_le_bytes());
    digest.update(value);
}

impl PreparedCarrier<'_, '_> {
    pub(crate) fn eligible(&self) -> Option<(&Slot, StateView<'_>)> {
        self.selected.as_ref().zip(self.state)
    }
}

fn validate_text(text: &str, profile: TextSteganographyProfileId) -> Result<(), CarrierError> {
    if !is_nfc(text) {
        return Err(CarrierError::NotNfc);
    }
    if profile == TextSteganographyProfileId::ChineseLongform {
        return validate_longform_text(text);
    }
    if !(10..=100).contains(&text.chars().count()) {
        return Err(CarrierError::Length);
    }
    if text.trim_matches(' ') != text
        || text.contains("  ")
        || text
            .chars()
            .any(|scalar| scalar.is_whitespace() && scalar != ' ')
    {
        return Err(CarrierError::Whitespace);
    }
    if text.contains('`') || text.chars().any(forbidden_scalar) {
        return Err(CarrierError::UnicodePolicy);
    }
    if !text.chars().any(is_han) || !text.chars().any(|scalar| scalar.is_ascii_alphabetic()) {
        return Err(CarrierError::NotMixed);
    }
    Ok(())
}

fn validate_longform_text(text: &str) -> Result<(), CarrierError> {
    let indent = text.chars().take_while(|scalar| *scalar == '　').count();
    if !(1..=2).contains(&indent)
        || text.chars().count() == indent
        || text.len() + usize::from(indent == 1) * '　'.len_utf8() > 400
    {
        return Err(CarrierError::Length);
    }
    if !text.chars().skip(indent).any(is_han) {
        return Err(CarrierError::NotMixed);
    }
    if text.contains('`') || text.chars().any(forbidden_scalar) {
        return Err(CarrierError::UnicodePolicy);
    }
    if text
        .chars()
        .skip(indent)
        .any(|scalar| scalar.is_whitespace() && scalar != ' ' && scalar != '　')
    {
        return Err(CarrierError::Whitespace);
    }
    Ok(())
}

fn forbidden_scalar(scalar: char) -> bool {
    let value = u32::from(scalar);
    scalar.is_control()
        || matches!(
            value,
            0x0300..=0x036f
                | 0x1ab0..=0x1aff
                | 0x1dc0..=0x1dff
                | 0x20d0..=0x20ff
                | 0xfe20..=0xfe2f
        )
        || matches!(
            value,
            0x200b..=0x200f
                | 0x202a..=0x202e
                | 0x2060..=0x206f
                | 0xfeff
                | 0xfe00..=0xfe0f
                | 0xe0100..=0xe01ef
                | 0xe000..=0xf8ff
        )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarrierError {
    NotNfc,
    Length,
    NotMixed,
    UnicodePolicy,
    Whitespace,
    ParseInstability,
    SurfaceSlot,
}

impl fmt::Display for CarrierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SurfaceSlot => formatter.write_str("surface slot processing failed"),
            other => write!(formatter, "carrier rejected: {other:?}"),
        }
    }
}

impl std::error::Error for CarrierError {}

impl From<SlotError> for CarrierError {
    fn from(_error: SlotError) -> Self {
        Self::SurfaceSlot
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_rejects_unstable_unicode_and_whitespace() {
        assert_eq!(
            Err(CarrierError::NotNfc),
            validate_text(
                "fix: cafe\u{301} 修复边界",
                TextSteganographyProfileId::TechnicalStatus,
            )
        );
        assert_eq!(
            Err(CarrierError::UnicodePolicy),
            validate_text(
                "fix: 修复\u{200b}API 边界",
                TextSteganographyProfileId::TechnicalStatus,
            )
        );
        assert_eq!(
            Err(CarrierError::Whitespace),
            validate_text(
                "fix: 修复  API 边界",
                TextSteganographyProfileId::TechnicalStatus,
            )
        );
    }

    #[test]
    fn policy_resolution_continues_past_absent_sparse_contexts() {
        let model = RewriteModel::new(Resource::bundled().unwrap());
        let parsed = model.parse("处理abc混合文本!").unwrap();
        let boundary_index = parsed
            .slots
            .iter()
            .position(|slot| slot.rule == super::super::resource::Rule::Boundary)
            .unwrap();
        let prepared = model.prepare(parsed, boundary_index as u64);
        let (_, state) = prepared.eligible().unwrap();
        assert!(state.key().starts_with("B|"));
    }

    #[test]
    fn capacity_bound_covers_every_selectable_slot() {
        let model = RewriteModel::new(Resource::bundled().unwrap());
        let text = "fix: 修复 Xyzzy 文本边界";
        let parsed = model.parse(text).unwrap();
        let mut resolved = 0_usize;
        let mut unresolved = 0_usize;
        for selector in 0..parsed.slots.len() as u64 {
            if model
                .prepare(model.parse(text).unwrap(), selector)
                .state
                .is_some()
            {
                resolved += 1;
            } else {
                unresolved += 1;
            }
        }
        assert!(resolved > 0, "fixture needs a reachable resolved slot");
        assert!(unresolved > 0, "fixture needs a reachable unresolved slot");
        assert_eq!(None, model.capacity_weight(text).unwrap());
    }

    #[test]
    fn selector_uses_all_u64_bits_before_platform_index_conversion() {
        let model = RewriteModel::new(Resource::bundled().unwrap());
        let parsed = model.parse("fix(api): 修复 API解析边界逻辑").unwrap();
        let expected = (u64::MAX % parsed.slots.len() as u64) as usize;
        let expected_identity = parsed.slots[expected].identity.clone();
        let prepared = model.prepare(parsed, u64::MAX);
        assert_eq!(
            Some(expected_identity.as_str()),
            prepared
                .selected
                .as_ref()
                .map(|slot| slot.identity.as_str())
        );
    }

    #[test]
    fn surface_fingerprint_excludes_selected_variant_but_binds_other_variants() {
        let model = RewriteModel::new(Resource::bundled().unwrap());
        let text = "fix(api): 修复 API解析边界逻辑";
        let parsed = model.parse(text).unwrap();
        let eligible: Vec<usize> = parsed
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| {
                slot.rule.mask() & model.resource.policy_rule_mask() != 0
                    && slot
                        .contexts
                        .iter()
                        .any(|key| model.resource.state(key).is_some())
            })
            .map(|(index, _)| index)
            .collect();
        assert!(eligible.len() >= 2);
        let candidates: Vec<usize> = parsed
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.rule.mask() & model.resource.policy_rule_mask() != 0)
            .map(|(index, _)| index)
            .collect();
        let selector = candidates
            .iter()
            .position(|index| *index == eligible[0])
            .unwrap() as u64;

        let selected = parsed.slots[eligible[0]].clone();
        let selected_variant = (selected.variant_id + 1) % selected.rule.variant_count();
        let selected_output = apply_variant(text, &selected, selected_variant).unwrap();
        assert_eq!(
            model.surface_fingerprint(model.parse(text).unwrap(), selector, 0),
            model.surface_fingerprint(model.parse(&selected_output).unwrap(), selector, 0)
        );

        let other = parsed.slots[eligible[1]].clone();
        let other_variant = (other.variant_id + 1) % other.rule.variant_count();
        let other_output = apply_variant(text, &other, other_variant).unwrap();
        assert_ne!(
            model.surface_fingerprint(model.parse(text).unwrap(), selector, 0),
            model.surface_fingerprint(model.parse(&other_output).unwrap(), selector, 0)
        );
    }
}
