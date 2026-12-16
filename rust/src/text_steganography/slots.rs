use std::collections::BTreeMap;
use std::fmt;

use super::resource::{Rule, TextSteganographyProfileId};

const PREFIXES: &[&str] = &[
    "build", "chore", "ci", "docs", "feat", "fix", "perf", "refactor", "style", "test",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) rule: Rule,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) variant_id: usize,
    pub(crate) identity: String,
    pub(crate) contexts: Vec<String>,
    seed: SlotSeed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SlotSeed {
    Boundary {
        orientation: &'static str,
        shape: &'static str,
    },
    Prefix {
        prefix_type: String,
        scope: &'static str,
    },
    Terminal,
    Indent,
}

impl Rule {
    pub(crate) const fn variants(self) -> &'static [&'static str] {
        match self {
            Self::Boundary => &["", " "],
            Self::Prefix => &[":", ": ", "：", "： "],
            Self::Terminal => &["", "。"],
            Self::Indent => &["　", "　　"],
        }
    }

    const fn canonical(self) -> &'static str {
        match self {
            Self::Prefix => ":",
            Self::Boundary | Self::Terminal => "",
            Self::Indent => "　",
        }
    }
}

pub(crate) fn extract_slots(
    text: &str,
    profile: TextSteganographyProfileId,
) -> Result<(String, Vec<Slot>), SlotError> {
    match profile {
        TextSteganographyProfileId::TechnicalStatus => extract_technical_slots(text),
        TextSteganographyProfileId::ChineseLongform => extract_longform_slots(text),
    }
}

fn extract_technical_slots(text: &str) -> Result<(String, Vec<Slot>), SlotError> {
    let scalars: Vec<char> = text.chars().collect();
    let prefix = prefix_slot(text);
    let mut slots = boundary_slots(&scalars);
    if let Some(value) = prefix.clone() {
        slots.push(value);
    }
    if let Some(value) = terminal_slot(&scalars) {
        slots.push(value);
    }
    slots.sort_by_key(|slot| (slot.start, slot.end, slot.rule as u16));
    let canonical = canonicalize(&scalars, &slots)?;
    if !all_variants_fit_profile(&canonical, &slots) {
        slots.clear();
    }
    decorate(&scalars, canonical, slots, prefix.is_some())
}

fn extract_longform_slots(text: &str) -> Result<(String, Vec<Slot>), SlotError> {
    let scalars: Vec<char> = text.chars().collect();
    let indent = scalars.iter().take_while(|scalar| **scalar == '　').count();
    if !(1..=2).contains(&indent)
        || indent == scalars.len()
        || !scalars[indent..].iter().any(|scalar| is_han(*scalar))
    {
        return Ok((text.to_owned(), Vec::new()));
    }
    let slot = Slot {
        rule: Rule::Indent,
        start: 0,
        end: indent,
        variant_id: indent - 1,
        identity: "3:0".to_owned(),
        contexts: vec!["I".to_owned()],
        seed: SlotSeed::Indent,
    };
    let canonical = canonicalize(&scalars, std::slice::from_ref(&slot))?;
    if Rule::Indent
        .variants()
        .iter()
        .any(|variant| canonical.len() - Rule::Indent.canonical().len() + variant.len() > 400)
    {
        return Ok((text.to_owned(), Vec::new()));
    }
    Ok((canonical, vec![slot]))
}

pub(crate) fn apply_variant(
    text: &str,
    slot: &Slot,
    variant_id: usize,
) -> Result<String, SlotError> {
    let variant = slot
        .rule
        .variants()
        .get(variant_id)
        .ok_or(SlotError::Variant)?;
    let scalars: Vec<char> = text.chars().collect();
    let mut output = String::with_capacity(text.len() + variant.len());
    output.extend(&scalars[..slot.start]);
    output.push_str(variant);
    output.extend(&scalars[slot.end..]);
    Ok(output)
}

fn prefix_slot(text: &str) -> Option<Slot> {
    let matched = PREFIXES
        .iter()
        .find_map(|prefix| parse_prefix(text, prefix))?;
    let start = text[..matched.separator_start].chars().count();
    let end = text[..matched.separator_end].chars().count();
    let separator = &text[matched.separator_start..matched.separator_end];
    let variant_id = Rule::Prefix
        .variants()
        .iter()
        .position(|variant| *variant == separator)?;
    Some(Slot {
        rule: Rule::Prefix,
        start,
        end,
        variant_id,
        identity: String::new(),
        contexts: Vec::new(),
        seed: SlotSeed::Prefix {
            prefix_type: matched.prefix.to_owned(),
            scope: matched.scope,
        },
    })
}

struct PrefixMatch<'a> {
    prefix: &'a str,
    scope: &'static str,
    separator_start: usize,
    separator_end: usize,
}

fn parse_prefix<'a>(text: &str, prefix: &'a str) -> Option<PrefixMatch<'a>> {
    let mut cursor = prefix.len();
    if !text.starts_with(prefix) {
        return None;
    }
    let mut scope = "plain";
    if text[cursor..].starts_with('(') {
        let closing = text[cursor + 1..].find(')')? + cursor + 1;
        let value = &text[cursor + 1..closing];
        if value.is_empty()
            || value.len() > 24
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        {
            return None;
        }
        scope = "scope";
        cursor = closing + 1;
    }
    let separator = [": ", ":", "： ", "："]
        .iter()
        .find(|candidate| text[cursor..].starts_with(**candidate))?;
    Some(PrefixMatch {
        prefix,
        scope,
        separator_start: cursor,
        separator_end: cursor + separator.len(),
    })
}

fn terminal_slot(scalars: &[char]) -> Option<Slot> {
    let last = *scalars.last()?;
    let (start, variant_id) = if last == '。' {
        (scalars.len() - 1, 1)
    } else if matches!(
        last,
        '.' | '!' | '?' | '！' | '？' | ',' | '，' | ';' | '；' | ':' | '：'
    ) {
        return None;
    } else {
        (scalars.len(), 0)
    };
    Some(Slot {
        rule: Rule::Terminal,
        start,
        end: scalars.len(),
        variant_id,
        identity: String::new(),
        contexts: Vec::new(),
        seed: SlotSeed::Terminal,
    })
}

fn boundary_slots(scalars: &[char]) -> Vec<Slot> {
    let mut slots = Vec::new();
    for index in 1..scalars.len() {
        let candidate = if scalars[index] == ' ' && index + 1 < scalars.len() {
            make_boundary(scalars, index - 1, index, index + 1, index + 1)
        } else if scalars[index - 1] != ' ' && scalars[index] != ' ' {
            make_boundary(scalars, index - 1, index, index, index)
        } else {
            None
        };
        if let Some(slot) = candidate {
            slots.push(slot);
        }
    }
    slots
}

fn make_boundary(
    scalars: &[char],
    left: usize,
    start: usize,
    end: usize,
    right: usize,
) -> Option<Slot> {
    let (orientation, token) = if is_han(scalars[left]) && is_technical(scalars[right]) {
        ("hl", technical_run(scalars, right, 1))
    } else if is_technical(scalars[left]) && is_han(scalars[right]) {
        ("lh", technical_run(scalars, left, -1))
    } else {
        return None;
    };
    if !token.chars().any(|scalar| scalar.is_ascii_alphabetic()) {
        return None;
    }
    Some(Slot {
        rule: Rule::Boundary,
        start,
        end,
        variant_id: usize::from(end > start),
        identity: String::new(),
        contexts: Vec::new(),
        seed: SlotSeed::Boundary {
            orientation,
            shape: token_shape(&token),
        },
    })
}

fn technical_run(scalars: &[char], start: usize, direction: isize) -> String {
    let mut cursor = start as isize;
    let mut token = Vec::new();
    while cursor >= 0 && (cursor as usize) < scalars.len() && is_technical(scalars[cursor as usize])
    {
        token.push(scalars[cursor as usize]);
        cursor += direction;
    }
    if direction < 0 {
        token.reverse();
    }
    token.into_iter().collect()
}

fn token_shape(token: &str) -> &'static str {
    let letters: String = token.chars().filter(char::is_ascii_alphabetic).collect();
    if token.chars().any(|scalar| scalar.is_ascii_digit()) && !letters.is_empty() {
        "version"
    } else if token.contains('_') {
        "snake"
    } else if token.contains('-') {
        "kebab"
    } else if letters.chars().all(|scalar| scalar.is_ascii_uppercase()) {
        "upper"
    } else if letters.chars().all(|scalar| scalar.is_ascii_lowercase()) {
        "lower"
    } else if letters.starts_with(char::is_lowercase)
        && letters
            .chars()
            .skip(1)
            .any(|scalar| scalar.is_ascii_uppercase())
    {
        "camel"
    } else {
        "mixed"
    }
}

fn canonicalize(scalars: &[char], slots: &[Slot]) -> Result<String, SlotError> {
    let mut output = String::new();
    let mut cursor = 0_usize;
    for slot in slots {
        if slot.start < cursor {
            return Err(SlotError::Overlap);
        }
        output.extend(&scalars[cursor..slot.start]);
        output.push_str(slot.rule.canonical());
        cursor = slot.end;
    }
    output.extend(&scalars[cursor..]);
    Ok(output)
}

fn all_variants_fit_profile(canonical: &str, slots: &[Slot]) -> bool {
    let mut minimum = canonical.chars().count();
    let mut maximum = minimum;
    for slot in slots {
        let canonical_length = slot.rule.canonical().chars().count();
        let lengths = slot
            .rule
            .variants()
            .iter()
            .map(|variant| variant.chars().count());
        minimum += lengths.clone().min().unwrap_or(0) - canonical_length;
        maximum += lengths.max().unwrap_or(0) - canonical_length;
    }
    minimum >= 10 && maximum <= 100
}

fn decorate(
    scalars: &[char],
    canonical: String,
    mut slots: Vec<Slot>,
    conventional: bool,
) -> Result<(String, Vec<Slot>), SlotError> {
    let length = length_bucket(canonical.chars().count());
    let style = if conventional {
        "conventional"
    } else {
        "freeform"
    };
    let boundaries: Vec<usize> = slots
        .iter()
        .enumerate()
        .filter_map(|(index, slot)| (slot.rule == Rule::Boundary).then_some(index))
        .collect();
    let mut ordinals = BTreeMap::<u16, usize>::new();
    for index in 0..slots.len() {
        let rule_id = slots[index].rule as u16;
        let ordinal = *ordinals.entry(rule_id).or_default();
        ordinals.insert(rule_id, ordinal + 1);
        slots[index].identity = format!("{rule_id}:{ordinal}");
        slots[index].contexts = slot_contexts(
            scalars,
            &canonical,
            &slots,
            index,
            &boundaries,
            style,
            length,
        );
    }
    Ok((canonical, slots))
}

fn slot_contexts(
    scalars: &[char],
    canonical: &str,
    slots: &[Slot],
    index: usize,
    boundaries: &[usize],
    style: &str,
    length: &str,
) -> Vec<String> {
    match &slots[index].seed {
        SlotSeed::Boundary { orientation, shape } => {
            boundary_contexts(slots, index, boundaries, orientation, shape, style, length)
        }
        SlotSeed::Prefix { prefix_type, scope } => {
            prefix_contexts(scalars, &slots[index], prefix_type, scope, length)
        }
        SlotSeed::Terminal => terminal_contexts(scalars, canonical, style, length),
        SlotSeed::Indent => vec!["I".to_owned()],
    }
}

fn boundary_contexts(
    slots: &[Slot],
    current: usize,
    boundaries: &[usize],
    orientation: &str,
    shape: &str,
    style: &str,
    length: &str,
) -> Vec<String> {
    let ordinal = boundaries
        .iter()
        .position(|candidate| *candidate == current)
        .unwrap_or(0);
    let position = if ordinal == 0 {
        "first"
    } else if ordinal + 1 == boundaries.len() {
        "last"
    } else {
        "middle"
    };
    let other = other_boundary_style(slots, current);
    vec![
        format!("B|{orientation}|{shape}|{style}|{length}|{position}|{other}"),
        format!("B|{orientation}|{shape}|{style}|{other}"),
        format!("B|{orientation}|{style}|{other}"),
        format!("B|{orientation}|{style}"),
        format!("B|{orientation}"),
        "B".to_owned(),
    ]
}

fn other_boundary_style(slots: &[Slot], current: usize) -> &'static str {
    let variants: Vec<usize> = slots
        .iter()
        .enumerate()
        .filter_map(|(index, slot)| {
            (index != current && slot.rule == Rule::Boundary).then_some(slot.variant_id)
        })
        .collect();
    if variants.is_empty() {
        "unknown"
    } else if variants.iter().all(|variant| *variant == 0) {
        "compact"
    } else if variants.iter().all(|variant| *variant == 1) {
        "spaced"
    } else {
        "mixed"
    }
}

fn prefix_contexts(
    scalars: &[char],
    slot: &Slot,
    prefix_type: &str,
    scope: &str,
    length: &str,
) -> Vec<String> {
    let first = scalars[slot.end..]
        .iter()
        .find(|scalar| **scalar != ' ')
        .copied()
        .map(script)
        .unwrap_or("other");
    vec![
        format!("P|{prefix_type}|{scope}|{first}|{length}"),
        format!("P|{prefix_type}|{scope}|{first}"),
        format!("P|{prefix_type}|{scope}"),
        format!("P|{prefix_type}"),
        "P".to_owned(),
    ]
}

fn terminal_contexts(scalars: &[char], canonical: &str, style: &str, length: &str) -> Vec<String> {
    let last = canonical.chars().last().map(script).unwrap_or("other");
    let internal = if scalars
        .iter()
        .take(scalars.len().saturating_sub(1))
        .any(|scalar| matches!(scalar, '，' | ',' | '；' | ';'))
    {
        "punct"
    } else {
        "plain"
    };
    vec![
        format!("T|{style}|{last}|{length}|{internal}"),
        format!("T|{style}|{last}|{length}"),
        format!("T|{style}|{last}"),
        format!("T|{style}"),
        "T".to_owned(),
    ]
}

fn length_bucket(length: usize) -> &'static str {
    if length < 24 {
        "short"
    } else if length < 48 {
        "medium"
    } else {
        "long"
    }
}

fn script(scalar: char) -> &'static str {
    if is_han(scalar) {
        "han"
    } else if scalar.is_ascii_alphabetic() {
        "latin"
    } else {
        "other"
    }
}

pub(crate) fn is_han(scalar: char) -> bool {
    matches!(u32::from(scalar), 0x3400..=0x4dbf | 0x4e00..=0x9fff)
}

fn is_technical(scalar: char) -> bool {
    scalar.is_ascii_alphanumeric() || matches!(scalar, '_' | '.' | '+' | '-' | '/')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotError {
    Overlap,
    Variant,
}

impl fmt::Display for SlotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for SlotError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_surface_variant_preserves_canonical_identity() {
        let text = "fix(api): 修复API 解析边界。";
        let (canonical, slots) =
            extract_slots(text, TextSteganographyProfileId::TechnicalStatus).unwrap();
        let identities: Vec<_> = slots
            .iter()
            .map(|slot| (slot.rule, slot.identity.clone()))
            .collect();
        for slot in &slots {
            for variant in 0..slot.rule.variant_count() {
                let output = apply_variant(text, slot, variant).unwrap();
                let (parsed, reparsed_slots) =
                    extract_slots(&output, TextSteganographyProfileId::TechnicalStatus).unwrap();
                assert_eq!(canonical, parsed);
                assert_eq!(
                    identities,
                    reparsed_slots
                        .iter()
                        .map(|item| (item.rule, item.identity.clone()))
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn conventional_prefix_parser_is_exact_and_bounded() {
        for separator in [":", ": ", "：", "： "] {
            let text = format!("fix(core){separator}修复API边界逻辑");
            let (_, slots) =
                extract_slots(&text, TextSteganographyProfileId::TechnicalStatus).unwrap();
            assert!(slots.iter().any(|slot| slot.rule == Rule::Prefix));
        }
        let too_long = format!("fix({}):修复API边界逻辑", "a".repeat(25));
        assert!(
            extract_slots(&too_long, TextSteganographyProfileId::TechnicalStatus)
                .unwrap()
                .1
                .iter()
                .all(|slot| slot.rule != Rule::Prefix)
        );
    }

    #[test]
    fn phase1_golden_canonical_forms_match() {
        let cases = [
            (
                "fix(api): 修复 API解析边界逻辑",
                "fix(api):修复API解析边界逻辑",
            ),
            ("优化 HTTP 客户端逻辑", "优化HTTP客户端逻辑"),
            ("处理abc混合文本!", "处理abc混合文本!"),
            ("docs：更新API使用说明。", "docs:更新API使用说明"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                expected,
                extract_slots(input, TextSteganographyProfileId::TechnicalStatus)
                    .unwrap()
                    .0
            );
        }
    }

    #[test]
    fn equivalence_class_respects_profile_edges() {
        assert!(
            extract_slots(
                "修复 API边界逻辑",
                TextSteganographyProfileId::TechnicalStatus
            )
            .unwrap()
            .1
            .is_empty()
        );
        let maximum = format!("修复{}边界", "a".repeat(96));
        assert_eq!(100, maximum.chars().count());
        assert!(
            extract_slots(&maximum, TextSteganographyProfileId::TechnicalStatus)
                .unwrap()
                .1
                .is_empty()
        );
    }

    #[test]
    fn technical_variants_preserve_emission_identity() {
        let text = "fix(api): 修复 API解析边界逻辑";
        let (canonical, slots) =
            extract_slots(text, TextSteganographyProfileId::TechnicalStatus).unwrap();
        let model = super::super::rewrite::RewriteModel::new(
            super::super::resource::Resource::bundled().unwrap(),
        );
        let mut eligible = 0;
        for selector in 0..slots.len() as u64 {
            let prepared = model.prepare(model.parse(text).unwrap(), selector);
            let Some((slot, _)) = prepared.eligible() else {
                continue;
            };
            eligible += 1;
            for variant in 0..slot.rule.variant_count() {
                let output = model.emit_verified(&prepared, selector, variant).unwrap();
                let (recovered, recovered_slots) =
                    extract_slots(&output, TextSteganographyProfileId::TechnicalStatus).unwrap();
                assert_eq!(canonical, recovered);
                assert!(recovered_slots.iter().any(|candidate| {
                    candidate.identity == slot.identity && candidate.variant_id == variant
                }));
            }
        }
        assert!(eligible > 0);
    }

    #[test]
    fn longform_indent_variants_preserve_canonical_identity() {
        for value in ["　宝玉走进院中。", "　　宝玉走进院中。"] {
            let (canonical, slots) =
                extract_slots(value, TextSteganographyProfileId::ChineseLongform).unwrap();
            assert_eq!("　宝玉走进院中。", canonical);
            assert_eq!(1, slots.len());
            for variant in 0..2 {
                let output = apply_variant(value, &slots[0], variant).unwrap();
                let (recovered, recovered_slots) =
                    extract_slots(&output, TextSteganographyProfileId::ChineseLongform).unwrap();
                assert_eq!(canonical, recovered);
                assert_eq!(slots[0].identity, recovered_slots[0].identity);
                assert_eq!(variant, recovered_slots[0].variant_id);
            }
        }
    }
}
