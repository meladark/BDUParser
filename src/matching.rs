use std::{cmp::Ordering, fmt};

use unicode_normalization::UnicodeNormalization;

use crate::{bdu::Component as BduComponent, cyclonedx::BomComponent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidateSource {
    Bdu,
    BduVersion,
    BduVendor,
    Sbom,
    SbomGroup,
    SbomPurl,
}

impl CandidateSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Bdu => "bdu_name",
            Self::BduVersion => "bdu_version_name",
            Self::BduVendor => "bdu_vendor_name",
            Self::Sbom => "sbom_name",
            Self::SbomGroup => "sbom_group_name",
            Self::SbomPurl => "sbom_purl_name",
        }
    }
}

impl fmt::Display for CandidateSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str((*self).as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NameCandidate {
    pub(crate) raw: String,
    pub(crate) normalized: String,
    pub(crate) source: CandidateSource,
}

pub(crate) fn normalize_name(value: &str) -> String {
    let mut normalized = String::new();
    let mut pending_space = false;

    for character in value.nfkc().flat_map(char::to_lowercase) {
        if character.is_whitespace() {
            pending_space = true;
            continue;
        }

        if pending_space && !normalized.is_empty() {
            normalized.push(' ');
        }
        pending_space = false;
        normalized.push(match character {
            '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}' => '-',
            character => character,
        });
    }

    normalized
}

pub(crate) fn bdu_range_candidates(record: &BduComponent, range_name: &str) -> Vec<NameCandidate> {
    let mut candidates = Vec::new();
    if record.versions.is_empty() {
        add_candidate(&mut candidates, range_name, CandidateSource::Bdu);
    } else {
        add_candidate(&mut candidates, range_name, CandidateSource::BduVersion);
    }
    if let Some(vendors) = &record.vendors {
        for vendor in vendors {
            add_candidate(
                &mut candidates,
                &format!("{vendor}/{range_name}"),
                CandidateSource::BduVendor,
            );
        }
    }
    candidates
}

pub(crate) fn sbom_name_candidates(component: &BomComponent) -> Vec<NameCandidate> {
    let mut candidates = Vec::new();
    add_candidate(&mut candidates, &component.name, CandidateSource::Sbom);

    if let Some(group) = &component.group {
        add_candidate(
            &mut candidates,
            &format!("{group}/{}", component.name),
            CandidateSource::SbomGroup,
        );
    }

    for package_name in purl_package_names(component.purl.as_deref()) {
        add_candidate(&mut candidates, &package_name, CandidateSource::SbomPurl);
    }

    candidates
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VersionToken {
    Number(u64),
    Text(String),
    Separator(char),
}

pub(crate) fn compare_versions(left: &str, right: &str) -> Option<Ordering> {
    let (left_epoch, left) = parse_epoch(parse_version_tokens(left)?)?;
    let (right_epoch, right) = parse_epoch(parse_version_tokens(right)?)?;
    Some(left_epoch.cmp(&right_epoch).then_with(|| {
        compare_version_tokens(
            &normalize_version_tokens(left),
            &normalize_version_tokens(right),
        )
    }))
}

pub(crate) fn version_matches(
    component_version: Option<&str>,
    from_version: Option<&str>,
    to_version: Option<&str>,
    only_version: Option<&str>,
    inclusive: bool,
) -> bool {
    if let Some(only_version) = only_version {
        return component_version == Some(only_version);
    }
    if from_version.is_none() && to_version.is_none() {
        return true;
    }
    let Some(component_version) = component_version else {
        return false;
    };

    if let Some(from_version) = from_version
        && compare_versions(component_version, from_version)
            .is_none_or(|ordering| ordering == Ordering::Less)
    {
        return false;
    }
    if let Some(to_version) = to_version {
        let Some(ordering) = compare_versions(component_version, to_version) else {
            return false;
        };
        if ordering == Ordering::Greater || (!inclusive && ordering == Ordering::Equal) {
            return false;
        }
    }
    true
}

fn parse_version_tokens(version: &str) -> Option<Vec<VersionToken>> {
    if version != version.trim() {
        return None;
    }
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    if version.is_empty() || !version.chars().next()?.is_ascii_digit() {
        return None;
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut current_is_digit = None;
    let mut parenthesis_depth = 0;
    for character in version.chars() {
        if character.is_ascii_digit() {
            if current_is_digit == Some(false) {
                tokens.push(VersionToken::Text(std::mem::take(&mut current)));
            }
            current_is_digit = Some(true);
            current.push(character);
        } else if character.is_ascii_alphabetic() {
            if current_is_digit == Some(true) {
                tokens.push(VersionToken::Number(current.parse().ok()?));
                current.clear();
            }
            current_is_digit = Some(false);
            current.push(character.to_ascii_lowercase());
        } else if matches!(
            character,
            '.' | '-' | '_' | '+' | ':' | '~' | '(' | ')' | '–' | '—'
        ) {
            if character == '(' {
                parenthesis_depth += 1;
            } else if character == ')' {
                if parenthesis_depth == 0 {
                    return None;
                }
                parenthesis_depth -= 1;
            }
            if current.is_empty() {
                return None;
            }
            if current_is_digit == Some(true) {
                tokens.push(VersionToken::Number(current.parse().ok()?));
            } else {
                tokens.push(VersionToken::Text(std::mem::take(&mut current)));
            }
            tokens.push(VersionToken::Separator(character));
            current_is_digit = None;
            current.clear();
        } else {
            return None;
        }
    }
    if !current.is_empty() {
        if current_is_digit == Some(true) {
            tokens.push(VersionToken::Number(current.parse().ok()?));
        } else {
            tokens.push(VersionToken::Text(current));
        }
    }
    if parenthesis_depth != 0 {
        return None;
    }
    if matches!(tokens.last(), Some(VersionToken::Separator(')'))) {
        tokens.pop();
    } else if matches!(tokens.last(), Some(VersionToken::Separator(_))) {
        return None;
    }
    (!tokens.is_empty()).then_some(tokens)
}

fn parse_epoch(mut tokens: Vec<VersionToken>) -> Option<(u64, Vec<VersionToken>)> {
    let Some(epoch_index) = tokens
        .iter()
        .position(|token| matches!(token, VersionToken::Separator(':')))
    else {
        return Some((0, tokens));
    };
    if epoch_index != 1 || !matches!(tokens.first(), Some(VersionToken::Number(_))) {
        return None;
    }
    let epoch = match tokens.remove(0) {
        VersionToken::Number(epoch) => epoch,
        _ => return None,
    };
    tokens.remove(0);
    if tokens.is_empty()
        || tokens
            .iter()
            .any(|token| matches!(token, VersionToken::Separator(':')))
    {
        return None;
    }
    Some((epoch, tokens))
}

fn normalize_version_tokens(mut tokens: Vec<VersionToken>) -> Vec<VersionToken> {
    let suffix_start = tokens
        .iter()
        .position(|token| {
            matches!(
                token,
                VersionToken::Separator('-')
                    | VersionToken::Separator('+')
                    | VersionToken::Separator('_')
                    | VersionToken::Separator('~')
            )
        })
        .unwrap_or(tokens.len());
    let mut numeric_core = tokens.drain(..suffix_start).collect::<Vec<_>>();
    while numeric_core.len() >= 2
        && matches!(
            (
                &numeric_core[numeric_core.len() - 2],
                &numeric_core[numeric_core.len() - 1]
            ),
            (VersionToken::Separator('.'), VersionToken::Number(0))
        )
    {
        numeric_core.truncate(numeric_core.len() - 2);
    }
    numeric_core.extend(tokens);
    numeric_core
}

fn compare_version_tokens(left: &[VersionToken], right: &[VersionToken]) -> Ordering {
    for (left, right) in left.iter().zip(right) {
        let ordering = match (left, right) {
            (VersionToken::Number(left), VersionToken::Number(right)) => left.cmp(right),
            (VersionToken::Text(left), VersionToken::Text(right)) => left.cmp(right),
            (VersionToken::Separator(left), VersionToken::Separator(right)) => {
                compare_version_separators(*left, *right)
            }
            (VersionToken::Separator(_), _) => Ordering::Less,
            (_, VersionToken::Separator(_)) => Ordering::Greater,
            (VersionToken::Text(_), VersionToken::Number(_)) => Ordering::Greater,
            (VersionToken::Number(_), VersionToken::Text(_)) => Ordering::Less,
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }

    match (left.get(right.len()), right.get(left.len())) {
        (None, None) => Ordering::Equal,
        (None, Some(VersionToken::Text(_))) => Ordering::Greater,
        (None, Some(VersionToken::Number(_))) => Ordering::Less,
        (None, Some(VersionToken::Separator(_))) => match right.get(left.len() + 1) {
            Some(VersionToken::Text(_)) => Ordering::Greater,
            Some(VersionToken::Number(_)) => Ordering::Less,
            _ => Ordering::Greater,
        },
        (Some(VersionToken::Text(_)), None) => Ordering::Less,
        (Some(VersionToken::Number(_)), None) => Ordering::Greater,
        (Some(VersionToken::Separator(_)), None) => match left.get(right.len() + 1) {
            Some(VersionToken::Text(_)) => Ordering::Less,
            Some(VersionToken::Number(_)) => Ordering::Greater,
            _ => Ordering::Less,
        },
        (Some(_), Some(_)) => left.len().cmp(&right.len()),
    }
}

fn compare_version_separators(left: char, right: char) -> Ordering {
    match (left == '~', right == '~') {
        (true, true) | (false, false) => left.cmp(&right),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
    }
}

fn add_candidate(candidates: &mut Vec<NameCandidate>, raw: &str, source: CandidateSource) {
    let raw = raw.trim();
    let normalized = normalize_name(raw);
    if normalized.is_empty()
        || candidates
            .iter()
            .any(|candidate| candidate.source == source && candidate.normalized == normalized)
    {
        return;
    }

    candidates.push(NameCandidate {
        raw: raw.to_string(),
        normalized,
        source,
    });
}

fn purl_package_names(purl: Option<&str>) -> Vec<String> {
    let Some(package) = purl.and_then(|value| value.strip_prefix("pkg:")) else {
        return Vec::new();
    };
    let package = package.split(['?', '#']).next().unwrap_or_default();
    let package = package.rsplit_once('@').map_or(package, |(value, _)| value);
    let Some((kind, path)) = package.split_once('/') else {
        return Vec::new();
    };
    let path = percent_decode(path.trim());
    if path.is_empty() {
        return Vec::new();
    }

    let mut names = vec![path.clone()];
    if matches!(kind, "cargo" | "deb" | "gem" | "npm" | "pypi" | "rpm")
        && let Some(name) = path.rsplit('/').next()
        && name != path
        && !(kind == "npm" && path.starts_with('@'))
    {
        names.push(name.to_string());
    }
    names
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            decoded.push(high * 16 + low);
            index += 3;
            continue;
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        bdu::{Component as BduComponent, Version},
        cyclonedx::BomComponent,
    };

    use super::{
        CandidateSource, bdu_range_candidates, compare_versions, normalize_name,
        sbom_name_candidates, version_matches,
    };

    #[test]
    fn normalizes_case_whitespace_and_unicode_dashes_without_stripping_package_punctuation() {
        assert_eq!(
            normalize_name("  Backports—Tarfile  1.2  "),
            "backports-tarfile 1.2"
        );
        assert_eq!(normalize_name("backports.tarfile"), "backports.tarfile");
        assert_eq!(normalize_name("openssl_lib"), "openssl_lib");
    }

    #[test]
    fn builds_bdu_name_and_version_aliases_with_sources() {
        let record = BduComponent {
            name: Some(vec!["OpenSSL".to_string()]),
            versions: vec![Version {
                only: Some("3.0.0".to_string()),
                name: "OpenSSL Project".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let candidates = bdu_range_candidates(&record, "OpenSSL Project");

        assert!(candidates.iter().any(|candidate| {
            candidate.source == CandidateSource::BduVersion
                && candidate.raw == "OpenSSL Project"
                && candidate.normalized == "openssl project"
        }));

        let fallback = BduComponent {
            name: Some(vec!["OpenSSL".to_string()]),
            ..Default::default()
        };
        let fallback_candidates = bdu_range_candidates(&fallback, "OpenSSL");
        assert!(fallback_candidates.iter().any(|candidate| {
            candidate.source == CandidateSource::Bdu
                && candidate.raw == "OpenSSL"
                && candidate.normalized == "openssl"
        }));
        let vendor_record = BduComponent {
            vendors: Some(vec!["Acme".to_string()]),
            versions: vec![Version {
                name: "Widget".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            bdu_range_candidates(&vendor_record, "Widget")
                .iter()
                .any(|candidate| {
                    candidate.source == CandidateSource::BduVendor
                        && candidate.normalized == "acme/widget"
                })
        );
    }

    #[test]
    fn builds_sbom_candidates_from_name_group_and_purl() {
        let component = BomComponent {
            group: Some("Python".to_string()),
            name: "backports.tarfile".to_string(),
            version: Some("1.2.0".to_string()),
            purl: Some("pkg:pypi/backports.tarfile@1.2.0".to_string()),
            bom_ref: None,
            raw: serde_json::json!({}),
        };

        let candidates = sbom_name_candidates(&component);

        assert!(candidates.iter().any(|candidate| {
            candidate.source == CandidateSource::Sbom && candidate.normalized == "backports.tarfile"
        }));
        assert!(candidates.iter().any(|candidate| {
            candidate.source == CandidateSource::SbomGroup
                && candidate.raw == "Python/backports.tarfile"
                && candidate.normalized == "python/backports.tarfile"
        }));
        assert!(candidates.iter().any(|candidate| {
            candidate.source == CandidateSource::SbomPurl
                && candidate.raw == "backports.tarfile"
                && candidate.normalized == "backports.tarfile"
        }));

        let namespaced = BomComponent {
            group: None,
            name: "foo".to_string(),
            version: Some("1.0.0".to_string()),
            purl: Some("pkg:maven/org.example/foo@1.0.0".to_string()),
            bom_ref: None,
            raw: serde_json::json!({}),
        };
        let namespaced_candidates = sbom_name_candidates(&namespaced);
        assert!(namespaced_candidates.iter().any(|candidate| {
            candidate.source == CandidateSource::SbomPurl
                && candidate.normalized == "org.example/foo"
        }));
        assert!(
            !namespaced_candidates
                .iter()
                .any(|candidate| candidate.source == CandidateSource::SbomPurl
                    && candidate.normalized == "foo")
        );

        let encoded = BomComponent {
            group: None,
            name: "foo-bar".to_string(),
            version: Some("1.0.0".to_string()),
            purl: Some("pkg:pypi/foo%2Dbar@1.0.0".to_string()),
            bom_ref: None,
            raw: serde_json::json!({}),
        };
        assert!(sbom_name_candidates(&encoded).iter().any(|candidate| {
            candidate.source == CandidateSource::SbomPurl && candidate.normalized == "foo-bar"
        }));

        let debian = BomComponent {
            group: None,
            name: "curl-wrapper".to_string(),
            version: Some("7.0".to_string()),
            purl: Some("pkg:deb/debian/curl@7.0".to_string()),
            bom_ref: None,
            raw: serde_json::json!({}),
        };
        assert!(sbom_name_candidates(&debian).iter().any(|candidate| {
            candidate.source == CandidateSource::SbomPurl && candidate.normalized == "curl"
        }));

        let cargo = BomComponent {
            group: None,
            name: "serde-wrapper".to_string(),
            version: Some("1.0.0".to_string()),
            purl: Some("pkg:cargo/github.com/serde-rs/serde@1.0.0".to_string()),
            bom_ref: None,
            raw: serde_json::json!({}),
        };
        assert!(sbom_name_candidates(&cargo).iter().any(|candidate| {
            candidate.source == CandidateSource::SbomPurl && candidate.normalized == "serde"
        }));

        let scoped_npm = BomComponent {
            group: None,
            name: "angular-wrapper".to_string(),
            version: Some("17.0.0".to_string()),
            purl: Some("pkg:npm/%40angular/core@17.0.0".to_string()),
            bom_ref: None,
            raw: serde_json::json!({}),
        };
        assert!(!sbom_name_candidates(&scoped_npm).iter().any(|candidate| {
            candidate.source == CandidateSource::SbomPurl && candidate.normalized == "core"
        }));
    }

    #[test]
    fn compares_known_version_formats_and_rejects_unknown_versions() {
        assert_eq!(
            compare_versions("1.0.0", "1.0.1"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("3.118ubuntu5", "3.118ubuntu4"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            compare_versions("1.0.0-alpha", "1.0.0"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("1.0.0-alpha.1", "1.0.0-alpha.beta"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("7.0(3)I7(6)", "7.0(3)I7(3)"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(compare_versions("X", "1.0"), None);
        assert_eq!(compare_versions("1.0?", "1.0"), None);
        assert_eq!(compare_versions("1.0β", "1.0"), None);
        assert_ne!(
            compare_versions("1-2", "1.2"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_ne!(
            compare_versions("1.0.1", "1.1"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(compare_versions("1.0.", "1.0"), None);
        assert_eq!(
            compare_versions("1:2.0-1", "1:2.0-2"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("1.0~rc1", "1.0"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(
            compare_versions("1.0~rc1", "1.0-rc1"),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(compare_versions("1 2", "1.2"), None);
        assert_eq!(compare_versions(" 1.0", "1.0"), None);
        assert_eq!(compare_versions("1.0 ", "1.0"), None);
        assert_eq!(
            compare_versions("1:2.0", "2.0"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            compare_versions("0:2.0", "2.0"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            compare_versions("3.0.0", "3"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(compare_versions("1.0)", "1.0"), None);
    }

    #[test]
    fn applies_exact_open_and_inclusive_range_rules() {
        assert!(version_matches(
            Some("1.5.0"),
            Some("1.0.0"),
            Some("2.0.0"),
            None,
            false
        ));
        assert!(!version_matches(
            Some("2.0.0"),
            Some("1.0.0"),
            Some("2.0.0"),
            None,
            false
        ));
        assert!(version_matches(
            Some("2.0.0"),
            Some("1.0.0"),
            Some("2.0.0"),
            None,
            true
        ));
        assert!(version_matches(
            Some("vendor-build"),
            None,
            None,
            Some("vendor-build"),
            false
        ));
        assert!(!version_matches(
            Some("1.0.0"),
            Some("X"),
            None,
            None,
            false
        ));
    }
}
