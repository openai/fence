//! Release identity selects which layout to verify. It cannot prove that layout.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(crate) const MAX_OS_RELEASE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum UbuntuLayout {
    Base,
    Ubuntu26,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UbuntuRelease {
    version: &'static str,
    pub layout: UbuntuLayout,
}

static RELEASES: LazyLock<BTreeMap<&'static str, UbuntuLayout>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("ubuntu_releases.json"))
        .expect("invalid built-in Ubuntu releases")
});

impl UbuntuRelease {
    // New LTS releases can share a layout without sharing the service exception.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn supports_hosted_egress(self) -> bool {
        matches!(self.version, "24.04" | "26.04")
    }

    pub(crate) fn parse(contents: &[u8]) -> Option<Self> {
        if contents.len() > MAX_OS_RELEASE_BYTES {
            return None;
        }
        let mut id = None;
        let mut version = None;
        for line in std::str::from_utf8(contents).ok()?.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let field = match key {
                "ID" => &mut id,
                "VERSION_ID" => &mut version,
                _ => continue,
            };
            let value = match value.strip_prefix('"') {
                Some(quoted) => quoted.strip_suffix('"')?,
                None => value,
            };
            if value.contains('"') || field.replace(value).is_some() {
                return None;
            }
        }
        if id != Some("ubuntu") {
            return None;
        }
        let (&version, &layout) = RELEASES.get_key_value(version?)?;
        Some(Self { version, layout })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_identity_agrees_with_ci() {
        #[derive(Deserialize)]
        struct Case {
            contents: String,
            version: Option<String>,
        }
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../tests/fixtures/ubuntu-os-release.json"))
                .unwrap();
        for case in cases {
            let parsed = UbuntuRelease::parse(case.contents.as_bytes());
            assert_eq!(
                parsed.map(|r| r.version),
                case.version.as_deref(),
                "{:?}",
                case.contents
            );
        }
    }

    #[test]
    fn only_reviewed_lts_versions_select_a_layout() {
        for year in 0..=99 {
            let version = format!("{year:02}.04");
            let contents = format!("ID=ubuntu\nVERSION_ID={version}\n");
            let parsed = UbuntuRelease::parse(contents.as_bytes());
            let expected = match year {
                26 => Some(UbuntuLayout::Ubuntu26),
                24..=40 if year % 2 == 0 => Some(UbuntuLayout::Base),
                _ => None,
            };
            assert_eq!(parsed.map(|r| r.layout), expected, "{version}");
            assert_eq!(
                parsed.map(|r| r.version),
                expected.map(|_| version.as_str())
            );
        }
    }

    #[test]
    fn hosted_egress_requires_a_reviewed_release_even_on_the_same_layout() {
        for (version, supported) in [("24.04", true), ("26.04", true), ("28.04", false)] {
            let contents = format!("ID=ubuntu\nVERSION_ID={version}\n");
            let release = UbuntuRelease::parse(contents.as_bytes()).unwrap();
            assert_eq!(release.supports_hosted_egress(), supported);
        }
    }

    #[test]
    fn release_input_is_bounded_and_utf8() {
        let mut contents = b"ID=ubuntu\nVERSION_ID=24.04\n#".to_vec();
        contents.resize(MAX_OS_RELEASE_BYTES, b'x');
        assert!(UbuntuRelease::parse(&contents).is_some());
        contents.push(b'x');
        assert_eq!(UbuntuRelease::parse(&contents), None);
        assert_eq!(
            UbuntuRelease::parse(b"ID=ubuntu\nVERSION_ID=24.04\n#\xff"),
            None
        );
    }
}
