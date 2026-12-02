//! Reviewed infrastructure profiles. The workflow cannot supply this selection.
//! DMI describes the hosting platform within the fresh, trusted VM boundary.
//! It is not an attestation of the VM, a credential, or proof of runner identity.
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Cloud {
    Azure,
    Aws,
}

impl Cloud {
    pub const fn dns_address(self) -> &'static str {
        match self {
            Self::Azure => crate::platform_profile::AZURE_WIRESERVER_ADDRESS,
            Self::Aws => "169.254.169.253",
        }
    }

    pub const fn dns_endpoint(self) -> &'static str {
        match self {
            Self::Azure => "168.63.129.16:53",
            Self::Aws => "169.254.169.253:53",
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) const AZURE_CHASSIS: &str = "7783-7084-3265-9085-8269-3286-77";

#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify(vendor: &str, chassis: Option<&str>, board: Option<&str>) -> Option<Cloud> {
    // Exact Azure public-cloud chassis marker and EC2 Nitro board format. Reject
    // conflicting signals. Do not treat generic Hyper-V or a kernel suffix as proof.
    let azure = chassis == Some(AZURE_CHASSIS);
    let ec2 = board
        .and_then(|tag| tag.strip_prefix("i-"))
        .is_some_and(|id| {
            matches!(id.len(), 8 | 17)
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    match (vendor, azure, ec2) {
        ("Microsoft Corporation", true, false) => Some(Cloud::Azure),
        ("Amazon EC2", false, true) => Some(Cloud::Aws),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_consistent_platform_evidence() {
        let azure = Some(AZURE_CHASSIS);
        let board = Some("i-0123456789abcdef0");
        assert_eq!(
            classify("Microsoft Corporation", azure, None),
            Some(Cloud::Azure)
        );
        assert_eq!(classify("Amazon EC2", None, board), Some(Cloud::Aws));
        assert_eq!(
            classify("Amazon EC2", None, Some("i-0123abcd")),
            Some(Cloud::Aws)
        );
        for (vendor, chassis, id) in [
            ("Microsoft Corporation", None, None),
            ("Microsoft Corporation", azure, board),
            ("Amazon EC2", azure, board),
            ("Amazon EC2", None, Some("i-0123456Z")),
            ("Amazon EC2", None, Some("i-0123456")),
            ("Amazon EC2", None, Some("fake")),
            ("Amazon EC2", None, None),
            ("Google", None, None),
            ("", azure, None),
        ] {
            assert_eq!(classify(vendor, chassis, id), None);
        }
    }

    #[test]
    fn endpoint_and_firewall_agree() {
        for (cloud, label) in [(Cloud::Azure, "azure"), (Cloud::Aws, "aws")] {
            assert_eq!(
                serde_json::to_string(&cloud).unwrap(),
                format!("\"{label}\"")
            );
            assert_eq!(cloud.dns_endpoint(), format!("{}:53", cloud.dns_address()));
        }
        assert_ne!(Cloud::Azure.dns_endpoint(), Cloud::Aws.dns_endpoint());
    }
}
