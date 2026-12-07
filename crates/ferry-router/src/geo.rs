use crate::cidr::CidrMatcher;
use ferry_core::GeoInfo;
use http::HeaderMap;
use ipnet::IpNet;
use std::net::IpAddr;

/// O(32/128) GeoIP resolver backed by `CidrMatcher<GeoInfo>` with ISO country -> macro-region
/// derivation (EU / APAC / NA / LATAM / MEA) and optional trusted-header fallback (e.g. `CF-IPCountry`).
#[derive(Debug, Clone, Default)]
pub struct GeoResolver {
    cidr_map: CidrMatcher<GeoInfo>,
    trusted_country_header: Option<String>,
}

impl GeoResolver {
    pub fn new(trusted_country_header: Option<String>) -> Self {
        Self {
            cidr_map: CidrMatcher::new(),
            trusted_country_header: trusted_country_header.map(|h| h.to_ascii_lowercase()),
        }
    }

    pub fn insert_cidr(
        &mut self,
        net: IpNet,
        country: &str,
        region: Option<&str>,
        asn: Option<u32>,
    ) {
        let cc = country.to_ascii_uppercase();
        let reg = region
            .map(|r| r.to_ascii_uppercase())
            .or_else(|| country_to_region(&cc).map(ToOwned::to_owned));
        self.cidr_map.insert(
            net,
            GeoInfo {
                country: Some(cc),
                region: reg,
                asn,
            },
        );
    }

    pub fn resolve(&self, ip: IpAddr, headers: &HeaderMap, trust_header: bool) -> GeoInfo {
        if let Some(info) = self.cidr_map.lookup(ip) {
            return info.clone();
        }
        if trust_header {
            if let Some(hdr_name) = &self.trusted_country_header {
                if let Some(val) = headers.get(hdr_name).and_then(|v| v.to_str().ok()) {
                    let cc = val.trim().to_ascii_uppercase();
                    if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                        return GeoInfo {
                            region: country_to_region(&cc).map(ToOwned::to_owned),
                            country: Some(cc),
                            asn: None,
                        };
                    }
                }
            }
        }
        GeoInfo::default()
    }
}

/// Map ISO 3166-1 alpha-2 country code to standard multinational enterprise macro-region.
pub fn country_to_region(country: &str) -> Option<&'static str> {
    match country.to_ascii_uppercase().as_str() {
        // EU / EEA (GDPR residency zone)
        "AT" | "BE" | "BG" | "HR" | "CY" | "CZ" | "DK" | "EE" | "FI" | "FR" | "DE" | "GR"
        | "HU" | "IE" | "IT" | "LV" | "LT" | "LU" | "MT" | "NL" | "PL" | "PT" | "RO" | "SK"
        | "SI" | "ES" | "SE" | "IS" | "LI" | "NO" | "CH" | "GB" => Some("EU"),
        // APAC
        "CN" | "HK" | "MO" | "TW" | "JP" | "KR" | "SG" | "MY" | "TH" | "VN" | "ID" | "PH"
        | "IN" | "AU" | "NZ" => Some("APAC"),
        // North America
        "US" | "CA" | "MX" => Some("NA"),
        // LATAM
        "BR" | "AR" | "CL" | "CO" | "PE" => Some("LATAM"),
        // Middle East & Africa
        "AE" | "SA" | "IL" | "ZA" | "EG" | "NG" | "KE" => Some("MEA"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use std::str::FromStr;

    #[test]
    fn test_geo_cidr_and_region_derivation() {
        let mut geo = GeoResolver::new(Some("cf-ipcountry".into()));
        geo.insert_cidr(IpNet::from_str("203.0.113.0/24").unwrap(), "de", None, Some(3320));
        geo.insert_cidr(IpNet::from_str("198.51.100.0/24").unwrap(), "cn", None, Some(4134));

        let g1 = geo.resolve("203.0.113.42".parse().unwrap(), &HeaderMap::new(), false);
        assert_eq!(g1.country.as_deref(), Some("DE"));
        assert_eq!(g1.region.as_deref(), Some("EU"));
        assert_eq!(g1.asn, Some(3320));

        let g2 = geo.resolve("198.51.100.8".parse().unwrap(), &HeaderMap::new(), false);
        assert_eq!(g2.country.as_deref(), Some("CN"));
        assert_eq!(g2.region.as_deref(), Some("APAC"));

        // Trusted edge header fallback
        let mut hdrs = HeaderMap::new();
        hdrs.insert("cf-ipcountry", HeaderValue::from_static("SG"));
        let g3 = geo.resolve("8.8.8.8".parse().unwrap(), &hdrs, true);
        assert_eq!(g3.country.as_deref(), Some("SG"));
        assert_eq!(g3.region.as_deref(), Some("APAC"));
    }
}
