//! Psiphon egress regions: "Automatic" + the 55 official countries (56 entries).
//!
//! `normalize` is the only validation gate: the value ends up inside the
//! Psiphon JSON config, so an arbitrary UI string must never reach it.

/// `""` = automatic; first so it is the default row of every picker.
pub const VALUES: [&str; 56] = [
    "", "AE", "AR", "AT", "AU", "BE", "BG", "BR", "CA", "CH", "CL", "CO", "CY", "CZ", "DE", "DK",
    "EE", "ES", "FI", "FR", "GB", "GR", "HK", "HR", "HU", "IE", "IL", "IN", "IS", "IT", "JP", "KR",
    "LT", "LU", "LV", "MD", "MX", "MY", "NL", "NO", "NZ", "PH", "PL", "PT", "RO", "RS", "SE", "SG",
    "SK", "TH", "TR", "TW", "UA", "US", "VN", "ZA",
];

const NAMES: [&str; 56] = [
    "Automatic",
    "United Arab Emirates",
    "Argentina",
    "Austria",
    "Australia",
    "Belgium",
    "Bulgaria",
    "Brazil",
    "Canada",
    "Switzerland",
    "Chile",
    "Colombia",
    "Cyprus",
    "Czechia",
    "Germany",
    "Denmark",
    "Estonia",
    "Spain",
    "Finland",
    "France",
    "United Kingdom",
    "Greece",
    "Hong Kong",
    "Croatia",
    "Hungary",
    "Ireland",
    "Occupied Palestine",
    "India",
    "Iceland",
    "Italy",
    "Japan",
    "South Korea",
    "Lithuania",
    "Luxembourg",
    "Latvia",
    "Moldova",
    "Mexico",
    "Malaysia",
    "Netherlands",
    "Norway",
    "New Zealand",
    "Philippines",
    "Poland",
    "Portugal",
    "Romania",
    "Serbia",
    "Sweden",
    "Singapore",
    "Slovakia",
    "Thailand",
    "Turkey",
    "Taiwan",
    "Ukraine",
    "United States",
    "Vietnam",
    "South Africa",
];

/// Trim + upper-case; anything outside [`VALUES`] becomes `""` (automatic).
pub fn normalize(code: &str) -> String {
    let cc = code.trim().to_ascii_uppercase();
    if VALUES.contains(&cc.as_str()) {
        cc
    } else {
        String::new()
    }
}

/// English display name (no flag; flags are rendered by [`flag`]).
pub fn name(code: &str) -> String {
    let cc = code.trim().to_ascii_uppercase();
    VALUES
        .iter()
        .position(|v| *v == cc)
        .map(|i| NAMES[i].to_string())
        .unwrap_or(if cc.is_empty() {
            "Automatic".into()
        } else {
            cc
        })
}

/// Flag emoji built from regional-indicator symbols; `🌐` for automatic.
pub fn flag(code: &str) -> String {
    let cc = normalize(code);
    if cc.len() != 2 {
        return "🌐".into();
    }
    cc.chars()
        .filter_map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect()
}

/// Full list as `(code, english name, flag)` for UIs and `sepehr regions`.
pub fn all() -> Vec<(&'static str, &'static str, String)> {
    VALUES
        .iter()
        .zip(NAMES.iter())
        .map(|(c, n)| (*c, *n, flag(c)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifty_six_entries_automatic_first() {
        assert_eq!(VALUES.len(), 56);
        assert_eq!(VALUES[0], "");
        assert_eq!(name(""), "Automatic");
        assert_eq!(all().len(), 56);
    }

    #[test]
    fn normalize_rejects_garbage() {
        assert_eq!(normalize(" de "), "DE");
        assert_eq!(normalize("XX"), "");
        assert_eq!(normalize("'; DROP"), "");
    }

    #[test]
    fn flags() {
        assert_eq!(flag("DE"), "🇩🇪");
        assert_eq!(flag(""), "🌐");
    }

    #[test]
    fn il_is_named_occupied_palestine() {
        assert_eq!(name("il"), "Occupied Palestine");
    }
}
