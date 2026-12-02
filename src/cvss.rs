//! The base score of a CVSS 3.x vector, as the [specification](https://www.first.org/cvss/v3.1/specification-document)
//! computes it. Advisories from RustSec carry only the vector, so the rating has to be worked out.

use crate::finding::Severity;

/// The severity a CVSS 3.0 or 3.1 vector rates, or `None` for anything else, such as CVSS 4.
pub(crate) fn severity_of(vector: &str) -> Option<Severity> {
    let score = base_score(vector)?;

    Some(match score {
        score if score >= 9.0 => Severity::Critical,
        score if score >= 7.0 => Severity::High,
        score if score >= 4.0 => Severity::Medium,
        score if score > 0.0 => Severity::Low,
        _ => Severity::Info,
    })
}

fn base_score(vector: &str) -> Option<f64> {
    let metrics = vector
        .strip_prefix("CVSS:3.1/")
        .or_else(|| vector.strip_prefix("CVSS:3.0/"))?;
    let metric = |name: &str| {
        metrics
            .split('/')
            .find_map(|pair| pair.split_once(':').filter(|(key, _)| *key == name))
            .map(|(_, value)| value)
    };

    let scope_changed = metric("S")? == "C";
    let attack_vector = match metric("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let attack_complexity = match metric("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let privileges_required = match (metric("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let user_interaction = match metric("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let impact_on = |name: &str| match metric(name)? {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };

    let impact_base: f64 =
        1.0 - (1.0 - impact_on("C")?) * (1.0 - impact_on("I")?) * (1.0 - impact_on("A")?);
    let impact = if scope_changed {
        7.52 * (impact_base - 0.029) - 3.25 * (impact_base - 0.02).powi(15)
    } else {
        6.42 * impact_base
    };
    if impact <= 0.0 {
        return Some(0.0);
    }

    let exploitability =
        8.22 * attack_vector * attack_complexity * privileges_required * user_interaction;
    let score: f64 = if scope_changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };

    Some(round_up(score.min(10.0)))
}

/// Rounds up to one decimal, in integers, so a score like 4.0 doesn't become 4.1 by a float's error.
fn round_up(score: f64) -> f64 {
    let scaled = (score * 100_000.0).round() as i64;

    if scaled % 10_000 == 0 {
        scaled as f64 / 100_000.0
    } else {
        ((scaled / 10_000) + 1) as f64 / 10.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_match_the_published_ones() {
        // CVE-2020-26235, CVE-2021-44228, and CVE-2014-0160 as rated under CVSS 3.1.
        assert_eq!(
            base_score("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            Some(6.2)
        );
        assert_eq!(
            base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Some(10.0)
        );
        assert_eq!(
            base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            Some(7.5)
        );
        assert_eq!(
            base_score("CVSS:3.0/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N"),
            Some(3.7)
        );
    }

    #[test]
    fn a_vector_becomes_a_severity() {
        assert_eq!(
            severity_of("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            Some(Severity::Medium)
        );
        assert_eq!(
            severity_of("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Some(Severity::Critical)
        );
        assert_eq!(
            severity_of("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            Some(Severity::Info)
        );
    }

    #[test]
    fn other_vectors_have_no_score() {
        assert_eq!(
            severity_of("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            None
        );
        assert_eq!(severity_of("CVSS:3.1/AV:N"), None);
        assert_eq!(severity_of(""), None);
    }
}
