//! Minimal update check: fetch a small JSON document from a configured
//! endpoint (`settings.update_url`, empty by default) shaped like
//! `{"version":"1.2.0","url":"https://…/FileMap.dmg","notes":"…"}` and
//! report whether it's newer than the running version. Nothing is
//! downloaded or installed automatically — the user clicks through.

use std::process::Command;

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    pub notes: String,
}

pub fn parse_update_json(text: &str) -> Result<UpdateInfo, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("bad update JSON: {e}"))?;
    let version = v
        .get("version")
        .or_else(|| v.get("latest_version"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or("update JSON has no version")?
        .to_string();
    let url = v
        .get("url")
        .or_else(|| v.get("download_url"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let notes = v
        .get("notes")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    Ok(UpdateInfo {
        version,
        url,
        notes,
    })
}

fn version_tuple(s: &str) -> Vec<u64> {
    s.trim()
        .trim_start_matches('v')
        .split(|c: char| c == '.' || c == '-' || c == '_')
        .map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().unwrap_or(0)
        })
        .collect()
}

/// Numeric dotted-version comparison ("1.10.0" > "1.9.9").
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let a = version_tuple(candidate);
    let b = version_tuple(current);
    let len = a.len().max(b.len());
    for i in 0..len {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// Fetch + compare. Empty endpoint = updates not configured for this build.
pub fn check_for_update(endpoint: &str, current_version: &str) -> Result<Option<UpdateInfo>, String> {
    let url = endpoint.trim();
    if url.is_empty() {
        return Err("no update URL configured (Settings → update check URL)".into());
    }
    let out = Command::new("/usr/bin/curl")
        .args(["-fsSL", "--max-time", "15", url])
        .output()
        .map_err(|e| format!("run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "update check failed (curl HTTP {})",
            out.status.code().unwrap_or(-1)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let info = parse_update_json(&text)?;
    if is_newer(&info.version, current_version) {
        Ok(Some(info))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_update_json_with_aliases() {
        let u = parse_update_json(
            r#"{"latest_version":"2.0","download_url":"https://x/y.dmg","notes":"new"}"#,
        )
        .unwrap();
        assert_eq!(u.version, "2.0");
        assert_eq!(u.url, "https://x/y.dmg");
        assert_eq!(u.notes, "new");
        assert!(parse_update_json("{}").is_err());
        assert!(parse_update_json("nope").is_err());
    }

    #[test]
    fn version_comparison_is_numeric() {
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(is_newer("v2", "1.99.99"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("0.9", "1.0"));
        assert!(is_newer("1.0.1", "1.0"));
    }

    #[test]
    fn empty_endpoint_is_not_configured() {
        let e = check_for_update("", "0.1.0").unwrap_err();
        assert!(e.contains("no update URL"));
        assert!(check_for_update("   ", "0.1.0").is_err());
    }
}
