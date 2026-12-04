//! The autofill matching rule - port of `AutofillMatch.kt`.
//!
//! An entry is offered ONLY when its Website field points at the SAME registrable
//! web domain the browser is on, or at an explicit `androidapp://<package>` link
//! naming the requesting app. Entries without a Website field are never offered.

const MULTI_PART_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "me.uk",
    "com.au",
    "net.au",
    "org.au",
    "id.au",
    "co.jp",
    "or.jp",
    "ne.jp",
    "ac.jp",
    "com.br",
    "net.br",
    "org.br",
    "com.mx",
    "com.ar",
    "com.tr",
    "com.cn",
    "com.tw",
    "com.hk",
    "com.sg",
    "com.my",
    "co.in",
    "co.nz",
    "co.za",
    "co.kr",
    "com.ru",
    "com.ua",
    "co.il",
    "github.io",
    "appspot.com",
    "herokuapp.com",
    "web.app",
    "pages.dev",
];

const APP_SCHEME: &str = "androidapp://";

fn before_first(s: &str, c: char) -> &str {
    match s.find(c) {
        Some(i) => &s[..i],
        None => s,
    }
}

fn after_first<'a>(s: &'a str, sep: &str) -> &'a str {
    match s.find(sep) {
        Some(i) => &s[i + sep.len()..],
        None => s,
    }
}

fn after_last(s: &str, c: char) -> &str {
    match s.rfind(c) {
        Some(i) => &s[i + 1..],
        None => s,
    }
}

/// True when the Website field is an explicit link to an Android app package.
pub fn is_app_link(url: &str) -> bool {
    url.trim().to_lowercase().starts_with(APP_SCHEME)
}

/// The package named by an "androidapp://com.example.app" Website field, or null.
/// Strictly a package name: letters/digits/underscores and dots, no paths or spaces.
pub fn app_package_of(url: &str) -> Option<String> {
    let u = url.trim();
    if !is_app_link(u) {
        return None;
    }
    let pkg = u[APP_SCHEME.len()..].trim().to_lowercase();
    let labels: Vec<&str> = pkg.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let ok = labels.iter().all(|l| {
        !l.is_empty()
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    });
    if ok {
        Some(pkg)
    } else {
        None
    }
}

/// The host of a Website field value: full URLs, bare domains; app links yield null.
pub fn host_of(url: &str) -> Option<String> {
    let u = url.trim();
    if u.is_empty() || is_app_link(u) {
        return None;
    }
    // The Kotlin side tries java.net.URI first and falls back to this manual parse
    // for sloppy input; for every URL shape the app accepts, both agree on the host.
    let after_scheme = if u.contains("://") {
        after_first(u, "://")
    } else {
        u
    };
    let authority = before_first(before_first(before_first(after_scheme, '/'), '?'), '#');
    let host = before_first(after_last(authority, '@'), ':');
    if host.is_empty() || host.contains(' ') {
        return None;
    }
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.').to_string();
    if host.contains('.') && !host.contains(' ') {
        Some(host)
    } else {
        None
    }
}

/// The registrable domain: "www.accounts.example.co.uk" -> "example.co.uk".
pub fn base_domain(host: &str) -> Option<String> {
    let h = host.trim().to_lowercase();
    let h = h.strip_prefix("www.").unwrap_or(&h).trim_end_matches('.');
    let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let last_two = labels[labels.len() - 2..].join(".");
    if MULTI_PART_SUFFIXES.contains(&last_two.as_str()) {
        Some(labels[labels.len() - 3..].join("."))
    } else {
        Some(last_two)
    }
}

/// Extracts the web domain from a FillContext web-domain Uri host, defensively.
pub fn clean_web_domain(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    if raw.trim().is_empty() {
        return None;
    }
    let host = raw.trim().to_lowercase();
    let host = before_first(&host, ':');
    let host = host
        .strip_prefix("www.")
        .unwrap_or(host)
        .trim_end_matches('.');
    if host.contains('.') && !host.contains(' ') {
        Some(host.to_string())
    } else {
        None
    }
}

/// The actual match rule used by autofill. Both context arguments may be null;
/// when nothing can be verified, nothing matches.
pub fn entry_matches(entry_url: &str, web_domain: Option<&str>, app_package: Option<&str>) -> bool {
    let url = entry_url.trim();
    if url.is_empty() {
        return false;
    }
    if let Some(wd) = web_domain {
        // Browser context: ONLY web-domain matching counts, so an app-link entry is
        // never offered while a web page is asking (and vice versa).
        let Some(entry_host) = host_of(url) else {
            return false;
        };
        let Some(a) = base_domain(&entry_host) else {
            return false;
        };
        let Some(b) = base_domain(wd) else {
            return false;
        };
        return a == b;
    }
    if is_app_link(url) {
        return match app_package {
            Some(pkg) => app_package_of(url).as_deref() == Some(&pkg.to_lowercase()),
            None => false,
        };
    }
    false
}

#[uniffi::export]
pub fn autofill_is_app_link(url: String) -> bool {
    is_app_link(&url)
}

#[uniffi::export]
pub fn autofill_app_package_of(url: String) -> Option<String> {
    app_package_of(&url)
}

#[uniffi::export]
pub fn autofill_host_of(url: String) -> Option<String> {
    host_of(&url)
}

#[uniffi::export]
pub fn autofill_base_domain(host: String) -> Option<String> {
    base_domain(&host)
}

#[uniffi::export]
pub fn autofill_clean_web_domain(raw: Option<String>) -> Option<String> {
    clean_web_domain(raw.as_deref())
}

#[uniffi::export]
pub fn autofill_entry_matches(
    entry_url: String,
    web_domain: Option<String>,
    app_package: Option<String>,
) -> bool {
    entry_matches(&entry_url, web_domain.as_deref(), app_package.as_deref())
}
