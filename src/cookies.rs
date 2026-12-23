use reqwest::header::{HeaderMap, SET_COOKIE};

use crate::audit::{Finding, Severity};

/// Audita los flags de seguridad de las cookies definidas en los headers Set-Cookie.
pub fn check(headers: &HeaderMap) -> Vec<Finding> {
    let mut findings = Vec::new();

    for raw in headers.get_all(SET_COOKIE) {
        let Ok(cookie_str) = raw.to_str() else {
            continue;
        };

        let mut parts = cookie_str.split(';');
        let Some(name_val) = parts.next() else {
            continue;
        };
        let name = name_val.split('=').next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }

        let mut has_secure = false;
        let mut has_http_only = false;
        let mut has_strict_or_lax_samesite = false;

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.eq_ignore_ascii_case("secure") {
                has_secure = true;
            } else if trimmed.eq_ignore_ascii_case("httponly") {
                has_http_only = true;
            } else if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("samesite") {
                    let val = v.trim();
                    if val.eq_ignore_ascii_case("lax") || val.eq_ignore_ascii_case("strict") {
                        has_strict_or_lax_samesite = true;
                    }
                }
            }
        }

        if !has_secure {
            findings.push(Finding {
                category: "Cookies",
                severity: Severity::High,
                title: format!("Cookie sin flag Secure: {name}"),
                detail: "La cookie podría enviarse por conexiones HTTP sin cifrar.".to_string(),
                recommendation: "Define todas las cookies con el atributo Secure (obligatorio en cookies de sesión).".to_string(),
            });
        }
        if !has_http_only {
            findings.push(Finding {
                category: "Cookies",
                severity: Severity::Medium,
                title: format!("Cookie sin flag HttpOnly: {name}"),
                detail: "JavaScript puede leerla; un XSS permitiría robar la sesión.".to_string(),
                recommendation: "Define HttpOnly en toda cookie que no necesite leerse desde JS.".to_string(),
            });
        }
        if !has_strict_or_lax_samesite {
            findings.push(Finding {
                category: "Cookies",
                severity: Severity::Medium,
                title: format!("Cookie sin SameSite estricto: {name}"),
                detail: "SameSite ausente o None amplía la superficie de ataques CSRF.".to_string(),
                recommendation: "Usa SameSite=Lax (o Strict) salvo necesidad explícita de cross-site.".to_string(),
            });
        }
    }

    findings
}
