use reqwest::header::HeaderMap;

use crate::audit::{Finding, Severity};

/// Audita los headers de seguridad HTTP a partir de la respuesta principal HTTPS.
pub fn check(headers: &HeaderMap) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1) HSTS
    findings.extend(check_hsts(headers));

    // 2) CSP
    findings.extend(check_csp(headers));

    // 3) X-Frame-Options
    findings.extend(check_x_frame_options(headers));

    // 4) X-Content-Type-Options
    let xcto = header_str(headers, "x-content-type-options");
    if !xcto.eq_ignore_ascii_case("nosniff") {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Medium,
            title: "Falta X-Content-Type-Options: nosniff".to_string(),
            detail: "El navegador podría interpretar archivos con MIME incorrecto.".to_string(),
            recommendation: "Agrega: X-Content-Type-Options: nosniff".to_string(),
        });
    }

    // 5) Referrer-Policy
    if header_str(headers, "referrer-policy").is_empty() {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Medium,
            title: "Falta Referrer-Policy".to_string(),
            detail: "El navegador envía la URL completa al navegar a otros sitios.".to_string(),
            recommendation: "Agrega: Referrer-Policy: strict-origin-when-cross-origin".to_string(),
        });
    }

    // 6) Permissions-Policy
    if header_str(headers, "permissions-policy").is_empty() {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Low,
            title: "Falta Permissions-Policy".to_string(),
            detail: "No se restringe acceso a APIs sensibles del navegador (cámara, micro, geolocalización).".to_string(),
            recommendation: "Agrega: Permissions-Policy: camera=(), microphone=(), geolocation=()".to_string(),
        });
    }

    findings
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
}

fn check_hsts(headers: &HeaderMap) -> Vec<Finding> {
    let mut findings = Vec::new();
    let hsts = header_str(headers, "strict-transport-security");

    if hsts.is_empty() {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::High,
            title: "Falta Strict-Transport-Security (HSTS)".to_string(),
            detail: "El navegador no forzará HTTPS en visitas futuras.".to_string(),
            recommendation: "Agrega: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload".to_string(),
        });
        return findings;
    }

    let mut max_age: u64 = 0;
    let mut has_include_sub = false;
    let mut has_preload = false;

    for part in hsts.split(';') {
        let p = part.trim();
        if let Some(val) = p.strip_prefix("max-age=").or_else(|| p.strip_prefix("MAX-AGE=")) {
            if let Ok(parsed) = val.trim().parse::<u64>() {
                max_age = parsed;
            }
        }
        if p.eq_ignore_ascii_case("includeSubDomains") {
            has_include_sub = true;
        }
        if p.eq_ignore_ascii_case("preload") {
            has_preload = true;
        }
    }

    if max_age < 15_768_000 {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Medium,
            title: format!("HSTS max-age demasiado corto: {max_age} segundos"),
            detail: "Se recomienda mínimo 6 meses (15768000s), idealmente 1 año (31536000s).".to_string(),
            recommendation: "Aumenta max-age a 31536000.".to_string(),
        });
    }
    if !has_include_sub {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Low,
            title: "HSTS sin includeSubDomains".to_string(),
            detail: "Subdominios no están protegidos por HSTS.".to_string(),
            recommendation: "Agrega includeSubDomains al header HSTS.".to_string(),
        });
    }
    if !has_preload {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Low,
            title: "HSTS sin preload".to_string(),
            detail: "El sitio no está en la lista HSTS precargada de los navegadores.".to_string(),
            recommendation: "Agrega preload y registra en hstspreload.org (requiere includeSubDomains).".to_string(),
        });
    }

    findings
}

fn check_csp(headers: &HeaderMap) -> Vec<Finding> {
    let mut findings = Vec::new();
    let csp = header_str(headers, "content-security-policy");

    if csp.is_empty() {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::High,
            title: "Falta Content-Security-Policy (CSP)".to_string(),
            detail: "Sin CSP, un atacante que inyecte JavaScript malicioso (XSS) puede robar datos.".to_string(),
            recommendation: "Agrega: Content-Security-Policy: default-src 'self'; script-src 'self'".to_string(),
        });
        return findings;
    }

    let lower = csp.to_ascii_lowercase();
    if lower.contains("'unsafe-inline'") {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Medium,
            title: "CSP permite unsafe-inline".to_string(),
            detail: "Scripts inline pueden ejecutarse; esto debilita la protección XSS.".to_string(),
            recommendation: "Mueve scripts inline a archivos externos o usa nonces/hashes.".to_string(),
        });
    }
    if lower.contains("'unsafe-eval'") {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Medium,
            title: "CSP permite unsafe-eval".to_string(),
            detail: "Permite evaluar código dinámico (eval(), new Function()); alto riesgo.".to_string(),
            recommendation: "Evita uso de eval(); si es necesario, usa CSP con nonces estrictos.".to_string(),
        });
    }
    if lower.contains("data:") {
        findings.push(Finding {
            category: "Headers",
            severity: Severity::Low,
            title: "CSP permite data: URLs".to_string(),
            detail: "Puede ser usado para evadir CSP en ataques XSS sofisticados.".to_string(),
            recommendation: "Restringe data: solo a tipos necesarios (ej: data: image/*).".to_string(),
        });
    }

    findings
}

fn check_x_frame_options(headers: &HeaderMap) -> Vec<Finding> {
    let v = header_str(headers, "x-frame-options");
    if v.is_empty() {
        return vec![Finding {
            category: "Headers",
            severity: Severity::High,
            title: "Falta X-Frame-Options".to_string(),
            detail: "El sitio puede ser embebido en iframes maliciosos (clickjacking).".to_string(),
            recommendation: "Agrega: X-Frame-Options: DENY (o SAMEORIGIN si necesitas iframes internos).".to_string(),
        }];
    }

    if !v.eq_ignore_ascii_case("DENY") && !v.eq_ignore_ascii_case("SAMEORIGIN") {
        return vec![Finding {
            category: "Headers",
            severity: Severity::Medium,
            title: format!("X-Frame-Options con valor no estándar: {v}"),
            detail: "Solo DENY y SAMEORIGIN son valores ampliamente respetados.".to_string(),
            recommendation: "Usa DENY o SAMEORIGIN.".to_string(),
        }];
    }

    Vec::new()
}
