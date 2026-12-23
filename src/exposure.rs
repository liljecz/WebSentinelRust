use futures::future::join_all;
use rand::Rng;
use reqwest::header::HeaderMap;
use reqwest::{Client, StatusCode};

use crate::audit::{Finding, Severity};

/// Rutas sensibles que nunca deberían ser públicas.
const SENSITIVE_PATHS: &[&str] = &[
    "/.git/HEAD",
    "/.env",
    "/.svn/entries",
    "/.DS_Store",
    "/backup.zip",
    "/config.php",
    "/phpinfo.php",
    "/server-status",
    "/web.config",
    "/wp-config.php.bak",
];

/// Audita headers reveladores de tecnología a partir de la respuesta principal.
pub fn check_headers(headers: &HeaderMap) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(sv) = headers.get("server").and_then(|v| v.to_str().ok()) {
        if !sv.is_empty() {
            findings.push(Finding {
                category: "Exposure",
                severity: Severity::Low,
                title: format!("El header Server revela software: {sv}"),
                detail: "La versión publicada ayuda a elegir exploits conocidos.".to_string(),
                recommendation: "Elimina o generaliza el header Server en el servidor/CDN.".to_string(),
            });
        }
    }

    if let Some(xp) = headers.get("x-powered-by").and_then(|v| v.to_str().ok()) {
        if !xp.is_empty() {
            findings.push(Finding {
                category: "Exposure",
                severity: Severity::Low,
                title: format!("Header X-Powered-By presente: {xp}"),
                detail: "Revela el stack de backend.".to_string(),
                recommendation: "Elimina el header X-Powered-By.".to_string(),
            });
        }
    }

    findings
}

/// Realiza el control soft-404 y el barrido concurrente de rutas sensibles.
pub async fn check_paths(host: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Control soft-404
    let nonce: u32 = rand::thread_rng().gen_range(0..1_000_000);
    let control_url = format!("https://{host}/websentinel-control-{nonce}");
    if let Ok(resp) = client.get(&control_url).send().await {
        if resp.status() == StatusCode::OK {
            findings.push(Finding {
                category: "Exposure",
                severity: Severity::Info,
                title: "Soft-404 detectado: el sitio responde 200 a rutas inexistentes (chequeo de rutas omitido)".to_string(),
                detail: "Típico de SPAs (React/Vue); sin este control habría falsos positivos.".to_string(),
                recommendation: "Configura 404 reales para rutas desconocidas si es posible.".to_string(),
            });
            return findings;
        }
    }

    // Barrido concurrente de todas las rutas sensibles
    let tasks = SENSITIVE_PATHS.iter().map(|&path| {
        let url = format!("https://{host}{path}");
        async move {
            let status = client.get(&url).send().await.ok().map(|r| r.status());
            (path, status)
        }
    });

    let results = join_all(tasks).await;
    for (path, status) in results {
        if status == Some(StatusCode::OK) {
            findings.push(Finding {
                category: "Exposure",
                severity: severity_for(path),
                title: format!("Recurso sensible expuesto públicamente: {path}"),
                detail: "HTTP 200: el recurso es accesible sin autenticación.".to_string(),
                recommendation: recommendation_for(path).to_string(),
            });
        }
    }

    findings
}

fn severity_for(path: &str) -> Severity {
    match path {
        "/.git/HEAD" | "/.env" | "/backup.zip" | "/wp-config.php.bak" => Severity::High,
        "/.DS_Store" => Severity::Low,
        _ => Severity::Medium,
    }
}

fn recommendation_for(path: &str) -> &'static str {
    match path {
        "/.git/HEAD" | "/.svn/entries" => {
            "Elimina el directorio de control de versiones del web root; despliega solo artefactos de build."
        }
        "/.env" | "/config.php" | "/wp-config.php.bak" => {
            "Elimina el archivo del web root; los secretos viven en variables de entorno, nunca en archivos servidos."
        }
        _ => "Bloquea el acceso público a este recurso en el servidor o CDN (regla de WAF o location deny).",
    }
}
