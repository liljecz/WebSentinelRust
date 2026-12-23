mod audit;
mod cookies;
mod exposure;
mod headers;
mod report;
mod tlscheck;

use std::process;
use std::time::{Duration, Instant};

use clap::Parser;
use reqwest::Client;

use crate::audit::{sort_by_severity, Finding, Severity};
use crate::report::WebAuditReport;

#[derive(Parser, Debug)]
#[command(
    name = "websentinel",
    about = "WebSentinel (Rust) — Web Security Posture Auditor"
)]
struct Args {
    /// Sitio a auditar (ej: example.com o https://example.com)
    #[arg(short, long, value_name = "SITIO")]
    target: Option<String>,

    /// Sitio a auditar (argumento posicional opcional)
    #[arg(value_name = "SITIO")]
    positional_target: Option<String>,

    /// Ruta del reporte JSON
    #[arg(long, default_value = "websentinel-report.json")]
    json: String,

    /// Ruta del reporte HTML
    #[arg(long, default_value = "websentinel-report.html")]
    html: String,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let raw_target = match args.target.or(args.positional_target) {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            eprintln!("Uso: websentinel --target <sitio>");
            eprintln!("Flags opcionales: --json <ruta.json> --html <ruta.html>");
            process::exit(1);
        }
    };

    let host = normalize(&raw_target);
    println!("WebSentinel (Rust) — auditoría de postura web");
    println!("Objetivo: {host}\n");

    let start = Instant::now();

    // Cliente HTTP único con pool de conexiones y rustls
    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("WebSentinel/1.0 (Security Auditor)")
        .build()
        .expect("No se pudo inicializar el cliente HTTP");

    // Ejecución concurrente de todas las fases de auditoría:
    // 1) TLS + redirección HTTP->HTTPS
    // 2) Petición principal HTTPS (compartida para headers, cookies y headers de exposición)
    // 3) Control soft-404 + barrido concurrente de rutas sensibles
    let (tls_findings, main_resp, path_findings) = tokio::join!(
        tlscheck::check(&host),
        fetch_main_https(&host, &client),
        exposure::check_paths(&host, &client)
    );

    let mut findings = Vec::new();
    findings.extend(tls_findings);

    match main_resp {
        Ok(resp_headers) => {
            findings.extend(headers::check(&resp_headers));
            findings.extend(cookies::check(&resp_headers));
            findings.extend(exposure::check_headers(&resp_headers));
        }
        Err(err_msg) => {
            findings.push(Finding {
                category: "Headers",
                severity: Severity::High,
                title: "No se pudo conectar vía HTTPS".to_string(),
                detail: err_msg,
                recommendation: "Verifica que el sitio acepte conexiones HTTPS.".to_string(),
            });
        }
    }

    findings.extend(path_findings);
    sort_by_severity(&mut findings);

    let elapsed = start.elapsed();

    if findings.is_empty() {
        println!("✅ Sin hallazgos: configuración sólida. ({} ms)", elapsed.as_millis());
        return;
    }

    for f in &findings {
        println!(
            "{} {} | [{}] {}",
            f.severity.icon(),
            f.severity.as_str(),
            f.category,
            f.title
        );
        if !f.detail.is_empty() {
            println!("   Detalle: {}", f.detail);
        }
        println!("   → {}\n", f.recommendation);
    }

    let rep = WebAuditReport::new(host, findings);

    println!("\n================ CALIFICACIÓN ================");
    println!("Score: {}/100 | Grade: {}", rep.score, rep.grade);
    println!(
        "Resumen: {} CRITICAL · {} HIGH · {} MEDIUM · {} LOW",
        rep.summary.get("CRITICAL").copied().unwrap_or(0),
        rep.summary.get("HIGH").copied().unwrap_or(0),
        rep.summary.get("MEDIUM").copied().unwrap_or(0),
        rep.summary.get("LOW").copied().unwrap_or(0),
    );
    println!("Tiempo de auditoría: {} ms", elapsed.as_millis());

    if let Err(e) = rep.save_json(&args.json) {
        eprintln!("Error guardando JSON: {e}");
    } else {
        println!("\n✅ Reporte JSON guardado en: {}", args.json);
    }

    if let Err(e) = rep.save_html(&args.html) {
        eprintln!("Error guardando HTML: {e}");
    } else {
        println!("✅ Reporte HTML guardado en: {}", args.html);
    }
}

async fn fetch_main_https(host: &str, client: &Client) -> Result<reqwest::header::HeaderMap, String> {
    let url = format!("https://{host}/");
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    Ok(resp.headers().clone())
}

/// Extrae el host limpio de una URL.
fn normalize(target: &str) -> String {
    let trimmed = target.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);

    match without_scheme.find('/') {
        Some(idx) => without_scheme[..idx].to_string(),
        None => without_scheme.to_string(),
    }
}
