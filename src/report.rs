use std::collections::BTreeMap;
use std::fs;
use std::io;

use chrono::{DateTime, Local};
use serde::Serialize;

use crate::audit::{Finding, Severity};

/// Foto exportable de una auditoría web.
#[derive(Debug, Serialize)]
pub struct WebAuditReport {
    pub target: String,
    pub generated_at: DateTime<Local>,
    pub score: i32,
    pub grade: &'static str,
    pub summary: BTreeMap<&'static str, usize>,
    pub findings: Vec<Finding>,
}

impl WebAuditReport {
    /// Construye el reporte y calcula puntaje + calificación.
    pub fn new(target: String, findings: Vec<Finding>) -> Self {
        let mut summary = BTreeMap::new();
        summary.insert("CRITICAL", 0);
        summary.insert("HIGH", 0);
        summary.insert("MEDIUM", 0);
        summary.insert("LOW", 0);

        let mut score: i32 = 100;
        for f in &findings {
            if let Some(count) = summary.get_mut(f.severity.as_str()) {
                *count += 1;
            }
            match f.severity {
                Severity::Critical => score -= 50,
                Severity::High => score -= 20,
                Severity::Medium => score -= 5,
                Severity::Low => score -= 1,
                Severity::Info => {}
            }
        }

        if score < 0 {
            score = 0;
        }

        let grade = calculate_grade(score);

        Self {
            target,
            generated_at: Local::now(),
            score,
            grade,
            summary,
            findings,
        }
    }

    /// Escribe el reporte en JSON indentado.
    pub fn save_json(&self, path: &str) -> io::Result<()> {
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(path, data)
    }

    /// Renderiza y guarda el reporte en HTML.
    pub fn save_html(&self, path: &str) -> io::Result<()> {
        let html = self.render_html();
        fs::write(path, html)
    }

    fn render_html(&self) -> String {
        let target_esc = escape_html(&self.target);
        let generated_str = self.generated_at.format("%Y-%m-%d %H:%M:%S").to_string();

        let crit = self.summary.get("CRITICAL").copied().unwrap_or(0);
        let high = self.summary.get("HIGH").copied().unwrap_or(0);
        let med = self.summary.get("MEDIUM").copied().unwrap_or(0);
        let low = self.summary.get("LOW").copied().unwrap_or(0);

        let findings_section = if self.findings.is_empty() {
            "<p>✅ <strong>No findings detected.</strong> Excellent web security posture!</p>".to_string()
        } else {
            let mut rows = String::new();
            for f in &self.findings {
                let sev = f.severity.as_str();
                rows.push_str(&format!(
                    r#"  <tr>
    <td><span class="badge {sev}">{sev}</span></td>
    <td><span class="badge-category">{cat}</span></td>
    <td><strong>{title}</strong></td>
    <td>{detail}</td>
    <td>{rec}</td>
  </tr>
"#,
                    sev = sev,
                    cat = escape_html(f.category),
                    title = escape_html(&f.title),
                    detail = escape_html(&f.detail),
                    rec = escape_html(&f.recommendation),
                ));
            }
            format!(
                r#"<table>
  <tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Recommendation</th></tr>
{rows}</table>"#
            )
        };

        format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WebSentinel Report — {target}</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; margin: 2rem; background: #f6f8fa; color: #24292f; }}
  h1 {{ margin-bottom: 0.2rem; }}
  code {{ background: #eaeef2; padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.85em; }}
  .hero {{ display: flex; gap: 2rem; align-items: center; margin: 1.5rem 0; }}
  .grade-circle {{ width: 120px; height: 120px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 3rem; font-weight: 800; color: #fff; }}
  .grade-A {{ background: #2ecc71; }}
  .grade-B {{ background: #3498db; }}
  .grade-C {{ background: #f39c12; }}
  .grade-D {{ background: #e67e22; }}
  .grade-F {{ background: #e74c3c; }}
  .score-info {{ font-size: 1.1rem; color: #57606a; }}
  .score-info strong {{ color: #24292f; font-size: 1.5rem; }}
  .cards {{ display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }}
  .card {{ padding: 1rem 1.6rem; border-radius: 10px; color: #fff; font-weight: 700; font-size: 1.05rem; }}
  .card.CRITICAL {{ background: #c0392b; }}
  .card.HIGH {{ background: #e67e22; }}
  .card.MEDIUM {{ background: #f1c40f; color: #24292f; }}
  .card.LOW {{ background: #3498db; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; margin-bottom: 2rem; }}
  th, td {{ padding: 0.55rem 0.8rem; border: 1px solid #d0d7de; text-align: left; font-size: 0.88rem; vertical-align: top; }}
  th {{ background: #eaeef2; }}
  .badge {{ padding: 0.15rem 0.55rem; border-radius: 999px; color: #fff; font-size: 0.72rem; font-weight: 700; white-space: nowrap; }}
  .badge.CRITICAL {{ background: #c0392b; }}
  .badge.HIGH {{ background: #e67e22; }}
  .badge.MEDIUM {{ background: #f1c40f; color: #24292f; }}
  .badge.LOW {{ background: #3498db; }}
  .badge-category {{ padding: 0.15rem 0.55rem; border-radius: 4px; background: #eaeef2; color: #57606a; font-size: 0.72rem; font-weight: 600; }}
</style>
</head>
<body>
<h1>🌐 WebSentinel — Web Security Posture Report</h1>
<p>Target: <code>{target}</code> · Generated: {generated}</p>

<div class="hero">
  <div class="grade-circle grade-{grade}">{grade}</div>
  <div class="score-info">
    <strong>{score} / 100</strong><br>
    Web security posture score
  </div>
</div>

<div class="cards">
  <div class="card CRITICAL">{crit} CRITICAL</div>
  <div class="card HIGH">{high} HIGH</div>
  <div class="card MEDIUM">{med} MEDIUM</div>
  <div class="card LOW">{low} LOW</div>
</div>

<h2>Findings ({count})</h2>
{findings_section}

<footer style="margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #d0d7de; color: #57606a; font-size: 0.85rem;">
  <p>Generated by <strong>WebSentinel</strong> — Open-source web security posture auditor built in Rust.</p>
  <p>Audit scope: TLS configuration, security headers, cookie flags, and information exposure.</p>
</footer>
</body>
</html>"#,
            target = target_esc,
            generated = generated_str,
            grade = self.grade,
            score = self.score,
            crit = crit,
            high = high,
            med = med,
            low = low,
            count = self.findings.len(),
            findings_section = findings_section,
        )
    }
}

fn calculate_grade(score: i32) -> &'static str {
    if score >= 90 {
        "A"
    } else if score >= 70 {
        "B"
    } else if score >= 50 {
        "C"
    } else if score >= 30 {
        "D"
    } else {
        "F"
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
