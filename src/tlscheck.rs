use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::DateTime;
use reqwest::redirect::Policy;
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ProtocolVersion, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

use crate::audit::{Finding, Severity};

/// Verificador que evalúa la cadena contra las raíces WebPKI pero permite
/// completar el handshake aunque el certificado sea inválido para poder inspeccionarlo.
#[derive(Debug)]
struct InspectingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    verify_result: Arc<Mutex<Option<Result<(), String>>>>,
}

impl ServerCertVerifier for InspectingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let res = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map(|_| ())
            .map_err(|e| e.to_string());

        if let Ok(mut guard) = self.verify_result.lock() {
            *guard = Some(res);
        }

        // Permitir siempre el handshake para inspeccionar el certificado
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Audita la configuración TLS del host (puerto 443 por defecto) y redirección HTTP → HTTPS.
pub async fn check(host: &str) -> Vec<Finding> {
    let (mut tls_findings, redirect_findings) = tokio::join!(check_tls(host), check_redirect(host));
    tls_findings.extend(redirect_findings);
    tls_findings
}

async fn check_tls(host: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    let addr = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:443")
    };
    let dns_host = host.split(':').next().unwrap_or(host);

    let tcp = match timeout(Duration::from_secs(10), TcpStream::connect(&addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::Critical,
                title: "Sin HTTPS: el sitio no acepta conexiones TLS".to_string(),
                detail: e.to_string(),
                recommendation: "Habilita HTTPS con certificado válido (Let's Encrypt) y redirige todo el tráfico HTTP.".to_string(),
            });
            return findings;
        }
        Err(_) => {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::Critical,
                title: "Sin HTTPS: timeout al conectar al puerto TLS".to_string(),
                detail: format!("Timeout tras 10s conectando a {addr}"),
                recommendation: "Habilita HTTPS con certificado válido (Let's Encrypt) y verifica el firewall.".to_string(),
            });
            return findings;
        }
    };

    let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner_verifier = match WebPkiServerVerifier::builder(Arc::new(root_store)).build() {
        Ok(v) => v,
        Err(e) => {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::High,
                title: "Error inicializando verificador TLS".to_string(),
                detail: e.to_string(),
                recommendation: "Revisa la configuración del entorno TLS.".to_string(),
            });
            return findings;
        }
    };

    let verify_result = Arc::new(Mutex::new(None));
    let verifier = Arc::new(InspectingVerifier {
        inner: inner_verifier,
        verify_result: Arc::clone(&verify_result),
    });

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name = match ServerName::try_from(dns_host.to_string()) {
        Ok(sn) => sn,
        Err(e) => {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::Critical,
                title: "Hostname inválido para TLS".to_string(),
                detail: e.to_string(),
                recommendation: "Verifica el nombre de dominio objetivo.".to_string(),
            });
            return findings;
        }
    };

    let connector = TlsConnector::from(Arc::new(config));
    let tls_stream = match timeout(Duration::from_secs(10), connector.connect(server_name, tcp)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::Critical,
                title: "Fallo en el handshake TLS (posible TLS 1.0/1.1 obsoleto o sin HTTPS)".to_string(),
                detail: e.to_string(),
                recommendation: "Exige TLS 1.2+ con certificado válido y suites modernas.".to_string(),
            });
            return findings;
        }
        Err(_) => {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::Critical,
                title: "Timeout durante el handshake TLS".to_string(),
                detail: format!("Handshake TLS excedió 10s con {addr}"),
                recommendation: "Verifica la salud del servidor TLS.".to_string(),
            });
            return findings;
        }
    };

    let (_, conn) = tls_stream.get_ref();

    // 1) Versión del protocolo
    if let Some(version) = conn.protocol_version() {
        match version {
            ProtocolVersion::TLSv1_0 | ProtocolVersion::TLSv1_1 => {
                findings.push(Finding {
                    category: "TLS",
                    severity: Severity::Critical,
                    title: format!("Versión de TLS obsoleta: {:?}", version),
                    detail: "TLS 1.0/1.1 tienen vulnerabilidades conocidas (BEAST, POODLE).".to_string(),
                    recommendation: "Deshabilita TLS 1.0/1.1; exige TLS 1.2+ en el servidor o CDN.".to_string(),
                });
            }
            ProtocolVersion::TLSv1_2 => {
                findings.push(Finding {
                    category: "TLS",
                    severity: Severity::Low,
                    title: "TLS 1.2 en uso (correcto, pero TLS 1.3 está disponible)".to_string(),
                    detail: "TLS 1.2".to_string(),
                    recommendation: "Habilita TLS 1.3 si el servidor/CDN lo soporta: menos round-trips y cifrado más moderno.".to_string(),
                });
            }
            ProtocolVersion::TLSv1_3 => {}
            _ => {}
        }
    }

    // 2) Certificado: expiración y cadena confiable
    if let Some(certs) = conn.peer_certificates() {
        if let Some(leaf_der) = certs.first() {
            if let Ok((_, cert)) = parse_x509_certificate(leaf_der.as_ref()) {
                let not_after_ts = cert.validity().not_after.timestamp();
                let now_ts = chrono::Utc::now().timestamp();
                let days = (not_after_ts - now_ts) / 86_400;
                let exp_str = DateTime::from_timestamp(not_after_ts, 0)
                    .map(|dt| dt.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "desconocida".to_string());

                if days < 0 {
                    let issuer = cert
                        .issuer()
                        .iter_common_name()
                        .next()
                        .and_then(|a| a.as_str().ok())
                        .unwrap_or("Desconocido");
                    let subject = cert
                        .subject()
                        .iter_common_name()
                        .next()
                        .and_then(|a| a.as_str().ok())
                        .unwrap_or("Desconocido");
                    findings.push(Finding {
                        category: "TLS",
                        severity: Severity::Critical,
                        title: format!("Certificado EXPIRADO hace {} días", -days),
                        detail: format!("Emisor: {issuer} · Sujeto: {subject}"),
                        recommendation: "Renueva el certificado ya; automatiza con ACME (Let's Encrypt).".to_string(),
                    });
                } else if days < 14 {
                    findings.push(Finding {
                        category: "TLS",
                        severity: Severity::High,
                        title: format!("Certificado por vencer en {days} días"),
                        detail: format!("Expira: {exp_str}"),
                        recommendation: "Renueva antes del vencimiento y configura monitoreo de expiración.".to_string(),
                    });
                } else if days < 30 {
                    findings.push(Finding {
                        category: "TLS",
                        severity: Severity::Medium,
                        title: format!("Certificado por vencer en {days} días"),
                        detail: format!("Expira: {exp_str}"),
                        recommendation: "Planifica la renovación del certificado.".to_string(),
                    });
                }
            }
        }
    }

    if let Ok(guard) = verify_result.lock() {
        if let Some(Err(err_msg)) = guard.as_ref() {
            findings.push(Finding {
                category: "TLS",
                severity: Severity::High,
                title: "Cadena de certificado no confiable o dominio no cubierto".to_string(),
                detail: err_msg.clone(),
                recommendation: "Usa un certificado de CA pública válida que cubra el dominio (SAN).".to_string(),
            });
        }
    }

    // 3) Suite criptográfica débil
    if let Some(suite) = conn.negotiated_cipher_suite() {
        let cipher_name = format!("{:?}", suite.suite()).to_uppercase();
        for weak in ["RC4", "3DES", "MD5", "EXPORT", "NULL"] {
            if cipher_name.contains(weak) {
                findings.push(Finding {
                    category: "TLS",
                    severity: Severity::High,
                    title: format!("Suite criptográfica débil: {cipher_name}"),
                    detail: "Algoritmos con vulnerabilidades prácticas conocidas.".to_string(),
                    recommendation: "Restringe el servidor a suites modernas (AES-GCM / CHACHA20 con TLS 1.2+).".to_string(),
                });
                break;
            }
        }
    }

    findings
}

/// Observa si HTTP (puerto 80) redirige a HTTPS sin seguir la redirección.
async fn check_redirect(host: &str) -> Vec<Finding> {
    let client = match Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(Policy::none())
        .user_agent("WebSentinel/1.0 (Security Auditor)")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return vec![Finding {
                category: "TLS",
                severity: Severity::Medium,
                title: "Error construyendo petición HTTP".to_string(),
                detail: e.to_string(),
                recommendation: "Verifica que el hostname sea válido.".to_string(),
            }];
        }
    };

    let url = format!("http://{host}/");
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            return vec![Finding {
                category: "TLS",
                severity: Severity::Low,
                title: "Puerto 80 no responde o timeout".to_string(),
                detail: e.to_string(),
                recommendation: "Verifica si el sitio tiene puerto HTTP abierto; si no, considera habilitar redirect HTTP→HTTPS.".to_string(),
            }];
        }
    };

    let status = resp.status();
    let loc = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if status.is_redirection() && loc.starts_with("https://") {
        return Vec::new();
    }

    vec![Finding {
        category: "TLS",
        severity: Severity::High,
        title: format!("HTTP no redirige a HTTPS (status {})", status.as_u16()),
        detail: "Quien entre por http:// quedaría en tráfico sin cifrar.".to_string(),
        recommendation: "Agrega redirect 301 permanente HTTP → HTTPS (en Vercel/Cloudflare es una línea).".to_string(),
    }]
}
