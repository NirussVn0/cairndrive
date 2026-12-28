use crate::{
    auth_plan::{build_auth_plan, AuthReadiness, AuthSetupPlan},
    cache::{inspect_cache, CacheReport},
    config::AppConfig,
    ops::{DoctorReport, OpsEngine, PartitionStatus},
    runner::SystemRunner,
};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone)]
struct ServerState {
    config_path: PathBuf,
    bind_addr: SocketAddr,
}

impl ServerState {
    fn new(config_path: PathBuf, bind_addr: SocketAddr) -> Self {
        Self {
            config_path,
            bind_addr,
        }
    }

    fn load_config(&self) -> Result<AppConfig, ApiError> {
        // Parse errors can include source text, including credentials; never return them to HTTP clients.
        AppConfig::load(&self.config_path)
            .map_err(|_| ApiError::internal("Configuration could not be loaded or validated"))
    }
}

#[derive(Clone, Copy)]
struct ApiError {
    status: StatusCode,
    message: &'static str,
}

impl ApiError {
    fn internal(message: &'static str) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({"error": self.message})),
        )
            .into_response()
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ApiError::internal("Unable to collect server data"))?
}

fn partitions(engine: &OpsEngine, config: &AppConfig) -> Result<Vec<PartitionStatus>, ApiError> {
    // The operations API otherwise treats an unreadable /proc/mounts as an empty list.
    let mounts = std::fs::read_to_string("/proc/mounts")
        .map_err(|_| ApiError::internal("Partition mount information is unavailable"))?;
    Ok(engine.partition_statuses(config, Some(&mounts)))
}

fn cache(config: &AppConfig) -> Result<CacheReport, ApiError> {
    inspect_cache(&config.cache.dir, config.cache.max_size_gib)
        .map_err(|_| ApiError::internal("Cache information is unavailable"))
}

fn public_auth_plan(config: &AppConfig, config_path: &Path) -> AuthSetupPlan {
    let mut plan = build_auth_plan(&config.auth, config_path);
    // Paths are normally non-secret, but can be user-provided.
    // Do not echo the generated command if it contains any configured credential.
    let secrets = config
        .auth
        .client_secret
        .iter()
        .chain(config.partitions.iter().flat_map(|partition| {
            partition
                .crypt_password
                .iter()
                .chain(partition.crypt_salt.iter())
        }));
    for secret in secrets.filter(|secret| !secret.is_empty()) {
        for step in &mut plan.steps {
            if step.command.as_deref().is_some_and(|command| {
                command.contains(secret) || config_path.to_string_lossy().contains(secret)
            }) {
                step.command = None;
                step.action =
                    "Run cairndrive auth guide on the local machine for the authorization command."
                        .into();
            }
        }
    }
    plan
}

#[derive(Serialize)]
struct StatusReport {
    partitions: Option<Vec<PartitionStatus>>,
    partition_error: Option<&'static str>,
    cache: Option<CacheReport>,
    cache_error: Option<&'static str>,
    doctor: DoctorReport,
    auth_readiness: AuthReadiness,
}

fn status(state: &ServerState, config: &AppConfig) -> StatusReport {
    let engine = OpsEngine::new(Arc::new(SystemRunner));
    let partition_result = partitions(&engine, config);
    let cache_result = cache(config);
    let mut doctor = engine.doctor(config, &state.config_path);
    // Diagnostic names and hints can also contain configured secrets.
    for check in &mut doctor.checks {
        for secret in config
            .auth
            .client_secret
            .iter()
            .chain(config.partitions.iter().flat_map(|partition| {
                partition
                    .crypt_password
                    .iter()
                    .chain(partition.crypt_salt.iter())
            }))
            .filter(|secret| !secret.is_empty())
        {
            check.name = check.name.replace(secret, "***");
            if let Some(hint) = &mut check.fix_hint {
                *hint = hint.replace(secret, "***");
            }
        }
        check.detail = if check.ok { "OK" } else { "Needs attention" }.into();
    }
    StatusReport {
        partition_error: partition_result.as_ref().err().map(|error| error.message),
        partitions: partition_result.ok(),
        cache_error: cache_result.as_ref().err().map(|error| error.message),
        cache: cache_result.ok(),
        doctor,
        auth_readiness: build_auth_plan(&config.auth, &state.config_path).readiness,
    }
}

fn valid_host(headers: &HeaderMap, bind_addr: SocketAddr) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host) = hosts.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    if hosts.next().is_some() || host.contains('@') {
        return false;
    }
    let Ok(authority) = host.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let name = authority.host();
    let remainder = &host[name.len()..];
    let port = if remainder.is_empty() {
        Some(80)
    } else {
        remainder
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok())
    };
    if port != Some(bind_addr.port()) {
        return false;
    }
    let name = name.trim_start_matches('[').trim_end_matches(']');
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<IpAddr>().is_ok_and(|ip| ip == bind_addr.ip())
}

async fn local_only(State(state): State<ServerState>, request: Request, next: Next) -> Response {
    let peer_allowed = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|ConnectInfo(addr)| addr.ip().is_loopback());
    let headers = request.headers();
    let host_allowed = valid_host(headers, state.bind_addr);
    let origin_allowed = match headers.get(header::ORIGIN) {
        None => true,
        Some(origin) => match (
            origin.to_str(),
            headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok()),
        ) {
            (Ok(origin), Some(host)) => origin.eq_ignore_ascii_case(&format!("http://{host}")),
            _ => false,
        },
    };
    let fetch_site_allowed = match headers.get("sec-fetch-site") {
        None => true,
        Some(value) => matches!(value.to_str(), Ok("same-origin" | "none")),
    };
    let mut response = if peer_allowed && host_allowed && origin_allowed && fetch_site_allowed {
        next.run(request).await
    } else {
        (StatusCode::FORBIDDEN, "Forbidden").into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers.insert(header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'".parse().unwrap());
    response
}

fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/api/health", get(health))
        .route("/api/status", get(api_status))
        .route("/api/config", get(api_config))
        .route("/api/auth/plan", get(api_auth_plan))
        .route("/api/partitions", get(api_partitions))
        .route("/api/cache", get(api_cache))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .method_not_allowed_fallback(|| async { StatusCode::METHOD_NOT_ALLOWED })
        .layer(middleware::from_fn_with_state(state.clone(), local_only))
        .with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok", "service": "cairndrive"}))
}

async fn api_config(State(state): State<ServerState>) -> Result<Json<AppConfig>, ApiError> {
    blocking(move || Ok(Json(state.load_config()?.redacted()))).await
}

async fn api_auth_plan(State(state): State<ServerState>) -> Result<Json<AuthSetupPlan>, ApiError> {
    blocking(move || {
        let config = state.load_config()?;
        Ok(Json(public_auth_plan(&config, &state.config_path)))
    })
    .await
}

async fn api_status(State(state): State<ServerState>) -> Result<Json<StatusReport>, ApiError> {
    blocking(move || {
        let config = state.load_config()?;
        Ok(Json(status(&state, &config)))
    })
    .await
}

async fn api_partitions(
    State(state): State<ServerState>,
) -> Result<Json<Vec<PartitionStatus>>, ApiError> {
    blocking(move || {
        let config = state.load_config()?;
        partitions(&OpsEngine::new(Arc::new(SystemRunner)), &config).map(Json)
    })
    .await
}

async fn api_cache(State(state): State<ServerState>) -> Result<Json<CacheReport>, ApiError> {
    blocking(move || cache(&state.load_config()?).map(Json)).await
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

async fn dashboard(State(state): State<ServerState>) -> Result<Html<String>, ApiError> {
    blocking(move || {
        let config = state.load_config()?;
        let status = status(&state, &config);
        let plan = public_auth_plan(&config, &state.config_path);
        let redacted = serde_json::to_string_pretty(&config.redacted())
            .map_err(|_| ApiError::internal("Unable to display configuration"))?;
        Ok(Html(render_dashboard(&status, &plan, &redacted)))
    })
    .await
}

fn render_dashboard(status: &StatusReport, plan: &AuthSetupPlan, redacted: &str) -> String {
    let mut page = String::from(
        r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Drive dashboard | Cairndrive</title>
<style>
:root{color-scheme:light;--ink:#20343c;--paper:#f2f6f5;--line:#c7d6d3;--teal:#145c60;--warn:#8c3d19}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
header{background:#dcebe7;border-bottom:1px solid var(--line)}header>div,main{max-width:1100px;margin:auto;padding:1.2rem clamp(1rem,4vw,2.5rem)}
header>div{display:flex;align-items:center;justify-content:space-between;gap:1rem}header p{margin:0;font-weight:700;letter-spacing:.02em}h1{font-size:clamp(1.9rem,5vw,3rem);line-height:1.1;margin:.4rem 0 1rem}h2{font-size:1.3rem;margin:0 0 .8rem}h3{font-size:1rem;margin:0}
main{display:grid;gap:1.5rem}section{background:#fff;border:1px solid var(--line);border-radius:.5rem;padding:clamp(1rem,3vw,1.5rem);min-width:0}section p{margin:.4rem 0}.intro{max-width:62ch}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,20rem),1fr));gap:1rem}.muted{color:#49615f}.warning{color:var(--warn);font-weight:600}.ok{color:var(--teal);font-weight:600}
a{color:#07535a}a:focus-visible{outline:3px solid #1b6b7a;outline-offset:3px}code,pre{font-family:ui-monospace,monospace}pre{background:#eef4f2;padding:1rem;white-space:pre-wrap;overflow-wrap:anywhere;border-radius:.3rem}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:38rem;text-align:left}th,td{padding:.6rem .7rem;border-bottom:1px solid var(--line);vertical-align:top}caption{text-align:left;margin-bottom:.5rem}.table-wrap:focus-visible,pre:focus-visible{outline:3px solid #1b6b7a;outline-offset:2px}ol{padding-left:1.4rem}li{margin-bottom:1rem}dl{display:grid;grid-template-columns:auto 1fr;gap:.4rem 1.5rem}dd{margin:0;overflow-wrap:anywhere}
</style></head><body><header><div><p>Cairndrive</p><a href="/">Refresh</a></div></header><main>
<div class="intro"><h1>Drive dashboard</h1><p>Read-only view of this machine. Use the CLI to change settings, mounts, or backups.</p></div>
"##,
    );
    page.push_str("<section><h2>Partitions</h2>");
    if let Some(partitions) = &status.partitions {
        if partitions.is_empty() {
            page.push_str("<p>No partitions configured.</p>");
        } else {
            page.push_str("<div class=\"table-wrap\" role=\"region\" aria-label=\"Partition status\" tabindex=\"0\"><table><caption>Configured partitions and mount state</caption><thead><tr><th scope=\"col\">Partition</th><th scope=\"col\">Status</th><th scope=\"col\">Mode</th><th scope=\"col\">Mount point</th><th scope=\"col\">Drive folder</th></tr></thead><tbody>");
            for partition in partitions {
                let mode = match &partition.mode {
                    crate::config::PartitionMode::Crypt => "Encrypted",
                    crate::config::PartitionMode::Plain => "Plain",
                };
                let _ = write!(page, "<tr><th scope=\"row\">{}</th><td>{}</td><td>{mode}</td><td>{}</td><td>{}</td></tr>", escape_html(&partition.name), if partition.mounted { "Mounted" } else { "Not mounted" }, escape_html(&partition.mount_point.to_string_lossy()), escape_html(&partition.drive_folder));
            }
            page.push_str("</tbody></table></div>");
        }
    } else {
        page.push_str("<p class=\"warning\">Partition mount information is unavailable.</p>");
    }
    page.push_str("</section><div class=\"grid\"><section><h2>Cache</h2>");
    if let Some(cache) = &status.cache {
        if cache.exists {
            let _ = write!(page, "<p class=\"{}\">{:.1}% of configured budget{}</p><dl><dt>Used</dt><dd>{} bytes in {} files</dd><dt>Budget</dt><dd>{} bytes</dd><dt>Directory</dt><dd>{}</dd></dl>", if cache.over_budget { "warning" } else { "ok" }, cache.usage_percent, if cache.over_budget { " — over budget" } else { "" }, cache.total_bytes, cache.file_count, cache.budget_bytes, escape_html(&cache.dir.to_string_lossy()));
        } else {
            let _ = write!(
                page,
                "<p>Cache directory does not exist yet.</p><p class=\"muted\">{}</p>",
                escape_html(&cache.dir.to_string_lossy())
            );
        }
    } else {
        page.push_str("<p class=\"warning\">Cache information is unavailable.</p>");
    }
    page.push_str("</section><section><h2>Local checks</h2>");
    let _ = write!(
        page,
        "<p class=\"{}\">{}</p><ul>",
        if status.doctor.healthy {
            "ok"
        } else {
            "warning"
        },
        if status.doctor.healthy {
            "Local checks passed; Drive access not checked"
        } else {
            "Some local checks need attention; Drive access not checked"
        }
    );
    for check in &status.doctor.checks {
        let _ = write!(
            page,
            "<li>{}: {}",
            escape_html(&check.name),
            if check.ok { "OK" } else { "Needs attention" }
        );
        if let Some(hint) = &check.fix_hint {
            let _ = write!(page, " — {}", escape_html(hint));
        }
        page.push_str("</li>");
    }
    page.push_str("</ul></section></div><section><h2>Authentication setup</h2>");
    let _ = write!(page, "<p>{}</p>", escape_html(&plan.summary));
    if !plan.readiness.missing_items.is_empty() {
        let _ = write!(
            page,
            "<p class=\"warning\">Missing: {}</p>",
            escape_html(&plan.readiness.missing_items.join(", "))
        );
    }
    if let Some(warning) = &plan.readiness.published_warning {
        let _ = write!(page, "<p class=\"warning\">{}</p>", escape_html(warning));
    }
    page.push_str("<ol>");
    for step in &plan.steps {
        let _ = write!(
            page,
            "<li><h3>{}</h3><p>{}</p>",
            escape_html(&step.title),
            escape_html(&step.action)
        );
        if let Some(url) = &step.url {
            let _ = write!(
                page,
                "<p><a href=\"{}\" rel=\"noreferrer\">Open setup page</a></p>",
                escape_html(url)
            );
        }
        if let Some(command) = &step.command {
            let _ = write!(page, "<pre role=\"region\" aria-label=\"Authorization command\" tabindex=\"0\"><code>{}</code></pre>", escape_html(command));
        }
        page.push_str("</li>");
    }
    let _ = write!(
        page,
        "</ol><p>Remote authorization:</p><p>{}</p></section>",
        escape_html(&plan.ssh_remote_command)
    );
    let _ = write!(page, "<section><h2>Configuration</h2><p>Secrets are redacted.</p><pre role=\"region\" aria-label=\"Redacted configuration\" tabindex=\"0\"><code>{}</code></pre></section></main></body></html>", escape_html(redacted));
    page
}

/// Serve a read-only dashboard and JSON API on the requested loopback address.
/// Configuration is reloaded on each request so edits made by the CLI are visible.
pub async fn serve(config_path: PathBuf, bind_addr: SocketAddr) -> anyhow::Result<()> {
    if !bind_addr.ip().is_loopback() {
        anyhow::bail!("The dashboard must bind to a loopback address");
    }
    AppConfig::load(&config_path)
        .map_err(|_| anyhow::anyhow!("Configuration could not be loaded or validated"))?;
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let state = ServerState::new(config_path, listener.local_addr()?);
    axum::serve(
        listener,
        build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request, StatusCode},
    };
    use tower::ServiceExt;

    const BIND: &str = "127.0.0.1:8787";

    fn fixture() -> (tempfile::TempDir, Router) {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let mut config = AppConfig::default_for_home(dir.path());
        config.auth.client_secret = Some("client-secret-example".into());
        config.partitions[0].crypt_password = Some("crypt-password-example".into());
        config.partitions[0].crypt_salt = Some("crypt-salt-example".into());
        config.partitions[0].drive_folder = "<script>alert('injected')</script>".into();
        std::fs::create_dir_all(&config.cache.dir).unwrap();
        config.save(&config_path).unwrap();
        let router = build_router(ServerState::new(config_path, BIND.parse().unwrap()));
        (dir, router)
    }

    fn request(method: Method, uri: &str, host: Option<&str>, peer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        if let Some(peer) = peer {
            builder = builder.extension(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        }
        builder.body(Body::empty()).unwrap()
    }

    async fn response_text(response: axum::response::Response) -> String {
        String::from_utf8(
            to_bytes(response.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn cross_site_fetch_and_origin_are_rejected() {
        let (_dir, router) = fixture();
        for (name, value) in [
            ("origin", "https://attacker.example"),
            ("sec-fetch-site", "cross-site"),
        ] {
            let mut request = request(
                Method::GET,
                "/api/config",
                Some(BIND),
                Some("127.0.0.1:40000"),
            );
            request.headers_mut().insert(name, value.parse().unwrap());
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn auth_plan_uses_application_config_path_without_echoing_secret() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("client's-secret-config.toml");
        let mut config = AppConfig::default_for_home(dir.path());
        config.auth.remote_name = "secret-remote".into();
        config.auth.client_secret = Some("client's-secret".into());
        config.save(&config_path).unwrap();
        let router = build_router(ServerState::new(config_path.clone(), BIND.parse().unwrap()));
        let response = router
            .clone()
            .oneshot(request(
                Method::GET,
                "/api/auth/plan",
                Some(BIND),
                Some("127.0.0.1:40000"),
            ))
            .await
            .unwrap();
        let body = response_text(response).await;
        assert!(!body.contains("client's-secret"));
        config.auth.client_secret = Some("unrelated-credential".into());
        config.save(&config_path).unwrap();
        let response = router
            .oneshot(request(
                Method::GET,
                "/api/auth/plan",
                Some(BIND),
                Some("127.0.0.1:40000"),
            ))
            .await
            .unwrap();
        let body = response_text(response).await;
        assert!(body.contains("auth login"));
        assert!(body.contains("client'\\\\''s-secret-config.toml"));
    }

    #[tokio::test]
    async fn rejects_non_loopback_peers_missing_identity_and_rebinding_hosts() {
        let (_dir, router) = fixture();
        for (host, peer, expected) in [
            (Some(BIND), Some("127.0.0.1:40000"), StatusCode::OK),
            (
                Some("localhost:8787"),
                Some("127.0.0.1:40000"),
                StatusCode::OK,
            ),
            (Some(BIND), Some("192.0.2.1:40000"), StatusCode::FORBIDDEN),
            (Some(BIND), None, StatusCode::FORBIDDEN),
            (None, Some("127.0.0.1:40000"), StatusCode::FORBIDDEN),
            (
                Some("attacker.example:8787"),
                Some("127.0.0.1:40000"),
                StatusCode::FORBIDDEN,
            ),
            (
                Some("localhost:9999"),
                Some("127.0.0.1:40000"),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = router
                .clone()
                .oneshot(request(Method::GET, "/api/health", host, peer))
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "host={host:?}, peer={peer:?}");
        }
    }

    #[tokio::test]
    async fn rejects_non_loopback_bind_before_reading_config() {
        let error = serve(
            PathBuf::from("missing-config.toml"),
            "0.0.0.0:8787".parse().unwrap(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("loopback"));
    }

    #[tokio::test]
    async fn api_and_dashboard_never_disclose_secrets_or_render_untrusted_html() {
        let (_dir, router) = fixture();
        for path in [
            "/",
            "/api/config",
            "/api/status",
            "/api/auth/plan",
            "/api/cache",
            "/api/partitions",
        ] {
            let response = router
                .clone()
                .oneshot(request(
                    Method::GET,
                    path,
                    Some(BIND),
                    Some("127.0.0.1:40000"),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            let body = response_text(response).await;
            for secret in [
                "client-secret-example",
                "crypt-password-example",
                "crypt-salt-example",
            ] {
                assert!(!body.contains(secret), "{path} exposed {secret}");
            }
            if path == "/api/config" {
                let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(json["auth"]["client_secret"], "***");
                assert_eq!(json["partitions"][0]["crypt_password"], "***");
                assert_eq!(json["partitions"][0]["crypt_salt"], "***");
            }
            if path == "/" {
                assert!(body.contains("&lt;script&gt;"));
                assert!(!body.contains("<script>"));
            }
            if path == "/api/status" {
                let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert!(json["partitions"].is_array());
                assert!(json["cache"].is_object());
                assert!(json["doctor"].is_object());
                assert!(json["auth_readiness"].is_object());
            }
        }
    }

    #[tokio::test]
    async fn mutation_endpoints_are_not_exposed() {
        let (dir, router) = fixture();
        let before = std::fs::read(dir.path().join("config.toml")).unwrap();
        for path in [
            "/api/config/render",
            "/api/partitions/vault/mount",
            "/api/partitions/vault/unmount",
            "/api/backup/run",
            "/api/cache/prune",
            "/api/config",
        ] {
            let response = router
                .clone()
                .oneshot(request(
                    Method::POST,
                    path,
                    Some(BIND),
                    Some("127.0.0.1:40000"),
                ))
                .await
                .unwrap();
            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                ),
                "{path}"
            );
        }
        assert_eq!(
            std::fs::read(dir.path().join("config.toml")).unwrap(),
            before
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_failures_are_reported_instead_of_fabricated_statistics() {
        let (dir, router) = fixture();
        use std::os::unix::fs::PermissionsExt;

        let config = AppConfig::load(&dir.path().join("config.toml")).unwrap();
        let unreadable = config.cache.dir.join("unreadable");
        std::fs::create_dir(&unreadable).unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&unreadable).is_ok() {
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o700)).unwrap();
            return; // Privileged users can bypass directory permissions.
        }
        let response = router
            .oneshot(request(
                Method::GET,
                "/api/cache",
                Some(BIND),
                Some("127.0.0.1:40000"),
            ))
            .await
            .unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response_text(response)
            .await
            .contains("Cache information is unavailable"));
    }
}
