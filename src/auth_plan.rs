use crate::config::{AuthMode, GoogleAuthConfig};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupStep {
    pub number: usize,
    pub title: String,
    pub url: Option<String>,
    pub action: String,
    pub command: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthReadiness {
    pub mode: AuthMode,
    pub has_credentials: bool,
    pub published_warning: Option<String>,
    pub missing_items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSetupPlan {
    pub mode: AuthMode,
    pub summary: String,
    pub readiness: AuthReadiness,
    pub steps: Vec<SetupStep>,
    pub ssh_remote_command: String,
}

pub fn build_auth_plan(auth: &GoogleAuthConfig, config_path: &Path) -> AuthSetupPlan {
    let mut missing_items = Vec::new();
    let mut add_missing = |name: &str, present: bool| {
        if !present {
            missing_items.push(name.to_owned());
        }
    };
    let present = |value: &Option<String>| value.as_deref().is_some_and(|s| !s.trim().is_empty());
    let (summary, steps, warning) = match auth.mode {
        AuthMode::PersonalOAuth => {
            add_missing("client_id", present(&auth.client_id));
            add_missing("client_secret", present(&auth.client_secret));
            ("Configure a personal Google Drive OAuth client", vec![
                ("Create a Google Cloud project", Some("https://console.cloud.google.com/"), "Create or select a project and enable the Google Drive API."),
                ("Configure OAuth consent", Some("https://console.cloud.google.com/auth/overview"), "Configure the consent screen and add your account as a test user if the app is in Testing."),
                ("Create OAuth credentials", Some("https://console.cloud.google.com/apis/credentials"), "Download the Desktop app JSON and run cairndrive auth import with the file redirected to stdin."),
                ("Authorize Google Drive", None, "Run the login command and open the authorization URL in a browser."),
            ], (!auth.oauth_published).then(|| "If your app is in testing mode, Drive refresh tokens expire after seven days. Mark it In production only after verifying its status in Google Cloud.".to_owned()))
        }
        AuthMode::WorkspaceServiceAccount => {
            add_missing("supported authentication mode (personal_oauth)", false);
            ("Google Workspace service-account authentication is not supported", vec![
                ("Use personal OAuth", None, "Configure personal_oauth and a desktop OAuth client to authorize Google Drive."),
            ], None)
        }
    };
    // Single-quote shell arguments, including embedded quotes, without exposing credentials.
    let path = config_path.to_string_lossy().replace('\'', "'\\''");
    let steps = steps
        .into_iter()
        .enumerate()
        .map(|(index, (title, url, action))| SetupStep {
            number: index + 1,
            title: title.into(),
            url: url.map(str::to_owned),
            action: action.into(),
            command: (title == "Authorize Google Drive")
                .then(|| format!("cairndrive --config '{path}' auth login")),
        })
        .collect();
    AuthSetupPlan {
        mode: auth.mode.clone(), summary: summary.into(),
        readiness: AuthReadiness { mode: auth.mode.clone(), has_credentials: missing_items.is_empty(), published_warning: warning, missing_items },
        steps,
        ssh_remote_command: "For remote login, forward the loopback port shown in the authorization URL over SSH before opening it.".into(),
    }
}

pub fn format_auth_plan_text(plan: &AuthSetupPlan) -> String {
    let mut result = format!("{}\n", plan.summary);
    if let Some(warning) = &plan.readiness.published_warning {
        result.push_str(&format!("Warning: {warning}\n"));
    }
    if !plan.readiness.missing_items.is_empty() {
        result.push_str(&format!(
            "Missing: {}\n",
            plan.readiness.missing_items.join(", ")
        ));
    }
    for step in &plan.steps {
        result.push_str(&format!(
            "{}. {}: {}\n",
            step.number, step.title, step.action
        ));
        if let Some(url) = &step.url {
            result.push_str(&format!("{url}\n"));
        }
        if let Some(command) = &step.command {
            result.push_str(&format!("{command}\n"));
        }
    }
    result.push_str(&plan.ssh_remote_command);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use std::path::Path;

    #[test]
    fn personal_oauth_plan_flags_missing_client_id_and_testing_mode() {
        let cfg = AppConfig::default_for_home(Path::new("/home/test"));
        let plan = build_auth_plan(&cfg.auth, Path::new("/tmp/config.toml"));
        assert!(!plan.readiness.has_credentials);
        assert!(plan.readiness.published_warning.is_some());
        let text = format_auth_plan_text(&plan);
        assert!(text.contains("console.cloud.google.com"));
        assert!(text.contains("In production"));
        assert!(plan.ssh_remote_command.contains("loopback port shown"));
        assert!(plan.steps.iter().any(|step| step.command.as_deref()
            == Some("cairndrive --config '/tmp/config.toml' auth login")));
    }

    #[test]
    fn workspace_sa_plan_reports_unsupported_even_with_credentials() {
        let mut cfg = AppConfig::default_for_home(Path::new("/home/test"));
        cfg.auth.mode = AuthMode::WorkspaceServiceAccount;
        cfg.auth.service_account_file = Some("/tmp/service-account.json".into());
        cfg.auth.team_drive_id = Some("shared-drive".into());
        let plan = build_auth_plan(&cfg.auth, Path::new("/tmp/config.toml"));
        assert!(!plan.readiness.has_credentials);
        assert_eq!(
            plan.readiness.missing_items,
            ["supported authentication mode (personal_oauth)"]
        );
        assert!(format_auth_plan_text(&plan).contains("not supported"));
    }
}
