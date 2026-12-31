use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use reqwest::{Client, Method};
use serde_json::Value;

use crate::error::{BmcError, Result};
use crate::state::{MenuAction, MenuEntry, SharedState};

#[derive(Clone)]
pub struct RedfishClient {
    state: SharedState,
}

impl RedfishClient {
    pub fn new(state: SharedState) -> Self {
        Self { state }
    }

    fn build_http_client(insecure_tls: bool) -> Result<Client> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10));

        if insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }

        Ok(builder.build()?)
    }

    /// Normalize a Redfish resource path:
    /// - "Systems/bmc" -> "/redfish/v1/Systems/bmc"
    /// - "/redfish/v1/Systems/bmc" -> "/redfish/v1/Systems/bmc"
    /// - "/Systems/bmc" -> "/redfish/v1/Systems/bmc"
    pub fn normalize_path(path: &str) -> String {
        let trimmed = path.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return "/redfish/v1".to_string();
        }
        if trimmed.starts_with("/redfish/v1") {
            return trimmed.to_string();
        }
        if trimmed.starts_with("redfish/v1") {
            return format!("/{}", trimmed);
        }
        let without_leading = trimmed.trim_start_matches('/');
        format!("/redfish/v1/{}", without_leading)
    }

    pub async fn authenticate(&self) -> Result<String> {
        let (base_url, username, password, insecure_tls) = {
            let s = self.state.read().await;
            let pw = s.password.clone().ok_or_else(|| {
                BmcError::InvalidArgs(
                    "Password not set. Run `password <pw>` or set BMC_PASSWORD.".to_string(),
                )
            })?;
            (s.base_url()?, s.username.clone(), pw, s.insecure_tls)
        };

        let url = format!("{}/redfish/v1/SessionService/Sessions", base_url);
        let client = Self::build_http_client(insecure_tls)?;

        let payload = serde_json::json!({
            "UserName": username,
            "Password": password,
        });

        let resp = client.post(&url).json(&payload).send().await?;
        let status = resp.status();

        let token = resp
            .headers()
            .get("X-Auth-Token")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(BmcError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        let token = token.ok_or_else(|| {
            BmcError::Ssh("Session created but X-Auth-Token header was missing".to_string())
        })?;

        {
            let mut s = self.state.write().await;
            s.token = Some(token.clone());
            s.last_curl = Some(format!(
                "curl {} -X POST {} -H 'Content-Type: application/json' -d '{{\"UserName\":\"{}\",\"Password\":\"***\"}}'",
                if insecure_tls { "-k" } else { "" },
                url,
                username
            ));
        }
        crate::state::remember_connected_machine(&self.state).await;

        Ok(token)
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String)> {
        let (base_url, token, insecure_tls) = {
            let s = self.state.read().await;
            (s.base_url()?, s.token.clone(), s.insecure_tls)
        };

        let norm_path = Self::normalize_path(path);
        let url = format!("{}{}", base_url, norm_path);
        let client = Self::build_http_client(insecure_tls)?;

        let mut req = client.request(method.clone(), &url);
        if let Some(ref tok) = token {
            req = req.header("X-Auth-Token", tok);
        }

        let mut curl_cmd = format!(
            "curl {} -X {} {}",
            if insecure_tls { "-k" } else { "" },
            method,
            url
        );
        if token.is_some() {
            curl_cmd.push_str(" -H 'X-Auth-Token: <TOKEN>'");
        }

        if let Some(raw_body) = body {
            let parsed: Value = serde_json::from_str(raw_body)?;
            req = req.json(&parsed);
            curl_cmd.push_str(&format!(
                " -H 'Content-Type: application/json' -d '{}'",
                raw_body
            ));
        }

        {
            let mut s = self.state.write().await;
            s.last_curl = Some(curl_cmd);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            return Err(BmcError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }

        let formatted = match serde_json::from_str::<Value>(&text) {
            Ok(json) => serde_json::to_string_pretty(&json)?,
            Err(_) => text,
        };

        Ok((status.as_u16(), formatted))
    }

    pub async fn post_with_type(
        &self,
        path: &str,
        bytes: Vec<u8>,
        content_type: &str,
        raw_url: bool,
    ) -> Result<(u16, String)> {
        let (base_url, token, insecure_tls) = {
            let s = self.state.read().await;
            (s.base_url()?, s.token.clone(), s.insecure_tls)
        };

        let target_path = if raw_url {
            if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{}", path)
            }
        } else {
            Self::normalize_path(path)
        };
        let url = format!("{}{}", base_url, target_path);
        let client = Self::build_http_client(insecure_tls)?;

        let mut req = client
            .post(&url)
            .header("Content-Type", content_type)
            .body(bytes);
        if let Some(ref tok) = token {
            req = req.header("X-Auth-Token", tok);
        }

        {
            let mut s = self.state.write().await;
            s.last_curl = Some(format!(
                "curl {} -X POST {} -H 'Content-Type: {}'{}",
                if insecure_tls { "-k" } else { "" },
                url,
                content_type,
                if token.is_some() { " -H 'X-Auth-Token: <TOKEN>'" } else { "" }
            ));
        }

        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            return Err(BmcError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }

        let formatted = match serde_json::from_str::<Value>(&text) {
            Ok(json) => serde_json::to_string_pretty(&json)?,
            Err(_) => text,
        };
        Ok((status.as_u16(), formatted))
    }

    pub async fn graphql(
        &self,
        query: &str,
        vars: &[(String, String)],
        endpoint: &str,
    ) -> Result<String> {
        let mut payload = serde_json::Map::new();
        payload.insert("query".to_string(), Value::String(query.to_string()));
        if !vars.is_empty() {
            let mut var_map = serde_json::Map::new();
            for (k, v) in vars {
                var_map.insert(k.clone(), Value::String(v.clone()));
            }
            payload.insert("variables".to_string(), Value::Object(var_map));
        }
        let body = serde_json::to_string(&Value::Object(payload))?;
        let (_status, resp) = self
            .post_with_type(endpoint, body.into_bytes(), "application/json", true)
            .await?;
        Ok(resp)
    }

    /// Crawl Redfish URIs via BFS starting from /redfish/v1 up to `max_uris`.
    pub async fn index_uris(&self, max_uris: usize) -> Result<usize> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back("/redfish/v1".to_string());

        while let Some(uri) = queue.pop_front() {
            if visited.len() >= max_uris {
                break;
            }
            if !visited.insert(uri.clone()) {
                continue;
            }

            if let Ok((_status, body)) = self.request(Method::GET, &uri, None).await {
                if let Ok(json) = serde_json::from_str::<Value>(&body) {
                    collect_odata_ids(&json, &mut queue, &visited);
                }
            }
        }

        let count = visited.len();
        let mut s = self.state.write().await;
        s.uri_cache = visited;
        Ok(count)
    }

    pub async fn search_uris(&self, pattern: &str) -> Vec<String> {
        let s = self.state.read().await;
        let needle = pattern.to_lowercase();
        s.uri_cache
            .iter()
            .filter(|u| u.to_lowercase().contains(&needle))
            .cloned()
            .collect()
    }
}

pub fn build_links_and_targets(json: &Value) -> Vec<MenuEntry> {
    let mut links = BTreeSet::new();
    let mut targets = BTreeSet::new();
    extract_links_and_targets(json, &mut links, &mut targets);

    let mut entries = Vec::with_capacity(1 + links.len() + targets.len());
    entries.push(MenuEntry {
        url: "back".to_string(),
        action: MenuAction::Get,
    });
    for l in links {
        entries.push(MenuEntry {
            url: l,
            action: MenuAction::Get,
        });
    }
    for t in targets {
        entries.push(MenuEntry {
            url: t,
            action: MenuAction::Post,
        });
    }
    entries
}

fn extract_links_and_targets(
    val: &Value,
    links: &mut BTreeSet<String>,
    targets: &mut BTreeSet<String>,
) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(id)) = map.get("@odata.id") {
                links.insert(id.clone());
            }
            if let Some(Value::String(target)) = map.get("target") {
                targets.insert(target.clone());
            }
            for v in map.values() {
                extract_links_and_targets(v, links, targets);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                extract_links_and_targets(v, links, targets);
            }
        }
        _ => {}
    }
}

fn collect_odata_ids(val: &Value, queue: &mut VecDeque<String>, visited: &BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(id)) = map.get("@odata.id") {
                if id.starts_with("/redfish/v1") && !visited.contains(id) {
                    queue.push_back(id.clone());
                }
            }
            for v in map.values() {
                collect_odata_ids(v, queue, visited);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_odata_ids(v, queue, visited);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_path() {
        assert_eq!(RedfishClient::normalize_path(""), "/redfish/v1");
        assert_eq!(RedfishClient::normalize_path("/"), "/redfish/v1");
        assert_eq!(
            RedfishClient::normalize_path("Systems/system"),
            "/redfish/v1/Systems/system"
        );
        assert_eq!(
            RedfishClient::normalize_path("/Systems/system"),
            "/redfish/v1/Systems/system"
        );
        assert_eq!(
            RedfishClient::normalize_path("/redfish/v1/Managers/bmc"),
            "/redfish/v1/Managers/bmc"
        );
    }

    #[test]
    fn test_collect_odata_ids() {
        let json = serde_json::json!({
            "@odata.id": "/redfish/v1",
            "Systems": { "@odata.id": "/redfish/v1/Systems" },
            "Members": [
                { "@odata.id": "/redfish/v1/Systems/system" }
            ]
        });
        let mut q = VecDeque::new();
        let mut visited = BTreeSet::new();
        visited.insert("/redfish/v1".to_string());
        collect_odata_ids(&json, &mut q, &visited);
        let mut collected: Vec<String> = q.into_iter().collect();
        collected.sort();
        assert_eq!(
            collected,
            vec!["/redfish/v1/Systems", "/redfish/v1/Systems/system"]
        );
    }
}
