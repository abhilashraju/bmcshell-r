use std::collections::HashMap;
use std::time::Duration;

use reqwest::Method;
use serde_json::{json, Map, Value};

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::redfish::{build_links_and_targets, RedfishClient};
use crate::ssh::SshManager;
use crate::state::SharedState;

pub const RF_COMMANDS: &[&str] = &[
    // Aggregation
    "agg.service",
    "agg.sources",
    "agg.source.get",
    "agg.source.add",
    "agg.source.update",
    "agg.source.delete",
    "agg.help",
    // AccountService
    "as.create_user",
    "as.change_password",
    "as.update_user",
    "as.delete_user",
    "as.enablemfa",
    "as.set_account_lockout",
    "as.set_password_policy",
    "as.set_http_basic_auth",
    "as.set_auth_methods",
    "as.generateSecretKey",
    "as.password_expire",
    "as.delete_session",
    "as.delete_all_sessions",
    "as.verify_secret_key",
    "as.bypass_mfa",
    "as.clear_secret_key",
    "as.acfupload",
    "as.enable_tls_auth",
    "as.set_mtls_parsing_mode",
    // CertificateService
    "crt.service",
    "crt.locations",
    "crt.replace",
    "crt.generate-csr",
    "crt.https.list",
    "crt.https.get",
    "crt.https.install",
    "crt.https.replace",
    "crt.ldap.list",
    "crt.ldap.get",
    "crt.ldap.install",
    "crt.ldap.delete",
    "crt.ldap.replace",
    "crt.truststore.list",
    "crt.truststore.get",
    "crt.truststore.install",
    "crt.truststore.replace",
    "crt.truststore.delete",
    // Dumps
    "dump.bmc.create",
    "dump.system.create",
    "dump.bmc.list",
    "dump.system.list",
    "dump.bmc.delete",
    "dump.bmc.clear",
    "dump.system.clear",
    "dump.bmc.info",
    "dump.system.info",
    // PEL & OBMC & VMI
    "pel.list",
    "pel.callouts",
    "pel.count",
    "pel.createdBy",
    "wait_for_host_on",
    "wait_for_boot_running",
    "wait_for_host_off",
    "obmcutil",
    "vmi",
    "vmi_eth_interfaces",
    "vmi_eth_interface",
    "vmi.ssh",
    "vmi.bios_introspect",
    "vmi.bios_table",
    "vmi.bios_table_property",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    redfish: &RedfishClient,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        // ── AggregationService ──────────────────────────────────────────────
        "agg.service" => {
            rf_get(redfish, state, "/redfish/v1/AggregationService/", true).await?;
        }
        "agg.sources" => {
            rf_get(
                redfish,
                state,
                "/redfish/v1/AggregationService/AggregationSources/",
                true,
            )
            .await?;
        }
        "agg.source.get" => {
            let parsed = parse_opts(rest, &["--id", "-i"], &[]);
            let id = parsed
                .get("--id")
                .or(parsed.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Usage: agg.source.get --id <id>".into()))?;
            rf_get(
                redfish,
                state,
                &format!("/redfish/v1/AggregationService/AggregationSources/{}/", id),
                false,
            )
            .await?;
        }
        "agg.source.add" => {
            let parsed = parse_opts(
                rest,
                &["--hostname", "--username", "-u", "--password", "-p"],
                &[],
            );
            let hostname = parsed.get("--hostname").or(parsed.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: agg.source.add --hostname <url>".into())
            })?;
            let mut obj = Map::new();
            obj.insert("HostName".into(), json!(hostname));
            if let Some(u) = parsed.get("--username").filter(|s| !s.is_empty()) {
                obj.insert("UserName".into(), json!(u));
            }
            if let Some(p) = parsed.get("--password").filter(|s| !s.is_empty()) {
                obj.insert("Password".into(), json!(p));
            }
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/AggregationService/AggregationSources/",
                Some(Value::Object(obj).to_string()),
            )
            .await?;
        }
        "agg.source.update" => {
            let parsed = parse_opts(
                rest,
                &["--id", "-i", "--username", "-u", "--password", "-p"],
                &[],
            );
            let id = parsed
                .get("--id")
                .or(parsed.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Missing --id".into()))?;
            let mut obj = Map::new();
            if let Some(u) = parsed.get("--username") {
                obj.insert("UserName".into(), json!(u));
            }
            if let Some(p) = parsed.get("--password") {
                obj.insert("Password".into(), json!(p));
            }
            if obj.is_empty() {
                println!("Nothing to update: provide --username and/or --password.");
                return Ok(true);
            }
            rf_send(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/AggregationService/AggregationSources/{}/", id),
                Some(Value::Object(obj).to_string()),
            )
            .await?;
        }
        "agg.source.delete" => {
            let parsed = parse_opts(rest, &["--id", "-i"], &[]);
            let id = parsed
                .get("--id")
                .or(parsed.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Missing --id".into()))?;
            rf_send(
                redfish,
                state,
                Method::DELETE,
                &format!("/redfish/v1/AggregationService/AggregationSources/{}/", id),
                None,
            )
            .await?;
        }
        "agg.help" => {
            println!("agg.service / agg.sources / agg.source.get --id <id> / agg.source.add --hostname <url> [--username u] [--password p] / agg.source.update --id <id> / agg.source.delete --id <id>");
        }

        // ── AccountService ──────────────────────────────────────────────────
        "as.create_user" => {
            let parsed = parse_opts(
                rest,
                &[
                    "--name",
                    "-n",
                    "--password",
                    "-pw",
                    "--privilege",
                    "-p",
                    "--enabled",
                    "-e",
                    "--account-types",
                    "-at",
                ],
                &[],
            );
            let name = parsed
                .get("--name")
                .or(parsed.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Missing --name".into()))?;
            let pw = parsed.get("--password").unwrap_or("0penBmc0");
            let role = parsed.get("--privilege").unwrap_or("Administrator");
            let enabled: bool = parsed
                .get("--enabled")
                .map(|s| s != "false")
                .unwrap_or(true);
            let mut obj = Map::new();
            obj.insert("UserName".into(), json!(name));
            obj.insert("Password".into(), json!(pw));
            obj.insert("RoleId".into(), json!(role));
            obj.insert("Enabled".into(), json!(enabled));
            if let Some(at) = parsed.get("--account-types").filter(|s| !s.is_empty()) {
                let arr: Vec<Value> = at.split(',').map(|s| json!(s.trim())).collect();
                obj.insert("AccountTypes".into(), Value::Array(arr));
            }
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/AccountService/Accounts",
                Some(Value::Object(obj).to_string()),
            )
            .await?;
        }
        "as.change_password" => {
            let parsed = parse_opts(rest, &["--name", "-n", "--password", "-p"], &[]);
            let name = parsed.get("--name").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --name".into()))?;
            let pw = parsed.get("--password").or(parsed.pos(1)).ok_or_else(|| BmcError::InvalidArgs("Missing --password".into()))?;
            rf_send(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/AccountService/Accounts/{}", name),
                Some(json!({ "Password": pw }).to_string()),
            )
            .await?;
        }
        "as.update_user" => {
            let parsed = parse_opts(
                rest,
                &[
                    "--name",
                    "-n",
                    "--new-name",
                    "-nn",
                    "--password",
                    "-pw",
                    "--role-id",
                    "-r",
                    "--enabled",
                    "-e",
                    "--locked",
                    "-l",
                    "--account-types",
                    "-at",
                ],
                &[],
            );
            let name = parsed.get("--name").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --name".into()))?;
            let mut obj = Map::new();
            if let Some(nn) = parsed.get("--new-name") {
                obj.insert("UserName".into(), json!(nn));
            }
            if let Some(pw) = parsed.get("--password") {
                obj.insert("Password".into(), json!(pw));
            }
            if let Some(r) = parsed.get("--role-id") {
                obj.insert("RoleId".into(), json!(r));
            }
            if let Some(e) = parsed.get("--enabled") {
                obj.insert("Enabled".into(), json!(e == "true"));
            }
            if let Some(l) = parsed.get("--locked") {
                obj.insert("Locked".into(), json!(l == "true"));
            }
            if let Some(at) = parsed.get("--account-types") {
                let arr: Vec<Value> = at.split(',').map(|s| json!(s.trim())).collect();
                obj.insert("AccountTypes".into(), Value::Array(arr));
            }
            rf_send(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/AccountService/Accounts/{}", name),
                Some(Value::Object(obj).to_string()),
            )
            .await?;
        }
        "as.delete_user" => {
            let parsed = parse_opts(rest, &["--name", "-n"], &[]);
            let name = parsed.get("--name").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --name".into()))?;
            let cmd = format!(
                "busctl call xyz.openbmc_project.User.Manager /xyz/openbmc_project/user/{} xyz.openbmc_project.Object.Delete Delete --verbose",
                name
            );
            run_ssh_and_print(ssh, state, &cmd).await?;
        }
        "as.enablemfa" => {
            let parsed = parse_opts(rest, &["--enable", "-e"], &[]);
            let en = parsed.get("--enable").or(parsed.pos(0)).map(|s| s == "true").unwrap_or(true);
            rf_send(
                redfish,
                state,
                Method::PATCH,
                "/redfish/v1/AccountService/",
                Some(json!({ "MultiFactorAuth": { "GoogleAuthenticator": { "Enabled": en } } }).to_string()),
            )
            .await?;
        }
        "as.set_account_lockout" => {
            let parsed = parse_opts(rest, &["--threshold", "-t", "--duration", "-d"], &[]);
            let mut obj = Map::new();
            if let Some(t) = parsed.get("--threshold").and_then(|v| v.parse::<i64>().ok()) {
                obj.insert("AccountLockoutThreshold".into(), json!(t));
            }
            if let Some(d) = parsed.get("--duration").and_then(|v| v.parse::<i64>().ok()) {
                obj.insert("AccountLockoutDuration".into(), json!(d));
            }
            rf_send(redfish, state, Method::PATCH, "/redfish/v1/AccountService", Some(Value::Object(obj).to_string())).await?;
        }
        "as.set_password_policy" => {
            let parsed = parse_opts(rest, &["--min-length", "-min", "--max-length", "-max"], &[]);
            let mut obj = Map::new();
            if let Some(v) = parsed.get("--min-length").and_then(|s| s.parse::<i64>().ok()) {
                obj.insert("MinPasswordLength".into(), json!(v));
            }
            if let Some(v) = parsed.get("--max-length").and_then(|s| s.parse::<i64>().ok()) {
                obj.insert("MaxPasswordLength".into(), json!(v));
            }
            rf_send(redfish, state, Method::PATCH, "/redfish/v1/AccountService", Some(Value::Object(obj).to_string())).await?;
        }
        "as.set_http_basic_auth" => {
            let parsed = parse_opts(rest, &["--state", "-s"], &[]);
            let st = parsed.get("--state").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --state".into()))?;
            rf_send(redfish, state, Method::PATCH, "/redfish/v1/AccountService", Some(json!({ "HTTPBasicAuth": st }).to_string())).await?;
        }
        "as.set_auth_methods" => {
            let parsed = parse_opts(rest, &["--basic", "--cookie", "--session", "--tls", "--xtoken"], &[]);
            let mut oem = Map::new();
            for (flag, key) in [("--basic", "BasicAuth"), ("--cookie", "Cookie"), ("--session", "SessionToken"), ("--tls", "TLS"), ("--xtoken", "XToken")] {
                if let Some(v) = parsed.get(flag) {
                    oem.insert(key.into(), json!(v == "true"));
                }
            }
            rf_send(
                redfish,
                state,
                Method::PATCH,
                "/redfish/v1/AccountService",
                Some(json!({ "Oem": { "OpenBMC": { "AuthMethods": oem } } }).to_string()),
            )
            .await?;
        }
        "as.generateSecretKey" => {
            let user = state.read().await.username.clone();
            rf_send(
                redfish,
                state,
                Method::POST,
                &format!("/redfish/v1/AccountService/Accounts/{}/Actions/ManagerAccount.GenerateSecretKey", user),
                Some("{}".into()),
            )
            .await?;
        }
        "as.password_expire" => {
            let id = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: as.password_expire <user>".into()))?;
            rf_send(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/AccountService/Accounts/{}", id),
                Some(json!({ "PasswordChangeRequired": true }).to_string()),
            )
            .await?;
        }
        "as.delete_session" => {
            let id = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: as.delete_session <id>".into()))?;
            rf_send(
                redfish,
                state,
                Method::DELETE,
                &format!("/redfish/v1/SessionService/Sessions/{}", id),
                None,
            )
            .await?;
        }
        "as.delete_all_sessions" => {
            let body = rf_get(redfish, state, "/redfish/v1/SessionService/Sessions", false).await?;
            if let Ok(v) = serde_json::from_str::<Value>(&body) {
                if let Some(arr) = v.get("Members").and_then(Value::as_array) {
                    for m in arr {
                        if let Some(uri) = m.get("@odata.id").and_then(Value::as_str) {
                            let _ = rf_send(redfish, state, Method::DELETE, uri, None).await;
                        }
                    }
                }
            }
        }
        "as.verify_secret_key" => {
            let code = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: as.verify_secret_key <totp>".into()))?;
            let user = state.read().await.username.clone();
            rf_send(
                redfish,
                state,
                Method::POST,
                &format!("/redfish/v1/AccountService/Accounts/{}/Actions/ManagerAccount.VerifyTimeBasedOneTimePassword", user),
                Some(json!({ "TimeBasedOneTimePassword": code }).to_string()),
            )
            .await?;
        }
        "as.bypass_mfa" => {
            let parsed = parse_opts(rest, &["--name", "-n", "--type", "-t"], &[]);
            let name = parsed.get("--name").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --name".into()))?;
            let btype = parsed.get("--type").or(parsed.pos(1)).unwrap_or("GoogleAuthenticator");
            rf_send(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/AccountService/Accounts/{}", name),
                Some(json!({ "MFABypass": { "BypassTypes": [btype] } }).to_string()),
            )
            .await?;
        }
        "as.clear_secret_key" => {
            let user = state.read().await.username.clone();
            rf_send(
                redfish,
                state,
                Method::POST,
                &format!("/redfish/v1/AccountService/Accounts/{}/Actions/ManagerAccount.ClearSecretKey", user),
                Some("{}".into()),
            )
            .await?;
        }
        "as.acfupload" => {
            let parsed = parse_opts(rest, &["--file", "-f"], &[]);
            let path = parsed.get("--file").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --file".into()))?;
            let bytes = tokio::fs::read(path).await?;
            let (_status, res) = redfish
                .post_with_type(
                    "/redfish/v1/AccountService/Accounts/service/Actions/ManagerAccount.ACFUpload",
                    bytes,
                    "application/octet-stream",
                    false,
                )
                .await?;
            state.write().await.write_output(&res);
        }
        "as.enable_tls_auth" => {
            let parsed = parse_opts(rest, &["--enable", "-e"], &[]);
            let en = parsed.get("--enable").or(parsed.pos(0)).map(|s| s != "false").unwrap_or(true);
            rf_send(
                redfish,
                state,
                Method::PATCH,
                "/redfish/v1/AccountService",
                Some(json!({ "Oem": { "OpenBMC": { "AuthMethods": { "TLS": en } } } }).to_string()),
            )
            .await?;
        }
        "as.set_mtls_parsing_mode" => {
            let parsed = parse_opts(rest, &["--mode", "-m"], &[]);
            let mode = parsed.get("--mode").or(parsed.pos(0)).unwrap_or("CommonName");
            rf_send(
                redfish,
                state,
                Method::PATCH,
                "/redfish/v1/AccountService",
                Some(json!({ "MultiFactorAuth": { "ClientCertificate": { "CertificateMappingAttribute": mode } } }).to_string()),
            )
            .await?;
        }

        // ── CertificateService ──────────────────────────────────────────────
        "crt.service" => {
            rf_get(redfish, state, "/redfish/v1/CertificateService/", true).await?;
        }
        "crt.locations" => {
            rf_get(redfish, state, "/redfish/v1/CertificateService/CertificateLocations/", true).await?;
        }
        "crt.replace" => {
            let parsed = parse_opts(rest, &["--cert", "-c", "--cert-uri", "-u", "--type", "-t"], &[]);
            let cert_file = parsed.get("--cert").ok_or_else(|| BmcError::InvalidArgs("Missing --cert".into()))?;
            let cert_uri = parsed.get("--cert-uri").ok_or_else(|| BmcError::InvalidArgs("Missing --cert-uri".into()))?;
            let ctype = parsed.get("--type").unwrap_or("PEM");
            let cert_str = tokio::fs::read_to_string(cert_file).await?;
            let body = json!({
                "CertificateString": cert_str,
                "CertificateType": ctype,
                "CertificateUri": { "@odata.id": cert_uri }
            });
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate/",
                Some(body.to_string()),
            )
            .await?;
        }
        "crt.generate-csr" => {
            let parsed = parse_opts(
                rest,
                &[
                    "--common-name", "-cn", "--country", "-c", "--state", "-s", "--city", "-l",
                    "--org", "-o", "--org-unit", "-ou", "--cert-collection", "-cc",
                    "--key-algorithm", "-ka", "--key-length", "-kl", "--key-curve", "-kc",
                ],
                &[],
            );
            let mut body = Map::new();
            for (flag, key) in [
                ("--common-name", "CommonName"),
                ("--country", "Country"),
                ("--state", "State"),
                ("--city", "City"),
                ("--org", "Organization"),
                ("--org-unit", "OrganizationalUnit"),
            ] {
                let v = parsed.get(flag).ok_or_else(|| BmcError::InvalidArgs(format!("Missing {}", flag)))?;
                body.insert(key.into(), json!(v));
            }
            let cc = parsed
                .get("--cert-collection")
                .unwrap_or("/redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates/");
            body.insert("CertificateCollection".into(), json!({ "@odata.id": cc }));
            body.insert("KeyPairAlgorithm".into(), json!(parsed.get("--key-algorithm").unwrap_or("RSA")));
            let kl: i64 = parsed.get("--key-length").unwrap_or("2048").parse().unwrap_or(2048);
            body.insert("KeyBitLength".into(), json!(kl));
            if let Some(kc) = parsed.get("--key-curve").filter(|s| !s.is_empty()) {
                body.insert("KeyCurveId".into(), json!(kc));
            }
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR/",
                Some(Value::Object(body).to_string()),
            )
            .await?;
        }
        "crt.https.list" => {
            rf_get(redfish, state, "/redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates/", true).await?;
        }
        "crt.https.get" => {
            let id = opt_id(rest)?;
            rf_get(redfish, state, &format!("/redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates/{}/", id), false).await?;
        }
        "crt.https.install" => {
            let (cert_file, ctype) = opt_cert_and_type(rest)?;
            let cert_str = tokio::fs::read_to_string(&cert_file).await?;
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates/",
                Some(json!({ "CertificateString": cert_str, "CertificateType": ctype }).to_string()),
            )
            .await?;
        }
        "crt.https.replace" => {
            let parsed = parse_opts(rest, &["--id", "-i", "--cert", "-c", "--type", "-t"], &[]);
            let id = parsed.get("--id").ok_or_else(|| BmcError::InvalidArgs("Missing --id".into()))?;
            let cert_file = parsed.get("--cert").ok_or_else(|| BmcError::InvalidArgs("Missing --cert".into()))?;
            let ctype = parsed.get("--type").unwrap_or("PEM");
            let cert_str = tokio::fs::read_to_string(cert_file).await?;
            let uri = format!("/redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates/{}/", id);
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate/",
                Some(json!({ "CertificateString": cert_str, "CertificateType": ctype, "CertificateUri": { "@odata.id": uri } }).to_string()),
            )
            .await?;
        }
        "crt.ldap.list" => {
            rf_get(redfish, state, "/redfish/v1/AccountService/LDAP/Certificates/", true).await?;
        }
        "crt.ldap.get" => {
            let id = opt_id(rest)?;
            rf_get(redfish, state, &format!("/redfish/v1/AccountService/LDAP/Certificates/{}/", id), false).await?;
        }
        "crt.ldap.install" => {
            let (cert_file, ctype) = opt_cert_and_type(rest)?;
            let cert_str = tokio::fs::read_to_string(&cert_file).await?;
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/AccountService/LDAP/Certificates/",
                Some(json!({ "CertificateString": cert_str, "CertificateType": ctype }).to_string()),
            )
            .await?;
        }
        "crt.ldap.delete" => {
            let id = opt_id(rest)?;
            rf_send(redfish, state, Method::DELETE, &format!("/redfish/v1/AccountService/LDAP/Certificates/{}/", id), None).await?;
        }
        "crt.ldap.replace" => {
            let parsed = parse_opts(rest, &["--id", "-i", "--cert", "-c", "--type", "-t"], &[]);
            let id = parsed.get("--id").ok_or_else(|| BmcError::InvalidArgs("Missing --id".into()))?;
            let cert_file = parsed.get("--cert").ok_or_else(|| BmcError::InvalidArgs("Missing --cert".into()))?;
            let ctype = parsed.get("--type").unwrap_or("PEM");
            let cert_str = tokio::fs::read_to_string(cert_file).await?;
            let uri = format!("/redfish/v1/AccountService/LDAP/Certificates/{}/", id);
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate/",
                Some(json!({ "CertificateString": cert_str, "CertificateType": ctype, "CertificateUri": { "@odata.id": uri } }).to_string()),
            )
            .await?;
        }
        "crt.truststore.list" => {
            rf_get(redfish, state, "/redfish/v1/Managers/bmc/Truststore/Certificates/", true).await?;
        }
        "crt.truststore.get" => {
            let id = opt_id(rest)?;
            rf_get(redfish, state, &format!("/redfish/v1/Managers/bmc/Truststore/Certificates/{}/", id), false).await?;
        }
        "crt.truststore.install" => {
            let (cert_file, ctype) = opt_cert_and_type(rest)?;
            let cert_str = tokio::fs::read_to_string(&cert_file).await?;
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/Managers/bmc/Truststore/Certificates/",
                Some(json!({ "CertificateString": cert_str, "CertificateType": ctype }).to_string()),
            )
            .await?;
        }
        "crt.truststore.replace" => {
            let parsed = parse_opts(rest, &["--id", "-i", "--cert", "-c", "--type", "-t"], &[]);
            let id = parsed.get("--id").ok_or_else(|| BmcError::InvalidArgs("Missing --id".into()))?;
            let cert_file = parsed.get("--cert").ok_or_else(|| BmcError::InvalidArgs("Missing --cert".into()))?;
            let ctype = parsed.get("--type").unwrap_or("PEM");
            let cert_str = tokio::fs::read_to_string(cert_file).await?;
            let uri = format!("/redfish/v1/Managers/bmc/Truststore/Certificates/{}/", id);
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate/",
                Some(json!({ "CertificateString": cert_str, "CertificateType": ctype, "CertificateUri": { "@odata.id": uri } }).to_string()),
            )
            .await?;
        }
        "crt.truststore.delete" => {
            let id = opt_id(rest)?;
            rf_send(redfish, state, Method::DELETE, &format!("/redfish/v1/Managers/bmc/Truststore/Certificates/{}/", id), None).await?;
        }

        // ── DumpCommands ────────────────────────────────────────────────────
        "dump.bmc.create" => {
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/Managers/bmc/LogServices/Dump/Actions/LogService.CollectDiagnosticData",
                Some(r#"{"DiagnosticDataType":"Manager"}"#.into()),
            )
            .await?;
        }
        "dump.system.create" => {
            rf_send(
                redfish,
                state,
                Method::POST,
                "/redfish/v1/Systems/system/LogServices/Dump/Actions/LogService.CollectDiagnosticData",
                Some(r#"{"DiagnosticDataType":"OEM","OEMDiagnosticDataType":"System"}"#.into()),
            )
            .await?;
        }
        "dump.bmc.list" | "dump.system.list" => {
            let uri = if cmd == "dump.bmc.list" {
                crate::dump_list::BMC_DUMPS
            } else {
                crate::dump_list::SYSTEM_DUMPS
            };
            if rest.iter().any(|a| a == "--json" || a == "-j") {
                rf_get(redfish, state, uri, true).await?;
            } else {
                crate::dump_list::print_list(redfish, state, uri).await?;
            }
        }
        "dump.bmc.delete" => {
            let id = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: dump.bmc.delete <id>".into()))?;
            rf_send(redfish, state, Method::DELETE, &format!("/redfish/v1/Managers/bmc/LogServices/Dump/Entries/{}/", id), None).await?;
        }
        "dump.bmc.clear" => {
            rf_send(redfish, state, Method::POST, "/redfish/v1/Managers/bmc/LogServices/Dump/Actions/LogService.ClearLog", Some("{}".into())).await?;
        }
        "dump.system.clear" => {
            rf_send(redfish, state, Method::POST, "/redfish/v1/Systems/system/LogServices/Dump/Actions/LogService.ClearLog", Some("{}".into())).await?;
        }
        "dump.bmc.info" => {
            let id = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: dump.bmc.info <id>".into()))?;
            rf_get(redfish, state, &format!("/redfish/v1/Managers/bmc/LogServices/Dump/Entries/{}", id), true).await?;
        }
        "dump.system.info" => {
            let id = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: dump.system.info <id>".into()))?;
            rf_get(redfish, state, &format!("/redfish/v1/Systems/system/LogServices/Dump/Entries/{}", id), true).await?;
        }

        // ── PEL & OBMC & VMI ────────────────────────────────────────────────
        "pel.list" => {
            let out = ssh.exec_command("peltool -a").await?.stdout;
            if out.trim().is_empty() {
                println!("No PELs found.");
            } else if let Ok(v) = serde_json::from_str::<Value>(&out) {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("{}", out);
            }
        }
        "pel.callouts" => {
            let out = ssh.exec_command("peltool -a").await?.stdout;
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&out) {
                for (_, entry) in map {
                    if entry.get("Primary SRC").and_then(|p| p.get("Callout Section")).is_some() {
                        println!("{}", serde_json::to_string_pretty(&entry)?);
                    }
                }
            }
        }
        "pel.count" => {
            run_ssh_and_print(ssh, state, "peltool -n").await?;
        }
        "pel.createdBy" => {
            let pat = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: pel.createdBy <pattern>".into()))?;
            let out = ssh.exec_command("peltool -a").await?.stdout;
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&out) {
                for (_, entry) in map {
                    if let Some(cb) = entry.get("Primary SRC").and_then(|p| p.get("Created by")).and_then(Value::as_str) {
                        if cb.contains(pat.as_str()) {
                            println!("{}", serde_json::to_string_pretty(&entry)?);
                        }
                    }
                }
            }
        }
        "wait_for_host_on" => wait_obmc_status(ssh, "CurrentPowerState", "On").await?,
        "wait_for_boot_running" => wait_obmc_status(ssh, "BootProgress", "OSRunning").await?,
        "wait_for_host_off" => wait_obmc_status(ssh, "CurrentPowerState", "Off").await?,
        "obmcutil" => {
            let arg = rest.join(" ");
            run_ssh_and_print(ssh, state, &format!("obmcutil {}", arg)).await?;
        }
        "vmi" => {
            rf_get(redfish, state, "/redfish/v1/Systems/system/EthernetInterfaces", true).await?;
        }
        "vmi_eth_interfaces" => {
            rf_get(redfish, state, "/redfish/v1/Systems/hypervisor/EthernetInterfaces", true).await?;
        }
        "vmi_eth_interface" => {
            let parsed = parse_opts(rest, &["--data", "-d"], &[]);
            let iface = parsed.pos(0).ok_or_else(|| BmcError::InvalidArgs("Usage: vmi_eth_interface <iface> [-d json]".into()))?;
            let uri = format!("/redfish/v1/Systems/hypervisor/EthernetInterfaces/{}", iface);
            if let Some(d) = parsed.get("--data").filter(|s| !s.is_empty()) {
                rf_send(redfish, state, Method::PATCH, &uri, Some(d.to_string())).await?;
            } else {
                rf_get(redfish, state, &uri, true).await?;
            }
        }
        "vmi.ssh" => {
            run_ssh_and_print(ssh, state, "vty -i 0").await?;
        }
        "vmi.bios_introspect" => {
            run_ssh_and_print(ssh, state, "busctl introspect xyz.openbmc_project.BIOSConfigManager /xyz/openbmc_project/bios_config/manager").await?;
        }
        "vmi.bios_table" => {
            run_ssh_and_print(ssh, state, "busctl get-property xyz.openbmc_project.BIOSConfigManager /xyz/openbmc_project/bios_config/manager xyz.openbmc_project.BIOSConfig.Manager BaseBIOSTable").await?;
        }
        "vmi.bios_table_property" => {
            let parsed = parse_opts(rest, &["--search", "-s"], &[]);
            let search = parsed.get("--search").or(parsed.pos(0)).unwrap_or("");
            let out = ssh.exec_command("busctl get-property xyz.openbmc_project.BIOSConfigManager /xyz/openbmc_project/bios_config/manager xyz.openbmc_project.BIOSConfig.Manager BaseBIOSTable").await?.stdout;
            if search.is_empty() {
                println!("{}", out);
            } else {
                for key in search.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    for line in out.lines().filter(|l| l.contains(key)) {
                        println!("{}", line);
                    }
                }
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

async fn rf_get(redfish: &RedfishClient, state: &SharedState, path: &str, push_menu: bool) -> Result<String> {
    let (_status, body) = redfish.request(Method::GET, path, None).await?;
    state.write().await.write_output(&body);
    if push_menu {
        if let Ok(json) = serde_json::from_str::<Value>(&body) {
            let entries = build_links_and_targets(&json);
            if !entries.is_empty() {
                state.write().await.endpoints_stack.push(entries);
            }
        }
    }
    Ok(body)
}

async fn rf_send(
    redfish: &RedfishClient,
    state: &SharedState,
    method: Method,
    path: &str,
    body: Option<String>,
) -> Result<()> {
    let (_status, res) = redfish.request(method, path, body.as_deref()).await?;
    state.write().await.write_output(&res);
    Ok(())
}

async fn wait_obmc_status(ssh: &SshManager, key: &str, expected: &str) -> Result<()> {
    loop {
        let out = ssh.exec_command("obmcutil status").await?.stdout;
        println!("{}", out);
        let mut map = HashMap::new();
        for line in out.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let last = v.trim().rsplit('.').next().unwrap_or(v.trim());
                map.insert(k.trim().to_string(), last.to_string());
            }
        }
        if map.get(key).map(String::as_str) == Some(expected) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Ok(())
}

fn opt_id(rest: &[String]) -> Result<String> {
    let parsed = parse_opts(rest, &["--id", "-i"], &[]);
    parsed
        .get("--id")
        .or(parsed.pos(0))
        .map(str::to_string)
        .ok_or_else(|| BmcError::InvalidArgs("Missing --id <id>".into()))
}

fn opt_cert_and_type(rest: &[String]) -> Result<(String, String)> {
    let parsed = parse_opts(rest, &["--cert", "-c", "--type", "-t"], &[]);
    let cert = parsed
        .get("--cert")
        .or(parsed.pos(0))
        .map(str::to_string)
        .ok_or_else(|| BmcError::InvalidArgs("Missing --cert <file>".into()))?;
    let ctype = parsed.get("--type").unwrap_or("PEM").to_string();
    Ok((cert, ctype))
}

struct Parsed {
    values: Vec<(String, String)>,
    positional: Vec<String>,
}

impl Parsed {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    fn pos(&self, idx: usize) -> Option<&str> {
        self.positional.get(idx).map(String::as_str)
    }
}

fn parse_opts(args: &[String], val_pairs: &[&str], _flags: &[&str]) -> Parsed {
    let mut values = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if let Some(canon) = val_pairs.chunks(2).find(|p| p.contains(&tok)).map(|p| p[0]) {
            if i + 1 < args.len() {
                values.push((canon.to_string(), args[i + 1].clone()));
                i += 2;
                continue;
            }
        }
        positional.push(args[i].clone());
        i += 1;
    }
    Parsed { values, positional }
}
