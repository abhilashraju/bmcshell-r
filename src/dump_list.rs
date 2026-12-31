//! Table view of a Redfish dump collection (`dump.bmc.list`, `dump.system.list`) and the
//! numbered picker used by `dump.*.offload` when no dump id is given.

use std::io::{IsTerminal, Write};

use reqwest::Method;
use serde_json::Value;

use crate::error::{BmcError, Result};
use crate::redfish::{build_links_and_targets, RedfishClient};
use crate::state::SharedState;

pub const BMC_DUMPS: &str = "/redfish/v1/Managers/bmc/LogServices/Dump/Entries";
pub const SYSTEM_DUMPS: &str = "/redfish/v1/Systems/system/LogServices/Dump/Entries";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpEntry {
    pub id: String,
    pub created: String,
    pub kind: String,
    pub size: Option<u64>,
}

/// The dump entries of a collection response, ordered by id.
pub fn parse_entries(body: &str) -> Option<Vec<DumpEntry>> {
    let json: Value = serde_json::from_str(body).ok()?;
    let members = json.get("Members")?.as_array()?;
    let text = |m: &Value, key: &str| m.get(key).and_then(Value::as_str).map(str::to_string);

    let mut entries: Vec<DumpEntry> = members
        .iter()
        .map(|m| {
            let id = text(m, "Id")
                .or_else(|| {
                    text(m, "@odata.id").and_then(|u| u.trim_end_matches('/').rsplit('/').next().map(str::to_string))
                })
                .unwrap_or_default();
            // Manager dumps carry "Manager"; system dumps carry "OEM" plus the OEM kind.
            let kind = text(m, "OEMDiagnosticDataType")
                .or_else(|| text(m, "DiagnosticDataType"))
                .unwrap_or_default();
            DumpEntry {
                id,
                created: text(m, "Created").unwrap_or_default(),
                kind,
                size: m.get("AdditionalDataSizeBytes").and_then(Value::as_u64),
            }
        })
        .collect();
    entries.sort_by(|a, b| match (a.id.parse::<u64>(), b.id.parse::<u64>()) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        _ => a.id.cmp(&b.id),
    });
    Some(entries)
}

fn human_size(bytes: Option<u64>) -> String {
    let Some(b) = bytes else {
        return "-".to_string();
    };
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = b as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", b)
    } else {
        format!("{:.1} {}", value, UNITS[unit])
    }
}

/// A table with a leading row number, which `choose` accepts.
pub fn format_table(entries: &[DumpEntry]) -> String {
    let rows: Vec<[String; 5]> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            [
                (i + 1).to_string(),
                e.id.clone(),
                e.created.clone(),
                e.kind.clone(),
                human_size(e.size),
            ]
        })
        .collect();
    let headers = ["#", "ID", "CREATED", "TYPE", "SIZE"];
    let widths: Vec<usize> = (0..headers.len())
        .map(|c| rows.iter().map(|r| r[c].len()).chain([headers[c].len()]).max().unwrap_or(0))
        .collect();
    let line = |cells: [&str; 5]| {
        cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{:<w$}", c, w = *w))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let mut out = line(headers);
    out.push('\n');
    out.push_str(&"-".repeat(widths.iter().sum::<usize>() + 2 * (headers.len() - 1)));
    for r in &rows {
        out.push('\n');
        out.push_str(&line([&r[0], &r[1], &r[2], &r[3], &r[4]]));
    }
    out
}

/// Fetches and parses a dump collection.
pub async fn fetch(redfish: &RedfishClient, collection: &str) -> Result<Vec<DumpEntry>> {
    let (_status, body) = redfish.request(Method::GET, collection, None).await?;
    parse_entries(&body).ok_or_else(|| BmcError::InvalidArgs("Unexpected dump list response".into()))
}

/// Prints the dump collection as a table. Falls back to the raw response when it is not a
/// collection. The links stay selectable with `s <idx>`, as with the raw listing.
pub async fn print_list(redfish: &RedfishClient, state: &SharedState, collection: &str) -> Result<()> {
    let (_status, body) = redfish.request(Method::GET, collection, None).await?;
    let shown = match parse_entries(&body) {
        Some(entries) if entries.is_empty() => "No dumps found.".to_string(),
        Some(entries) => format_table(&entries),
        None => body.clone(),
    };
    state.write().await.write_output(&shown);
    if let Ok(json) = serde_json::from_str::<Value>(&body) {
        let links = build_links_and_targets(&json);
        if !links.is_empty() {
            state.write().await.endpoints_stack.push(links);
        }
    }
    Ok(())
}

/// Shows the table and asks which dump to use. `None` when the user cancels or there is no dump.
pub async fn choose(entries: &[DumpEntry], action: &str) -> Result<Option<String>> {
    if entries.is_empty() {
        println!("No dumps found.");
        return Ok(None);
    }
    println!("{}", format_table(entries));
    print!("Select the dump to {} [1-{}, Enter to cancel]: ", action, entries.len());
    std::io::stdout().flush()?;
    let answer = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map(|_| line)
    })
    .await
    .map_err(|e| BmcError::InvalidArgs(e.to_string()))??;
    pick(entries, &answer)
}

fn pick(entries: &[DumpEntry], answer: &str) -> Result<Option<String>> {
    let answer = answer.trim();
    if answer.is_empty() || answer.eq_ignore_ascii_case("q") {
        return Ok(None);
    }
    match answer.parse::<usize>() {
        Ok(n) if (1..=entries.len()).contains(&n) => Ok(Some(entries[n - 1].id.clone())),
        _ => Err(BmcError::InvalidArgs(format!(
            "'{}' is not a row number between 1 and {}",
            answer,
            entries.len()
        ))),
    }
}

/// Whether the shell can ask the user something.
pub fn can_prompt() -> bool {
    std::io::stdin().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = r#"{"Members":[
        {"@odata.id":"/redfish/v1/Managers/bmc/LogServices/Dump/Entries/10","Id":"10","Created":"2026-01-02T10:00:00+00:00","DiagnosticDataType":"Manager","AdditionalDataSizeBytes":2097152},
        {"@odata.id":"/redfish/v1/Managers/bmc/LogServices/Dump/Entries/9/","Created":"2026-01-01T09:00:00+00:00","DiagnosticDataType":"OEM","OEMDiagnosticDataType":"System"}
    ],"Members@odata.count":2}"#;

    #[test]
    fn parses_orders_and_formats_entries() {
        let entries = parse_entries(BODY).unwrap();
        assert_eq!(entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["9", "10"]);
        assert_eq!(entries[0].kind, "System");
        assert_eq!(entries[1].size, Some(2097152));

        let table = format_table(&entries);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].starts_with("#  ID  CREATED"));
        assert!(lines[1].chars().all(|c| c == '-'));
        assert!(lines[2].starts_with("1  9   2026-01-01"));
        assert!(lines[3].contains("2.0 MB") && lines[3].contains("Manager"));
        assert!(lines[2].ends_with('-'));
    }

    #[test]
    fn rejects_non_collections() {
        assert_eq!(parse_entries("{}"), None);
        assert_eq!(parse_entries("not json"), None);
    }

    #[test]
    fn picks_by_row_number() {
        let entries = parse_entries(BODY).unwrap();
        assert_eq!(pick(&entries, "2\n").unwrap(), Some("10".to_string()));
        assert_eq!(pick(&entries, "").unwrap(), None);
        assert_eq!(pick(&entries, "q").unwrap(), None);
        assert!(pick(&entries, "3").is_err());
        assert!(pick(&entries, "0").is_err());
        assert!(pick(&entries, "x").is_err());
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(human_size(None), "-");
        assert_eq!(human_size(Some(512)), "512 B");
        assert_eq!(human_size(Some(1536)), "1.5 KB");
    }
}
