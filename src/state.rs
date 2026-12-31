use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::{BmcError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuAction {
    Get,
    Post,
    Machine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuEntry {
    pub url: String,
    pub action: MenuAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PersistedConfig {
    pub machine: Option<String>,
    pub username: Option<String>,
    pub scheme: Option<String>,
    pub port_override: Option<u16>,
    pub ssh_port: Option<u16>,
    pub insecure_tls: Option<bool>,
    pub shell_home: Option<String>,
}

/// One `/proc/<pid>/statm` sample, in bytes (pages for text/data).
#[derive(Debug, Clone, Copy)]
pub struct MemSample {
    pub elapsed_ms: u64,
    pub total: u64,
    pub resident: u64,
    pub shared: u64,
}

/// Live memory monitor started by `mem.start`.
pub struct MemMonitor {
    pub running: Arc<AtomicBool>,
    pub samples: Arc<std::sync::Mutex<Vec<MemSample>>>,
    pub task: tokio::task::JoinHandle<()>,
    pub service: String,
    pub pid: String,
}

/// Remote service monitor started by `ro.monitor.start`.
pub struct ServiceMonitor {
    pub service: String,
    pub log_file: String,
    pub pid_file: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DbusMember {
    pub name: String,
    pub kind: String,
    pub signature: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DbusInterface {
    pub name: String,
    pub members: Vec<DbusMember>,
}

#[derive(Debug, Clone)]
pub struct BusMessage {
    pub timestamp: String,
    pub msg_type: String,
    pub sender: String,
    pub destination: String,
    pub path: String,
    pub iface: String,
    pub member: String,
    pub signature: String,
}

pub struct BusMonitor {
    pub cancel: Arc<tokio::sync::Notify>,
    pub task: tokio::task::JoinHandle<()>,
}

pub struct FindInterfaceScan {
    pub cancel: Arc<tokio::sync::Notify>,
    pub cancelled: Arc<AtomicBool>,
    pub task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
pub struct SysState {
    pub service_names: Vec<String>,
    pub current_service: Option<String>,
    pub service_graph_cache: HashMap<String, HashMap<String, Vec<String>>>,
    pub journal_lines: Arc<std::sync::Mutex<VecDeque<String>>>,
    pub journal_monitor: Option<BusMonitor>,
    pub kernel_monitor: Option<BusMonitor>,
    pub dt_nodes: Vec<String>,
    pub dt_current_node: Option<String>,
}

#[derive(Default)]
pub struct DbusState {
    pub bus_names: Vec<String>,
    pub path_names: HashMap<String, Vec<String>>,
    pub introspectables: HashMap<String, Vec<DbusInterface>>,
    pub current_service: Option<String>,
    pub current_path: Option<String>,
    pub current_interface: Option<String>,
    pub bus_monitor: Option<BusMonitor>,
    pub captured_messages: Arc<std::sync::Mutex<VecDeque<BusMessage>>>,
    pub find_interface_scan: Option<FindInterfaceScan>,
}

pub struct AppState {
    pub machine: Option<String>,
    pub scheme: String,
    pub port_override: Option<u16>,
    pub ssh_port: u16,
    pub username: String,
    pub password: Option<String>,
    pub token: Option<String>,
    pub insecure_tls: bool,
    pub last_curl: Option<String>,
    pub uri_cache: BTreeSet<String>,
    pub shell_home: String,
    pub webroot: Option<String>,
    pub schemaroot: Option<String>,
    pub yamlroot: Option<String>,
    pub interfaceroot: Option<String>,
    pub debug_level: String,
    pub event_filters: Option<String>,
    pub endpoints_stack: Vec<Vec<MenuEntry>>,
    pub command_history: Vec<String>,
    pub redirect_file: Option<File>,
    pub mem_monitor: Option<MemMonitor>,
    pub service_monitor: Option<ServiceMonitor>,
    pub dbus: DbusState,
    pub sys: SysState,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            machine: std::env::var("BMC_MACHINE").ok().filter(|s| !s.is_empty()),
            scheme: "https".to_string(),
            port_override: None,
            ssh_port: 22,
            username: std::env::var("BMC_USER").unwrap_or_else(|_| "service".to_string()),
            password: std::env::var("BMC_PASSWORD").ok().filter(|s| !s.is_empty()),
            token: std::env::var("BMC_TOKEN").ok().filter(|s| !s.is_empty()),
            insecure_tls: false,
            last_curl: None,
            uri_cache: BTreeSet::new(),
            shell_home: "./".to_string(),
            webroot: None,
            schemaroot: None,
            yamlroot: None,
            interfaceroot: None,
            debug_level: "info".to_string(),
            event_filters: None,
            endpoints_stack: Vec::new(),
            command_history: Vec::new(),
            redirect_file: None,
            mem_monitor: None,
            service_monitor: None,
            dbus: DbusState::default(),
            sys: SysState::default(),
        }
    }
}

impl AppState {
    pub fn base_url(&self) -> Result<String> {
        let host = self.machine.as_deref().ok_or(BmcError::NoMachine)?;
        match self.port_override {
            Some(port) => Ok(format!("{}://{}:{}", self.scheme, host, port)),
            None => Ok(format!("{}://{}", self.scheme, host)),
        }
    }

    pub fn host(&self) -> Result<&str> {
        self.machine.as_deref().ok_or(BmcError::NoMachine)
    }

    pub fn prompt(&self) -> String {
        match &self.machine {
            Some(m) => format!("bmcshell [{}]> ", m),
            None => "bmcshell> ".to_string(),
        }
    }

    pub fn write_output(&mut self, text: &str) {
        if let Some(ref mut file) = self.redirect_file {
            let _ = writeln!(file, "{}", text);
        } else {
            println!("{}", text);
        }
    }

    pub fn load_persisted(&mut self, cli_machine: bool, cli_user: bool, cli_insecure: bool) {
        if let Some(path) = config_file_path() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(cfg) = serde_json::from_str::<PersistedConfig>(&raw) {
                    if !cli_machine && self.machine.is_none() {
                        self.machine = cfg.machine;
                    }
                    if !cli_user {
                        if let Some(u) = cfg.username {
                            self.username = u;
                        }
                    }
                    if let Some(s) = cfg.scheme {
                        self.scheme = s;
                    }
                    if self.port_override.is_none() {
                        self.port_override = cfg.port_override;
                    }
                    if let Some(p) = cfg.ssh_port {
                        self.ssh_port = p;
                    }
                    if !cli_insecure {
                        if let Some(ins) = cfg.insecure_tls {
                            self.insecure_tls = ins;
                        }
                    }
                    if let Some(sh) = cfg.shell_home {
                        self.shell_home = sh;
                    }
                }
            }
        }
    }

    pub fn save_persisted(&self) {
        if let Some(path) = config_file_path() {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }

            let cfg = PersistedConfig {
                machine: self.machine.clone(),
                username: Some(self.username.clone()),
                scheme: Some(self.scheme.clone()),
                port_override: self.port_override,
                ssh_port: Some(self.ssh_port),
                insecure_tls: Some(self.insecure_tls),
                shell_home: Some(self.shell_home.clone()),
            };

            if let Ok(json) = serde_json::to_string_pretty(&cfg) {
                if fs::write(&path, json).is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
    }
}

/// Where the shell keeps its saved settings and history: `BMCSHELL_STATE_DIR` (a volume in the
/// container, whose home is discarded on exit), else the home directory.
pub fn state_dir() -> Option<PathBuf> {
    match std::env::var_os("BMCSHELL_STATE_DIR") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        _ => dirs::home_dir(),
    }
}

fn config_file_path() -> Option<PathBuf> {
    state_dir().map(|h| h.join(".config").join("bmcshell").join("config.json"))
}

/// The `machines` files, in reading order: the shell home, the current directory and the state
/// directory (where new entries go when the other files cannot be written, as in the container).
fn machines_files(shell_home: &str) -> Vec<PathBuf> {
    let mut files = vec![PathBuf::from(shell_home).join("machines"), PathBuf::from("machines")];
    if let Some(dir) = state_dir() {
        files.push(dir.join("machines"));
    }
    files
}

/// Entries of all existing `machines` files (comments and blank lines skipped, duplicates dropped);
/// `None` when there is no such file.
pub fn read_machines(shell_home: &str) -> Option<Vec<String>> {
    let mut found = false;
    let mut names: Vec<String> = Vec::new();
    for path in machines_files(shell_home) {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        found = true;
        for line in content.lines().map(str::trim) {
            if !line.is_empty() && !line.starts_with('#') && !names.iter().any(|n| n == line) {
                names.push(line.to_string());
            }
        }
    }
    found.then_some(names)
}

/// Adds `machine` to the first writable `machines` file unless it is already listed, so it can be
/// picked from the list later. Called once a connection to the machine has worked.
pub fn remember_machine(shell_home: &str, machine: &str) {
    let machine = machine.trim();
    if machine.is_empty() || read_machines(shell_home).is_some_and(|m| m.iter().any(|n| n == machine)) {
        return;
    }
    let files = machines_files(shell_home);
    let last = files.len() - 1;
    for (i, path) in files.iter().enumerate() {
        if !path.exists() && i != last {
            continue;
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = fs::create_dir_all(parent);
        }
        let existing = fs::read_to_string(path).unwrap_or_default();
        let separator = if existing.is_empty() || existing.ends_with('\n') { "" } else { "\n" };
        let appended = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| write!(f, "{}{}\n", separator, machine));
        if appended.is_ok() {
            return;
        }
    }
}

/// Records the current machine in the `machines` file after a successful connection.
pub async fn remember_connected_machine(state: &SharedState) {
    let (shell_home, machine) = {
        let s = state.read().await;
        (s.shell_home.clone(), s.machine.clone())
    };
    if let Some(machine) = machine {
        remember_machine(&shell_home, &machine);
    }
}

pub type SharedState = Arc<RwLock<AppState>>;

pub fn new_shared_state(initial: AppState) -> SharedState {
    Arc::new(RwLock::new(initial))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_a_connected_machine_once() {
        let dir = std::env::temp_dir().join(format!("bmcshell_machines_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // no trailing newline: the new entry must start on its own line
        std::fs::write(dir.join("machines"), "# lab\nbmc1").unwrap();
        let home = dir.to_string_lossy().into_owned();

        remember_machine(&home, "unit-test-bmc2.example");
        remember_machine(&home, "unit-test-bmc2.example");
        remember_machine(&home, "bmc1");

        let content = std::fs::read_to_string(dir.join("machines")).unwrap();
        assert_eq!(content, "# lab\nbmc1\nunit-test-bmc2.example\n");
        let names = read_machines(&home).unwrap();
        assert!(names.contains(&"unit-test-bmc2.example".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn base_url_requires_machine() {
        let state = AppState {
            machine: None,
            ..Default::default()
        };
        assert!(matches!(state.base_url(), Err(BmcError::NoMachine)));
    }

    #[test]
    fn base_url_formats_with_and_without_port() {
        let mut state = AppState {
            machine: Some("rain135bmc".to_string()),
            scheme: "https".to_string(),
            port_override: None,
            ..Default::default()
        };
        assert_eq!(state.base_url().unwrap(), "https://rain135bmc");

        state.port_override = Some(8443);
        assert_eq!(state.base_url().unwrap(), "https://rain135bmc:8443");
    }

    #[test]
    fn persisted_config_roundtrip() {
        let cfg = PersistedConfig {
            machine: Some("rain135bmc.aus.stglabs.ibm.com".to_string()),
            username: Some("service".to_string()),
            scheme: Some("https".to_string()),
            port_override: Some(443),
            ssh_port: Some(22),
            insecure_tls: Some(true),
            shell_home: Some("./scripts/".to_string()),
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: PersistedConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, decoded);
    }
}
