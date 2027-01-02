mod arg_specs;
mod cli;
mod completer;
mod crypto_cmds;
mod dbus;
mod dt_sysctl;
mod dump_list;
mod error;
mod extra_cmds;
mod flag_table;
mod graphql_relay;
mod help;
mod hw_cmds;
mod net_cmds;
mod pipeline;
mod redfish;
mod remote;
mod rf_cmds;
mod sse_server;
mod ssh;
mod state;
mod sys_cmds;

use clap::Parser;
use colored::Colorize;
use reedline::{
    default_emacs_keybindings, Emacs, FileBackedHistory, IdeMenu, KeyCode, KeyModifiers, Keybindings,
    MenuBuilder, Reedline, ReedlineEvent, ReedlineMenu, Signal,
};

use crate::cli::{dispatch_args, dispatch_line, DispatchOutcome, ShellHelper, ShellPrompt};
use crate::redfish::RedfishClient;
use crate::ssh::SshManager;
use crate::state::{new_shared_state, AppState};

#[derive(Parser, Debug)]
#[command(name = "bmcshell", version, about = "BMC testing CLI with Redfish and SSH support")]
struct CliArgs {
    /// Target BMC hostname or IP
    #[arg(short, long, env = "BMC_MACHINE")]
    machine: Option<String>,

    /// BMC username
    #[arg(short, long, env = "BMC_USER")]
    username: Option<String>,

    /// BMC password
    #[arg(short, long, env = "BMC_PASSWORD")]
    password: Option<String>,

    /// Allow self-signed / invalid TLS certificates (for lab BMCs)
    #[arg(short = 'k', long, default_value_t = false)]
    insecure: bool,

    /// Port for the HTTPS journal stream (`/sse/journal`) used by the VS Code extension
    /// (default: first free port from 8443)
    #[arg(long, env = "BMCSHELL_SSE_PORT")]
    sse_port: Option<u16>,

    /// IPv4 address of the journal stream listener (default: 127.0.0.1). Inside a container with a
    /// published port, use the container's own address; 0.0.0.0 is refused.
    #[arg(long, env = "BMCSHELL_SSE_BIND", default_value = "127.0.0.1")]
    sse_bind: std::net::Ipv4Addr,

    /// Optional single command to execute non-interactively (otherwise starts REPL)
    #[arg(trailing_var_arg = true)]
    command: Vec<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();

    let cli_machine = args.machine.is_some();
    let cli_user = args.username.is_some();
    let cli_insecure = args.insecure;

    let mut initial_state = AppState::default();
    if let Some(m) = args.machine {
        initial_state.machine = Some(m);
    }
    if let Some(u) = args.username {
        initial_state.username = u;
    }
    if let Some(p) = args.password {
        initial_state.password = Some(p);
    }
    if args.insecure {
        initial_state.insecure_tls = true;
    }
    initial_state.load_persisted(cli_machine, cli_user, cli_insecure);
    initial_state.save_persisted();

    let state = new_shared_state(initial_state);
    let redfish = RedfishClient::new(state.clone());
    let ssh = SshManager::new(state.clone());

    if !args.command.is_empty() {
        if let Err(e) = dispatch_args(&args.command, &state, &redfish, &ssh).await {
            print_error(&e);
            std::process::exit(1);
        }
        return Ok(());
    }

    println!(
        "{}",
        "bmcshell (Rust) — type `help` for commands, `exit` to quit.".cyan()
    );

    match sse_server::start(args.sse_port, args.sse_bind, state.clone()).await {
        Ok(port) => {
            println!("Journal stream: https://{}:{}/sse/journal", args.sse_bind, port);
            println!("GraphQL relay:  https://{}:{}/graphql (and /graphql/subscribe)", args.sse_bind, port);
        }
        Err(e) => eprintln!("{} {}", "Journal stream not started:".yellow(), e),
    }

    // Interactive completion menu: TAB opens it and moves the selection, Enter inserts the
    // selected entry (a directory ends in `/`, so the next TAB lists its contents).
    let history_path = state::state_dir().map(|h| h.join(".bmcshell_history"));
    let mut rl = Reedline::create()
        .with_completer(Box::new(ShellHelper::new(state.clone(), ssh.clone())))
        .with_menu(completion_menu())
        .with_quick_completions(true)
        .with_partial_completions(true)
        .with_edit_mode(Box::new(Emacs::new(menu_keybindings())));
    if let Some(ref path) = history_path {
        if let Ok(history) = FileBackedHistory::with_file(10_000, path.clone()) {
            rl = rl.with_history(Box::new(history));
        }
    }

    loop {
        let prompt = ShellPrompt(state.read().await.prompt());
        // Re-sized every time so the menu follows the terminal window.
        rl = rl.with_menu(completion_menu());
        match rl.read_line(&prompt) {
            Ok(Signal::Success(line)) => match dispatch_line(&line, &state, &redfish, &ssh).await {
                Ok(DispatchOutcome::Continue) => {}
                Ok(DispatchOutcome::Exit) => break,
                Err(e) => print_error(&e),
            },
            Ok(Signal::CtrlC(_)) => {
                println!("^C");
            }
            Ok(Signal::CtrlD) => {
                break;
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("{} {:?}", "Readline error:".red(), err);
                break;
            }
        }
    }

    state.read().await.save_persisted();

    Ok(())
}

/// The completion dropdown, at most half the terminal tall. A menu that fills the screen makes
/// the editor scroll the prompt to the top row, where terminals with a pinned command header
/// (such as VS Code's sticky scroll) hide it.
fn completion_menu() -> ReedlineMenu {
    let rows = crossterm::terminal::size().map(|(_, r)| r).unwrap_or(24);
    ReedlineMenu::EngineCompleter(Box::new(
        IdeMenu::default()
            .with_name("completion_menu")
            .with_max_completion_height((rows / 2).clamp(3, 10))
            .with_max_completion_width(100),
    ))
}

/// Emacs bindings where TAB opens the completion menu and then moves through it.
fn menu_keybindings() -> Keybindings {
    let mut keybindings = default_emacs_keybindings();
    keybindings.add_binding(
        KeyModifiers::NONE,
        KeyCode::Tab,
        ReedlineEvent::UntilFound(vec![
            ReedlineEvent::Menu("completion_menu".to_string()),
            ReedlineEvent::MenuNext,
        ]),
    );
    keybindings
}

fn print_error(err: &dyn std::error::Error) {
    eprintln!("{} {}", "Error:".red(), err);
    let mut source = err.source();
    while let Some(cause) = source {
        eprintln!("  {} {}", "caused by:".yellow(), cause);
        source = cause.source();
    }
}
