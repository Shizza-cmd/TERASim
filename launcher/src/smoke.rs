//! Live-client scenario runner.
//!
//! Steps are named client actions with non-visual success signals (lobby panel
//! pointers, patch flag). No screenshots.

use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::desktop;
use crate::display;
use crate::patch::{self, Armed, LobbyPanel};
use crate::{
    client_root_from_exe, ensure_session, fetch_ticket, start_host_window, start_process, Config,
};

#[derive(Debug, Deserialize)]
struct Scenario {
    #[serde(default)]
    name: String,
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Step {
    EnsureArbiter {
        #[serde(default = "default_game_port")]
        game_port: u16,
        #[serde(default = "default_ticket_port")]
        ticket_port: u16,
    },
    LaunchClient {
        #[serde(default = "default_timeout")]
        timeout_s: u64,
    },
    WaitPanel {
        panel: PanelName,
        #[serde(default = "default_timeout")]
        timeout_s: u64,
    },
    RequestCreate,
    WaitCreateConsumed {
        #[serde(default = "default_timeout")]
        timeout_s: u64,
    },
    RequestStartGame,
    WaitPanelGone {
        panel: PanelName,
        #[serde(default = "default_timeout")]
        timeout_s: u64,
    },
    Sleep {
        ms: u64,
    },
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum PanelName {
    SelectScene,
    RaceScene,
    GameScene,
}

impl From<PanelName> for LobbyPanel {
    fn from(value: PanelName) -> Self {
        match value {
            PanelName::SelectScene => LobbyPanel::SelectScene,
            PanelName::RaceScene => LobbyPanel::RaceScene,
            PanelName::GameScene => LobbyPanel::GameScene,
        }
    }
}

fn default_game_port() -> u16 {
    7801
}
fn default_ticket_port() -> u16 {
    17802
}
fn default_timeout() -> u64 {
    120
}

struct RunState {
    armed: Option<Armed>,
}

pub fn run(config: &Config, scenario_path: &Path) -> Result<(), String> {
    let text = fs::read_to_string(scenario_path)
        .map_err(|err| format!("{}: {err}", scenario_path.display()))?;
    let scenario: Scenario =
        serde_json::from_str(&text).map_err(|err| format!("{}: {err}", scenario_path.display()))?;
    let label = if scenario.name.is_empty() {
        scenario_path.display().to_string()
    } else {
        scenario.name.clone()
    };
    println!("smoke {label}");

    let mut state = RunState { armed: None };

    for (index, step) in scenario.steps.iter().enumerate() {
        let name = step_name(step);
        print!("[{}/{}] {name} ... ", index + 1, scenario.steps.len());
        let started = Instant::now();
        match run_step(config, &mut state, step) {
            Ok(()) => println!("ok ({:.1}s)", started.elapsed().as_secs_f32()),
            Err(err) => {
                println!("FAIL");
                return Err(format!("step {name}: {err}"));
            }
        }
    }
    println!("smoke passed");
    Ok(())
}

fn step_name(step: &Step) -> String {
    match step {
        Step::EnsureArbiter { .. } => "ensure_arbiter".into(),
        Step::LaunchClient { .. } => "launch_client".into(),
        Step::WaitPanel { panel, .. } => format!("wait_panel:{panel:?}"),
        Step::RequestCreate => "request_create".into(),
        Step::WaitCreateConsumed { .. } => "wait_create_consumed".into(),
        Step::RequestStartGame => "request_start_game".into(),
        Step::WaitPanelGone { panel, .. } => format!("wait_panel_gone:{panel:?}"),
        Step::Sleep { ms } => format!("sleep:{ms}ms"),
    }
}

fn run_step(config: &Config, state: &mut RunState, step: &Step) -> Result<(), String> {
    match step {
        Step::EnsureArbiter {
            game_port,
            ticket_port,
        } => ensure_arbiter(*game_port, *ticket_port),
        Step::LaunchClient { timeout_s } => {
            let armed = launch_and_arm(config, Duration::from_secs(*timeout_s))?;
            println!("TERA pid {}", armed.pid);
            state.armed = Some(armed);
            Ok(())
        }
        Step::WaitPanel { panel, timeout_s } => {
            let armed = state.armed.as_ref().ok_or("нет пропатченного клиента")?;
            armed.wait_panel((*panel).into(), Duration::from_secs(*timeout_s))
        }
        Step::RequestCreate => {
            let armed = state.armed.as_ref().ok_or("нет пропатченного клиента")?;
            armed.request_create()
        }
        Step::WaitCreateConsumed { timeout_s } => {
            let armed = state.armed.as_ref().ok_or("нет пропатченного клиента")?;
            let deadline = Instant::now() + Duration::from_secs(*timeout_s);
            loop {
                if !armed.create_pending()? {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err("флаг создания не сбросился".into());
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        Step::RequestStartGame => {
            let armed = state.armed.as_ref().ok_or("нет пропатченного клиента")?;
            // Scaleform StartGame has no code xrefs on 115.02; send C_SELECT_USER ourselves.
            armed.request_select_user(1)?;
            println!("sent C_SELECT_USER id=1");
            Ok(())
        }
        Step::WaitPanelGone { panel, timeout_s } => {
            let armed = state.armed.as_ref().ok_or("нет пропатченного клиента")?;
            armed.wait_panel_gone((*panel).into(), Duration::from_secs(*timeout_s))
        }
        Step::Sleep { ms } => {
            thread::sleep(Duration::from_millis(*ms));
            Ok(())
        }
    }
}

fn ensure_arbiter(game_port: u16, ticket_port: u16) -> Result<(), String> {
    if port_open(game_port) && port_open(ticket_port) {
        return Ok(());
    }
    let root = workspace_root()?;
    let status = Command::new("make")
        .arg("serve")
        .current_dir(&root)
        .stdin(Stdio::null())
        .status()
        .map_err(|err| format!("make serve: {err}"))?;
    if !status.success() {
        return Err(format!("make serve exited {status}"));
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if port_open(game_port) && port_open(ticket_port) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "arbiter не слушает {game_port}/{ticket_port} после make serve"
    ))
}

fn launch_and_arm(config: &Config, timeout: Duration) -> Result<Armed, String> {
    let exe = if config.client_exe.is_file() {
        config.client_exe.clone()
    } else {
        return Err(format!("нет client_exe {}", config.client_exe.display()));
    };
    let root = client_root_from_exe(&exe);
    display::apply(
        &root,
        config.screen_width,
        config.screen_height,
        &config.screen_mode,
    )?;
    let _ = fetch_ticket(&config.arbiter_http, &config.account)?;
    ensure_session(config, &root)?;
    // Tl.exe refuses to spawn TERA.exe without EME.LauncherWnd for WM_COPYDATA.
    start_host_window(config)?;

    let before = patch::pids("TERA.exe");
    let tl_pid = start_process(&exe)?;
    let _ = desktop::minimize_pid(tl_pid, Duration::from_secs(5));

    let game = patch::wait_for_new("TERA.exe", &before, timeout).map_err(|err| {
        format!(
            "{err} (Tl.exe pid {tl_pid} alive={})",
            patch::pids("Tl.exe").contains(&tl_pid)
        )
    })?;
    let _ = desktop::minimize_pid(game, Duration::from_secs(10));
    patch::arm(game)
}

fn workspace_root() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let mut current = exe.parent();
    while let Some(dir) = current {
        if dir.join("Makefile").is_file() && dir.join("Cargo.toml").is_file() {
            return Ok(dir.to_path_buf());
        }
        current = dir.parent();
    }
    std::env::current_dir().map_err(|err| err.to_string())
}

fn port_open(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}
