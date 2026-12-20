#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

use crate::engine::GuardConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    Status,
    Restore,
    Pause,
    Resume,
    Quit,
}

#[cfg(target_os = "linux")]
impl ControlCommand {
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Restore => "restore",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Quit => "quit",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s.trim() {
            "status" => Some(Self::Status),
            "restore" => Some(Self::Restore),
            "pause" => Some(Self::Pause),
            "resume" => Some(Self::Resume),
            "quit" => Some(Self::Quit),
            _ => None,
        }
    }
}

pub fn run_daemon(cfg: GuardConfig) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux::run_daemon(cfg)
    }
    #[cfg(windows)]
    {
        windows::run_daemon(cfg)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = cfg;
        Err("minuki-guard clipboard daemon currently supports Linux and Windows; use `minuki install-hooks` for shell Enter-key protection.".to_string())
    }
}

pub fn send_control(cmd: ControlCommand) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        linux::send_control(cmd)
    }
    #[cfg(windows)]
    {
        windows::send_control(cmd)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = cmd;
        Err("minuki-guard control is only supported on Linux and Windows.".to_string())
    }
}
