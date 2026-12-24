//! Windows: a task of the system's scheduler that runs `magicpipes agent start` when this account
//! signs in.
//!
//! * **No administrator rights.** An account may make a task that runs as itself at its own
//!   sign-in; it is the trigger for any account that needs an administrator. So the task names
//!   this account, by its security identifier, as the one that signs in and the one it runs as,
//!   with the rights the account has without elevation.
//! * **No window.** `magicpipes` is a console program, and one started by a task gets a console
//!   window. The task therefore starts it through the system's console host with `--headless`,
//!   which gives it a console nobody sees. The agent then detaches as it always does.
//! * **Through `schtasks.exe`**, from the system's folder by its whole path, reading only whether
//!   it succeeded: its messages are in the system's language. It can't say why it failed in a form
//!   a program reads, so a task it can't show is taken as not there.
//! * **One task per account and home**, named after both, since every account's tasks share one
//!   list. The task carries `MAGICPIPES_HOME` when the command has it (`agent start --home`); it
//!   carries nothing else of the environment, so `install` refuses where another variable chooses
//!   the agent ([`UNCARRIED`]).
//! * **Run again, it changes only what differs.** The task's description holds a digest of all of
//!   it as this version would write it ([`Task::mark`]).

use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};

use magicpipes_core::error::ErrorCode;
use magicpipes_core::secret::sha256_hex;
use serde_json::json;

use crate::ipc::ErrorInfo;
use crate::platform::access;
use crate::state::{self, AgentConfig};
use crate::{client, shown};

const SCHEDULER: &str = "schtasks.exe";
const CONSOLE_HOST: &str = "conhost.exe";
/// How long the scheduler's tool gets for one command. It answers in well under a second.
const TOOL_WITHIN: Duration = Duration::from_secs(30);
/// How long an agent started through the task gets to answer: what `agent start` itself allows,
/// and the time the scheduler takes to start it.
const START_WITHIN: Duration = Duration::from_secs(15);
/// Variables that choose which agent a command talks to and that a task doesn't carry.
const UNCARRIED: [&str; 2] = ["MAGICPIPES_SOCKET", "MAGICPIPES_CONFIG"];
/// The file the task is read from by the scheduler's tool, in the home, for a moment.
const TASK_FILE: &str = "agent-task.xml";

/// A task as this version writes it.
pub(super) struct Task {
    pub(super) name: String,
    pub(super) xml: String,
    /// In the description: this format's number and a digest of the rest of `xml`.
    pub(super) mark: String,
    /// The command line it runs, for people.
    pub(super) runs: String,
}

impl Task {
    /// A task whose XML is `body` of its mark.
    pub(super) fn made(name: String, runs: String, body: impl Fn(&str) -> String) -> Task {
        let mark = format!("magicpipes-task:1:{}", &sha256_hex(&body(""))[..16]);
        Task { name, xml: body(&mark), runs, mark }
    }

    /// For this account, program and home, at the account's sign-in.
    fn new(exe: &str, home: Option<&str>, sid: &str, system: &Path) -> Task {
        let mut arguments = format!("--headless {} agent start", quoted(exe));
        if let Some(home) = home {
            arguments.push_str(" --home ");
            arguments.push_str(&quoted(home));
        }
        let command = system.join(CONSOLE_HOST).display().to_string();
        Task::made(name(sid, home), format!("{} {arguments}", quoted(&command)), |mark| xml(sid, &command, &arguments, mark))
    }

    /// Whether `registered`, a task as the scheduler shows it, is this one and still switched on.
    pub(super) fn is(&self, registered: &str) -> bool {
        registered.contains(&self.mark) && !registered.contains("<Enabled>false</Enabled>")
    }
}

/// One task per account and home. Every account's tasks are in one list, so the name has both.
fn name(sid: &str, home: Option<&str>) -> String {
    let key = format!("{}\n{}", sid.to_lowercase(), home.unwrap_or_default().to_lowercase());
    format!("MagicPipes agent {}", &sha256_hex(&key)[..16])
}

/// One argument as a Windows program reads its command line: in quotes, with the backslashes
/// before a quote, or before the closing one, doubled.
pub(super) fn quoted(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes));
    out.push('"');
    out
}

pub(super) fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The task: at this account's sign-in, as this account without elevation, on battery too, one at
/// a time. The command ends once the agent runs, in seconds, so its time limit only ends one that
/// hangs.
fn xml(sid: &str, command: &str, arguments: &str, mark: &str) -> String {
    let (sid, command, arguments, mark) = (escaped(sid), escaped(command), escaped(arguments), escaped(mark));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts the MagicPipes agent when this account signs in. Made by "magicpipes agent install"; "magicpipes agent uninstall" removes it. ({mark})</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// A path as a task can hold it: text, with nothing the scheduler or the command line would read
/// as its own (it expands `%NAME%`).
fn writable(what: &str, path: &Path) -> Result<String, ErrorInfo> {
    match path.to_str() {
        Some(text) if !text.chars().any(|c| c == '%' || c == '"' || c.is_control()) => Ok(text.to_string()),
        _ => Err(ErrorInfo::new(ErrorCode::InvalidRequest, format!("{what} ({}) has a character a task can't hold (%, a quote, or one that isn't text)", path.display()))),
    }
}

/// `MAGICPIPES_HOME`, where this command has one: the task has to say it.
fn chosen_home() -> Result<Option<String>, ErrorInfo> {
    let Some(home) = std::env::var_os("MAGICPIPES_HOME") else { return Ok(None) };
    let home = Path::new(&home);
    if !home.is_absolute() {
        return Err(ErrorInfo::new(ErrorCode::InvalidRequest, format!("MAGICPIPES_HOME ({}) isn't a whole path, and a task doesn't start in this folder", home.display())));
    }
    writable("MAGICPIPES_HOME", home).map(Some)
}

pub(super) fn failed(what: &str, e: impl std::fmt::Display) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::InstallFailed, format!("{what}: {e}"))
}

fn task_name() -> Result<String, ErrorInfo> {
    let sid = access::user_sid().map_err(|e| failed("can't tell which account this is", e))?;
    Ok(name(&sid, chosen_home()?.as_deref()))
}

fn task_here() -> Result<Task, ErrorInfo> {
    if let Some(var) = UNCARRIED.into_iter().find(|v| std::env::var_os(v).is_some_and(|value| !value.is_empty())) {
        return Err(ErrorInfo::new(
            ErrorCode::InvalidRequest,
            format!("{var} is set here and wouldn't be at sign-in, so the agent started then would be another one. Unset it and run this again"),
        ));
    }
    let home = chosen_home()?;
    let exe = std::env::current_exe().map_err(|e| failed("can't tell where this program is", e))?;
    let exe = writable("this program's path", &exe)?;
    let sid = access::user_sid().map_err(|e| failed("can't tell which account this is", e))?;
    let system = access::system_program("").map_err(|e| failed("can't find the system's folder", e))?;
    Ok(Task::new(&exe, home.as_deref(), &sid, &system))
}

/// One command of the scheduler's tool: whether it succeeded, and what it wrote.
pub(super) async fn scheduler(args: Vec<OsString>) -> Result<(bool, String), ErrorInfo> {
    let ran = tokio::task::spawn_blocking(move || {
        let args: Vec<&std::ffi::OsStr> = args.iter().map(OsString::as_os_str).collect();
        access::run_hidden(&access::system_program(SCHEDULER)?, &args, TOOL_WITHIN)
    })
    .await;
    match ran {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(e)) => Err(failed("can't run the system's task scheduler (schtasks.exe)", e)),
        Err(e) => Err(failed("can't run the system's task scheduler (schtasks.exe)", e)),
    }
}

pub(super) fn words<const N: usize>(args: [&str; N]) -> Vec<OsString> {
    args.into_iter().map(OsString::from).collect()
}

/// As a person would type it.
pub(super) fn typed(args: &[OsString]) -> String {
    let mut line = quoted(SCHEDULER).trim_matches('"').to_string();
    for a in args {
        let a = a.to_string_lossy();
        line.push(' ');
        if a.contains(' ') { line.push_str(&quoted(&a)) } else { line.push_str(&a) }
    }
    line
}

/// The task as the scheduler has it, if it shows one. It doesn't say why it shows none.
pub(super) async fn registered(name: &str) -> Result<Option<String>, ErrorInfo> {
    let (ok, text) = scheduler(words(["/query", "/tn", name, "/xml"])).await?;
    Ok(ok.then_some(text))
}

/// UTF-16 with its byte order mark, which the scheduler's tool reads whatever the system's code
/// page is.
pub(super) fn utf16(text: &str) -> Vec<u8> {
    std::iter::once(0xFEFF).chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect()
}

pub async fn install(dry_run: bool, json: bool) -> Result<(), ErrorInfo> {
    let task = task_here()?;
    let before = registered(&task.name).await?;
    let changed = !before.as_deref().is_some_and(|xml| task.is(xml));
    let file = state::home().join(TASK_FILE);
    let create = vec!["/create".into(), "/tn".into(), task.name.clone().into(), "/xml".into(), file.clone().into_os_string(), "/f".into()];
    if dry_run {
        let commands: Vec<String> = if changed { vec![typed(&create)] } else { Vec::new() };
        if json {
            let files = if changed { json!([{ "path": file, "content": task.xml }]) } else { json!([]) };
            crate::print_json(&json!({ "dry_run": true, "installed": before.is_some(), "changed": changed, "task": task.name, "runs": task.runs, "commands": commands, "files": files }));
        } else if changed {
            println!("Nothing was changed. Without --dry-run, this makes the task \"{}\", which needs no administrator rights.", task.name);
            println!("\nAt each sign-in to Windows it runs:\n  {}", shown(&task.runs));
            println!("\nThe command that makes it:\n  {}", shown(&commands.join("\n  ")));
            println!("\nThe file that command reads, there for a moment ({}):\n{}", shown(&file.display().to_string()), shown_lines(&task.xml));
        } else {
            println!("Nothing to change: the agent already starts at each sign-in to Windows (task \"{}\").", task.name);
        }
        return Ok(());
    }
    if changed {
        state::ensure_home().map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("{e:#}")))?;
        state::write_private(&file, &utf16(&task.xml)).map_err(|e| failed(&format!("can't write {}", file.display()), e))?;
        let made = scheduler(create).await;
        let _ = std::fs::remove_file(&file);
        let (ok, said) = made?;
        if !ok {
            return Err(failed("the system's task scheduler refused the task", said));
        }
    }
    // The agent starts at sign-in from now on. For this session it is started here, through the
    // task, which shows that the task works.
    let enrolled = matches!(AgentConfig::load(), Ok(Some(_)));
    let started = enrolled && client::connect().await.is_none();
    if started {
        start_through(&task.name, "`magicpipes agent start` starts it by hand").await?;
    }
    if json {
        crate::print_json(&json!({ "installed": true, "changed": changed, "task": task.name, "runs": task.runs, "enrolled": enrolled, "started": started }));
        return Ok(());
    }
    if changed {
        println!("Installed: the agent starts each time you sign in to Windows (task \"{}\").", task.name);
    } else {
        println!("Already installed: the agent starts each time you sign in to Windows (task \"{}\").", task.name);
    }
    if started {
        println!("Agent started, through that task.");
    } else if !enrolled {
        println!("This machine isn't enrolled, so there is no agent to start yet. Once it is (`magicpipes login`), the agent starts at the next sign-in, or with the first command that needs it.");
    }
    println!("`magicpipes agent uninstall` takes it out again.");
    Ok(())
}

/// Runs the task now and waits for its agent to answer. `otherwise` says what else to try.
pub(super) async fn start_through(name: &str, otherwise: &str) -> Result<(), ErrorInfo> {
    let not_started = |why: String| {
        ErrorInfo::new(ErrorCode::AgentStartFailed, format!("the agent didn't start through its task (\"{name}\"): {why}. {otherwise}; see {}", state::log_path().display()))
    };
    let (ok, said) = scheduler(words(["/run", "/tn", name])).await?;
    if !ok {
        return Err(not_started(format!("the task scheduler wouldn't run it ({said})")));
    }
    let asked = Instant::now();
    while asked.elapsed() < START_WITHIN {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if client::connect().await.is_some() {
            return Ok(());
        }
    }
    Err(not_started(format!("no agent answered within {}s", START_WITHIN.as_secs())))
}

pub async fn uninstall(dry_run: bool, json: bool) -> Result<(), ErrorInfo> {
    let name = task_name()?;
    let installed = registered(&name).await?.is_some();
    let delete = words(["/delete", "/tn", &name, "/f"]);
    if dry_run {
        let commands: Vec<String> = if installed { vec![typed(&delete)] } else { Vec::new() };
        if json {
            crate::print_json(&json!({ "dry_run": true, "installed": installed, "task": name, "commands": commands }));
        } else if installed {
            println!("Nothing was changed. Without --dry-run, this removes the task \"{name}\" with:\n  {}", shown(&commands.join("\n  ")));
        } else {
            println!("Nothing to remove: the agent isn't set to start at sign-in.");
        }
        return Ok(());
    }
    if installed {
        let (ok, said) = scheduler(delete).await?;
        if !ok {
            return Err(failed("the system's task scheduler wouldn't remove the task", said));
        }
    }
    if json {
        crate::print_json(&json!({ "removed": installed, "task": name }));
    } else if installed {
        println!("Removed: the agent no longer starts when you sign in to Windows (task \"{name}\").");
        println!("An agent that is running keeps running until `magicpipes agent stop`.");
    } else {
        println!("Nothing to remove: the agent isn't set to start at sign-in.");
    }
    Ok(())
}

/// Several lines for a terminal, each as [`shown`] writes it.
pub(super) fn shown_lines(text: &str) -> String {
    text.lines().map(|l| shown(l).into_owned()).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    fn task(exe: &str, home: Option<&str>) -> Task {
        Task::new(exe, home, SID, Path::new(r"C:\Windows\System32"))
    }

    /// What a Windows program makes of a command line (the C runtime's rules): the reverse of
    /// [`quoted`].
    fn parsed(line: &str) -> Vec<String> {
        let (mut args, mut arg, mut inside, mut slashes, mut any) = (Vec::new(), String::new(), false, 0, false);
        for c in line.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    arg.extend(std::iter::repeat_n('\\', slashes / 2));
                    if slashes % 2 == 1 { arg.push('"') } else { inside = !inside }
                    (slashes, any) = (0, true);
                }
                c => {
                    arg.extend(std::iter::repeat_n('\\', slashes));
                    slashes = 0;
                    if c == ' ' && !inside {
                        if any {
                            args.push(std::mem::take(&mut arg));
                        }
                        any = false;
                    } else {
                        arg.push(c);
                        any = true;
                    }
                }
            }
        }
        arg.extend(std::iter::repeat_n('\\', slashes));
        if any || slashes > 0 {
            args.push(arg);
        }
        args
    }

    #[test]
    fn an_argument_is_read_back_as_it_was() {
        for arg in [r"C:\Program Files\MagicPipes\magicpipes.exe", r"D:\", r"C:\ends in two\\", r#"a "quoted" word"#, r#"slashes\\"then a quote"#, "", "plain", r"\\server\share\a b\"] {
            assert_eq!(parsed(&format!("x {} y", quoted(arg))), ["x", arg, "y"], "{arg}");
        }
    }

    #[test]
    fn the_task_starts_the_agent_of_this_program_and_home() {
        let t = task(r"C:\Program Files\MagicPipes\magicpipes.exe", None);
        assert_eq!(t.runs, r#""C:\Windows\System32\conhost.exe" --headless "C:\Program Files\MagicPipes\magicpipes.exe" agent start"#);
        assert!(t.xml.contains(r"<Command>C:\Windows\System32\conhost.exe</Command>"), "{}", t.xml);
        assert!(t.xml.contains("<Arguments>--headless &quot;C:\\Program Files\\MagicPipes\\magicpipes.exe&quot; agent start</Arguments>"), "{}", t.xml);
        // At this account's sign-in and as this account, without elevation, and on battery too.
        assert_eq!(t.xml.matches(&format!("<UserId>{SID}</UserId>")).count(), 2);
        for part in ["<LogonTrigger>", "<LogonType>InteractiveToken</LogonType>", "<RunLevel>LeastPrivilege</RunLevel>", "<DisallowStartIfOnBatteries>false<", "<StopIfGoingOnBatteries>false<"] {
            assert!(t.xml.contains(part), "{part}");
        }
        // A home the command was given is the task's too, and makes it another task.
        let other = task(r"C:\Program Files\MagicPipes\magicpipes.exe", Some(r"D:\Agents & more\one\"));
        assert_eq!(parsed(&other.runs)[2..], ["C:\\Program Files\\MagicPipes\\magicpipes.exe", "agent", "start", "--home", "D:\\Agents & more\\one\\"]);
        assert!(other.xml.contains("--home &quot;D:\\Agents &amp; more\\one\\\\&quot;</Arguments>"), "{}", other.xml);
        assert_ne!(other.name, t.name);
        // The same home, however it is written, and another account's.
        assert_eq!(name(SID, Some(r"d:\agents")), name(&SID.to_lowercase(), Some(r"D:\Agents")));
        assert_ne!(name("S-1-5-21-1-2-3-1002", None), name(SID, None));
        assert!(t.name.starts_with("MagicPipes agent ") && t.name.len() == "MagicPipes agent ".len() + 16, "{}", t.name);
    }

    #[test]
    fn a_task_is_the_same_only_while_nothing_of_it_differs() {
        let t = task(r"C:\tools\magicpipes.exe", None);
        // As the scheduler shows it: its own layout, with what was written in it.
        let shown = format!("<Task>\r\n  <Description>Starts it. ({})</Description>\r\n  <Enabled>true</Enabled>\r\n</Task>", t.mark);
        assert!(t.is(&shown));
        assert!(t.is(&t.xml));
        // The program moved, a home was chosen, or the task was switched off by hand.
        assert!(!task(r"C:\other\magicpipes.exe", None).is(&shown));
        assert!(!task(r"C:\tools\magicpipes.exe", Some(r"D:\home")).is(&shown));
        assert!(!t.is(&shown.replace("<Enabled>true<", "<Enabled>false<")));
        assert!(!t.is(""));
    }

    #[test]
    fn a_path_a_task_cant_hold_is_refused() {
        assert_eq!(writable("it", Path::new(r"C:\Program Files\a & b\magicpipes.exe")).unwrap(), r"C:\Program Files\a & b\magicpipes.exe");
        for path in [r"C:\100%\magicpipes.exe", "C:\\a\"b\\magicpipes.exe", "C:\\a\nb"] {
            let e = writable("it", Path::new(path)).unwrap_err();
            assert_eq!(e.code, "invalid_request", "{path}");
        }
    }

    #[test]
    fn the_file_is_utf_16_with_its_mark_and_the_task_is_well_formed() {
        let t = task(r"C:\tools\magicpipes.exe", Some(r"C:\Users\Zoë <&> 'x'\.magicpipes"));
        let bytes = utf16(&t.xml);
        assert_eq!(bytes[..2], [0xFF, 0xFE]);
        let units: Vec<u16> = bytes[2..].chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        assert_eq!(String::from_utf16(&units).unwrap(), t.xml);
        // Nothing of a path is read as the task's own markup: every `<` opens one of its elements.
        assert!(t.xml.contains("Zoë &lt;&amp;&gt; &apos;x&apos;"), "{}", t.xml);
        assert_eq!(t.xml.matches('<').count(), t.xml.matches('>').count());
        assert_eq!(t.xml.matches("<UserId>").count(), 2);
        assert_eq!(t.xml.matches("<Command>").count(), 1);
    }

    #[test]
    fn a_command_is_typed_with_its_spaces_kept() {
        let line = typed(&words(["/delete", "/tn", "MagicPipes agent 0123456789abcdef", "/f"]));
        assert_eq!(line, r#"schtasks.exe /delete /tn "MagicPipes agent 0123456789abcdef" /f"#);
    }
}
