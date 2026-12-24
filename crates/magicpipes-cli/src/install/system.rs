//! Windows: the system agent, which belongs to no person and starts when the computer does.
//!
//! * **It runs as Local Service**, an account of the system's that can't sign in and owns
//!   nothing: a task of the scheduler at startup, which only an administrator may make. The task
//!   runs `magicpipes --system agent run`. Nothing starts it again if it ends before the next
//!   start of the computer, other than the next command for it: the scheduler tries a task again
//!   only when it couldn't be started, not when its program ends with an error (tried: a task whose
//!   program ends with 1 ran once in two and a half minutes with "restart every minute" set).
//! * **Its state is in the system's folder for that** (`C:\ProgramData\MagicPipes`), which
//!   administrators own and only they, the system and that account may open. Any account may make
//!   a folder there, so one that is found is taken only if it has exactly those permissions, or is
//!   empty; a new one is made with them, with no moment at which it has others.
//! * **Its program is where only administrators write** (`C:\Program Files\MagicPipes`): a
//!   service never runs a file its users can replace. `install` copies this program there.
//! * **Administrators give it commands**, with `--system` on any command: its pipe admits the
//!   account that made it, the system and administrators, and a command checks that one of those
//!   made the pipe it found (`platform`).
//! * **No terminals unless installed with `--allow-shell`**, which is in the task's command
//!   line, where the agent's account can't change it.
//!
//! A test can't have administrator rights, so a debug build takes `--system-home <folder>`: the
//! same steps with that folder as the home, this account in place of Local Service and of
//! administrators, this program where it is, and a task with no trigger that runs as this account.
//! What that leaves untried is in ROADMAP 16c.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::secret::sha256_hex;
use serde_json::{Value, json};

use super::task::{Task, escaped, failed, quoted, registered, scheduler, shown_lines, start_through, typed, utf16, words};
use crate::ipc::{ErrorInfo, IpcRequest};
use crate::platform::access;
use crate::state::{self, AgentConfig};
use crate::{client, shown};

/// Local Service.
const SERVICE_ACCOUNT: &str = "S-1-5-19";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TASK_NAME: &str = "MagicPipes system agent";
const FOLDER: &str = "MagicPipes";
const PROGRAM: &str = "magicpipes.exe";
const CONSOLE_HOST: &str = "conhost.exe";
/// The file the task is read from by the scheduler's tool, in the home, for a moment.
const TASK_FILE: &str = "system-task.xml";
/// How long a running agent gets to stop.
const STOP_WITHIN: Duration = Duration::from_secs(10);

/// The system agent's home: `C:\ProgramData\MagicPipes`, wherever the system keeps that.
pub fn home() -> Result<PathBuf, ErrorInfo> {
    Ok(access::program_data().map_err(|e| failed("can't find the system's folder for programs' data", e))?.join(FOLDER))
}

/// The account the system agent runs as, which is who makes its pipe.
pub fn account() -> std::io::Result<String> {
    if state::system_test() { access::user_sid() } else { Ok(SERVICE_ACCOUNT.to_string()) }
}

/// Whether a system agent was installed on this computer: its home is there.
pub fn installed() -> bool {
    home().is_ok_and(|h| h.is_dir())
}

/// Where everything is and who it is for: the real thing, or a test's stand-in.
struct Setup {
    test: bool,
    home: PathBuf,
    /// The account the agent runs as.
    account: String,
    /// Who owns the home.
    owner: String,
    /// Where the task runs the program from.
    program: PathBuf,
    /// This program, where it isn't the one the task runs.
    from: Option<PathBuf>,
}

/// The home as it is found.
#[derive(Debug, PartialEq)]
enum Home {
    Missing,
    /// With exactly the permissions `install` gives it.
    Ours,
    /// Someone made it, with other permissions, and nothing is in it.
    Empty,
}

impl Setup {
    fn here() -> Result<Setup, ErrorInfo> {
        let test = state::system_test();
        let home = state::home();
        let this = std::env::current_exe().map_err(|e| failed("can't tell where this program is", e))?;
        if test {
            let me = access::user_sid().map_err(|e| failed("can't tell which account this is", e))?;
            return Ok(Setup { test, home, account: me.clone(), owner: me, program: this, from: None });
        }
        let program = access::program_files().map_err(|e| failed("can't find the system's folder for programs", e))?.join(FOLDER).join(PROGRAM);
        let there = this.to_string_lossy().to_lowercase() == program.to_string_lossy().to_lowercase();
        Ok(Setup { test, home, account: SERVICE_ACCOUNT.into(), owner: ADMINISTRATORS.into(), program, from: (!there).then_some(this) })
    }

    /// Administrators own it; they and the system may do anything in it, the agent's account may
    /// read, write and delete, and nobody else may do anything. Nothing comes from the folder above.
    fn permissions(&self) -> String {
        format!("O:{}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{})", self.owner, self.account)
    }

    fn home_found(&self) -> Result<Home, ErrorInfo> {
        let not_ours = |why: String| {
            ErrorInfo::new(
                ErrorCode::InstallFailed,
                format!("{} is there already and isn't the system agent's: {why}. Any account can make a folder there: look at what it holds, move it away, and run this again", self.home.display()),
            )
        };
        let metadata = match std::fs::symlink_metadata(&self.home) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Home::Missing),
            Err(e) => return Err(failed(&format!("can't look at {}", self.home.display()), e)),
        };
        if !metadata.is_dir() || access::is_link(&metadata) {
            return Err(not_ours("it is a file, or a link to somewhere else".into()));
        }
        let has = access::permissions_of(&self.home).map_err(|e| failed(&format!("can't read the permissions of {}", self.home.display()), e))?;
        let wanted = access::spelled(&self.permissions()).map_err(|e| failed("can't spell out the home's permissions", e))?;
        if has == wanted {
            return Ok(Home::Ours);
        }
        match std::fs::read_dir(&self.home).map(|mut entries| entries.next().is_none()) {
            Ok(true) => Ok(Home::Empty),
            Ok(false) => Err(not_ours(format!("its permissions are {has}, and it isn't empty"))),
            Err(e) => Err(not_ours(format!("its permissions are {has}, and it can't be listed ({e})"))),
        }
    }

    fn make_home(&self, found: &Home) -> Result<(), ErrorInfo> {
        let wont = |e: std::io::Error| failed(&format!("can't give {} to the system agent", self.home.display()), e);
        match found {
            Home::Ours => Ok(()),
            Home::Missing => access::create_dir_with(&self.home, &self.permissions()).map_err(wont),
            Home::Empty => {
                access::set_permissions(&self.home, &self.permissions()).map_err(wont)?;
                // Whoever made it could have put something in it until that moment.
                match self.home_found()? {
                    Home::Ours if std::fs::read_dir(&self.home).is_ok_and(|mut entries| entries.next().is_none()) => Ok(()),
                    _ => Err(failed(&format!("can't give {} to the system agent", self.home.display()), "something was put in it meanwhile: look at what it holds, move it away, and run this again")),
                }
            }
        }
    }

    /// Whether the program the task runs is missing or isn't this one.
    fn program_differs(&self) -> Result<bool, ErrorInfo> {
        let Some(from) = &self.from else { return Ok(false) };
        let read = |path: &Path| std::fs::read(path).map_err(|e| failed(&format!("can't read {}", path.display()), e));
        match std::fs::metadata(&self.program) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(failed(&format!("can't look at {}", self.program.display()), e)),
            Ok(there) => Ok(std::fs::metadata(from).is_ok_and(|this| this.len() != there.len()) || read(from)? != read(&self.program)?),
        }
    }

    /// Copies this program to where the task runs it from. One there already is kept beside it,
    /// as an upgrade keeps it, and may still be running.
    fn copy_program(&self) -> Result<(), ErrorInfo> {
        let Some(from) = &self.from else { return Ok(()) };
        let wont = |e: std::io::Error| failed(&format!("can't put the program at {}", self.program.display()), e);
        if let Some(folder) = self.program.parent() {
            std::fs::create_dir_all(folder).map_err(wont)?;
        }
        let staged = magicpipes_core::upgrade::staged_path(&self.program);
        std::fs::copy(from, &staged).map_err(wont)?;
        if self.program.exists() { magicpipes_core::upgrade::swap(&self.program, &staged).map_err(wont) } else { std::fs::rename(&staged, &self.program).map_err(wont) }
    }

    fn task_name(&self) -> String {
        if self.test { format!("{TASK_NAME} test {}", &sha256_hex(&self.home.to_string_lossy().to_lowercase())[..16]) } else { TASK_NAME.to_string() }
    }

    /// The task: when the computer starts, as the agent's account, for as long as the agent runs.
    fn task(&self, allow_shell: bool, system: &Path) -> Task {
        let program = self.program.display().to_string();
        let shell = if allow_shell { " --allow-shell" } else { "" };
        let (command, arguments, trigger, principal) = if self.test {
            // As this account, on this desktop: without a window, and never by itself.
            let arguments = format!("--headless {} --system-home {} agent run{shell}", quoted(&program), quoted(&self.home.display().to_string()));
            (system.join(CONSOLE_HOST).display().to_string(), arguments, String::new(), format!("<UserId>{}</UserId>\n      <LogonType>InteractiveToken</LogonType>", escaped(&self.account)))
        } else {
            let trigger = "\n    <BootTrigger>\n      <Enabled>true</Enabled>\n    </BootTrigger>\n  ".to_string();
            // A service account is named and nothing more: the scheduler refuses the file with a
            // logon type for one ("ServiceAccount" is its API's word, not one the file may hold).
            (program, format!("--system agent run{shell}"), trigger, format!("<UserId>{}</UserId>", escaped(&self.account)))
        };
        let runs = format!("{} {arguments}", quoted(&command));
        Task::made(self.task_name(), runs, |mark| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Runs the MagicPipes system agent from when this computer starts. Made by "magicpipes agent install --system"; "magicpipes agent uninstall --system" removes it. ({mark})</Description>
  </RegistrationInfo>
  <Triggers>{trigger}</Triggers>
  <Principals>
    <Principal id="Author">
      {principal}
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{}</Command>
      <Arguments>{}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
                escaped(&command),
                escaped(&arguments)
            )
        })
    }
}

/// Refuses a command for the system agent where there is none, or where its home isn't the one
/// `install` made: before anything is read from it or written to it.
pub fn ready() -> Result<(), ErrorInfo> {
    let setup = Setup::here()?;
    match setup.home_found()? {
        Home::Ours => Ok(()),
        Home::Missing | Home::Empty => Err(ErrorInfo::new(
            ErrorCode::NotFound,
            "no system agent is installed on this computer. `magicpipes agent install --system`, in a terminal opened as administrator, installs one",
        )),
    }
}

/// From here on what the agent writes as its log goes to `agent.log` in its home: nothing reads
/// the output of a task.
pub fn log_to_file() {
    let opened = crate::platform::private_options().create(true).append(true).open(state::log_path());
    if let Ok(log) = opened {
        if log.metadata().is_ok_and(|m| m.len() > client::MAX_LOG_BYTES) {
            let _ = log.set_len(0);
        }
        let _ = access::errors_to(log);
    }
}

/// Starts the system agent as the system does: by its task, never as whoever runs this command.
pub async fn start() -> Result<(), ErrorInfo> {
    start_through(&Setup::here()?.task_name(), "`magicpipes agent install --system` puts the task back if it is gone").await
}

/// Stops a running agent, so that it starts again as its task now says.
async fn stop_agent() -> Result<bool, ErrorInfo> {
    if client::connect().await.is_none() {
        return Ok(false);
    }
    client::request(&IpcRequest::Shutdown { if_idle: false }, |_, _| {}).await?;
    if !client::wait_stopped(STOP_WITHIN).await {
        return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, format!("the system agent did not stop within {}s", STOP_WITHIN.as_secs())));
    }
    Ok(true)
}

pub async fn install(dry_run: bool, allow_shell: bool, json: bool) -> Result<(), ErrorInfo> {
    let setup = Setup::here()?;
    let system = access::system_program("").map_err(|e| failed("can't find the system's folder", e))?;
    let task = setup.task(allow_shell, &system);
    let home = setup.home_found()?;
    let copy = setup.program_differs()?;
    let before = registered(&task.name).await?;
    let new_task = !before.as_deref().is_some_and(|xml| task.is(xml));
    let changed = home != Home::Ours || copy || new_task;
    let file = setup.home.join(TASK_FILE);
    let create: Vec<OsString> = vec!["/create".into(), "/tn".into(), task.name.clone().into(), "/xml".into(), file.clone().into_os_string(), "/f".into()];
    let said = |v: &mut Value| {
        v["system"] = json!(true);
        v["changed"] = json!(changed);
        v["home"] = json!(setup.home);
        v["program"] = json!(setup.program);
        v["task"] = json!(task.name);
        v["runs"] = json!(task.runs);
        v["allow_shell"] = json!(allow_shell);
    };
    if dry_run {
        let mut steps = Vec::new();
        match home {
            Home::Missing => steps.push(format!("Make the folder {} with the permissions {}", setup.home.display(), setup.permissions())),
            Home::Empty => steps.push(format!("Give the empty folder {} the permissions {}", setup.home.display(), setup.permissions())),
            Home::Ours => {}
        }
        if let (true, Some(from)) = (copy, &setup.from) {
            steps.push(format!("Copy {} to {}", from.display(), setup.program.display()));
        }
        if new_task {
            steps.push(format!("Make the task \"{}\": {}", task.name, typed(&create)));
        }
        if json {
            let files = if new_task { json!([{ "path": file, "content": task.xml }]) } else { json!([]) };
            let mut v = json!({ "dry_run": true, "installed": before.is_some(), "steps": steps, "files": files });
            said(&mut v);
            crate::print_json(&v);
        } else if changed {
            println!("Nothing was changed. Without --dry-run, in a terminal opened as administrator, this would:");
            for (n, step) in steps.iter().enumerate() {
                println!("  {}. {}", n + 1, shown(step));
            }
            println!("\nFrom when Windows starts the task runs, as Local Service:\n  {}", shown(&task.runs));
            if new_task {
                println!("\nThe file the task is read from, there for a moment ({}):\n{}", shown(&file.display().to_string()), shown_lines(&task.xml));
            }
        } else {
            println!("Nothing to change: the system agent is installed (task \"{}\").", task.name);
        }
        return Ok(());
    }
    setup.make_home(&home)?;
    if copy {
        setup.copy_program()?;
    }
    if new_task {
        state::write_private(&file, &utf16(&task.xml)).map_err(|e| failed(&format!("can't write {}", file.display()), e))?;
        let made = scheduler(create).await;
        let _ = std::fs::remove_file(&file);
        let (ok, why) = made?;
        if !ok {
            return Err(failed("the system's task scheduler refused the task", why));
        }
    }
    // An agent that runs as the task said before, or from the program as it was, ends here and is
    // started again below.
    if (new_task || copy) && before.is_some() {
        stop_agent().await?;
    }
    let enrolled = matches!(AgentConfig::load(), Ok(Some(_)));
    let started = enrolled && client::connect().await.is_none();
    if started {
        start().await?;
    }
    if json {
        let mut v = json!({ "installed": true, "enrolled": enrolled, "started": started });
        said(&mut v);
        crate::print_json(&v);
        return Ok(());
    }
    let done = if changed { "Installed" } else { "Already installed" };
    println!("{done}: the system agent runs from when Windows starts, as Local Service (task \"{}\").", task.name);
    println!("  State:   {} (administrators and that account only)", shown(&setup.home.display().to_string()));
    println!("  Program: {}", shown(&setup.program.display().to_string()));
    if !allow_shell {
        println!("  Terminals (add --shell) are off: install with --allow-shell to have them.");
    }
    if started {
        println!("Agent started, through that task.");
    } else if !enrolled {
        println!("\nIt isn't enrolled yet. In a terminal opened as administrator:");
        println!("  magicpipes --system login --server https://<server>:8443 --token <enrollment token>");
        println!("  magicpipes --system add 8080 --name shop --public");
    }
    println!("`magicpipes agent uninstall --system` takes it out again; its state stays unless --purge.");
    Ok(())
}

pub async fn uninstall(dry_run: bool, purge: bool, json: bool) -> Result<(), ErrorInfo> {
    let setup = Setup::here()?;
    let name = setup.task_name();
    let installed = registered(&name).await?.is_some();
    // Only a home `install` made is removed, with what the agent kept in it.
    let home = setup.home_found()?;
    let purged = purge && home != Home::Missing;
    let delete = words(["/delete", "/tn", &name, "/f"]);
    if dry_run {
        let mut steps = Vec::new();
        if installed {
            steps.push(format!("Stop the system agent and remove the task \"{name}\": {}", typed(&delete)));
        }
        if purged {
            steps.push(format!("Remove {} and everything in it: the agent's identity and its tunnels", setup.home.display()));
        }
        if json {
            crate::print_json(&json!({ "dry_run": true, "system": true, "installed": installed, "task": name, "home": setup.home, "steps": steps }));
        } else if steps.is_empty() {
            println!("Nothing to remove: no system agent is installed.");
        } else {
            println!("Nothing was changed. Without --dry-run, in a terminal opened as administrator, this would:");
            for (n, step) in steps.iter().enumerate() {
                println!("  {}. {}", n + 1, shown(step));
            }
        }
        return Ok(());
    }
    if home == Home::Ours {
        stop_agent().await?;
    }
    if installed {
        let (ok, why) = scheduler(delete).await?;
        if !ok {
            return Err(failed("the system's task scheduler wouldn't remove the task", why));
        }
    }
    if purged {
        std::fs::remove_dir_all(&setup.home).map_err(|e| failed(&format!("can't remove {}", setup.home.display()), e))?;
    }
    if json {
        crate::print_json(&json!({ "system": true, "removed": installed, "purged": purged, "task": name, "home": setup.home }));
        return Ok(());
    }
    if installed {
        println!("Removed: the system agent no longer runs (task \"{name}\").");
    } else {
        println!("Nothing to remove: no system agent's task is there.");
    }
    if purged {
        println!("Its state is gone too ({}): on the server, the machine is still listed until someone removes it.", shown(&setup.home.display().to_string()));
    } else if home != Home::Missing {
        println!("Its state stays in {}: its identity and tunnels, for the next install. --purge removes it.", shown(&setup.home.display().to_string()));
    }
    if !setup.test {
        println!("The program stays at {}.", shown(&setup.program.display().to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real() -> Setup {
        Setup {
            test: false,
            home: PathBuf::from(r"C:\ProgramData\MagicPipes"),
            account: SERVICE_ACCOUNT.into(),
            owner: ADMINISTRATORS.into(),
            program: PathBuf::from(r"C:\Program Files\MagicPipes\magicpipes.exe"),
            from: Some(PathBuf::from(r"C:\Users\someone\Downloads\magicpipes.exe")),
        }
    }

    fn stand_in(home: &Path) -> Setup {
        let me = access::user_sid().unwrap();
        Setup { test: true, home: home.to_path_buf(), account: me.clone(), owner: me, program: std::env::current_exe().unwrap(), from: None }
    }

    #[test]
    fn the_task_runs_the_agent_at_startup_as_local_service() {
        let system = Path::new(r"C:\Windows\System32");
        let t = real().task(false, system);
        assert_eq!(t.name, "MagicPipes system agent");
        assert_eq!(t.runs, r#""C:\Program Files\MagicPipes\magicpipes.exe" --system agent run"#);
        for part in [
            "<BootTrigger>",
            "<UserId>S-1-5-19</UserId>",
            "<RunLevel>LeastPrivilege</RunLevel>",
            "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
            "<StopIfGoingOnBatteries>false<",
            r"<Command>C:\Program Files\MagicPipes\magicpipes.exe</Command>",
            "<Arguments>--system agent run</Arguments>",
        ] {
            assert!(t.xml.contains(part), "{part} isn't in:\n{}", t.xml);
        }
        assert!(!t.xml.contains("LogonTrigger") && !t.xml.contains("HighestAvailable") && !t.xml.contains("conhost") && !t.xml.contains("LogonType"), "{}", t.xml);
        // Terminals are in the task's own command line, and make it another task to the digest.
        let with_shell = real().task(true, system);
        assert!(with_shell.xml.contains("<Arguments>--system agent run --allow-shell</Arguments>"));
        assert!(t.is(&t.xml) && !with_shell.is(&t.xml) && !t.is(&with_shell.xml));
    }

    /// The scheduler itself reads the real task's file, which takes no rights: it refuses a file
    /// it can't read before it asks who is asking. (It refused `<LogonType>ServiceAccount`, which
    /// nothing here saw until a machine with administrator rights tried the install.)
    #[tokio::test]
    async fn the_scheduler_can_read_the_system_task() {
        let dir = std::env::temp_dir().join(format!("mp-system-task-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let system = access::system_program("").unwrap();
        let name = format!("MagicPipes system agent test definition {}", std::process::id());
        for allow_shell in [false, true] {
            let file = dir.join("task.xml");
            std::fs::write(&file, utf16(&real().task(allow_shell, &system).xml)).unwrap();
            let (made, said) = scheduler(vec!["/create".into(), "/tn".into(), name.clone().into(), "/xml".into(), file.into_os_string(), "/f".into()]).await.unwrap();
            if made {
                // An administrator's terminal: it was made, so it is taken away again.
                let (gone, said) = scheduler(words(["/delete", "/tn", &name, "/f"])).await.unwrap();
                assert!(gone, "{said}");
            } else {
                assert!(said.to_lowercase().contains("access is denied"), "refused for what the file says, not for who asks: {said}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_tests_stand_in_never_runs_by_itself_and_names_its_home() {
        let s = stand_in(Path::new(r"C:\Temp\a home"));
        let t = s.task(false, Path::new(r"C:\Windows\System32"));
        assert!(t.name.starts_with("MagicPipes system agent test ") && t.name != real().task_name(), "{}", t.name);
        assert!(t.xml.contains("<Triggers></Triggers>") && t.xml.contains("<LogonType>InteractiveToken</LogonType>") && !t.xml.contains("S-1-5-19"), "{}", t.xml);
        assert!(t.runs.contains(r#" --system-home "C:\Temp\a home" agent run"#) && t.runs.starts_with(r#""C:\Windows\System32\conhost.exe" --headless "#), "{}", t.runs);
        assert_ne!(stand_in(Path::new(r"C:\Temp\another")).task_name(), t.name);
    }

    #[test]
    fn the_home_is_for_administrators_the_system_and_the_agents_account() {
        assert_eq!(real().permissions(), "O:S-1-5-32-544D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;S-1-5-19)");
        // As the system spells it: its own names for the three, and nobody else.
        assert_eq!(access::spelled(&real().permissions()).unwrap(), "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;LS)");
    }

    /// A home is made with its permissions; one someone else made is taken only while it is empty,
    /// and never when it is a link or holds anything.
    #[test]
    fn a_home_someone_else_made_is_taken_only_while_empty() {
        let root = std::env::temp_dir().join(format!("mp-system-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let s = stand_in(&root.join("home"));
        assert_eq!(s.home_found().unwrap(), Home::Missing);
        s.make_home(&Home::Missing).unwrap();
        assert_eq!(s.home_found().unwrap(), Home::Ours);
        std::fs::write(s.home.join("config.json"), b"{}").unwrap();
        assert_eq!(s.home_found().unwrap(), Home::Ours, "its own files don't make it another's");
        s.make_home(&Home::Ours).unwrap();

        let planted = stand_in(&root.join("planted"));
        std::fs::create_dir(&planted.home).unwrap();
        assert_eq!(planted.home_found().unwrap(), Home::Empty);
        std::fs::write(planted.home.join("tunnels.json"), b"[]").unwrap();
        let e = planted.home_found().unwrap_err();
        assert_eq!(e.code, "install_failed");
        assert!(e.message.contains("isn't the system agent's") && e.message.contains("isn't empty"), "{}", e.message);
        std::fs::remove_file(planted.home.join("tunnels.json")).unwrap();
        planted.make_home(&Home::Empty).unwrap();
        assert_eq!(planted.home_found().unwrap(), Home::Ours);

        let file = stand_in(&root.join("file"));
        std::fs::write(&file.home, b"x").unwrap();
        assert!(file.home_found().unwrap_err().message.contains("a file, or a link"));
        // A junction to a folder that has the right permissions is still not the home.
        let link = stand_in(&root.join("link"));
        let made = std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/j"]).arg(&link.home).arg(&s.home).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        assert!(link.home_found().unwrap_err().message.contains("a file, or a link"));
        std::fs::remove_dir(&link.home).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_program_is_copied_only_where_it_differs() {
        let root = std::env::temp_dir().join(format!("mp-system-program-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let from = root.join("downloaded.exe");
        std::fs::write(&from, b"version two").unwrap();
        let mut s = real();
        (s.from, s.program) = (Some(from.clone()), root.join("Programs").join("MagicPipes").join(PROGRAM));
        assert!(s.program_differs().unwrap());
        s.copy_program().unwrap();
        assert_eq!(std::fs::read(&s.program).unwrap(), b"version two");
        assert!(!s.program_differs().unwrap());
        // Another version: the one there is kept beside it, as an upgrade keeps it.
        std::fs::write(&from, b"version three").unwrap();
        assert!(s.program_differs().unwrap());
        s.copy_program().unwrap();
        assert_eq!(std::fs::read(&s.program).unwrap(), b"version three");
        assert_eq!(std::fs::read(magicpipes_core::upgrade::kept_path(&s.program)).unwrap(), b"version two");
        // Run from where the task runs it, nothing is copied.
        s.from = None;
        assert!(!s.program_differs().unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
