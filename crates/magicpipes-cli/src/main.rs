//! `magicpipes` — MagicPipes CLI and local agent.

mod agent;
mod client;
mod connect;
mod declared;
mod https;
mod install;
mod ipc;
mod platform;
mod probe;
mod state;
mod up;
mod upgrading;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::{Kind, Visibility};
use serde_json::{Value, json};

use crate::ipc::{AddRequest, ErrorInfo, IpcRequest, StepState};
use crate::state::AgentConfig;

#[derive(Parser)]
#[command(
    name = "magicpipes",
    version,
    about = "Expose local applications at public HTTPS URLs",
    after_help = "Examples:
  magicpipes login --server https://mp.example.com   Enroll this machine
  magicpipes add 8080                                Give a local port its own address
  magicpipes add 8080 --protected                    Only for people who sign in and are allowed
  magicpipes add --unix /run/app.sock                Give a local Unix socket its own address
  magicpipes add --serve ./public                    Share a folder
  magicpipes add 22 --tcp --allow-cidr 203.0.113.0/24   Open a raw TCP port to one network
  magicpipes add 5432 --tcp --tag team:dev           A private TCP tunnel, for people with that tag
  magicpipes up                                      Reach the apps you may open, by name, from here
  magicpipes probe                                   Check your tunnels' addresses from here
  magicpipes list                                    See what's running
  magicpipes remove <name>                           Stop one
  magicpipes --upgrade                               Move to the latest release without a gap",
    arg_required_else_help = true
)]
struct Cli {
    /// Upgrade magicpipes to the latest release: download it, check its signature, put it in
    /// place of this machine's binary, and have the running agent hand over to it without
    /// dropping a connection.
    #[arg(long)]
    upgrade: bool,
    /// With --upgrade: only say whether a newer release is available.
    #[arg(long, requires = "upgrade", conflicts_with_all = ["restart", "rollback", "allow_remote", "deny_remote"])]
    check: bool,
    /// With --upgrade: hand the running agent over to the binary in place now, downloading
    /// nothing (after installing one another way, or to restart without a gap).
    #[arg(long, requires = "upgrade", conflicts_with_all = ["rollback", "allow_remote", "deny_remote"])]
    restart: bool,
    /// With --upgrade: put back the binary the last upgrade replaced, and hand over to it.
    #[arg(long, requires = "upgrade", conflicts_with_all = ["allow_remote", "deny_remote"])]
    rollback: bool,
    /// With --upgrade: let the server ask this machine's agent to upgrade itself, to a release
    /// the agent checks (off unless turned on here).
    #[arg(long, requires = "upgrade", conflicts_with = "deny_remote")]
    allow_remote: bool,
    /// With --upgrade: stop the server from asking this machine's agent to upgrade itself.
    #[arg(long, requires = "upgrade")]
    deny_remote: bool,
    /// With --upgrade: print the result as JSON on stdout.
    #[arg(long = "json", id = "upgrade_json", requires = "upgrade")]
    json: bool,
    /// The system agent instead of yours: the one that starts with the computer and belongs to no
    /// account (`magicpipes agent install --system`). Windows; in a terminal opened as
    /// administrator.
    #[arg(long, global = true)]
    system: bool,
    /// A debug build's stand-in for the system agent, in this folder, for tests.
    #[arg(long, global = true, hide = true, value_name = "DIR")]
    system_home: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args, Clone, Copy)]
struct Output {
    /// Print machine-readable JSON on stdout (progress and diagnostics go to stderr).
    #[arg(long)]
    json: bool,
    /// Suppress progress output on stderr.
    #[arg(long, short)]
    quiet: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll this machine with a MagicPipes server.
    #[command(after_help = "Examples:
  magicpipes login --server https://mp.example.com                     Approve it in your browser
  magicpipes login --server https://mp.example.com --token-file token  With an enrollment token")]
    Login {
        /// Management URL of the server, e.g. https://example.com:8443
        #[arg(long, env = "MAGICPIPES_SERVER")]
        server: String,
        /// Single-use enrollment token (from `magicpipesd enroll` or the UI). Without one, the
        /// CLI opens the server's sign-in page so you can approve this machine as yours.
        #[arg(long, env = "MAGICPIPES_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Read the enrollment token from this file, which unlike --token doesn't show it to other
        /// programs on this machine.
        #[arg(long, value_name = "FILE", conflicts_with = "token")]
        token_file: Option<PathBuf>,
        /// Approve this machine in the browser even when not run in a terminal.
        #[arg(long, conflicts_with_all = ["token", "token_file"])]
        browser: bool,
        /// Extra CA certificate (PEM) to trust, e.g. the server's development CA.
        #[arg(long, env = "MAGICPIPES_CA_CERT")]
        ca_cert: Option<PathBuf>,
        /// Name for this agent (defaults to the hostname).
        #[arg(long, env = "MAGICPIPES_AGENT_NAME")]
        name: Option<String>,
        #[command(flatten)]
        out: Output,
    },
    /// Expose a local port or Unix socket, serve a directory or share a terminal; returns once the public address is verified to work.
    #[command(after_help = "Examples:
  magicpipes add 8080                         Anyone with the address can reach it
  magicpipes add 8080 --protected             Only you, after signing in
  magicpipes add 8080 --tag team:dev          You and people with that tag, after signing in
  magicpipes add 8080 --private               Only you, and only through `magicpipes up`
  magicpipes add 8080 --hostname shop.example.com
  magicpipes add --unix /run/app.sock         An application on a Unix socket
  magicpipes add --serve ./public             Share a folder
  magicpipes add --shell -- htop              Let people watch a program
  magicpipes add 5432 --tcp --allow-cidr 203.0.113.0/24
  magicpipes add 5432 --tcp --tag team:dev    No public port: they use `magicpipes up`
  magicpipes add 5432 --tcp --hostname db.home.example   At a private name, through `magicpipes up`
  magicpipes add 22 --ssh --tag team:dev      Log in with `ssh -J`, with people sharing that tag
  magicpipes add 3389 --rdp --tag team:dev    A remote desktop in the browser, for people with that tag
  magicpipes add 5900 --vnc --tag team:dev    The same for a VNC server: Linux, a Mac, a Raspberry Pi
  magicpipes add 8006 --local-https --private An app that only speaks HTTPS, such as Proxmox's web UI

Run it again with other options to change a tunnel.")]
    Add {
        /// Local port of the application (TCP; UDP with --udp).
        port: Option<u16>,
        /// Forward to this Unix socket instead of a port (macOS and Linux). Connections reach it as
        /// you, so its file permissions don't apply to whoever opens the tunnel.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["port", "host", "serve", "shell", "udp"])]
        unix: Option<PathBuf>,
        /// With --unix: publish a socket that usually hands over more than people mean to: Docker
        /// and other container engines, the system's services, your SSH or GPG agent, a terminal
        /// session or this agent itself.
        #[arg(long)]
        allow_sensitive_socket: bool,
        /// Publish a raw TCP port (tcp://host:port) instead of an HTTPS hostname: databases, SSH,
        /// game servers, anything that speaks TCP.
        #[arg(long, conflicts_with_all = ["serve", "shell", "udp"])]
        tcp: bool,
        /// Reach this machine's sshd through the server's SSH gateway (`ssh -J`). Protected: you,
        /// and people sharing a --tag with it, who then log in to sshd as usual. With --private, or
        /// at a private --hostname: only through `magicpipes up`, with no gateway and no browser
        /// terminal.
        #[arg(long, conflicts_with_all = ["serve", "shell", "udp", "tcp", "unix", "public", "no_verify"])]
        ssh: bool,
        /// Open this machine's (or --host's) Remote Desktop in the browser, from the server's
        /// management page. Protected: you, and people sharing a --tag with it, who then sign in to
        /// Windows as usual. Remote Desktop clients reach it with `magicpipes up`. With --private,
        /// or at a private --hostname: only so, with no page in the browser.
        #[arg(long, conflicts_with_all = ["serve", "shell", "udp", "tcp", "ssh", "unix", "public", "no_verify"])]
        rdp: bool,
        /// Open this machine's (or --host's) VNC server in the browser, from the server's
        /// management page. Protected: you, and people sharing a --tag with it, then the VNC
        /// server's own password if it has one. VNC viewers reach it with `magicpipes up`. With
        /// --private, or at a private --hostname: only so, with no page in the browser.
        #[arg(long, conflicts_with_all = ["serve", "shell", "udp", "tcp", "ssh", "rdp", "unix", "public", "no_verify"])]
        vnc: bool,
        /// With --ssh or --vnc: serve the page from this machine instead of the server's, at an
        /// address of its own like any website (protected, or --private). With --ssh it is a
        /// terminal: people it's shared with log in to sshd as an account that trusts this agent's
        /// certificates for their sign-in address, and the command prints the line that does it.
        /// With --vnc it is the desktop, and the VNC server checks its own password.
        #[arg(long, conflicts_with_all = ["local_https", "allow_cross_site"])]
        web: bool,
        /// Publish a UDP port (udp://host:port); datagrams go to the local UDP port.
        #[arg(long, conflicts_with_all = ["serve", "shell"])]
        udp: bool,
        /// With --tcp/--udp: ask for this public port (it must be in the server's range).
        #[arg(long, value_name = "PORT")]
        remote_port: Option<u16>,
        /// With --tcp/--udp: open a public port, for clients from this network only (CIDR or
        /// address; repeatable). A new public port needs this or --allow-any; re-adding without
        /// either keeps the list.
        #[arg(long = "allow-cidr", value_name = "CIDR", value_parser = parse_cidr)]
        allow_cidr: Vec<String>,
        /// With --tcp/--udp: open a public port to the whole internet, with only your service's own
        /// authentication in front of it.
        #[arg(long, conflicts_with = "allow_cidr")]
        allow_any: bool,
        /// Serve the files in DIR with the built-in web server instead of forwarding to a port.
        #[arg(long, value_name = "DIR", conflicts_with_all = ["port", "host", "shell"])]
        serve: Option<PathBuf>,
        /// With --serve: don't list directory contents (a directory's index.html is still served).
        /// Re-adding without --list or --no-list keeps the tunnel's setting.
        #[arg(long, conflicts_with = "list")]
        no_list: bool,
        /// With --serve: list directory contents (the default for a new tunnel).
        #[arg(long)]
        list: bool,
        /// With --serve: let pages run scripts, for a web app or site you trust. Without it, HTML and
        /// SVG files open with scripts turned off.
        #[arg(long)]
        site: bool,
        /// With --serve: publish a folder that holds more than people usually mean to share: the
        /// filesystem root, your home folder, a hidden folder in it, or this agent's own files.
        #[arg(long)]
        allow_sensitive_root: bool,
        /// Share a terminal in the browser: your login shell, or the program given after `--`.
        /// Each visitor gets their own copy; read-only unless --write.
        #[arg(long, conflicts_with_all = ["port", "host"])]
        shell: bool,
        /// With --shell: let visitors type. Prints a secret link, which is required to connect.
        #[arg(long)]
        write: bool,
        /// With --shell: most sessions open at once.
        #[arg(long, value_name = "N")]
        max_clients: Option<u16>,
        /// With --shell: the program (and its arguments) to run instead of your login shell.
        #[arg(last = true, value_name = "PROGRAM")]
        command: Vec<String>,
        /// Only you, and people sharing a --tag with it, and only through `magicpipes up`: a
        /// website's address answers nobody else, signed in or not. A --tcp/--udp tunnel gets no
        /// public port. An --ssh, --rdp or --vnc tunnel is left out of the server's SSH gateway and
        /// its browser terminal and desktop. (In 0.3.0 and earlier, --private on a website meant
        /// what --protected means now; in 0.5.0 and earlier, --ssh, --rdp and --vnc took it only
        /// with a private --hostname.)
        #[arg(long, conflicts_with_all = ["public", "protected", "remote_port", "allow_cidr", "allow_any"])]
        private: bool,
        /// Only you, and people sharing a --tag with it, after signing in: a website, --serve,
        /// --shell, --ssh, --rdp or --vnc. Default for machines enrolled once the server has user
        /// accounts. A --tcp/--udp port has no sign-in: use --private.
        #[arg(long, conflicts_with_all = ["public", "remote_port", "allow_cidr", "allow_any"])]
        protected: bool,
        /// Anyone with the address can open it (if this machine's enrollment allows it).
        #[arg(long, conflicts_with = "tags")]
        public: bool,
        /// Share it with people holding this tag (repeatable or comma-separated; only tags you
        /// hold). Without --private, a website is protected, as before.
        #[arg(long = "tag", value_name = "TAG", value_parser = parse_tag, value_delimiter = ',', conflicts_with_all = ["remote_port", "allow_cidr", "allow_any"])]
        tags: Vec<String>,
        /// Tunnel name, one per server: it is at <name>.<base domain> unless --hostname says
        /// otherwise. If omitted: --hostname's first label when no tunnel has it, else made up.
        #[arg(long)]
        name: Option<String>,
        /// Serve it at this hostname instead of <name>.<base domain>. An administrator must have
        /// assigned the hostname to this machine (or to you), and its DNS must point at the server.
        /// With --tcp, --udp, --ssh, --rdp or --vnc: a name under a hostname registered as private,
        /// which `magicpipes up` gives it.
        #[arg(long, value_name = "HOSTNAME")]
        hostname: Option<String>,
        /// Register without waiting for the certificate or checking the public address, for
        /// example before DNS points here. The local service is still checked.
        #[arg(long)]
        no_verify: bool,
        /// Local host to connect to (default: 127.0.0.1, falling back to ::1).
        #[arg(long)]
        host: Option<String>,
        /// The app at <PORT> only speaks HTTPS (Proxmox, a NAS or a router's admin page): the agent
        /// connects with TLS, keeps the certificate the app shows now, and from then on reaches
        /// only an app showing that one. After it gets a new certificate, run the same command again.
        #[arg(long, conflicts_with_all = ["serve", "shell", "udp", "tcp", "ssh", "rdp", "vnc", "unix"])]
        local_https: bool,
        /// Path requested by the readiness probe, and by the server's checks once a minute.
        #[arg(long, default_value = "/")]
        probe_path: String,
        /// The server doesn't check this tunnel's app on its own once a minute (on by default; the
        /// same command without it turns them back on).
        #[arg(long)]
        no_check: bool,
        /// Private tunnels: let pages on other sites and on other tunnels send this app POST, PUT,
        /// PATCH and DELETE requests and open WebSockets as the person signed in. Off, the server
        /// refuses them; only for an app that checks `Origin` itself (the same command without it
        /// turns the refusal back on).
        #[arg(long, conflicts_with_all = ["udp", "tcp", "ssh", "rdp", "vnc"])]
        allow_cross_site: bool,
        /// Overall timeout in seconds, including certificate issuance.
        #[arg(long, default_value_t = 120)]
        timeout: u64,
        #[command(flatten)]
        out: Output,
    },
    /// Gone: `magicpipes up <name>` reaches an app now (with --no-admin, at a port of its own).
    #[command(hide = true)]
    Connect {
        /// The tunnel's name.
        tunnel: String,
        /// Where to listen: a port, or address:port (default: a free port on 127.0.0.1).
        #[arg(long, value_name = "[ADDRESS:]PORT", value_parser = parse_local)]
        local: Option<std::net::SocketAddr>,
        /// The server's management URL (default: the server this machine is enrolled with).
        #[arg(long)]
        server: Option<String>,
        /// Extra CA certificate (PEM) to trust, e.g. the server's development CA.
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Don't open a browser to sign in; approve with the address and code shown, on any device.
        #[arg(long)]
        no_browser: bool,
        /// Connect with an API token from your account page instead of signing in, for scripts.
        /// Prefer the environment variable or --api-token-file, which other programs can't see.
        #[arg(long, env = "MAGICPIPES_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
        /// Read the API token from this file.
        #[arg(long, value_name = "FILE", conflicts_with = "api_token")]
        api_token_file: Option<PathBuf>,
        #[command(flatten)]
        out: Output,
    },
    /// Reach the private apps you may open from this computer, at addresses and names of their own,
    /// through the server, as you, until stopped. The agent does the reaching.
    #[command(after_help = "Examples:
  magicpipes up                          Every app you may open. Then: psql -h db.t.example.com
  magicpipes up db office-pc             Only these
  magicpipes up --no-admin --json        No administrator rights: an address and port each
  magicpipes up db --no-admin --detach   Return at once; the agent stays up
  magicpipes down                        Disconnect, from another terminal

The server lists the apps you may open, with their kinds, ports and names; the first time names come
under a domain, you're asked to approve it for this computer. Names and usual ports
need administrator rights: it asks for your password through sudo, and only a small helper holds
them. On Windows only the names need them: Windows asks whether magicpipes may make changes, and
--no-names connects without asking. Apps shared with you later appear by themselves, and those no longer shared go. The first
time, it signs you in: approve it in a browser on this computer, or on any other device with the
address and code it prints. The agent starts if it isn't running, on a machine not enrolled too.")]
    Up {
        /// Only these apps: each a tunnel's name, or its name under the server's domain. None: every
        /// app you may open.
        #[arg(value_name = "NAME")]
        names: Vec<String>,
        /// Approve a domain the server's names are under, such as t.example.com or a private one
        /// such as home.example, without being asked (for scripts; repeatable). Kept for the server;
        /// asked about only for a domain not approved before.
        #[arg(long = "domain", value_name = "DOMAIN")]
        domains: Vec<String>,
        /// No administrator rights: no names, and each app at a port of its own above 1024 (on
        /// 127.0.0.1 on macOS), for containers, CI and scripts.
        #[arg(long)]
        no_admin: bool,
        /// Addresses and usual ports, but no names in the hosts file. On Windows this needs no
        /// administrator rights.
        #[arg(long, conflicts_with = "no_admin")]
        no_names: bool,
        /// Return once the apps are up, and leave the agent reaching them until `magicpipes down`
        /// (with --no-admin, for now).
        #[arg(long)]
        detach: bool,
        /// The server's management URL (default: the server this machine is enrolled with).
        #[arg(long)]
        server: Option<String>,
        /// Extra CA certificate (PEM) to trust, e.g. the server's development CA.
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Don't open a browser to sign in; approve with the address and code shown, on any device.
        #[arg(long)]
        no_browser: bool,
        /// Connect with an API token from your account page instead of signing in, for scripts.
        /// Prefer the environment variable or --api-token-file, which other programs can't see.
        #[arg(long, env = "MAGICPIPES_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
        /// Read the API token from this file.
        #[arg(long, value_name = "FILE", conflicts_with = "api_token")]
        api_token_file: Option<PathBuf>,
        #[command(flatten)]
        out: Output,
    },
    /// Disconnect: the agent stops reaching apps (`magicpipes up`), and any names and addresses a
    /// killed one left behind are removed.
    Down {
        #[command(flatten)]
        out: Output,
    },
    /// The helper `magicpipes up` runs with administrator rights. Not for direct use.
    #[command(hide = true)]
    UpHelper {
        #[arg(long = "domain")]
        domains: Vec<String>,
        /// Windows: the pipe it connects to.
        #[arg(long)]
        pipe: Option<String>,
    },
    /// Check your tunnels' public addresses from this computer, as a visitor would, and tell the server.
    #[command(after_help = "Run it outside the server's network, on a schedule, with an API token from your Account page:
  */5 * * * *  MAGICPIPES_API_TOKEN=tok_... magicpipes probe --server https://mp.example.com --quiet

It checks HTTP tunnels (GET their check path; any answer counts) and public TCP ports (they
connect). Two failures in a row open an \"Unreachable from outside\" alert. Exit status 8 when one
failed.")]
    Probe {
        /// Only these tunnels (by name); otherwise every one you manage.
        tunnels: Vec<String>,
        /// The server's management URL (default: the server this machine is enrolled with).
        #[arg(long)]
        server: Option<String>,
        /// Extra CA certificate (PEM) to trust, e.g. the server's development CA.
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// An API token from your Account page. Prefer the environment variable or --api-token-file,
        /// which other programs can't see.
        #[arg(long, env = "MAGICPIPES_API_TOKEN", hide_env_values = true)]
        api_token: Option<String>,
        /// Read the API token from this file.
        #[arg(long, value_name = "FILE", conflicts_with = "api_token")]
        api_token_file: Option<PathBuf>,
        /// Only print what it finds; don't tell the server.
        #[arg(long)]
        no_report: bool,
        #[command(flatten)]
        out: Output,
    },
    /// List tunnels served by this machine.
    #[command(alias = "ls")]
    List {
        #[command(flatten)]
        out: Output,
    },
    /// Show login, agent and connection status.
    Status {
        #[command(flatten)]
        out: Output,
    },
    /// Remove a tunnel (by name, id or local port).
    #[command(alias = "rm")]
    Remove {
        tunnel: String,
        /// Remove locally even if the server cannot be reached.
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        out: Output,
    },
    /// Manage the background agent.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Run the agent in the foreground (for systemd, launchd, containers, debugging).
    Run {
        #[arg(long, hide = true)]
        detached: bool,
        /// The system agent may run terminals: what its task says when installed with --allow-shell.
        #[arg(long, hide = true)]
        allow_shell: bool,
    },
    /// Start the background agent if it is not running.
    Start {
        /// The agent's home, where the environment can't say it: the task `agent install` makes.
        #[arg(long, hide = true)]
        home: Option<PathBuf>,
        #[command(flatten)]
        out: Output,
    },
    /// Stop the background agent. Tunnels stay registered and resume on next start.
    Stop {
        #[command(flatten)]
        out: Output,
    },
    /// Show agent status.
    Status {
        #[command(flatten)]
        out: Output,
    },
    /// Print the background agent's log.
    Logs {
        /// Number of lines.
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Keep printing new lines.
        #[arg(short, long)]
        follow: bool,
    },
    /// Start the agent each time you sign in, so its tunnels come back after a restart (Windows).
    #[command(after_help = "It needs no administrator rights and no password: on Windows it is a task of the system's
scheduler that runs `magicpipes agent start` as you, when you sign in. If this machine is enrolled
and its agent isn't running, the agent is started now, through that task. Run again, it changes only
what differs: after moving the program, say.

With --system it installs the system agent instead, in a terminal opened as administrator: it
runs from when Windows starts, as Local Service, with its state in C:\\ProgramData\\MagicPipes
and its program in C:\\Program Files\\MagicPipes. Give it commands with --system on any command.

Examples:
  magicpipes agent install
  magicpipes agent install --dry-run     # print the task and the command, change nothing
  magicpipes agent install --system      # as administrator: the agent that starts with Windows
  magicpipes --system login --server https://mp.example.com:8443 --token <enrollment token>
  magicpipes --system add 8080 --name shop --public")]
    Install {
        /// Print what would be made and the commands that make it, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// With --system: let the system agent run terminals (`add --shell`), which it refuses otherwise.
        #[arg(long)]
        allow_shell: bool,
        #[command(flatten)]
        out: Output,
    },
    /// No longer start the agent when you sign in. A running agent keeps running.
    #[command(after_help = "With --system it stops the system agent and removes its task. Its state, the machine's identity
and tunnels, stays for the next install unless --purge.")]
    Uninstall {
        /// Print the command that removes it, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// With --system: remove the agent's state too.
        #[arg(long)]
        purge: bool,
        #[command(flatten)]
        out: Output,
    },
}

/// Exit codes (documented in the README).
fn main() -> ExitCode {
    // While this process has one thread, and before an upgrade could replace its binary.
    magicpipes_core::upgrade::remember_exe();
    #[cfg(unix)]
    magicpipes_core::fds::adopt_from_env();
    let cli = Cli::parse();
    if (cli.system || cli.system_home.is_some())
        && let Err(e) = enter_system(&cli)
    {
        if std::env::args().any(|a| a == "--json") {
            println!("{}", json!({ "error": e }));
        }
        eprintln!("\nError: {}", shown(&e.message));
        return ExitCode::from(magicpipes_core::error::exit_code(&e.code));
    }
    if cli.upgrade {
        if cli.command.is_some() {
            use clap::CommandFactory;
            Cli::command().error(clap::error::ErrorKind::ArgumentConflict, "--upgrade is a command of its own: `magicpipes --upgrade`").exit();
        }
        let what = match (cli.check, cli.restart, cli.rollback, cli.allow_remote, cli.deny_remote) {
            (true, ..) => upgrading::What::Check,
            (_, true, ..) => upgrading::What::Restart,
            (_, _, true, ..) => upgrading::What::Rollback,
            (_, _, _, true, _) => upgrading::What::Remote(true),
            (.., true) => upgrading::What::Remote(false),
            _ => upgrading::What::Upgrade,
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
        return match rt.block_on(upgrading::run(what, cli.json)) {
            Ok(out) => {
                if cli.json {
                    print_json(&out);
                } else if let Some(text) = out["text"].as_str() {
                    println!("{text}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                if cli.json {
                    println!("{}", json!({ "error": e }));
                } else {
                    eprintln!("Error: {}", shown(&e.message));
                }
                ExitCode::from(magicpipes_core::error::exit_code(&e.code))
            }
        };
    }
    let Some(command) = cli.command else {
        use clap::CommandFactory;
        let _ = Cli::command().print_help();
        return ExitCode::from(2);
    };
    check_add_args(&command);
    // A task that starts the agent at sign-in (`agent install`) has no environment of its own to
    // say which home its agent is for.
    if let Command::Agent { command: AgentCommand::Start { home: Some(home), .. } } = &command {
        // SAFETY: this process has one thread: no runtime is built yet.
        unsafe { std::env::set_var("MAGICPIPES_HOME", home) };
    }
    if let Command::Agent { command: AgentCommand::Run { detached, allow_shell } } = command {
        if allow_shell {
            state::allow_shell();
        }
        return run_agent(detached);
    }
    // The helper runs as root: nothing else of the CLI's, no runtime, no files under the home.
    if let Command::UpHelper { domains, pipe } = command {
        return up::helper_main(domains, pipe);
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
    rt.block_on(dispatch(command))
}

/// `--system`: from here on this process is about the system agent. Its home is the system's,
/// whatever the environment says, and only an administrator gives it commands; the agent itself,
/// and a command that only prints what it would do, need no rights.
#[cfg(windows)]
fn enter_system(cli: &Cli) -> Result<(), ErrorInfo> {
    if cli.system_home.as_ref().is_some_and(|home| !cfg!(debug_assertions) || !home.is_absolute()) {
        return Err(ErrorInfo::new(ErrorCode::InvalidRequest, "--system-home is for this program's own tests"));
    }
    if matches!(&cli.command, Some(Command::Up { .. } | Command::Down { .. } | Command::UpHelper { .. })) {
        return Err(ErrorInfo::new(ErrorCode::Unsupported, "`magicpipes up` isn't for the system agent: nobody signs in as it, and it reaches apps for nobody"));
    }
    let installing = matches!(&cli.command, Some(Command::Agent { command: AgentCommand::Install { .. } | AgentCommand::Uninstall { .. } }));
    let changes_nothing = matches!(&cli.command, Some(Command::Agent { command: AgentCommand::Install { dry_run: true, .. } | AgentCommand::Uninstall { dry_run: true, .. } }));
    let is_the_agent = matches!(&cli.command, Some(Command::Agent { command: AgentCommand::Run { .. } }));
    let home = match &cli.system_home {
        Some(home) => home.clone(),
        None => install::system_home()?,
    };
    if cli.system_home.is_none() && !changes_nothing && !is_the_agent && !platform::access::is_elevated() {
        return Err(ErrorInfo::new(
            ErrorCode::AdminUnavailable,
            "the system agent takes commands from administrators only: run this in a terminal opened as administrator",
        ));
    }
    // SAFETY: this process has one thread: no runtime is built yet.
    unsafe {
        std::env::set_var("MAGICPIPES_HOME", &home);
        std::env::remove_var("MAGICPIPES_SOCKET");
        std::env::remove_var("MAGICPIPES_CONFIG");
        // A test's stand-in is started by a task, which has none of the test's environment: what
        // it needs of it is in a file of its home.
        if let Some(home) = &cli.system_home
            && let Ok(extra) = std::fs::read_to_string(home.join("test-env"))
        {
            for (name, value) in extra.lines().filter_map(|line| line.split_once('=')) {
                std::env::set_var(name, value);
            }
        }
    }
    state::enter_system(cli.system_home.is_some());
    if !installing {
        install::system_ready()?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn enter_system(_cli: &Cli) -> Result<(), ErrorInfo> {
    Err(ErrorInfo::new(ErrorCode::Unsupported, "the system agent is built for Windows only so far"))
}

/// Argument rules clap cannot express: a bool flag such as `--shell` always counts as present
/// (it has a default), so `requires = "shell"` would never fire.
fn check_add_args(cmd: &Command) {
    use clap::CommandFactory;
    if let Some((kind, msg)) = add_args_problem(cmd) {
        let mut cli = Cli::command();
        // Gives the subcommand's usage line its full name.
        cli.build();
        cli.find_subcommand_mut("add").expect("add subcommand").error(kind, msg).exit()
    }
}

/// What's wrong with an `add` command's arguments that clap can't tell, if anything.
fn add_args_problem(cmd: &Command) -> Option<(clap::error::ErrorKind, &'static str)> {
    use clap::error::ErrorKind;
    let Command::Add {
        port,
        unix,
        allow_sensitive_socket,
        tcp,
        udp,
        ssh,
        rdp,
        vnc,
        web,
        remote_port,
        allow_cidr,
        allow_any,
        serve,
        no_list,
        list,
        site,
        allow_sensitive_root,
        shell,
        write,
        max_clients,
        command,
        public,
        protected,
        hostname,
        ..
    } = cmd
    else {
        return None;
    };
    // A page for a machine: a terminal for its sshd, or its VNC desktop.
    if *web && *rdp {
        return Some((ErrorKind::ArgumentConflict, "--web serves a page for --ssh or --vnc; a Windows desktop opens from the server's management page, or in its own client through magicpipes up"));
    }
    if *web && !*ssh && !*vnc {
        return Some((ErrorKind::MissingRequiredArgument, "--web goes with --ssh or --vnc, as in: magicpipes add 22 --ssh --web"));
    }
    if port.is_none() && unix.is_none() && serve.is_none() && !shell {
        return Some((ErrorKind::MissingRequiredArgument, "give a local <PORT>, --unix <PATH>, --serve <DIR> or --shell"));
    }
    if *ssh && port.is_none() {
        return Some((ErrorKind::MissingRequiredArgument, "--ssh needs the local port of sshd, usually: magicpipes add 22 --ssh"));
    }
    if *rdp && port.is_none() {
        return Some((ErrorKind::MissingRequiredArgument, "--rdp needs the port of Remote Desktop, usually: magicpipes add 3389 --rdp"));
    }
    if *vnc && port.is_none() {
        return Some((ErrorKind::MissingRequiredArgument, "--vnc needs the port of the VNC server, usually: magicpipes add 5900 --vnc"));
    }
    if unix.is_none() && *allow_sensitive_socket {
        return Some((ErrorKind::ArgumentConflict, "--allow-sensitive-socket can only be used with --unix"));
    }
    if !shell && (*write || max_clients.is_some() || !command.is_empty()) {
        return Some((ErrorKind::ArgumentConflict, "--write, --max-clients and a `-- <PROGRAM>` can only be used with --shell"));
    }
    // Not clap's `requires`: it doesn't fire when the required flag conflicts with one that's given.
    if serve.is_none() && (*no_list || *list || *site || *allow_sensitive_root) {
        return Some((ErrorKind::ArgumentConflict, "--no-list, --list, --site and --allow-sensitive-root can only be used with --serve"));
    }
    if !tcp && !udp && (remote_port.is_some() || !allow_cidr.is_empty() || *allow_any) {
        return Some((ErrorKind::ArgumentConflict, "--remote-port, --allow-cidr and --allow-any can only be used with --tcp or --udp"));
    }
    if remote_port == &Some(0) {
        return Some((ErrorKind::InvalidValue, "--remote-port must be between 1 and 65535"));
    }
    // A raw port has nothing to show a sign-in page with.
    if *protected && (*tcp || *udp) {
        return Some((
            ErrorKind::ArgumentConflict,
            "--protected means behind a sign-in, and a --tcp or --udp port can't show one: use --private, and people reach it with magicpipes up",
        ));
    }
    // A port, SSH or desktop tunnel on a hostname is private: reached only with `magicpipes up`.
    // (A page for a machine, `--web`, is a website there like any other.)
    if hostname.is_some() && !*web && (*tcp || *udp || *ssh || *rdp || *vnc) && (*public || *protected || remote_port.is_some() || !allow_cidr.is_empty() || *allow_any) {
        return Some((
            ErrorKind::ArgumentConflict,
            "with --hostname, a --tcp, --udp, --ssh, --rdp or --vnc tunnel is private, reached with magicpipes up: leave out --public, --protected, --remote-port, --allow-cidr and --allow-any",
        ));
    }
    None
}

/// The request an `add` command makes of the agent, and how it asked for output.
fn add_request(cmd: Command) -> Option<(AddRequest, Output)> {
    let Command::Add {
        port,
        unix,
        allow_sensitive_socket,
        tcp,
        udp,
        ssh,
        rdp,
        vnc,
        web,
        remote_port,
        allow_cidr,
        allow_any,
        serve,
        no_list,
        list,
        site,
        allow_sensitive_root,
        shell,
        write,
        max_clients,
        command,
        private,
        protected,
        public,
        tags,
        name,
        hostname,
        no_verify,
        host,
        local_https,
        probe_path,
        no_check,
        allow_cross_site,
        timeout,
        out,
    } = cmd
    else {
        return None;
    };
    // A page the agent serves for a machine is a website, with a website's levels.
    let web = match (web, ssh, vnc) {
        (true, true, _) => Some(state::WebApp::Ssh),
        (true, _, true) => Some(state::WebApp::Vnc),
        _ => None,
    };
    let kind = match (tcp, udp, ssh, rdp, vnc) {
        _ if web.is_some() => Kind::Http,
        (true, ..) => Kind::Tcp,
        (_, true, ..) => Kind::Udp,
        (_, _, true, ..) => Kind::Ssh,
        (_, _, _, true, _) => Kind::Rdp,
        (.., true) => Kind::Vnc,
        _ => Kind::Http,
    };
    let visibility = level_asked(kind, private, protected, public, !tags.is_empty(), hostname.is_some());
    let req = AddRequest {
        port,
        unix,
        allow_sensitive_socket,
        kind,
        remote_port,
        allow: allow_cidr,
        allow_any,
        serve,
        list: !no_list,
        keep_list: !no_list && !list,
        site,
        allow_sensitive_root,
        shell: shell.then(|| if command.is_empty() { login_shell() } else { command }),
        cwd: None,
        writable: write,
        max_clients,
        host,
        web,
        local_https,
        name,
        probe_path,
        timeout_secs: timeout,
        visibility,
        protected,
        tags,
        hostname,
        no_verify,
        no_check,
        allow_cross_site,
    };
    Some((req, out))
}

/// The level an `add` asks the agent for, in the wire's words (decision 11): `--private` on a
/// website is only through `magicpipes up` (`client_only`), and so it is on an SSH machine or a
/// desktop under the server's own domain (protocol 18: no gateway, no browser). On a port it is
/// `private`, as before, and on a machine at a --hostname (`named`) too: a private name already
/// keeps it to `up`, on servers that never heard of the mark. `--protected` is `private` on the
/// wire, behind a sign-in. A `--tag` alone asks for `private` too: saying nothing more keeps the
/// level a tunnel had (the agent keeps one reached only through `up` so). Nothing: the server's
/// default, or no change.
fn level_asked(kind: Kind, private: bool, protected: bool, public: bool, tagged: bool, named: bool) -> Option<Visibility> {
    match () {
        _ if private && (kind.is_http() || (kind.is_machine() && !named)) => Some(Visibility::ClientOnly),
        _ if private || protected || tagged => Some(Visibility::Private),
        _ if public => Some(Visibility::Public),
        _ => None,
    }
}

/// Paths in a request made absolute, as the agent needs them: it runs in another directory.
fn resolve_paths(req: &mut AddRequest) -> Result<(), ErrorInfo> {
    if let Some(dir) = &req.serve {
        let abs = std::fs::canonicalize(dir)
            .map_err(|e| ErrorInfo::new(ErrorCode::InvalidDirectory, format!("cannot serve {}: {e}", dir.display())))?;
        req.serve = Some(abs);
    }
    if let Some(path) = &req.unix {
        if !platform::UNIX_SOCKETS {
            return Err(ErrorInfo::new(ErrorCode::Unsupported, "--unix needs macOS or Linux: Windows has no Unix socket support here yet"));
        }
        // Absolute, but with its links as they are: they may point somewhere new after a deploy.
        let abs = std::path::absolute(path).map_err(|e| ErrorInfo::new(ErrorCode::InvalidSocket, format!("cannot use {}: {e}", path.display())))?;
        if abs.to_str().is_none() {
            return Err(ErrorInfo::new(ErrorCode::InvalidSocket, format!("{} isn't valid UTF-8, which the agent needs its paths to be", abs.display())));
        }
        req.unix = Some(abs);
    }
    if req.shell.is_some() {
        let cwd = std::env::current_dir().and_then(std::fs::canonicalize);
        req.cwd = Some(cwd.map_err(|e| ErrorInfo::new(ErrorCode::InvalidCommand, format!("cannot use the current directory: {e}")))?);
    }
    Ok(())
}

fn parse_tag(s: &str) -> Result<String, String> {
    magicpipes_core::tags::normalize(s)
}

fn parse_cidr(s: &str) -> Result<String, String> {
    magicpipes_core::cidr::Cidr::parse(s).map(|c| c.to_string())
}

/// `5432`, `0.0.0.0:5432` or `[::1]:5432`; a bare port is on 127.0.0.1.
fn parse_local(s: &str) -> Result<std::net::SocketAddr, String> {
    match s.parse::<u16>() {
        Ok(port) => Ok(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
        Err(_) => s.parse().map_err(|_| format!("'{s}' isn't a port or address:port")),
    }
}

fn run_agent(detached: bool) -> ExitCode {
    use tracing_subscriber::field::MakeExt;
    // The system agent's log is a file in its home: nothing reads what a task writes.
    #[cfg(windows)]
    if !detached && state::system() {
        install::system_log();
    }
    // Every field's value, and the message, written with its control characters escaped: what a
    // server sent (a peer address, an error's text, a tunnel's name) can't start a line of its own
    // in the log or reach a terminal reading it as escape sequences (SEC-040).
    let fields = tracing_subscriber::fmt::format::debug_fn(|w, field, value| {
        let text = format!("{value:?}");
        match field.name() {
            "message" => write!(w, "{}", shown(&text)),
            name => write!(w, "{name}={}", shown(&text)),
        }
    })
    .delimited(" ");
    tracing_subscriber::fmt()
        .fmt_fields(fields)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("MAGICPIPES_LOG").unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(!detached && std::io::stderr().is_terminal())
        .init();
    match agent::run(detached) {
        Ok(agent::Start::Ran | agent::Start::Unwanted) => ExitCode::SUCCESS,
        Ok(agent::Start::AlreadyRunning) if detached => ExitCode::SUCCESS,
        Ok(agent::Start::AlreadyRunning) => {
            eprintln!("Error: an agent is already running (pid {})", read_pid().unwrap_or_default());
            ExitCode::from(5)
        }
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn read_pid() -> Option<String> {
    std::fs::read_to_string(state::pid_path()).ok().map(|s| s.trim().to_string())
}

async fn dispatch(cmd: Command) -> ExitCode {
    let (out, result) = match cmd {
        Command::Login { server, token, token_file, browser, ca_cert, name, out } => (out, login(server, token, token_file, browser, ca_cert, name, out).await),
        cmd @ Command::Add { .. } => {
            let (req, out) = add_request(cmd).expect("an add command");
            (out, add(req, out).await)
        }
        Command::Connect { tunnel, local, out, .. } => (out, Err(connect_is_gone(&tunnel, local.is_some()))),
        Command::Up { names, domains, no_admin, no_names, detach, server, ca_cert, no_browser, api_token, api_token_file, out } => {
            let api_token = match api_token_file {
                Some(path) => std::fs::read_to_string(&path).map(Some).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("reading {}: {e}", path.display()))),
                None => Ok(api_token),
            };
            let result = match api_token {
                Ok(api_token) => {
                    let o = up::Options { names, server, ca_cert, no_browser, api_token, json: out.json, quiet: out.quiet, domains, no_admin, no_names, detach };
                    match up::run(o).await {
                        // Stopped before the apps were up: the status a shell reports for a
                        // command that signal ended, with nothing on stdout.
                        Ok(Some(status)) => return ExitCode::from(status),
                        Ok(None) => Ok(()),
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            (out, result)
        }
        Command::Down { out } => {
            let result = up::down(out.json).await;
            (out, result)
        }
        Command::UpHelper { .. } => unreachable!("handled in main"),
        Command::Probe { tunnels, server, ca_cert, api_token, api_token_file, no_report, out } => {
            let api_token = match api_token_file {
                Some(path) => std::fs::read_to_string(&path).map(Some).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("reading {}: {e}", path.display()))),
                None => Ok(api_token),
            };
            let options = |api_token| probe::Options { tunnels, server, ca_cert, api_token, no_report, json: out.json, quiet: out.quiet };
            match api_token {
                // Its own report is all the output, failures included.
                Ok(api_token) => match probe::run(options(api_token)).await {
                    Ok(true) => return ExitCode::SUCCESS,
                    Ok(false) => return ExitCode::from(ErrorCode::ProbeFailed.exit_code()),
                    Err(e) => (out, Err(e)),
                },
                Err(e) => (out, Err(e)),
            }
        }
        Command::List { out } => (out, list(out).await),
        Command::Status { out } => (out, status(out).await),
        Command::Remove { tunnel, force, out } => (out, remove(tunnel, force, out).await),
        Command::Agent { command } => match command {
            AgentCommand::Start { out, .. } => (out, agent_start(out).await),
            AgentCommand::Install { dry_run, allow_shell, out } => (out, install::install(dry_run, allow_shell, out.json).await),
            AgentCommand::Uninstall { dry_run, purge, out } => (out, install::uninstall(dry_run, purge, out.json).await),
            AgentCommand::Stop { out } => (out, agent_stop(out).await),
            AgentCommand::Status { out } => (out, status(out).await),
            AgentCommand::Logs { lines, follow } => {
                return match logs(lines, follow).await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("Error: {e}");
                        ExitCode::from(1)
                    }
                };
            }
            AgentCommand::Run { .. } => unreachable!("handled in main"),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if out.json {
                println!("{}", json!({ "error": e }));
            }
            if !out.json || !out.quiet {
                eprintln!("\nError: {}", shown(&e.message));
            }
            ExitCode::from(magicpipes_core::error::exit_code(&e.code))
        }
    }
}

/// `magicpipes connect`, retired in 0.4.0: one line saying what does it now, in a form that works
/// here (`up` makes names only where it can have administrator rights).
fn connect_is_gone(tunnel: &str, local: bool) -> ErrorInfo {
    let name = shown(tunnel);
    let how = if local || !up::NAMES_HERE { format!("magicpipes up {name} --no-admin (at a port of its own, which stays the same)") } else { format!("magicpipes up {name}") };
    ErrorInfo::new(ErrorCode::Unsupported, format!("magicpipes connect is gone: use {how}"))
}

/// Text from a server (or anything relayed from one), as it may be written to a terminal: every
/// control character, line breaks included, and every bidirectional override is shown escaped
/// (`\u{1b}`), so a server can't set the window title, clear the screen or start a line of its
/// own (SEC-041). `--json` output needs none of this: JSON escapes them.
pub(crate) fn shown(text: &str) -> std::borrow::Cow<'_, str> {
    let unsafe_char = |c: char| c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}');
    if !text.chars().any(unsafe_char) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if unsafe_char(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// [`shown`] for a JSON string field, `""` when it isn't one.
fn shown_str(v: &Value) -> std::borrow::Cow<'_, str> {
    shown(v.as_str().unwrap_or_default())
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// The command `--shell` runs without one: the user's login shell (PowerShell on Windows).
fn login_shell() -> Vec<String> {
    if cfg!(windows) {
        return vec!["powershell.exe".into(), "-NoLogo".into()];
    }
    let shell = std::env::var("SHELL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/bin/sh".into());
    vec![shell, "-l".into()]
}

// ---- commands -----------------------------------------------------------------------------

fn prompt_token() -> Result<String, ErrorInfo> {
    eprint!("Enrollment token: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, e.to_string()))?;
    Ok(line)
}

/// Browser-approved login: asks the server for a code, opens its approval page and waits until
/// the user approves this machine there. Returns the enrollment token, or `None` if the server
/// predates this kind of login.
async fn browser_login(server: &str, tls: &Arc<rustls::ClientConfig>, agent_name: &str, quiet: bool) -> Result<Option<String>, ErrorInfo> {
    let s = connect::SignIn {
        start: "/api/v1/device",
        body: json!({ "agent_name": agent_name }),
        command: "login",
        ask: "To sign in, open this page and approve the machine:",
        refused: ErrorCode::InvalidEnrollmentToken,
    };
    let Some(resp) = connect::approve_in_browser(server, tls, s, true, quiet).await? else { return Ok(None) };
    let token = resp["enrollment_token"].as_str().ok_or_else(|| ErrorInfo::new(ErrorCode::Protocol, "unexpected answer to the login request"))?;
    Ok(Some(token.to_string()))
}

/// A failed attempt to reach the server, with what to try next.
fn unreachable_server(e: &anyhow::Error) -> ErrorInfo {
    let text = format!("{e:#}");
    let hint = if text.contains("UnknownIssuer") {
        " Its certificate isn't from an authority this machine trusts: for a private one, pass --ca-cert <file>."
    } else if text.contains("connecting to ") {
        " Check the server's URL and port, and that it's running."
    } else {
        ""
    };
    ErrorInfo::new(ErrorCode::ServerUnreachable, format!("{text}.{hint}"))
}

/// Enrolls this machine with an enrollment token, and saves the identity the server gives it.
async fn enroll(server: &str, token: &str, ca_pem: Option<String>, tls: &Arc<rustls::ClientConfig>, agent_name: &str) -> Result<magicpipes_core::proto::EnrollResponse, ErrorInfo> {
    let body = json!({ "enrollment_token": token.trim(), "agent_name": agent_name });
    let (status, resp) = https::post_json(server, "/api/v1/enroll", tls, &body).await.map_err(|e| unreachable_server(&e))?;
    if !status.is_success() {
        let msg = resp["error"]["message"].as_str().unwrap_or("enrollment failed").to_string();
        let code = resp["error"]["code"].as_str().unwrap_or(ErrorCode::InvalidEnrollmentToken.as_str());
        return Err(ErrorInfo::wire(code, msg));
    }
    let enrolled: magicpipes_core::proto::EnrollResponse =
        serde_json::from_value(resp).map_err(|e| ErrorInfo::new(ErrorCode::Protocol, e.to_string()))?;
    // Kept and shown later, so only what a server makes them of (SEC-041): an id such as
    // `ag_4f9Qx2LmT0aa`, a token such as `<id>.mpa_…`, and a domain name.
    let word = |s: &str, more: &[u8]| !s.is_empty() && s.len() <= 255 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || more.contains(&b));
    // A base domain such as `0.0.1` would make an IP address a tunnel's hostname under it (SEC-049).
    let domain = word(&enrolled.base_domain, b"-.") && agent::a_domain_name(&enrolled.base_domain);
    if !word(&enrolled.agent_id, b"-") || !word(&enrolled.agent_token, b"-.") || !domain {
        return Err(ErrorInfo::new(ErrorCode::Protocol, "the server's answer to the enrollment isn't one a MagicPipes server gives"));
    }
    let before = AgentConfig::load().ok().flatten();
    let cfg = AgentConfig {
        server: server.to_string(),
        agent_id: enrolled.agent_id.clone(),
        agent_token: enrolled.agent_token.clone(),
        base_domain: enrolled.base_domain.clone(),
        ca_cert_pem: ca_pem,
        // Logging in again keeps how many connections were asked for.
        connections: before.as_ref().and_then(|c| c.connections),
        // And whether the server may ask for an upgrade, but only the same server.
        allow_remote_upgrade: before.as_ref().is_some_and(|c| c.allow_remote_upgrade && c.server == server),
        // What this server says now, or nothing yet from one that doesn't say (SEC-049).
        public_port: enrolled.public_port,
    };
    cfg.save().map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("{e:#}")))?;
    Ok(enrolled)
}

/// For `agent run` in a container that hasn't enrolled yet: enrolls with `MAGICPIPES_SERVER` and
/// `MAGICPIPES_TOKEN` (or `MAGICPIPES_TOKEN_FILE`), also trusting `MAGICPIPES_CA_CERT`, named
/// `MAGICPIPES_AGENT_NAME` or the hostname. `None` when there's no server or token to do it with.
async fn enroll_from_env() -> Result<Option<AgentConfig>, ErrorInfo> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let read = |path: &str| std::fs::read_to_string(path).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("reading {path}: {e}")));
    let Some(server) = var("MAGICPIPES_SERVER") else { return Ok(None) };
    let token = match (var("MAGICPIPES_TOKEN"), var("MAGICPIPES_TOKEN_FILE")) {
        (Some(token), _) => token,
        (None, Some(path)) => read(&path)?,
        (None, None) => return Ok(None),
    };
    let server = server.trim().trim_end_matches('/').to_string();
    https::parse_server(&server).map_err(|e| ErrorInfo::new(ErrorCode::InvalidServer, e.to_string()))?;
    let ca_pem = var("MAGICPIPES_CA_CERT").map(|path| read(&path)).transpose()?;
    let tls = https::tls_config(ca_pem.as_deref()).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("{e:#}")))?;
    let name = var("MAGICPIPES_AGENT_NAME").unwrap_or_else(platform::hostname);
    let enrolled = enroll(&server, &token, ca_pem, &tls, &name).await?;
    tracing::info!(%server, agent = %enrolled.agent_id, "enrolled this machine");
    AgentConfig::load().map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("{e:#}")))
}

async fn login(
    server: String,
    token: Option<String>,
    token_file: Option<PathBuf>,
    browser: bool,
    ca_cert: Option<PathBuf>,
    name: Option<String>,
    out: Output,
) -> Result<(), ErrorInfo> {
    let server = server.trim().trim_end_matches('/').to_string();
    https::parse_server(&server).map_err(|e| ErrorInfo::new(ErrorCode::InvalidServer, e.to_string()))?;
    let ca_pem = match &ca_cert {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("reading {}: {e}", p.display())))?),
        None => None,
    };
    let tls = https::tls_config(ca_pem.as_deref()).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("{e:#}")))?;
    let agent_name = name.unwrap_or_else(platform::hostname);
    let interactive = std::io::stdin().is_terminal();
    let token = match &token_file {
        Some(path) => Some(std::fs::read_to_string(path).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("reading {}: {e}", path.display())))?),
        None => token,
    };
    let token = match token {
        Some(t) => t,
        None if browser || interactive => match browser_login(&server, &tls, &agent_name, out.quiet).await? {
            Some(t) => t,
            // The server predates browser login.
            None if interactive => prompt_token()?,
            None => return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "this server can't approve logins in the browser; pass --token")),
        },
        None => {
            return Err(ErrorInfo::new(
                ErrorCode::InvalidEnrollmentToken,
                "pass --token or set MAGICPIPES_TOKEN, or use --browser to approve this machine in your browser",
            ));
        }
    };
    // A running agent still uses the previous identity: stop it; the next command restarts it.
    // One reaching apps (`magicpipes up`) hands over to a new one instead, which carries on.
    let was_running = client::connect().await.is_some();
    let enrolled = enroll(&server, &token, ca_pem, &tls, &agent_name).await?;
    let mut handed_over = false;
    let mut was_up = false;
    if was_running {
        let status = client::request(&IpcRequest::Status, |_, _| {}).await.ok();
        was_up = status.as_ref().is_some_and(|s| !s["up"].is_null());
        let up = was_up && status.as_ref().is_some_and(|s| s["agent"]["detached"] == true);
        handed_over = up && client::request(&IpcRequest::HandOver, |_, _| {}).await.is_ok();
        if !handed_over {
            let _ = client::request(&IpcRequest::Shutdown { if_idle: false }, |_, _| {}).await;
            client::wait_stopped(Duration::from_secs(5)).await;
        }
    }
    if out.json {
        print_json(&json!({ "server": server, "agent_id": enrolled.agent_id, "base_domain": enrolled.base_domain }));
    } else {
        println!("Logged in to {server}");
        println!("  Agent:       {} ({})", agent_name, shown(&enrolled.agent_id));
        println!("  Base domain: {}", shown(&enrolled.base_domain));
        if handed_over {
            println!("  The running agent handed over to one with the new identity; magicpipes up carries on.");
        } else if was_running {
            println!("  The running agent was stopped; it restarts with the new identity on the next command.");
            if was_up {
                // Where there's no take-over (Windows, or an agent in the foreground).
                println!("  magicpipes up stopped with it: run it again.");
            }
        }
        println!("\nNext: magicpipes add <port>");
    }
    // The system agent has an identity now, and is started as the system starts it.
    if state::system() {
        client::ensure_agent().await?;
    }
    Ok(())
}

struct Progress {
    enabled: bool,
    /// Label for the local step when it is not a port check.
    local: Option<&'static str>,
}

impl Progress {
    fn step(&self, step: ipc::Step, state: StepState) {
        if !self.enabled {
            return;
        }
        let mut err = std::io::stderr();
        match state {
            StepState::Running => {
                let label = match self.local {
                    Some(l) if step == ipc::Step::Local => l,
                    _ => step.label(),
                };
                let _ = write!(err, "{label:<30}");
            }
            StepState::Done => {
                let _ = writeln!(err, "✓");
            }
            StepState::Failed => {
                let _ = writeln!(err, "✗");
            }
            StepState::Warned => {
                let _ = writeln!(err, "!");
            }
            StepState::Skipped => {
                let _ = writeln!(err, "skipped");
            }
        }
        let _ = err.flush();
    }
}

/// What comes after opening a page the agent serves for a machine, to end the sentence that says
/// who can open it.
fn then(web: state::WebApp) -> &'static str {
    match web {
        state::WebApp::Ssh => ", and then log in to the machine",
        state::WebApp::Vnc => ", and then give the VNC server its own password, if it has one",
    }
}

async fn add(mut req: AddRequest, out: Output) -> Result<(), ErrorInfo> {
    client::require_login()?;
    resolve_paths(&mut req)?;
    let kind = req.kind;
    let serving = req.serve.clone();
    let listing = serving.is_some() && req.list;
    // Only worth a word if it's about a page people will actually open.
    let pages_without_scripts = !req.site && serving.as_ref().is_some_and(|dir| dir.join("index.html").is_file());
    let shell = req.shell.as_ref().map(|argv| (state::command_line(argv), req.writable, req.cwd.clone().unwrap_or_default()));
    let web = req.web;
    let socket = req.unix.is_some();
    let spawned = client::ensure_agent().await?;
    if !spawned {
        client::check_agent_understands(&req).await?;
    }
    let local = if serving.is_some() {
        Some("Checking directory...")
    } else if shell.is_some() {
        Some("Checking program...")
    } else if socket {
        Some("Checking socket...")
    } else if web.is_some() {
        Some("Checking machine...")
    } else {
        None
    };
    let progress = Progress { enabled: !out.quiet, local };
    let result = client::request(&IpcRequest::Add(Box::new(req)), |s, st| progress.step(s, st)).await;
    let data = match result {
        Ok(d) => d,
        Err(e) => {
            if spawned {
                // Don't leave an agent we just started running with nothing to do.
                let _ = client::request(&IpcRequest::Shutdown { if_idle: true }, |_, _| {}).await;
            }
            return Err(e);
        }
    };
    let open_to_anyone = data["allow"].as_array().is_some_and(|a| a.is_empty());
    // A private TCP or UDP tunnel has no public port: its address is where `magicpipes up` puts it.
    let by_command = kind.has_port() && data.get("public_port").is_none();
    if out.json {
        print_json(&data);
    } else {
        println!();
        println!("Tunnel ready");
        println!();
        let address = match kind {
            Kind::Ssh => "SSH:   ",
            Kind::Rdp | Kind::Vnc => "Desktop:",
            _ if by_command => "Reach: ",
            _ if web.is_some() => "Page:  ",
            _ => "URL:   ",
        };
        println!("  {address} {}", shown(data["share_url"].as_str().or(data["public_url"].as_str()).unwrap_or_default()));
        match (&serving, &shell) {
            (Some(dir), _) => println!("  Serving: {}", state::display_path(dir)),
            (_, Some((cmd, writable, cwd))) => {
                println!("  Shell:  {cmd} ({})", if *writable { "read-write" } else { "read-only" });
                println!("  In:     {}", state::display_path(cwd));
            }
            // Lined up under the longer "Desktop:".
            _ if kind.is_desktop() => println!("  Local:   {}", shown_str(&data["target"])),
            _ => println!("  Local:  {}", shown_str(&data["target"])),
        }
        println!();
        // Shared with people (protected or private, in the words of decision 11), not anyone.
        let shared = matches!(data["visibility"].as_str(), Some("protected" | "private"));
        match &shell {
            _ if shared => {
                // `access`: the tags that let people in. `owner_tag` is the owner's personal tag;
                // other `user:` tags share it with one person each.
                let owner = data["owner_tag"].as_str();
                let tags: Vec<&str> = data["access"].as_array().into_iter().flatten().filter_map(|t| t.as_str()).collect();
                let mut who: Vec<String> = Vec::new();
                if owner.is_some_and(|o| tags.contains(&o)) {
                    who.push("you".into());
                }
                match tags.iter().filter(|t| t.starts_with("user:") && Some(**t) != owner).count() {
                    0 => {}
                    1 => who.push("1 other person".into()),
                    n => who.push(format!("{n} other people")),
                }
                let groups: Vec<&str> = tags.iter().copied().filter(|t| !t.starts_with("user:")).collect();
                if !groups.is_empty() {
                    who.push(format!("people with {}", shown(&groups.join(" or "))));
                }
                let who = if who.is_empty() { "nobody (give it a --tag)".to_string() } else { who.join(", ") };
                if kind.is_machine() && data["visibility"] == "private" {
                    // Kept private, or on a private name: no gateway and no browser, only `magicpipes up`.
                    println!("Tunnel active in background. Private: only {who} can reach it, at {} while magicpipes up runs on their computer.", shown_str(&data["public_url"]));
                } else if kind == Kind::Ssh {
                    println!("Tunnel active in background. Protected: only {who} can reach it, using an SSH key on an account.");
                } else if kind == Kind::Rdp {
                    println!("Tunnel active in background. Protected: only {who} can open it, after signing in here and then to Windows.");
                    println!("Remote Desktop clients reach it at {} while magicpipes up runs on their computer.", up_address(&data, 3389));
                } else if kind == Kind::Vnc {
                    println!("Tunnel active in background. Protected: only {who} can open it, after signing in here, then to the VNC server if it asks.");
                    println!("VNC viewers reach it at {} while magicpipes up runs on their computer.", up_address(&data, 5900));
                } else if by_command {
                    println!("Tunnel active in background. Private: only {who} can reach it, at that address while magicpipes up runs on their computer.");
                } else if data["up_only"] == true {
                    let name = data["name"].as_str().unwrap_or_default();
                    println!("Tunnel active in background. {} is private: open {} while magicpipes up is running.", shown(name), shown_str(&data["public_url"]));
                    println!("Only {who} can open it{}.", web.map(then).unwrap_or_default());
                } else if let Some(web) = web {
                    println!("Tunnel active in background. Protected: only {who} can open it, after signing in{}.", then(web));
                } else {
                    println!("Tunnel active in background. Protected: only {who} can open it, after signing in.");
                }
            }
            Some((_, true, _)) => println!("Tunnel active in background. Anyone with this link can type into the terminal."),
            Some((_, false, _)) => println!("Tunnel active in background. Anyone with the URL can watch; each visitor gets their own copy."),
            None if kind.is_http() => println!("Tunnel active in background. Anyone with the URL can reach it."),
            None if open_to_anyone => println!("Tunnel active in background. Anyone who finds the port can connect."),
            None => println!("Tunnel active in background. Only the allowed networks can connect."),
        }
        if let Some(ca) = data["ssh_ca"].as_str() {
            println!();
            println!("To let someone log in as an account, add a line to that account's ~/.ssh/authorized_keys on the machine,");
            println!("with the address they sign in to MagicPipes with in place of EMAIL:");
            println!();
            println!("  cert-authority,principals=\"EMAIL\" {}", shown(ca));
            println!();
            match (data["host_key"].as_str(), data["replaced_host_key"].is_string()) {
                (Some(key), true) => println!("The machine showed a new host key, which is kept now instead of the old one ({}).", shown(key)),
                (Some(key), false) => println!("The machine's host key is kept, and only a machine showing it is reached ({}). After it changes, run this command again.", shown(key)),
                (None, _) => {}
            }
        }
        if let Some(pin) = data["local_certificate"].as_str() {
            if data["replaced_certificate"].is_string() {
                println!("The app showed a new certificate, which is kept now instead of the old one (SHA-256 {pin}).");
            } else {
                println!("The app's certificate is kept, and only an app showing it is reached (SHA-256 {pin}).");
                println!("After the app gets a new certificate, run this command again.");
            }
        }
        if kind.is_http() && data["verified"] == false && data["up_only"] == true {
            // Nothing outside answers for it, and its name needs no DNS: there is nothing to wait for.
            println!("Not verified (--no-verify): open it through magicpipes up to check it.");
        } else if kind.is_http() && data["verified"] == false {
            println!("Not verified (--no-verify). Once its DNS points at the server, run the same command without --no-verify to check it.");
        }
        if let Some(domain) = data["authority"].as_str().map(shown) {
            let server = AgentConfig::load().ok().flatten().map(|c| c.server.trim_end_matches('/').to_string()).unwrap_or_default();
            println!("Its certificate is from the server's own CA for {domain}, which devices trust once it's installed: {server}/ca/{domain}.crt");
        }
        println!("Stop it with: magicpipes remove {}", shown_str(&data["name"]));
    }
    if let Some((cmd, writable, _)) = &shell
        && !out.quiet
    {
        eprintln!();
        if *writable {
            eprintln!("The link above runs `{cmd}` on this machine as you, with full control. Share it like a password;");
            eprintln!("re-running this command prints the same link, and `magicpipes remove` revokes it.");
            eprintln!("Whoever runs the MagicPipes server can see it too, so only use --write through a server you trust.");
        } else {
            eprintln!("Visitors only watch: their keystrokes are ignored. Use --write to let people type.");
        }
    }
    if !kind.is_http() && !out.quiet {
        let url = shown_str(&data["public_url"]);
        if data["reachable"] == false {
            eprintln!();
            eprintln!("Warning: this machine could not connect to {url}. The tunnel works from the server");
            eprintln!("inward; check that the server's firewall or router forwards this port. (Some networks");
            eprintln!("cannot reach their own public address, so clients elsewhere may still get through.)");
        }
        if kind == Kind::Udp {
            eprintln!();
            if by_command {
                eprintln!("UDP cannot be verified end to end: datagrams sent to {url} through magicpipes up now reach the local port.");
            } else {
                eprintln!("UDP cannot be verified end to end: datagrams to {url} now reach the local port.");
            }
        }
        if open_to_anyone {
            eprintln!();
            eprintln!("The port is open to the whole internet, and nothing but your service authenticates");
            eprintln!("clients. Use --allow-cidr to limit who can connect.");
        }
    }
    if socket && !matches!(data["visibility"].as_str(), Some("protected" | "private")) && !out.quiet {
        eprintln!();
        eprintln!("Connections reach this socket as you. Its file permissions don't apply to them, and they get");
        eprintln!("anything the service behind it trusts your user for. Use --protected to require signing in.");
    }
    if listing && !out.quiet {
        eprintln!();
        eprintln!("Directory listing is on: anyone with the URL can browse every non-hidden file in this directory.");
        eprintln!("Use --no-list to serve only files by exact path (and index.html).");
    }
    if pages_without_scripts && !out.quiet {
        eprintln!();
        eprintln!("Pages here open with scripts turned off. If this is a web app or a site you trust, add --site.");
    }
    Ok(())
}

/// Where `magicpipes up` puts a desktop that `add` just published: its name at its usual port.
fn up_address(data: &Value, port: u16) -> String {
    format!("{}:{port}", shown(data["hostname"].as_str().or(data["name"].as_str()).unwrap_or_default()))
}

async fn list(out: Output) -> Result<(), ErrorInfo> {
    let data = match client::request(&IpcRequest::List, |_, _| {}).await {
        Ok(d) => d,
        Err(e) if e.is(ErrorCode::AgentNotRunning) => {
            let tunnels: Vec<Value> = state::load_tunnels()
                .unwrap_or_default()
                .into_iter()
                .map(|t| {
                    // The same fields as a running agent's listing, from tunnels.json.
                    json!({ "id": t.id, "name": t.name, "kind": t.kind, "public_url": t.public_url, "target": t.describe(),
                            "share_url": t.share_url(), "status": "stopped", "error": null,
                            "created_at": magicpipes_core::rfc3339(t.created_at),
                            "visibility": t.level().map(magicpipes_core::level::Level::as_str), "tags": t.tags })
                })
                .collect();
            json!({ "agent_running": false, "connection": "stopped", "tunnels": tunnels, "up": null })
        }
        Err(e) => return Err(e),
    };
    // While not up: what `magicpipes up` would reach, as the server lists it.
    let mut data = data;
    if data["up"].is_null() {
        data["apps"] = up::may_open().await.unwrap_or(Value::Null);
    }
    if out.json {
        print_json(&data);
        return Ok(());
    }
    let tunnels = data["tunnels"].as_array().cloned().unwrap_or_default();
    let up = &data["up"];
    let may_open = &data["apps"];
    if tunnels.is_empty() && (!up.is_null() || !may_open.is_null()) {
        // Reaching apps only: no word about publishing.
    } else if tunnels.is_empty() {
        println!("No tunnels. Create one with: magicpipes add <port>");
    } else {
        for line in tunnel_lines(&tunnels) {
            println!("{line}");
        }
    }
    if let Some(apps) = up["apps"].as_array() {
        if !tunnels.is_empty() {
            println!();
        }
        let signed_out = if up["signed_in"] == false { "; your sign-in has ended, so run magicpipes up again" } else { "" };
        let whom = up["as"].as_str().map(|a| format!(" as {}", shown(a))).unwrap_or_default();
        println!("Reaching from {}{whom} (magicpipes up){signed_out}:", shown_str(&up["server"]));
        print_apps(apps);
        for line in up::authority_lines(up["server"].as_str().unwrap_or_default(), apps) {
            println!("{line}");
        }
    } else if let Some(apps) = may_open["apps"].as_array().filter(|a| !a.is_empty()) {
        if !tunnels.is_empty() {
            println!();
        }
        println!("You may open, with magicpipes up ({}):", shown_str(&may_open["server"]));
        print_apps(apps);
    }
    if data["agent_running"] == false {
        if matches!(AgentConfig::load(), Ok(Some(_))) {
            println!("\nThe agent is not running; start it with: magicpipes agent start");
        } else {
            println!("\nThis machine isn't enrolled yet; start with: magicpipes login --server <url>");
        }
    }
    Ok(())
}

/// Apps as `list` shows them: where each is, its kind, its title, and whether it's offline. Not up,
/// an app is at its name and the port it will have.
/// `list`'s table of tunnels, a heading first: each column as wide as its widest value, the level
/// ("protected" the longest) included.
fn tunnel_lines(tunnels: &[Value]) -> Vec<String> {
    let access = |t: &Value| shown(t["visibility"].as_str().unwrap_or("-")).into_owned();
    let width = |field: &str, heading: &str| tunnels.iter().map(|t| shown_str(&t[field]).chars().count()).max().unwrap_or(0).max(heading.len());
    let (w, u, l) = (width("name", "NAME"), width("public_url", "URL"), width("target", "TARGET"));
    let a = tunnels.iter().map(|t| access(t).chars().count()).max().unwrap_or(0).max("ACCESS".len());
    let mut lines = vec![format!("{:<w$}  {:<u$}  {:<l$}  {:<a$}  STATUS", "NAME", "URL", "TARGET", "ACCESS")];
    for t in tunnels {
        lines.push(format!(
            "{:<w$}  {:<u$}  {:<l$}  {:<a$}  {}",
            shown_str(&t["name"]),
            shown_str(&t["public_url"]),
            shown_str(&t["target"]),
            access(t),
            shown_str(&t["status"]),
        ));
    }
    lines
}

fn print_apps(apps: &[Value]) {
    for line in app_lines(apps) {
        println!("{line}");
    }
}

/// One line per app, as `up` and `list` show them: where it is, its kind, its title, and whether
/// it's offline. An app at a name is named by it; where any app has only an address, every line
/// starts with the app's name. Columns are as wide as their longest value; text from the server
/// goes through `shown()`.
pub(crate) fn app_lines(apps: &[Value]) -> Vec<String> {
    let at = |a: &Value| {
        let host = shown(a["hostname"].as_str().or(a["address"].as_str()).unwrap_or("?")).into_owned();
        match a["port"].as_u64() {
            // A website at its name opens at its `https://` address.
            Some(443) if a["kind"] == "http" && a["hostname"].is_string() => format!("https://{host}"),
            Some(p) => format!("{host}:{p}"),
            None => host,
        }
    };
    let named = apps.iter().any(|a| a["hostname"].as_str().is_none());
    let name = |a: &Value| if named { shown_str(&a["name"]).into_owned() } else { String::new() };
    let (nw, aw) = (apps.iter().map(|a| name(a).chars().count()).max().unwrap_or(0), apps.iter().map(|a| at(a).chars().count()).max().unwrap_or(0));
    apps.iter()
        .map(|a| {
            let state = match (a["online"] == false, a["needs_name"] == true) {
                (true, _) => "offline",
                // A website at an address alone: what a browser needs, said once per line.
                (_, true) => "needs its name: run up without --no-admin, or tell your program the name",
                _ => "",
            };
            let title = a["title"].as_str().map(shown).unwrap_or_default();
            let first = if named { format!("{:<nw$}  ", name(a)) } else { String::new() };
            format!("  {first}{:<aw$}  {:<4}  {title}  {state}", at(a), shown_str(&a["kind"]).to_uppercase()).trim_end().to_string()
        })
        .collect()
}

async fn status(out: Output) -> Result<(), ErrorInfo> {
    let cfg = AgentConfig::load().ok().flatten();
    let agent = match client::request(&IpcRequest::Status, |_, _| {}).await {
        Ok(d) => Some(d),
        Err(e) if e.is(ErrorCode::AgentNotRunning) => None,
        Err(e) => return Err(e),
    };
    let data = json!({
        "logged_in": cfg.is_some(),
        "server": cfg.as_ref().map(|c| c.server.clone()),
        "agent_id": cfg.as_ref().map(|c| c.agent_id.clone()),
        "agent": agent.as_ref().map(|a| a["agent"].clone()).unwrap_or(json!({ "running": false })),
        "connection": agent.as_ref().map(|a| a["connection"].clone()).unwrap_or(json!("stopped")),
        "last_error": agent.as_ref().map(|a| a["last_error"].clone()).unwrap_or(Value::Null),
        "server_protocol": agent.as_ref().map(|a| a["server_protocol"].clone()).unwrap_or(Value::Null),
        // Open connections to the server (older agents don't say).
        "connections": agent.as_ref().map(|a| a["connections"].clone()).unwrap_or(json!(0)),
        "tunnels": agent.as_ref().map(|a| a["tunnels"].clone()).unwrap_or(json!(state::load_tunnels().map(|t| t.len()).unwrap_or(0))),
        // Reaching apps (`magicpipes up`), or null.
        "up": agent.as_ref().map(|a| a["up"].clone()).unwrap_or(Value::Null),
        // Whether this computer has a system agent (`--system` shows it, to administrators).
        "system_agent": install::system_installed(),
    });
    if out.json {
        print_json(&data);
        return Ok(());
    }
    match &cfg {
        Some(c) => println!("Server:     {} (agent {})", shown(&c.server), shown(&c.agent_id)),
        None => println!("Server:     not logged in (run `magicpipes login`)"),
    }
    match &agent {
        Some(a) => {
            println!("Agent:      running (pid {}, since {})", a["agent"]["pid"], shown_str(&a["agent"]["started_at"]));
            match a["connections"].as_u64() {
                Some(n) if n > 1 => println!("Connection: {} ({n} connections)", shown_str(&a["connection"])),
                // An agent `magicpipes up` started on a computer that isn't enrolled.
                _ if a["connection"] == "not_logged_in" => println!("Connection: none (this computer isn't enrolled; it only reaches apps)"),
                _ => println!("Connection: {}", shown_str(&a["connection"])),
            }
            if let Some(e) = a["last_error"].as_str() {
                println!("Last error: {}", shown(e));
            }
        }
        None => println!("Agent:      not running"),
    }
    println!("Tunnels:    {}", data["tunnels"]);
    if !state::system() && install::system_installed() {
        println!("System:     this computer has a system agent too (in a terminal opened as administrator: magicpipes --system status)");
    }
    let up = &data["up"];
    if !up.is_null() {
        let apps = match up["apps"].as_u64() {
            Some(1) => "1 app".to_string(),
            n => format!("{} apps", n.unwrap_or(0)),
        };
        let how = if up["attached"] == true { "magicpipes up is attached" } else { "until magicpipes down" };
        let whom = up["as"].as_str().map(|a| format!(", as {}", shown(a))).unwrap_or_default();
        println!("Up:         {apps} from {}{whom}, since {} ({how})", shown_str(&up["server"]), shown_str(&up["since"]));
        match (up["signed_in"].as_bool(), up["signed_in_until"].as_str()) {
            (Some(false), _) => println!("Sign-in:    ended; connections are refused until you run magicpipes up again"),
            (_, Some(until)) => println!("Sign-in:    until {}", shown(until)),
            _ => {}
        }
    }
    Ok(())
}

async fn remove(selector: String, force: bool, out: Output) -> Result<(), ErrorInfo> {
    client::require_login()?;
    let spawned = client::ensure_agent().await?;
    let res = client::request(&IpcRequest::Remove { selector, force }, |_, _| {}).await;
    if spawned {
        let _ = client::request(&IpcRequest::Shutdown { if_idle: true }, |_, _| {}).await;
    }
    let data = res?;
    if out.json {
        print_json(&data);
    } else {
        println!("Removed tunnel {}", shown_str(&data["name"]));
    }
    Ok(())
}

async fn agent_start(out: Output) -> Result<(), ErrorInfo> {
    let spawned = client::ensure_agent().await?;
    let data = client::request(&IpcRequest::Status, |_, _| {}).await?;
    if out.json {
        print_json(&json!({ "started": spawned, "agent": data["agent"] }));
    } else if spawned {
        println!("Agent started (pid {})", data["agent"]["pid"]);
    } else {
        println!("Agent already running (pid {})", data["agent"]["pid"]);
    }
    Ok(())
}

async fn agent_stop(out: Output) -> Result<(), ErrorInfo> {
    let running = client::connect().await.is_some();
    // An `up` stops with the agent, attached or detached, and doesn't come back with `agent start`.
    let mut was_up = false;
    if running {
        was_up = client::request(&IpcRequest::Status, |_, _| {}).await.is_ok_and(|s| !s["up"].is_null());
        client::request(&IpcRequest::Shutdown { if_idle: false }, |_, _| {}).await?;
        if !client::wait_stopped(Duration::from_secs(10)).await {
            return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, "agent did not stop within 10s"));
        }
    }
    if out.json {
        print_json(&json!({ "stopped": running, "up_stopped": was_up }));
    } else if running {
        println!("Agent stopped. Tunnels stay registered and resume with `magicpipes agent start`.");
        if was_up {
            println!("magicpipes up stopped with it: run it again to reach your apps.");
        }
    } else {
        println!("Agent is not running.");
    }
    Ok(())
}

async fn logs(lines: usize, follow: bool) -> std::io::Result<()> {
    for l in client::tail_log(lines) {
        println!("{l}");
    }
    if !follow {
        return Ok(());
    }
    use std::io::{Read, Seek};
    let mut pos = std::fs::metadata(state::log_path()).map(|m| m.len()).unwrap_or(0);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let Ok(mut f) = std::fs::File::open(state::log_path()) else { continue };
        let len = f.metadata()?.len();
        if len < pos {
            pos = 0;
        }
        if len > pos {
            f.seek(std::io::SeekFrom::Start(pos))?;
            let mut buf = String::new();
            f.read_to_string(&mut buf)?;
            print!("{buf}");
            std::io::stdout().flush()?;
            pos = len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server's error message is passed on, but never at length.
    #[test]
    fn a_servers_message_is_said_briefly() {
        let v = json!({ "error": { "code": "unauthenticated", "message": "x".repeat(100 * 1024) } });
        let e = connect::error_from(http::StatusCode::UNAUTHORIZED, &v, "refused");
        assert_eq!((e.code.as_str(), e.message.chars().count()), ("unauthenticated", 300));
    }

    /// Every line names its app: by its name under the domain, or, where an app has only an
    /// address, by its name first, in a column as wide as the longest.
    #[test]
    fn the_tunnel_table_keeps_its_columns_whatever_the_level() {
        let t = |name: &str, level: &str| json!({ "name": name, "public_url": format!("https://{name}.t.example.com"), "target": "http://127.0.0.1:8080", "visibility": level, "status": "connected" });
        let lines = tunnel_lines(&[t("wiki", "private"), t("board", "protected"), t("www", "public")]);
        assert_eq!(lines.len(), 4);
        let status_at: Vec<Option<usize>> = lines.iter().map(|l| l.find("connected").or_else(|| l.find("STATUS"))).collect();
        assert!(status_at.iter().all(|at| at.is_some() && *at == status_at[0]), "{lines:#?}");
        assert!(lines[2].contains("  protected  connected"), "{lines:#?}");
    }

    #[test]
    fn every_app_line_names_its_app() {
        let long = "warehouse-reporting-replica-eu-central-1";
        let apps = [
            json!({ "name": "db", "kind": "tcp", "address": "127.0.0.1", "port": 21311, "title": "Orders database", "online": true }),
            json!({ "name": long, "kind": "ssh", "address": "127.0.0.1", "port": 21312, "online": false }),
        ];
        let lines = app_lines(&apps);
        assert_eq!(lines[0], format!("  db{}  127.0.0.1:21311  TCP   Orders database", " ".repeat(long.len() - 2)));
        assert!(lines[1].starts_with(&format!("  {long}  127.0.0.1:21312  SSH")) && lines[1].ends_with("offline"), "{}", lines[1]);
        let named = [json!({ "name": "db", "kind": "tcp", "hostname": "db.t.example.com", "port": 5432 })];
        assert_eq!(app_lines(&named), ["  db.t.example.com:5432  TCP"], "a name says it already");
        let hostile = [json!({ "name": "db\u{1b}[2J", "kind": "tcp", "address": "127.0.0.1", "port": 1, "title": "t\u{7}" })];
        assert!(!app_lines(&hostile)[0].contains('\u{1b}') && !app_lines(&hostile)[0].contains('\u{7}'));
    }

    #[test]
    fn a_servers_text_reaches_the_terminal_without_controls() {
        assert!(matches!(shown("https://app.t.example.com ünïcode"), std::borrow::Cow::Borrowed(_)), "plain text is left alone");
        assert_eq!(shown("a\u{1b}]0;x\u{7}\r\nb\u{9b}c\u{202e}d"), "a\\u{1b}]0;x\\u{7}\\u{d}\\u{a}b\\u{9b}c\\u{202e}d");
    }

    #[test]
    fn upgrade_is_a_flag_beside_the_commands() {
        let parse = |args: &[&str]| Cli::try_parse_from(["magicpipes"].iter().chain(args).copied());
        let up = parse(&["--upgrade", "--check", "--json"]).unwrap();
        assert!(up.upgrade && up.check && up.json && up.command.is_none());
        let add = parse(&["add", "8080", "--json"]).unwrap();
        assert!(!add.upgrade && !add.json && matches!(add.command, Some(Command::Add { out: Output { json: true, .. }, .. })), "a command's own --json");
        for bad in [&["--check"][..], &["--json"], &["--upgrade", "--check", "--restart"], &["--upgrade", "--allow-remote", "--deny-remote"], &["--upgrade", "--rollback", "--allow-remote"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// A port, SSH or desktop tunnel takes --hostname (a private name), and then nothing public.
    #[test]
    fn a_hostname_for_a_port_is_private() {
        let problem = |args: &[&str]| {
            let cli = Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()).map_err(|e| e.to_string())?;
            Ok::<_, String>(add_args_problem(cli.command.as_ref().unwrap()).map(|(_, m)| m))
        };
        for ok in [&["5432", "--tcp", "--hostname", "db.home.example"][..], &["5432", "--tcp", "--hostname", "db.home.example", "--name", "orders"], &["53", "--udp", "--hostname", "dns.home.example", "--tag", "team:ops"], &["22", "--ssh", "--hostname", "box.home.example"], &["3389", "--rdp", "--hostname", "pc.home.example"], &["5900", "--vnc", "--hostname", "pi.home.example", "--private"], &["8080", "--hostname", "shop.example.com", "--public"]] {
            assert_eq!(problem(ok), Ok(None), "{ok:?}");
        }
        for bad in [&["5432", "--tcp", "--hostname", "db.home.example", "--public"][..], &["5432", "--tcp", "--hostname", "db.home.example", "--allow-any"], &["53", "--udp", "--hostname", "dns.home.example", "--allow-cidr", "10.0.0.0/8"], &["5432", "--tcp", "--hostname", "db.home.example", "--remote-port", "21000"]] {
            assert!(problem(bad).unwrap().is_some_and(|m| m.contains("--hostname")), "{bad:?}");
        }
    }

    /// --private on an SSH or desktop tunnel: reached only through `up`, asked for by the word
    /// under the server's own domain, and by the name alone at a private --hostname. --protected, a
    /// --tag alone and nothing are as before.
    #[test]
    fn ssh_and_desktops_take_private_with_or_without_a_private_name() {
        let problem = |args: &[&str]| {
            let cli = Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()).map_err(|e| e.to_string())?;
            Ok::<_, String>(add_args_problem(cli.command.as_ref().unwrap()))
        };
        let asked = |args: &[&str]| {
            let cli = Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()).unwrap();
            add_request(cli.command.unwrap()).unwrap().0.visibility
        };
        for (port, kind) in [("22", "--ssh"), ("3389", "--rdp"), ("5900", "--vnc")] {
            for ok in [
                &[port, kind, "--private"][..],
                &[port, kind, "--private", "--tag", "team:dev", "--name", "box"],
                &[port, kind, "--private", "--hostname", "box.home.example"],
                &[port, kind, "--protected"],
                &[port, kind, "--tag", "team:dev"],
                &[port, kind],
            ] {
                assert_eq!(problem(ok), Ok(None), "{ok:?}");
            }
            // Under the server's own domain: the mark that keeps the gateway and the browser out.
            assert_eq!(asked(&[port, kind, "--private"]), Some(Visibility::ClientOnly), "{kind} --private");
            assert_eq!(asked(&[port, kind, "--private", "--tag", "team:dev"]), Some(Visibility::ClientOnly), "{kind} --private --tag");
            // At a hostname the name does it, on servers from before the mark too.
            assert_eq!(asked(&[port, kind, "--private", "--hostname", "box.home.example"]), Some(Visibility::Private), "{kind} at a name");
            assert_eq!(asked(&[port, kind, "--hostname", "box.home.example"]), None, "{kind} at a name, nothing typed");
            // Everything else is as it was: behind the gateway or a sign-in.
            assert_eq!(asked(&[port, kind, "--protected"]), Some(Visibility::Private), "{kind} --protected");
            assert_eq!(asked(&[port, kind, "--tag", "team:dev"]), Some(Visibility::Private), "{kind} --tag");
            assert_eq!(asked(&[port, kind]), None, "{kind}");
            // Never public, as before.
            assert!(Cli::try_parse_from(["magicpipes", "add", port, kind, "--public"]).is_err(), "{kind} --public");
        }
        // A port's --private is the word it always was: it has no public port, and no mark.
        assert_eq!(asked(&["5432", "--tcp", "--private"]), Some(Visibility::Private));
        assert_eq!(asked(&["53", "--udp", "--private"]), Some(Visibility::Private));
        assert_eq!(asked(&["8080", "--private"]), Some(Visibility::ClientOnly));
    }

    /// --web with --ssh is a website the agent serves: a website's kind and levels, never public,
    /// and not (yet) for a desktop or anything else.
    #[test]
    fn a_page_for_a_machine_is_a_website_that_is_never_public() {
        let request = |args: &[&str]| {
            let cli = Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()).unwrap();
            assert_eq!(add_args_problem(cli.command.as_ref().unwrap()), None, "{args:?}");
            add_request(cli.command.unwrap()).unwrap().0
        };
        let r = request(&["22", "--ssh", "--web"]);
        assert_eq!((r.kind, r.web, r.port, r.visibility), (Kind::Http, Some(state::WebApp::Ssh), Some(22), None), "protected is the agent's to ask for");
        assert!(r.needs_current_agent(), "an older agent would publish sshd's port as a web app");
        assert_eq!(request(&["22", "--ssh", "--web", "--protected"]).visibility, Some(Visibility::Private));
        assert_eq!(request(&["22", "--ssh", "--web", "--tag", "team:dev"]).visibility, Some(Visibility::Private));
        assert_eq!(request(&["22", "--ssh", "--web", "--private"]).visibility, Some(Visibility::ClientOnly));
        // At a hostname it is a website there, with a website's levels: not a machine's rule.
        let named = request(&["22", "--ssh", "--web", "--protected", "--hostname", "box.example.com", "--host", "10.0.0.5"]);
        assert_eq!((named.kind, named.visibility, named.host.as_deref()), (Kind::Http, Some(Visibility::Private), Some("10.0.0.5")));
        // Without --web nothing changes.
        assert_eq!((request(&["22", "--ssh"]).kind, request(&["22", "--ssh"]).web), (Kind::Ssh, None));

        use clap::error::ErrorKind;
        let problem = |args: &[&str]| {
            let cli = Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()).map_err(|e| e.kind())?;
            Ok::<_, ErrorKind>(add_args_problem(cli.command.as_ref().unwrap()).map(|(kind, _)| kind))
        };
        assert_eq!(problem(&["22", "--ssh", "--web", "--public"]), Err(ErrorKind::ArgumentConflict));
        assert_eq!(problem(&["8080", "--web"]), Ok(Some(ErrorKind::MissingRequiredArgument)));
        assert_eq!(problem(&["5432", "--tcp", "--web"]), Ok(Some(ErrorKind::MissingRequiredArgument)));
        assert_eq!(problem(&["3389", "--rdp", "--web"]), Ok(Some(ErrorKind::ArgumentConflict)));
        assert_eq!(problem(&["5900", "--vnc", "--web", "--public"]), Err(ErrorKind::ArgumentConflict));
        // A VNC desktop's page is the same kind of website.
        let desk = request(&["5900", "--vnc", "--web", "--private"]);
        assert_eq!((desk.kind, desk.web, desk.port, desk.visibility), (Kind::Http, Some(state::WebApp::Vnc), Some(5900), Some(Visibility::ClientOnly)));
        assert_eq!((request(&["5900", "--vnc"]).kind, request(&["5900", "--vnc"]).web), (Kind::Vnc, None));
        assert_eq!(problem(&["22", "--ssh", "--web", "--local-https"]), Err(ErrorKind::ArgumentConflict));
    }

    #[test]
    fn tags_can_be_repeated_or_comma_separated() {
        let tags = |args: &[&str]| {
            let line = ["magicpipes", "add", "8080"].iter().chain(args).copied();
            Cli::try_parse_from(line).map(|cli| match cli.command {
                Some(Command::Add { tags, .. }) => tags,
                _ => panic!("not add"),
            })
        };
        assert_eq!(tags(&["--tag", "team:dev,team:ops"]).unwrap(), ["team:dev", "team:ops"]);
        assert_eq!(tags(&["--tag", "team:dev", "--tag", "Team:Ops,qa"]).unwrap(), ["team:dev", "team:ops", "qa"]);
        assert_eq!(tags(&["--tag", "team:dev, team:ops"]).unwrap(), ["team:dev", "team:ops"], "a space after the comma, in quotes");
        // Each one is checked, and a stray comma is a mistake rather than nothing.
        assert!(tags(&["--tag", "team:dev,not valid"]).is_err());
        assert!(tags(&["--tag", "team:dev,"]).is_err());
    }

    #[test]
    fn failed_connections_say_what_to_try() {
        let message = |text: &str| unreachable_server(&anyhow::anyhow!(text.to_string())).message;
        assert!(message("TLS handshake with mp.example.com:443: invalid peer certificate: UnknownIssuer").contains("--ca-cert"));
        assert!(message("connecting to mp.example.com:443: Connection refused (os error 61)").contains("URL and port"));
        assert_eq!(message("the server answered 500"), "the server answered 500.");
    }

    /// A6 of docs/test-plans/private-machines.md, the combination
    /// `ssh_and_desktops_take_private_with_or_without_a_private_name` leaves out: --private with
    /// both a --tag and a --hostname. No usage error; the name does it, so the request asks for
    /// plain private, and carries the tag and the hostname.
    #[test]
    fn a6_private_with_a_tag_and_a_hostname_asks_for_plain_private() {
        for (port, kind) in [("22", "--ssh"), ("3389", "--rdp"), ("5900", "--vnc")] {
            let line = ["magicpipes", "add", port, kind, "--private", "--tag", "team:dev", "--hostname", "box.home.example"];
            let cli = Cli::try_parse_from(line).unwrap_or_else(|e| panic!("{kind}: {e}"));
            assert_eq!(add_args_problem(cli.command.as_ref().unwrap()), None, "{kind}");
            let req = add_request(cli.command.unwrap()).unwrap().0;
            assert_eq!((req.visibility, req.protected, req.hostname.as_deref()), (Some(Visibility::Private), false, Some("box.home.example")), "{kind}");
            assert_eq!(req.tags, ["team:dev"], "{kind}");
        }
    }

    /// Test plan `agent-served-terminal.md`, A3: every way of asking for a page that isn't
    /// `--ssh --web` on a port, protected or private, is a usage error, clap's own or
    /// `add_args_problem`'s, which `check_add_args` ends the command with: exit code 2, before the
    /// agent is asked anything (`tests/web_apps.rs` runs the commands).
    #[test]
    fn a_page_is_asked_for_with_ssh_and_nothing_that_contradicts_it() {
        use clap::CommandFactory;
        let refused = |args: &[&str]| match Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()) {
            Err(e) => Some(e.exit_code()),
            Ok(cli) => add_args_problem(cli.command.as_ref().unwrap()).map(|(kind, message)| Cli::command().error(kind, message).exit_code()),
        };
        let usage_errors: [&[&str]; 13] = [
            &["22", "--ssh", "--web", "--public"],
            &["8080", "--web"],
            &["5432", "--tcp", "--web"],
            &["53", "--udp", "--web"],
            &["3389", "--rdp", "--web"],
            &["--serve", ".", "--web"],
            &["--shell", "--web"],
            // The same with `--ssh` beside them, and `--ssh --web` with no port at all.
            &["22", "--ssh", "--web", "--tcp"],
            &["22", "--ssh", "--web", "--rdp"],
            &["22", "--ssh", "--web", "--vnc"],
            &["--ssh", "--web", "--serve", "."],
            &["--ssh", "--web", "--shell"],
            &["--ssh", "--web"],
        ];
        for args in usage_errors {
            assert_eq!(refused(args), Some(2), "{args:?}");
        }
        // The controls: what is a page.
        for args in [&["22", "--ssh", "--web"][..], &["22", "--ssh", "--web", "--protected"], &["22", "--ssh", "--web", "--private"], &["22", "--ssh", "--web", "--tag", "team:dev"]] {
            assert_eq!(refused(args), None, "{args:?}");
        }
    }

    /// A2 of docs/test-plans/agent-served-vnc.md: `--vnc --web --public`, `--rdp --web`,
    /// `--vnc --web --serve <dir>` and `--vnc --web --local-https` are each refused as a usage error:
    /// by the parser, or by the check `main` makes before anything is asked of an agent, which ends
    /// the same way (`clap`'s exit code for an error is 2; the e2e half sees that code).
    #[test]
    fn a2_a_desktop_page_is_not_public_not_rdp_not_a_folder_and_not_local_https() {
        use clap::CommandFactory;
        use clap::error::ErrorKind;
        // The kind of usage error a command line is refused with, or `None` if it is taken.
        let refused = |args: &[&str]| match Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()) {
            Err(e) => Some(e.kind()),
            Ok(cli) => add_args_problem(cli.command.as_ref().unwrap()).map(|(kind, _)| kind),
        };
        // What they are refused beside: the page itself, at each level it has, is taken.
        for taken in [&["5900", "--vnc", "--web"][..], &["5900", "--vnc", "--web", "--protected"], &["5900", "--vnc", "--web", "--private"], &["5900", "--vnc", "--web", "--tag", "team:dev"]] {
            assert_eq!(refused(taken), None, "{taken:?}");
        }
        for (args, as_a) in [
            (&["5900", "--vnc", "--web", "--public"][..], ErrorKind::ArgumentConflict),
            (&["5900", "--vnc", "--public", "--web"], ErrorKind::ArgumentConflict),
            (&["3389", "--rdp", "--web"], ErrorKind::ArgumentConflict),
            (&["--rdp", "--web", "3389", "--private"], ErrorKind::ArgumentConflict),
            (&["--vnc", "--web", "--serve", "./public"], ErrorKind::ArgumentConflict),
            (&["5900", "--vnc", "--web", "--serve", "./public"], ErrorKind::ArgumentConflict),
            (&["5900", "--vnc", "--web", "--local-https"], ErrorKind::ArgumentConflict),
            (&["5900", "--local-https", "--web", "--vnc", "--private"], ErrorKind::ArgumentConflict),
        ] {
            assert_eq!(refused(args), Some(as_a), "{args:?}");
        }
        // Both of clap's kinds here leave with its usage code.
        for kind in [ErrorKind::ArgumentConflict, ErrorKind::MissingRequiredArgument] {
            assert_eq!(Cli::command().error(kind, "x").exit_code(), 2);
        }
    }

    /// E2 of docs/test-plans/agent-served-vnc.md, as far as it is the command's own: the request
    /// `add 5900 --vnc --web` makes is one only a current agent may be given, for `web` alone. An
    /// agent still running from 0.5.0 (IPC 18) doesn't know `web`: what it would read of the request
    /// is a plain web app at the VNC server's port. So the command asks the agent's version first
    /// and says `agent_outdated` (`client::check_agent_understands`; with an agent answering as
    /// 0.5.0 does, that is `an_agent_from_0_5_0_is_not_asked_for_a_desktop_page` in
    /// tests/web_vnc.rs).
    #[test]
    fn e2_a_desktop_page_is_asked_only_of_an_agent_that_knows_web() {
        let request = |args: &[&str]| {
            let cli = Cli::try_parse_from(["magicpipes", "add"].iter().chain(args).copied()).unwrap();
            assert_eq!(add_args_problem(cli.command.as_ref().unwrap()), None, "{args:?}");
            add_request(cli.command.unwrap()).unwrap().0
        };
        // With no other option, and with each that goes with it.
        for args in [&["5900", "--vnc", "--web"][..], &["5900", "--vnc", "--web", "--name", "pi"], &["5900", "--vnc", "--web", "--private"], &["5900", "--vnc", "--web", "--host", "192.168.1.20"]] {
            let r = request(args);
            assert_eq!((r.kind, r.web, r.port), (Kind::Http, Some(state::WebApp::Vnc), Some(5900)), "{args:?}");
            assert!(r.needs_current_agent(), "{args:?}: an older agent would be given it");
        }
        // The version it asks for is later than 0.5.0's, whose agent says 18.
        const IPC_OF_0_5_0: u32 = 18;
        const { assert!(ipc::IPC_VERSION > IPC_OF_0_5_0, "an agent from 0.5.0 would pass for a current one") };

        // What goes over the socket, and what an agent that ignores `web` makes of it: the request
        // without that field is `add 5900`, a plain web app, which any agent may be given. It is
        // `web`, and nothing else in the request, that holds it back.
        let sent = serde_json::to_value(request(&["5900", "--vnc", "--web"])).unwrap();
        assert_eq!((sent["web"].as_str(), sent["kind"].as_str(), sent["port"].as_u64()), (Some("vnc"), Some("http"), Some(5900)), "{sent}");
        let mut as_0_5_0_reads_it = sent.clone();
        as_0_5_0_reads_it.as_object_mut().unwrap().remove("web");
        let read: ipc::AddRequest = serde_json::from_value(as_0_5_0_reads_it.clone()).unwrap();
        assert_eq!((read.kind, read.web, read.port), (Kind::Http, None, Some(5900)));
        assert!(!read.needs_current_agent(), "nothing but `web` keeps it from an older agent");
        assert_eq!(as_0_5_0_reads_it, serde_json::to_value(request(&["5900"])).unwrap(), "to an agent from 0.5.0 it is `add 5900`");
    }
}
