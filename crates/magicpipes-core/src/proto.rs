//! Agent <-> server wire protocol.
//!
//! The agent opens an HTTPS connection to the management listener and sends
//!
//! ```text
//! GET /api/v1/agent/connect HTTP/1.1
//! Authorization: Bearer <agent token>
//! Connection: Upgrade
//! Upgrade: magicpipes-mux/1
//! X-MagicPipes-Protocol: 2
//! ```
//!
//! After `101 Switching Protocols` the connection carries a yamux session (agent = client,
//! server = server). Both the request and the `101` response carry [`PROTOCOL_HEADER`], so each
//! side knows what the other understands before it sends anything; a peer that omits it speaks
//! version 1. Two kinds of streams exist:
//!
//! * **Agent-opened streams are RPCs.** The agent writes one [`Request`] frame, the server answers
//!   with one [`Response`] frame and both sides close the stream.
//! * **Server-opened streams are pushes or data.** The server writes one [`ServerOpen`] frame.
//!   For [`ServerOpen::Data`] the agent connects to the tunnel's local target and writes a single
//!   [`StreamStatus`] byte; after [`StreamStatus::Ok`] the stream is a raw, bidirectional byte
//!   pipe to the local application. [`ServerOpen::Datagram`] is the same for one UDP client,
//!   except that after `Ok` both directions carry datagrams framed by [`write_datagram`] (a
//!   big-endian `u16` length, then the payload).
//!
//! Frames are a big-endian `u32` length followed by a JSON document, capped at [`MAX_FRAME`].

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ErrorCode;

pub const UPGRADE_PROTOCOL: &str = "magicpipes-mux/1";
pub const AGENT_CONNECT_PATH: &str = "/api/v1/agent/connect";
/// `magicpipes connect`: `GET` this plus a tunnel's name, with a connect pass as the bearer token.
/// Without an upgrade the answer says what the tunnel is; with [`CONNECT_PROTOCOL`] the connection
/// becomes the tunnel's: raw bytes for TCP, [`write_datagram`] frames both ways for UDP.
pub const CONNECT_PATH: &str = "/api/v1/connect/";
pub const CONNECT_PROTOCOL: &str = "magicpipes-connect/1";

/// Header on the agent's upgrade request and the server's `101` response: the sender's
/// protocol version.
pub const PROTOCOL_HEADER: &str = "x-magicpipes-protocol";
/// The protocol version this build speaks. Bump it when a peer needs to know about a new
/// request, stream type or field before using it, and say here what the version adds.
///
/// * 1: everything before the handshake (no header).
/// * 2: the handshake. An unknown request is answered with the error code `unsupported`, and an
///   unknown server-opened stream with [`StreamStatus::Unsupported`], instead of being dropped.
/// * 3: private tunnels. [`RegisterTunnel`] carries `visibility` and `tags`, and
///   [`TunnelInfo`] echoes them.
/// * 4: custom hostnames. [`RegisterTunnel`] carries `hostname`; an older server would ignore
///   it and serve the tunnel at `<name>.<base_domain>`.
/// * 5: SSH tunnels. [`RegisterTunnel`] may carry the kind [`Kind::Ssh`], which an older server
///   can't read, so the agent checks this version first.
/// * 6: private TCP and UDP tunnels, which people reach with `magicpipes connect`. An older server
///   refuses them, or ignores `visibility` and opens a public port, so the agent checks this first.
/// * 7: RDP tunnels. [`RegisterTunnel`] may carry the kind [`Kind::Rdp`], which an older server
///   can't read, so the agent checks this version first.
/// * 8: VNC tunnels: the kind [`Kind::Vnc`], checked the same way.
/// * 9: several connections per agent. Each carries [`INSTANCE_HEADER`], and the server keeps an
///   instance's connections together (up to [`MAX_CONNECTIONS`]) instead of the newest replacing
///   the others, as an older server does: so the agent opens more than one only once it knows.
/// * 10: after [`StreamStatus::LocalUnreachable`], an [`Unreachable`] frame saying why. An older
///   server closes the stream after the status byte and never reads it; the agent sends it only to
///   a server at [`REASONS_PROTOCOL`] or newer anyway.
/// * 11: replicas. [`TunnelInfo`] says when other runs of the machine may serve the tunnel too
///   (`replicas`), so a readiness probe through it may reach one of them; the agent then takes the
///   server's acknowledgement as enough. An older server never says so, and an older agent
///   ignores it and waits for a probe that may never reach it, so replicas need agents at 11.
/// * 12: upgrades. The agent says its release ([`VERSION_HEADER`]) and whether it may be asked to
///   upgrade itself ([`REMOTE_UPGRADE_HEADER`]); a run taking over from another of the same agent
///   names it ([`REPLACES_HEADER`]), and the server lets that one finish what it's doing instead of
///   cutting it off. [`ServerOpen::Reconnect`] asks the agent to connect again, to the server's
///   new version, keeping this connection until what's on it is done; [`ServerOpen::Upgrade`]
///   asks an agent that allows it to upgrade itself. An older agent answers both
///   [`StreamStatus::Unsupported`], and the server then waits until its connection is idle and
///   closes it, which it reconnects after.
/// * 13: certificate authorities. [`TunnelInfo`] names the `[[tls.authorities]]` domain whose CA
///   issues the tunnel's certificate (`authority`) and gives that CA's certificate
///   (`authority_ca`), which the agent trusts for its readiness probe of that tunnel and for
///   nothing else. An older agent ignores both, and its probe then fails unless it trusts that CA
///   already; an older server never sends them.
/// * 14: the port of tunnels' public addresses. The server says it when an agent enrolls
///   ([`EnrollResponse::public_port`]) and on each connection ([`PUBLIC_PORT_HEADER`]). The agent
///   keeps the first it is told, and the check after `add` then connects at no other port
///   (SEC-049). An older server says neither, and the agent checks the port as little as it did;
///   an older agent ignores both.
/// * 15: apps by connect pass. `GET` [`APPS_PATH`] takes a connect pass too, and answers with the
///   `domain` the apps' names are under and each app's `port` and `reach`, which is what
///   `magicpipes up` carries. Its answers, refusals too, carry [`PROTOCOL_HEADER`], so a client
///   holding only a pass tells this from an older server (which answers without the header and
///   refuses the pass) and reports `server_outdated` rather than asking to sign in again.
/// * 16: private names. [`RegisterTunnel`] may carry a `hostname` for a TCP, UDP, SSH, RDP or VNC
///   tunnel, under a hostname an administrator registered as private, which an older server
///   refuses ("a custom hostname applies only to HTTP tunnels"), so the agent checks this first.
///   `GET` [`APPS_PATH`] with [`PROTOCOL_HEADER`] at 16 or more answers with each app's full
///   hostname (`host`); to a client that says less, or nothing, it offers (`reach`) only the apps
///   whose hostname is `<name>.<domain>`, since it would give any other the wrong name.
/// * 17: private websites. [`Visibility::ClientOnly`] (`client_only`), for websites only: reached
///   only through `magicpipes up`, from anywhere else answering as an address with no tunnel. An
///   older peer can't read the word, so the server never sends it to an agent below 17 (a
///   registration that would get it is `agent_outdated`), and an agent checks the server's version
///   before asking for it. A website on a private hostname is `client_only` whatever was asked
///   (but `public`, refused), where 16 refused it. `GET` [`APPS_PATH`] with [`PROTOCOL_HEADER`] at
///   17 or more offers such a website (`reach`, its `host`, port 443); to a client that says less
///   it gives one as websites are given (`reach: false`).
/// * 18: private SSH machines and desktops under the server's own domain.
///   [`Visibility::ClientOnly`] for [`Kind::Ssh`], [`Kind::Rdp`] and [`Kind::Vnc`] too: such a
///   tunnel is reached only through `magicpipes up`, and the SSH gateway, the browser terminal and
///   the browser desktop answer for it as for a name nobody has, as they do for one on a private
///   hostname (16). A server at 17 refuses the word for these kinds (`invalid_request`), so the
///   agent checks the server's version before asking; the server answers with the word for these
///   kinds only to an agent at 18, and a registration by an older agent that would get it is
///   `agent_outdated`. One on a private hostname is answered `private`, as before.
pub const PROTOCOL_VERSION: u32 = 18;

/// The first protocol version that keeps an SSH machine or a desktop under the server's own domain
/// reached only through `magicpipes up` ([`Visibility::ClientOnly`] for those kinds; see
/// [`PROTOCOL_VERSION`]).
pub const PRIVATE_MACHINES_PROTOCOL: u32 = 18;

/// The first protocol version that knows private websites: [`Visibility::ClientOnly`], and such
/// websites in the Apps list (see [`PROTOCOL_VERSION`]).
pub const PRIVATE_WEBSITES_PROTOCOL: u32 = 17;

/// The first protocol version that knows private names: a hostname for a port, SSH or desktop
/// tunnel, and each app's `host` in the Apps list (see [`PROTOCOL_VERSION`]).
pub const PRIVATE_NAMES_PROTOCOL: u32 = 16;

/// The apps a caller may open (`GET`), with an API token, an admin token or (protocol 15,
/// [`APPS_PROTOCOL`]) a connect pass as the bearer token.
pub const APPS_PATH: &str = "/api/v1/apps";
/// The first protocol version whose server lists apps for a connect pass (see [`PROTOCOL_VERSION`]).
pub const APPS_PROTOCOL: u32 = 15;

/// Header on the server's answer to an agent's connection request (protocol 14): the port of
/// tunnels' public addresses, as in `https://<name>.<base domain>:<port>`.
pub const PUBLIC_PORT_HEADER: &str = "x-magicpipes-public-port";

/// The port a [`PUBLIC_PORT_HEADER`] value says; none for a missing or unreadable one, or 0.
pub fn public_port(value: Option<&str>) -> Option<u16> {
    value.and_then(|v| v.trim().parse().ok()).filter(|p| *p != 0)
}

/// The first protocol version that knows about upgrades (see [`PROTOCOL_VERSION`]).
pub const UPGRADES_PROTOCOL: u32 = 12;

/// Header on an agent's connection requests (protocol 12): its release, such as `0.2.0`.
pub const VERSION_HEADER: &str = "x-magicpipes-version";
/// Header on an agent's connection requests (protocol 12), `1` when its user lets the server ask
/// it to upgrade itself (`magicpipes --upgrade --allow-remote`).
pub const REMOTE_UPGRADE_HEADER: &str = "x-magicpipes-remote-upgrade";
/// Header on the connection requests of a new run of an agent taking over from an older one
/// (protocol 12): the older run's [`INSTANCE_HEADER`]. Its connections get no new streams, and
/// close when the older run is done.
pub const REPLACES_HEADER: &str = "x-magicpipes-replaces";

/// The first protocol version whose servers read why the app couldn't be reached.
pub const REASONS_PROTOCOL: u32 = 10;

/// The first protocol version that keeps an agent's connections together.
pub const CONNECTIONS_PROTOCOL: u32 = 9;

/// Header on each of an agent's connection requests: the same random id for every connection of
/// one run of the agent (protocol 9). Connections with another, or none, replace them.
pub const INSTANCE_HEADER: &str = "x-magicpipes-instance";

/// Most connections one agent may hold at once.
pub const MAX_CONNECTIONS: usize = 8;

/// Whether `id` can be an [`INSTANCE_HEADER`] value: 16 to 64 letters, digits, `-` or `_`.
pub fn valid_instance(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The peer's version from a [`PROTOCOL_HEADER`] value; a missing or unreadable value is 1.
pub fn peer_protocol(value: Option<&str>) -> u32 {
    value.and_then(|v| v.trim().parse().ok()).filter(|v| *v >= 1).unwrap_or(1)
}

/// Header carrying a readiness-probe nonce on a public request.
pub const PROBE_HEADER: &str = "x-magicpipes-probe";
/// Response header set by the server only when the response came from the tunnel upstream.
/// Value: `<tunnel id> <nonce>`.
pub const PROBE_ACK_HEADER: &str = "x-magicpipes-probe-ack";
/// Response header set on every response generated by MagicPipes itself (never the application).
pub const ERROR_HEADER: &str = "x-magicpipes-error";

pub const MAX_FRAME: usize = 64 * 1024;

/// The agent's one-byte answer on a server-opened data stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStatus {
    /// Connected to the local target; the stream now carries its bytes (or datagrams).
    Ok,
    /// The local target refused or did not answer the connection.
    LocalUnreachable,
    /// The agent does not know (or no longer serves) the requested tunnel.
    UnknownTunnel,
    /// The agent could not read the stream's [`ServerOpen`] header: the server is newer.
    /// Protocol 2 and later.
    Unsupported,
}

impl StreamStatus {
    pub fn byte(self) -> u8 {
        match self {
            StreamStatus::Ok => 0,
            StreamStatus::LocalUnreachable => 1,
            StreamStatus::UnknownTunnel => 2,
            StreamStatus::Unsupported => 3,
        }
    }

    /// `None` for a byte this build does not know.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(StreamStatus::Ok),
            1 => Some(StreamStatus::LocalUnreachable),
            2 => Some(StreamStatus::UnknownTunnel),
            3 => Some(StreamStatus::Unsupported),
            _ => None,
        }
    }

    pub async fn write<W: AsyncWrite + Unpin>(self, w: &mut W) -> std::io::Result<()> {
        w.write_all(&[self.byte()]).await
    }
}

/// How a tunnel is reached publicly (the server's concern; the agent's local target is separate).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A hostname under the base domain, with TLS on the public HTTPS port.
    #[default]
    Http,
    /// A raw TCP port from the server's port range.
    Tcp,
    /// A UDP port from the server's port range.
    Udp,
    /// A name on the server's SSH gateway (`ssh -J`). Protocol 5.
    Ssh,
    /// A remote desktop: a machine's RDP port, opened in the browser through the server, or with
    /// `magicpipes connect` for a native client. Protocol 7.
    Rdp,
    /// A remote desktop over VNC: a machine's VNC port, opened in the browser (noVNC) through the
    /// server, or with `magicpipes connect` for a native viewer. Protocol 8.
    Vnc,
}

impl Kind {
    pub fn is_http(&self) -> bool {
        *self == Kind::Http
    }

    /// Does it take a port from the server's port range?
    pub fn has_port(&self) -> bool {
        matches!(self, Kind::Tcp | Kind::Udp)
    }

    /// Is it a remote desktop, opened in the browser from the management site?
    pub fn is_desktop(&self) -> bool {
        matches!(self, Kind::Rdp | Kind::Vnc)
    }

    /// Is it an SSH machine or a remote desktop: never public, and besides `magicpipes up` reached
    /// through the server's SSH gateway or a page of its management site, unless it is kept to
    /// `up` alone (on a private hostname, or `client_only` from protocol 18)?
    pub fn is_machine(&self) -> bool {
        matches!(self, Kind::Ssh | Kind::Rdp | Kind::Vnc)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Tcp => "tcp",
            Kind::Udp => "udp",
            Kind::Ssh => "ssh",
            Kind::Rdp => "rdp",
            Kind::Vnc => "vnc",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "http" => Some(Kind::Http),
            "tcp" => Some(Kind::Tcp),
            "udp" => Some(Kind::Udp),
            "ssh" => Some(Kind::Ssh),
            "rdp" => Some(Kind::Rdp),
            "vnc" => Some(Kind::Vnc),
            _ => None,
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who may reach a tunnel.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Anyone with the address (network allow-lists still apply).
    #[default]
    Public,
    /// Only people who share a tag with it that grants access (its owner through their personal
    /// tag), after signing in.
    Private,
    /// Protocol 17 for websites, 18 for SSH machines and desktops: the people `Private` admits,
    /// and only through `magicpipes up`, which carries who they are. From anywhere else a website's
    /// address answers as one with no tunnel, with no sign-in page, and the SSH gateway, the
    /// browser terminal and the browser desktop answer for a machine as for a name nobody has.
    /// Never a TCP or UDP port: one without a public port is `Private`, and already reached so.
    /// Stored as `Private` with a mark of its own.
    ClientOnly,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Visibility::Public => "public",
            Visibility::Private => "private",
            Visibility::ClientOnly => "client_only",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Visibility::Public),
            "private" => Some(Visibility::Private),
            "client_only" => Some(Visibility::ClientOnly),
            _ => None,
        }
    }

    /// Private, or more closed still (`client_only`).
    pub fn is_private(self) -> bool {
        matches!(self, Visibility::Private | Visibility::ClientOnly)
    }

    /// As people are told it, and as a machine keeps it: `client_only` is a kind of private (step
    /// 15d-2), and an older release reading `tunnels.json` wouldn't know the word.
    pub fn kept(self) -> Self {
        match self {
            Visibility::ClientOnly => Visibility::Private,
            v => v,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Liveness check; also refreshes the server's last-seen timestamp for the agent.
    Ping,
    /// Create or re-attach a tunnel owned by this agent. Idempotent: an existing tunnel with the
    /// same `id` (or, if `id` is absent, the same `name`) owned by this agent is returned as is.
    Register(RegisterTunnel),
    /// Delete a tunnel owned by this agent.
    Unregister { id: String },
    /// Wait (up to `wait_ms`) until the certificate for `hostname` is no longer pending.
    CertStatus { hostname: String, wait_ms: u64 },
    /// Readiness check for a port tunnel: the server opens a data stream to this agent for the
    /// tunnel and answers [`Response::Ok`] once the agent reports [`StreamStatus::Ok`].
    Check { id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterTunnel {
    /// Previously assigned id (when restoring after a reconnect).
    pub id: Option<String>,
    /// Requested name (the first DNS label of the public hostname).
    pub name: Option<String>,
    /// Human-readable description of the local target, e.g. `http://127.0.0.1:8080`.
    /// Informational only: the server never dials it.
    pub target: String,
    /// Absent (`http`) for agents and servers that predate port tunnels. A server that does not
    /// know this field ignores it, so the agent checks [`TunnelInfo::kind`] in the answer.
    #[serde(default, skip_serializing_if = "Kind::is_http")]
    pub kind: Kind,
    /// Port tunnels: a specific public port from the server's range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    /// Port tunnels: client networks allowed to connect (CIDRs or addresses); empty = anyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Protocol 3. `None`: the agent's default for a new tunnel, and no change for an existing
    /// one (older agents never send it). `Some`: `tags` is the full new value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    /// Private tunnels: tags to share it with, from the ones the agent publishes with. The
    /// server adds the owner's personal tag.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Protocol 4: a custom hostname (an administrator assigned it to this machine) instead
    /// of `<name>.<base_domain>`. Fixed when the tunnel is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Whether the server checks the tunnel's app on its own, once a minute (`add --no-check`
    /// turns it off). `None`: no change, and on for a new tunnel. A server that doesn't know it
    /// ignores it, and checks nothing anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<bool>,
    /// HTTP tunnels: the path those checks request (`add --probe-path`). `None`: no change, and
    /// `/` for a new tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_path: Option<String>,
    /// Private HTTP tunnels: whether pages of other origins (a sibling tunnel's, another site's)
    /// may send it `POST`, `PUT`, `PATCH` and `DELETE` requests and WebSocket handshakes with the
    /// visitor's sign-in (`add --allow-cross-site`). Off, the server refuses them (SEC-013). `None`:
    /// no change, and off for a new tunnel; older agents never send it. A server that doesn't know
    /// it ignores it, and refuses nothing anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_site: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Pong,
    Tunnel(TunnelInfo),
    Ok,
    Cert(CertState),
    Error(ErrorBody),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelInfo {
    pub id: String,
    pub name: String,
    pub hostname: String,
    /// `https://…`, `tcp://host:port` / `udp://host:port` for port tunnels, or the `ssh -J` command
    /// for an SSH tunnel.
    pub public_url: String,
    /// `true` if this call created the tunnel, `false` if it already existed.
    pub created: bool,
    #[serde(default)]
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    /// Protocol 3; servers before it omit it (and every tunnel of theirs is public).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    /// The tunnel's tags, its owner's personal tag included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Those of `tags` that grant access, when it was registered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<String>,
    /// The owner's personal tag; absent for a service agent's tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_tag: Option<String>,
    /// Other runs of the machine may serve it too (replicas, protocol 11): a request through it
    /// may reach any of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replicas: bool,
    /// The `[[tls.authorities]]` domain whose CA issues its certificate (protocol 13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// That CA's certificate, PEM (protocol 13): the agent trusts it for its readiness probe of
    /// this tunnel, and for nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_ca: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CertState {
    Pending,
    Ready,
    Failed { message: String },
}

/// An error answer. `code` stays a string on the wire: a newer peer may send codes this build
/// does not know.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

impl ErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code: code.as_str().to_string(), message: message.into() }
    }

    pub fn is(&self, code: ErrorCode) -> bool {
        self.code == code.as_str()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerOpen {
    /// A public connection for `tunnel_id`; followed by raw bytes after the agent's status byte.
    /// `peer` is the client's address on port tunnels (for the agent's log).
    Data {
        tunnel_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
    },
    /// One UDP client of `tunnel_id`; followed by framed datagrams after the status byte.
    Datagram {
        tunnel_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
    },
    /// The tunnel was deleted on the server (e.g. by an administrator).
    TunnelRemoved { tunnel_id: String },
    /// Answered with a status byte at once, so the server can time a round trip on this
    /// connection. An agent before this answers [`StreamStatus::Unsupported`], which times it too.
    Ping,
    /// Protocol 12: connect again, to the new version of the server, and keep this connection only
    /// for what's already on it, which the server then closes. Answered with a status byte.
    Reconnect,
    /// Protocol 12: upgrade to the latest release, if this agent's user allows it
    /// ([`REMOTE_UPGRADE_HEADER`]): [`StreamStatus::Ok`] once it has started, else
    /// [`StreamStatus::Unsupported`]. The agent reads the release from its own source and checks
    /// its signature itself; the server only asks.
    Upgrade,
}

/// Body of `POST /api/v1/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_token: String,
    pub agent_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub agent_token: String,
    pub base_domain: String,
    /// Protocol 14: the port of tunnels' public addresses, which the agent keeps: the check
    /// after `add` connects at no other. Absent from an older server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
}

/// Why an agent couldn't reach a tunnel's app (protocol 10), sent as a frame after
/// [`StreamStatus::LocalUnreachable`]. For the tunnel's owner: the server shows it in checks and
/// alerts, never to a visitor, since `detail` can name local addresses and paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Unreachable {
    pub reason: UnreachableReason,
    /// What the agent saw, such as `connection refused by 127.0.0.1:8080`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnreachableReason {
    /// Nothing accepts connections there.
    Refused,
    /// No connection within the agent's time limit.
    TimedOut,
    /// No such socket, or the name doesn't resolve.
    NotFound,
    /// The agent's user may not connect.
    Permission,
    /// An HTTPS app (`--local-https`) showed a certificate other than the one kept.
    CertificateChanged,
    /// An HTTPS app's TLS failed otherwise.
    Tls,
    /// Anything else, including a reason from a newer agent.
    #[serde(other)]
    Other,
}

/// Reads an agent's [`Unreachable`] after its status byte, if it sends one: an older agent closes
/// the stream instead, so this returns `None` at once rather than waiting.
pub async fn read_unreachable<R: AsyncRead + Unpin>(r: &mut R) -> Option<Unreachable> {
    tokio::time::timeout(std::time::Duration::from_secs(2), read_frame(r)).await.ok().and_then(Result::ok)
}

pub async fn write_frame<W, T>(w: &mut W, value: &T) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(&body);
    w.write_all(&buf).await?;
    w.flush().await
}

/// Largest datagram a [`ServerOpen::Datagram`] stream carries (the UDP payload limit).
pub const MAX_DATAGRAM: usize = u16::MAX as usize;

/// Writes one datagram on a [`ServerOpen::Datagram`] stream.
pub async fn write_datagram<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "datagram too large"))?;
    let mut buf = Vec::with_capacity(2 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await
}

/// Reads one datagram into `buf` (resized to fit); `Ok(false)` at a clean end of stream.
pub async fn read_datagram<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    let mut len = [0u8; 2];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    buf.resize(u16::from_be_bytes(len) as usize, 0);
    r.read_exact(buf).await?;
    Ok(true)
}

/// Reads exactly one frame; never consumes bytes beyond it.
pub async fn read_frame<R, T>(r: &mut R) -> std::io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    Ok(serde_json::from_slice(&read_frame_bytes(r).await?)?)
}

/// Reads one frame's JSON body without parsing it, so a caller can tell a request it does not
/// understand (it parses as JSON, not as the expected type) from a broken stream.
pub async fn read_frame_bytes<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_roundtrip_does_not_overread() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &ServerOpen::Data { tunnel_id: "tn_1".into(), peer: None }).await.unwrap();
        buf.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let mut r = &buf[..];
        let open: ServerOpen = read_frame(&mut r).await.unwrap();
        assert_eq!(open, ServerOpen::Data { tunnel_id: "tn_1".into(), peer: None });
        assert_eq!(r, b"GET / HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn datagrams_keep_their_boundaries() {
        let mut buf = Vec::new();
        for d in [&b"one"[..], b"", b"three"] {
            write_datagram(&mut buf, d).await.unwrap();
        }
        let mut r = &buf[..];
        let mut got = Vec::new();
        let mut d = Vec::new();
        while read_datagram(&mut r, &mut d).await.unwrap() {
            got.push(d.clone());
        }
        assert_eq!(got, [b"one".to_vec(), vec![], b"three".to_vec()]);
        assert!(write_datagram(&mut Vec::new(), &vec![0; MAX_DATAGRAM + 1]).await.is_err());
    }

    #[test]
    fn instance_ids_are_plain_and_bounded() {
        assert!(valid_instance(&"a".repeat(16)) && valid_instance("Zq-_09azAZqqqqqqqqqqqqqqqqqq"));
        assert!(!valid_instance(&"a".repeat(15)) && !valid_instance(&"a".repeat(65)));
        assert!(!valid_instance("aaaaaaaaaaaaaaaa\n") && !valid_instance("aaaaaaaa aaaaaaaa") && !valid_instance("aaaaaaaaaaaaaaaa;"));
    }

    #[test]
    fn old_peers_still_parse() {
        // A register request from an agent that predates port tunnels is an HTTP tunnel.
        let r: Request = serde_json::from_str(r#"{"op":"register","id":null,"name":"a","target":"x"}"#).unwrap();
        assert!(matches!(r, Request::Register(RegisterTunnel { kind: Kind::Http, remote_port: None, .. })));
        // An answer from a server that predates port tunnels says http, whatever was asked.
        let t: TunnelInfo = serde_json::from_str(r#"{"id":"tn","name":"a","hostname":"a.t","public_url":"https://a.t","created":true}"#).unwrap();
        assert_eq!((t.kind, t.public_port), (Kind::Http, None));
        // Before protocol 3: no visibility either way, so a new agent can tell it wasn't honored.
        assert!(t.visibility.is_none() && t.tags.is_empty());
        // Before protocol 11: no replicas, so a probe must reach the agent that sent it.
        assert!(!t.replicas);
        let with: TunnelInfo = serde_json::from_str(r#"{"id":"tn","name":"a","hostname":"a.t","public_url":"https://a.t","created":true,"replicas":true}"#).unwrap();
        assert!(with.replicas);
        assert!(!serde_json::to_string(&t).unwrap().contains("replicas"), "said only when true");
        // Before protocol 13: no certificate authority, and nothing about one is sent.
        assert!(t.authority.is_none() && t.authority_ca.is_none());
        assert!(!serde_json::to_string(&t).unwrap().contains("authority"));
        let from_ca: TunnelInfo = serde_json::from_str(
            r#"{"id":"tn","name":"a","hostname":"a.exhub.internal","public_url":"https://a.exhub.internal","created":true,"authority":"exhub.internal","authority_ca":"PEM"}"#,
        )
        .unwrap();
        assert_eq!((from_ca.authority.as_deref(), from_ca.authority_ca.as_deref()), (Some("exhub.internal"), Some("PEM")));
        // Before protocol 14: an enrollment answer without the port of public addresses, and a
        // connection without its header. An older agent's `EnrollResponse` has no such field and
        // ignores it, as serde does any field it doesn't know.
        let e: EnrollResponse = serde_json::from_str(r#"{"agent_id":"ag","agent_token":"t","base_domain":"t.example.com"}"#).unwrap();
        assert!(e.public_port.is_none() && !serde_json::to_string(&e).unwrap().contains("public_port"), "said only when known");
        let e: EnrollResponse = serde_json::from_str(r#"{"agent_id":"ag","agent_token":"t","base_domain":"t.example.com","public_port":8443,"later":1}"#).unwrap();
        assert_eq!(e.public_port, Some(8443));
        assert_eq!((public_port(None), public_port(Some("8443")), public_port(Some(" 443 "))), (None, Some(8443), Some(443)));
        assert!(["0", "65536", "-1", "443x", ""].iter().all(|v| public_port(Some(v)).is_none()), "an unreadable port is none");
        let r: Request = serde_json::from_str(r#"{"op":"register","id":null,"name":"a","target":"x"}"#).unwrap();
        assert!(matches!(r, Request::Register(RegisterTunnel { visibility: None, .. })));
        let r = Request::Register(RegisterTunnel {
            id: None,
            name: None,
            target: "x".into(),
            kind: Kind::Http,
            remote_port: None,
            allow: vec![],
            visibility: Some(Visibility::Private),
            tags: vec!["dev".into()],
            hostname: None,
            checks: None,
            check_path: None,
            cross_site: None,
        });
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""visibility":"private""#) && json.contains(r#""tags":["dev"]"#), "{json}");
        assert!(!json.contains("check"), "an older server is sent nothing it doesn't know: {json}");
        // Checks: an older agent never sends these, which changes nothing; an older server ignores them.
        assert!(matches!(r_register(r#"{"op":"register","id":null,"name":"a","target":"x"}"#), RegisterTunnel { checks: None, check_path: None, .. }));
        let r = r_register(r#"{"op":"register","id":null,"name":"a","target":"x","checks":false,"check_path":"/health"}"#);
        assert_eq!((r.checks, r.check_path.as_deref()), (Some(false), Some("/health")));
        // The edge rule's opt-in (SEC-013): absent from an older agent, which leaves the rule on
        // for a new tunnel and changes nothing on an existing one; an older server ignores it.
        assert!(r.cross_site.is_none());
        let r = r_register(r#"{"op":"register","id":null,"name":"a","target":"x","cross_site":true}"#);
        assert_eq!(r.cross_site, Some(true));
        // Protocol 5: an older peer can't read this kind, so the agent checks the version first.
        let r: Request = serde_json::from_str(r#"{"op":"register","id":null,"name":"a","target":"x","kind":"ssh"}"#).unwrap();
        assert!(matches!(r, Request::Register(RegisterTunnel { kind: Kind::Ssh, .. })));
        assert!(serde_json::to_string(&Kind::Ssh).unwrap() == r#""ssh""# && Kind::parse("ssh") == Some(Kind::Ssh) && !Kind::Ssh.has_port() && !Kind::Ssh.is_http());
        // Protocol 6: a private port tunnel is a port kind with a visibility, and an answer
        // without a public port. An agent before it never sends one, and keeps an allow-list.
        let r: Request = serde_json::from_str(r#"{"op":"register","id":null,"name":"db","target":"x","kind":"tcp","visibility":"private","tags":["dev"]}"#).unwrap();
        assert!(matches!(r, Request::Register(RegisterTunnel { kind: Kind::Tcp, visibility: Some(Visibility::Private), remote_port: None, .. })));
        let t: TunnelInfo =
            serde_json::from_str(r#"{"id":"tn","name":"db","hostname":"db.t","public_url":"magicpipes connect db","created":true,"kind":"tcp","visibility":"private"}"#).unwrap();
        assert_eq!((t.kind, t.public_port, t.visibility), (Kind::Tcp, None, Some(Visibility::Private)));
        // Protocol 16: a port tunnel with a hostname is the same request as before, with a field
        // an older agent never sends (it has a hostname only for HTTP) and an older server reads,
        // and refuses for a port, so the agent checks the version first.
        let r = r_register(r#"{"op":"register","id":null,"name":"db","target":"x","kind":"tcp","visibility":"private","hostname":"db.home.example"}"#);
        assert_eq!((r.kind, r.hostname.as_deref()), (Kind::Tcp, Some("db.home.example")));
        const { assert!(PRIVATE_NAMES_PROTOCOL <= PROTOCOL_VERSION && PRIVATE_NAMES_PROTOCOL > APPS_PROTOCOL) };
        // Protocol 17: a website only through `magicpipes up`, asked for and answered with a word
        // an older peer can't read; the server sends it only to agents at 17, and an agent asks
        // for it only of a server at 17. Everything else in the request is as it was.
        let r = r_register(r#"{"op":"register","id":null,"name":"wiki","target":"x","visibility":"client_only","hostname":"wiki.home.example"}"#);
        assert_eq!((r.kind, r.visibility), (Kind::Http, Some(Visibility::ClientOnly)));
        let t: TunnelInfo =
            serde_json::from_str(r#"{"id":"tn","name":"wiki","hostname":"wiki.home.example","public_url":"https://wiki.home.example","created":true,"visibility":"client_only"}"#).unwrap();
        assert_eq!(t.visibility, Some(Visibility::ClientOnly));
        // What an agent at 16 reads: the word is unknown to it, so the answer wouldn't parse.
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        #[allow(dead_code)]
        enum Before17 {
            Public,
            Private,
        }
        assert!(serde_json::from_str::<Before17>(r#""client_only""#).is_err() && serde_json::from_str::<Before17>(r#""private""#).is_ok());
        assert_eq!(serde_json::to_string(&Visibility::Private).unwrap(), r#""private""#, "what every peer reads is unchanged");
        const { assert!(PRIVATE_WEBSITES_PROTOCOL <= PROTOCOL_VERSION && PRIVATE_WEBSITES_PROTOCOL > PRIVATE_NAMES_PROTOCOL) };
        // Protocol 18: the same word for an SSH machine or a desktop under the server's own domain.
        // Nothing new is on the wire: a peer at 17 reads the request and the answer, and a server at
        // 17 refuses the word for these kinds, so the agent checks the version before asking.
        for kind in ["ssh", "rdp", "vnc"] {
            let r = r_register(&format!(r#"{{"op":"register","id":null,"name":"box","target":"x","kind":"{kind}","visibility":"client_only"}}"#));
            assert!(r.kind.is_machine() && r.visibility == Some(Visibility::ClientOnly), "{kind}");
        }
        assert!(!Kind::Http.is_machine() && !Kind::Tcp.is_machine() && !Kind::Udp.is_machine());
        const { assert!(PRIVATE_MACHINES_PROTOCOL <= PROTOCOL_VERSION && PRIVATE_MACHINES_PROTOCOL > PRIVATE_WEBSITES_PROTOCOL) };
        // Protocol 7: like SSH, an older peer can't read this kind.
        let r: Request = serde_json::from_str(r#"{"op":"register","id":null,"name":"pc","target":"x","kind":"rdp"}"#).unwrap();
        assert!(matches!(r, Request::Register(RegisterTunnel { kind: Kind::Rdp, .. })));
        assert!(serde_json::to_string(&Kind::Rdp).unwrap() == r#""rdp""# && Kind::parse("rdp") == Some(Kind::Rdp) && !Kind::Rdp.has_port() && !Kind::Rdp.is_http());
        // A ping the server times: plain, so that an agent which doesn't know it answers at once.
        assert_eq!(serde_json::to_string(&ServerOpen::Ping).unwrap(), r#"{"kind":"ping"}"#);
        assert_eq!(serde_json::from_str::<ServerOpen>(r#"{"kind":"ping"}"#).unwrap(), ServerOpen::Ping);
        // Protocol 12. An agent before it can't read these, and answers Unsupported.
        assert_eq!(serde_json::to_string(&ServerOpen::Reconnect).unwrap(), r#"{"kind":"reconnect"}"#);
        assert_eq!(serde_json::to_string(&ServerOpen::Upgrade).unwrap(), r#"{"kind":"upgrade"}"#);
        assert_eq!(serde_json::from_str::<ServerOpen>(r#"{"kind":"upgrade"}"#).unwrap(), ServerOpen::Upgrade);
        // Protocol 10: why the app couldn't be reached, and a reason from a newer agent is "other".
        let u: Unreachable = serde_json::from_str(r#"{"reason":"refused","detail":"connection refused by 127.0.0.1:8080"}"#).unwrap();
        assert_eq!(u.reason, UnreachableReason::Refused);
        let u: Unreachable = serde_json::from_str(r#"{"reason":"from_the_future"}"#).unwrap();
        assert_eq!((u.reason, u.detail.as_str()), (UnreachableReason::Other, ""));
        // Protocol 8: the same for VNC.
        let r: Request = serde_json::from_str(r#"{"op":"register","id":null,"name":"pi","target":"x","kind":"vnc"}"#).unwrap();
        assert!(matches!(r, Request::Register(RegisterTunnel { kind: Kind::Vnc, .. })));
        assert!(serde_json::to_string(&Kind::Vnc).unwrap() == r#""vnc""# && Kind::parse("vnc") == Some(Kind::Vnc) && !Kind::Vnc.has_port() && Kind::Vnc.is_desktop());
    }

    /// E3 of docs/test-plans/private-machines.md. Protocol 18 puts nothing new on the wire: the
    /// word a website has had since 17 goes with an SSH machine or a desktop, in the register
    /// request and in the tunnel answer, and both parse; every other word is what it was.
    /// (`old_peers_still_parse` reads the request for these kinds, and the answer for a website.)
    #[test]
    fn e3_the_word_for_up_only_goes_with_machines_and_no_other_word_changed() {
        for (kind, word, at) in [(Kind::Ssh, "ssh", "box.t.example.com:22"), (Kind::Rdp, "rdp", "box.t.example.com:3389"), (Kind::Vnc, "vnc", "box.t.example.com:5900")] {
            // The request, as an agent at 18 writes it and the server reads it.
            let asked = r_register(&format!(r#"{{"op":"register","id":null,"name":"box","target":"127.0.0.1:22","kind":"{word}","visibility":"client_only","tags":["team:a"]}}"#));
            assert_eq!((asked.kind, asked.visibility, asked.hostname.as_deref()), (kind, Some(Visibility::ClientOnly), None));
            let sent = serde_json::to_value(Request::Register(asked.clone())).unwrap();
            assert_eq!((sent["op"].as_str(), sent["kind"].as_str(), sent["visibility"].as_str()), (Some("register"), Some(word), Some("client_only")), "{sent}");
            assert_eq!(r_register(&sent.to_string()), asked);
            // The answer, as the server writes it for that agent and the agent reads it.
            let json = format!(r#"{{"result":"tunnel","id":"tn_1","name":"box","hostname":"box.t.example.com","public_url":"{at}","created":true,"kind":"{word}","visibility":"client_only"}}"#);
            let Response::Tunnel(t) = serde_json::from_str::<Response>(&json).unwrap() else { panic!("{json}") };
            assert_eq!((t.kind, t.visibility, t.public_url.as_str()), (kind, Some(Visibility::ClientOnly), at));
            let back = serde_json::to_value(Response::Tunnel(t)).unwrap();
            assert_eq!((back["result"].as_str(), back["kind"].as_str(), back["visibility"].as_str()), (Some("tunnel"), Some(word), Some("client_only")), "{back}");
            // A protected one, and one on a private name, are answered in the word they always were.
            let Response::Tunnel(t) = serde_json::from_str::<Response>(&json.replace("client_only", "private")).unwrap() else { panic!("{json}") };
            assert_eq!((t.kind, t.visibility), (kind, Some(Visibility::Private)));
            // A request that says nothing of the level says nothing, as before.
            let r = r_register(&format!(r#"{{"op":"register","id":null,"name":"box","target":"x","kind":"{word}"}}"#));
            assert_eq!((r.kind, r.visibility), (kind, None));
        }
        // The words themselves: three, each written and read as it was.
        for (level, word) in [(Visibility::Public, "public"), (Visibility::Private, "private"), (Visibility::ClientOnly, "client_only")] {
            assert_eq!(serde_json::to_string(&level).unwrap(), format!("\"{word}\""));
            assert_eq!(serde_json::from_str::<Visibility>(&format!("\"{word}\"")).unwrap(), level);
            assert_eq!((level.as_str(), Visibility::parse(word)), (word, Some(level)));
        }
        for unknown in ["protected", "up_only", "client-only", ""] {
            assert!(serde_json::from_str::<Visibility>(&format!("\"{unknown}\"")).is_err() && Visibility::parse(unknown).is_none(), "{unknown:?} is no word on the wire");
        }
        // And as a machine keeps it, and people are told it: a kind of private.
        assert_eq!((Visibility::ClientOnly.kept(), Visibility::Private.kept(), Visibility::Public.kept()), (Visibility::Private, Visibility::Private, Visibility::Public));
        const { assert!(PRIVATE_MACHINES_PROTOCOL == 18 && PRIVATE_WEBSITES_PROTOCOL == 17) };
    }

    fn r_register(json: &str) -> RegisterTunnel {
        match serde_json::from_str::<Request>(json).unwrap() {
            Request::Register(r) => r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn protocol_versions_and_stream_status() {
        assert_eq!(peer_protocol(None), 1);
        assert_eq!(peer_protocol(Some("2")), 2);
        assert_eq!(peer_protocol(Some(" 7 ")), 7);
        assert_eq!(peer_protocol(Some("0")), 1);
        assert_eq!(peer_protocol(Some("two")), 1);
        // The bytes are on the wire: old agents send 0..=2.
        for (s, b) in [(StreamStatus::Ok, 0), (StreamStatus::LocalUnreachable, 1), (StreamStatus::UnknownTunnel, 2), (StreamStatus::Unsupported, 3)] {
            assert_eq!(s.byte(), b);
            assert_eq!(StreamStatus::from_byte(b), Some(s));
        }
        assert_eq!(StreamStatus::from_byte(200), None);
        // A request from a newer agent is still JSON, so the server can answer `unsupported`.
        assert!(serde_json::from_str::<Request>(r#"{"op":"from_the_future"}"#).is_err());
        assert!(serde_json::from_str::<serde_json::Value>(r#"{"op":"from_the_future"}"#).is_ok());
    }

    #[tokio::test]
    async fn oversized_frame_rejected() {
        let mut buf = ((MAX_FRAME + 1) as u32).to_be_bytes().to_vec();
        buf.extend(std::iter::repeat_n(b' ', 16));
        let mut r = &buf[..];
        assert!(read_frame::<_, Request>(&mut r).await.is_err());
    }
}

/// Seeded mutation tests: whatever a peer sends, the readers answer `Ok` or `Err`, never panic.
#[cfg(test)]
mod mutation_tests {
    use super::*;

    /// SplitMix64: small, seeded and the same on every platform, so a failure names its case.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next() % n as u64) as usize }
        }
    }

    /// One of `seeds`, changed one to four times: flip a bit, set, insert, delete, duplicate, truncate,
    /// splice in a token or a piece of another seed, or repeat a byte many times.
    fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], tokens: &[&[u8]]) -> Vec<u8> {
        let mut v = seeds[rng.below(seeds.len())].clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(v.len() + 1);
            match rng.below(10) {
                0 if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] ^= 1 << rng.below(8);
                }
                1 if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] = rng.next() as u8;
                }
                2 => {
                    for _ in 0..1 + rng.below(8) {
                        v.insert(at, rng.next() as u8);
                    }
                }
                3 => {
                    let end = (at + 1 + rng.below(16)).min(v.len());
                    v.drain(at.min(end)..end);
                }
                4 => {
                    let end = (at + 1 + rng.below(32)).min(v.len());
                    let piece = v[at.min(end)..end].to_vec();
                    v.splice(at..at, piece);
                }
                5 => v.truncate(at),
                6 => {
                    let t = tokens[rng.below(tokens.len())];
                    v.splice(at..at, t.iter().copied());
                }
                7 => {
                    let o = &seeds[rng.below(seeds.len())];
                    let s = rng.below(o.len() + 1);
                    let e = s + rng.below(o.len() - s + 1);
                    v.splice(at..at, o[s..e].iter().copied());
                }
                8 => {
                    let b = rng.next() as u8;
                    let n = 1 + rng.below(2048);
                    v.splice(at..at, std::iter::repeat_n(b, n));
                }
                _ if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] = [0, 0xff, 0x7f, 0x80, b'"', b'\\', b'{', b'[', b':', b','][rng.below(10)];
                }
                _ => v.push(rng.next() as u8),
            }
        }
        v
    }

    /// Runs one case; a panic names the seed, the case and the input.
    fn case(seed: u64, i: usize, input: &[u8], f: impl FnOnce()) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
            panic!("seed {seed:#x}, case {i}: panicked on {} bytes: \"{}\"", input.len(), input.escape_ascii());
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// What JSON can hold that a well-behaved peer never sends.
    const TOKENS: &[&[u8]] = &[
        b"18446744073709551616",
        b"-9223372036854775809",
        b"65536",
        b"-1",
        b"1e999",
        b"-0.0",
        b"null",
        b"true",
        b"\"\\ud800\"",
        b"\"\\u0000\"",
        b"\"op\":\"register\",",
        b"\"kind\":\"from_the_future\",",
        b"\"result\":\"tunnel\",",
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
        b"{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":",
        b"\xff\xfe",
        b"\xc0\x80",
        b"\xed\xa0\x80",
        b"\x00\x00\xff\xff",
        b"\x00\x01\x00\x01",
        b"\x7f\xff\xff\xff",
    ];

    fn register() -> RegisterTunnel {
        RegisterTunnel {
            id: Some("tn_1".into()),
            name: Some("shop".into()),
            target: "http://127.0.0.1:8080".into(),
            kind: Kind::Tcp,
            remote_port: Some(65_500),
            allow: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
            visibility: Some(Visibility::Private),
            tags: vec!["dev".into(), "ops".into()],
            hostname: Some("shop.example.com".into()),
            checks: Some(false),
            check_path: Some("/health".into()),
            cross_site: Some(true),
        }
    }

    fn tunnel() -> TunnelInfo {
        TunnelInfo {
            id: "tn_1".into(),
            name: "shop".into(),
            hostname: "shop.t.example.com".into(),
            public_url: "https://shop.t.example.com".into(),
            created: true,
            kind: Kind::Vnc,
            public_port: Some(65_501),
            visibility: Some(Visibility::Private),
            tags: vec!["dev".into(), "u:alice".into()],
            access: vec!["dev".into()],
            owner_tag: Some("u:alice".into()),
            replicas: true,
            authority: Some("exhub.internal".into()),
            authority_ca: Some("-----BEGIN CERTIFICATE-----\nPEM\n-----END CERTIFICATE-----\n".into()),
        }
    }

    fn requests() -> Vec<Request> {
        vec![
            Request::Ping,
            Request::Register(register()),
            Request::Register(RegisterTunnel { id: None, name: None, target: "x".into(), kind: Kind::Http, remote_port: None, allow: vec![], visibility: None, tags: vec![], hostname: None, checks: None, check_path: None, cross_site: None }),
            Request::Unregister { id: "tn_1".into() },
            Request::CertStatus { hostname: "shop.t.example.com".into(), wait_ms: u64::MAX },
            Request::Check { id: "tn_2".into() },
        ]
    }

    fn responses() -> Vec<Response> {
        vec![
            Response::Pong,
            Response::Tunnel(tunnel()),
            Response::Ok,
            Response::Cert(CertState::Pending),
            Response::Cert(CertState::Failed { message: "rate limited".into() }),
            Response::Error(ErrorBody { code: "local_unreachable".into(), message: "connection refused".into() }),
        ]
    }

    fn opens() -> Vec<ServerOpen> {
        vec![
            ServerOpen::Data { tunnel_id: "tn_1".into(), peer: Some("203.0.113.9:4711".into()) },
            ServerOpen::Datagram { tunnel_id: "tn_1".into(), peer: None },
            ServerOpen::TunnelRemoved { tunnel_id: "tn_1".into() },
            ServerOpen::Ping,
            ServerOpen::Reconnect,
            ServerOpen::Upgrade,
        ]
    }

    fn unreachables() -> Vec<Unreachable> {
        vec![
            Unreachable { reason: UnreachableReason::Refused, detail: "connection refused by 127.0.0.1:8080".into() },
            Unreachable { reason: UnreachableReason::CertificateChanged, detail: String::new() },
        ]
    }

    /// Every message the peers exchange, as JSON.
    fn bodies() -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        out.extend(requests().iter().map(|v| serde_json::to_vec(v).unwrap()));
        out.extend(responses().iter().map(|v| serde_json::to_vec(v).unwrap()));
        out.extend(opens().iter().map(|v| serde_json::to_vec(v).unwrap()));
        out.extend(unreachables().iter().map(|v| serde_json::to_vec(v).unwrap()));
        out
    }

    /// If `json` parses as `T`, what it parses to survives being written and read again.
    fn stable<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(json: &[u8]) {
        if let Ok(v) = serde_json::from_slice::<T>(json) {
            let again: T = serde_json::from_slice(&serde_json::to_vec(&v).unwrap()).unwrap();
            assert_eq!(again, v);
        }
    }

    /// ISO-Q6, L33
    #[test]
    fn every_message_survives_a_round_trip_through_a_frame() {
        let rt = runtime();
        rt.block_on(async {
            for r in requests() {
                let mut buf = Vec::new();
                write_frame(&mut buf, &r).await.unwrap();
                assert_eq!(read_frame::<_, Request>(&mut &buf[..]).await.unwrap(), r);
            }
            for r in responses() {
                let mut buf = Vec::new();
                write_frame(&mut buf, &r).await.unwrap();
                assert_eq!(read_frame::<_, Response>(&mut &buf[..]).await.unwrap(), r);
            }
            for o in opens() {
                let mut buf = Vec::new();
                write_frame(&mut buf, &o).await.unwrap();
                assert_eq!(read_frame::<_, ServerOpen>(&mut &buf[..]).await.unwrap(), o);
            }
            for u in unreachables() {
                let mut buf = Vec::new();
                write_frame(&mut buf, &u).await.unwrap();
                assert_eq!(read_unreachable(&mut &buf[..]).await, Some(u));
            }
            for k in [Kind::Http, Kind::Tcp, Kind::Udp, Kind::Ssh, Kind::Rdp, Kind::Vnc] {
                assert_eq!(Kind::parse(k.as_str()), Some(k));
            }
            for v in [Visibility::Public, Visibility::Private, Visibility::ClientOnly] {
                assert_eq!(Visibility::parse(v.as_str()), Some(v));
            }
            for b in 0..=u8::MAX {
                assert!(StreamStatus::from_byte(b).is_none_or(|s| s.byte() == b));
            }
        });
    }

    /// ISO-Q6, L33
    #[test]
    fn no_json_bytes_panic_the_message_parsers() {
        let seeds = bodies();
        for seed in [0x51u64, 0x6a09_e667_f3bc_c908, 0xdead_beef] {
            let mut rng = Rng(seed);
            for i in 0..1500 {
                let input = mutate(&mut rng, &seeds, TOKENS);
                case(seed, i, &input, || {
                    stable::<Request>(&input);
                    stable::<Response>(&input);
                    stable::<ServerOpen>(&input);
                    stable::<Unreachable>(&input);
                    stable::<TunnelInfo>(&input);
                    let _ = serde_json::from_slice::<serde_json::Value>(&input);
                    let text = String::from_utf8_lossy(&input);
                    let _ = (Kind::parse(&text), Visibility::parse(&text), valid_instance(&text));
                    assert!(peer_protocol(Some(&text)) >= 1);
                });
            }
        }
        // Nesting far deeper than the frame limit allows is refused, not followed down the stack.
        for open in ["[", "{\"op\":", "{\"result\":\"tunnel\",\"id\":", "{\"kind\":\"data\",\"tunnel_id\":"] {
            let deep = open.repeat(MAX_FRAME / open.len());
            assert!(serde_json::from_str::<Request>(&deep).is_err());
            assert!(serde_json::from_str::<Response>(&deep).is_err());
            assert!(serde_json::from_str::<ServerOpen>(&deep).is_err());
            assert!(serde_json::from_str::<serde_json::Value>(&deep).is_err());
        }
    }

    /// RUSTSEC-2026-0650: a RawValue key must not reset the depth limit and overflow the stack.
    #[test]
    fn nested_raw_value_keys_do_not_overflow_the_stack() {
        fn payload(layers: usize) -> String {
            let mut nested = "1".to_string();
            for _ in 0..layers {
                let inner = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120));
                let quoted = inner.replace('\\', "\\\\").replace('"', "\\\"");
                nested = format!("{{\"$serde_json::private::RawValue\":\"{quoted}\"}}");
            }
            nested
        }
        let parse = |layers| {
            let input = payload(layers);
            let thread = std::thread::Builder::new().stack_size(2 * 1024 * 1024);
            thread.spawn(move || serde_json::from_str::<serde_json::Value>(&input).is_err()).unwrap().join().unwrap()
        };
        let _ = parse(3);
        // The key means RawValue only when serde_json's raw_value feature is on (axum turns it on in the workspace;
        // `cargo test -p magicpipes-core` alone leaves it off); otherwise the payload is an ordinary string.
        let raw_value = serde_json::from_str::<serde_json::Value>(r#"{"$serde_json::private::RawValue":"1"}"#);
        if raw_value.is_ok_and(|v| v.is_number()) {
            // Each layer doubles the escaping, so 16 layers (266 KB, nesting about 1,900 deep) stand in for 400.
            assert!(parse(16));
        }
    }

    /// ISO-Q6, L33
    #[test]
    fn no_stream_bytes_panic_the_frame_and_datagram_readers() {
        let rt = runtime();
        let mut seeds: Vec<Vec<u8>> = Vec::new();
        for body in bodies() {
            let mut framed = (body.len() as u32).to_be_bytes().to_vec();
            framed.extend_from_slice(&body);
            seeds.push(framed);
        }
        let mut datagrams = Vec::new();
        for d in [&b"one"[..], b"", b"\x00\x00\x00\x00three"] {
            datagrams.extend_from_slice(&(d.len() as u16).to_be_bytes());
            datagrams.extend_from_slice(d);
        }
        seeds.push(datagrams);
        for seed in [0x33u64, 0xbb67_ae85_84ca_a73b] {
            let mut rng = Rng(seed);
            for i in 0..1500 {
                let mut input = mutate(&mut rng, &seeds, TOKENS);
                // Now and then a length prefix that is extreme, or one past the limit.
                if input.len() >= 4 && rng.below(4) == 0 {
                    let len = [u32::MAX, MAX_FRAME as u32, MAX_FRAME as u32 + 1, 0, rng.next() as u32][rng.below(5)];
                    input[..4].copy_from_slice(&len.to_be_bytes());
                }
                case(seed, i, &input, || {
                    rt.block_on(async {
                        let mut r = &input[..];
                        if let Ok(body) = read_frame_bytes(&mut r).await {
                            assert!(body.len() <= MAX_FRAME);
                            assert_eq!(&input[4..4 + body.len()], &body[..]);
                            assert_eq!(r, &input[4 + body.len()..], "a frame never reads past itself");
                        }
                        let _ = read_frame::<_, Request>(&mut &input[..]).await;
                        let _ = read_frame::<_, Response>(&mut &input[..]).await;
                        let _ = read_frame::<_, ServerOpen>(&mut &input[..]).await;
                        let _ = read_unreachable(&mut &input[..]).await;
                        // Frame after frame, as the agent's and server's loops read them.
                        let mut r = &input[..];
                        while read_frame::<_, serde_json::Value>(&mut r).await.is_ok() {}
                        let mut r = &input[..];
                        let mut d = Vec::new();
                        let mut at = 0;
                        while let Ok(true) = read_datagram(&mut r, &mut d).await {
                            let len = usize::from(u16::from_be_bytes([input[at], input[at + 1]]));
                            assert_eq!((d.len(), &d[..]), (len, &input[at + 2..at + 2 + len]));
                            at += 2 + len;
                            assert_eq!(r.len(), input.len() - at);
                        }
                    })
                });
            }
        }
    }
}
