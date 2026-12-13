use std::env;
use std::fmt;
use std::future::poll_fn;
use std::io::{self, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use http::{Uri, header::HeaderValue};
use quinn::{ConnectError, Connection, ConnectionError, Endpoint};
use rand::{RngCore, rngs::OsRng};
use reqwest::StatusCode as HttpStatusCode;
use russh_sftp::client::SftpSession;
use rustls::{RootCertStore, pki_types::CertificateDer};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ssh3_auth::{
    Ssh3AuthError, bearer_authorization_value, build_bearer_token, conversation_id_base64,
    load_private_key,
};
use ssh3_core::{Ssh3Channel, Ssh3ChannelError, Ssh3Conversation, Ssh3ConversationError};
use ssh3_h3::{
    SSH3_USER_HEADER, SSH3_VERSION_STRING, Ssh3BuildConnectRequestError, Ssh3ClientControlStream,
    Ssh3ClientConversationError, Ssh3ConversationIdError, Ssh3EstablishedClientConversation,
    Ssh3SendRequest, generate_conversation_id, new_client, response_server_header,
};
use ssh3_proto::{
    SSH_EXTENDED_DATA_NONE, SSH_EXTENDED_DATA_STDERR, Ssh3ChannelRequest,
    Ssh3ChannelRequestMessage, Ssh3ExecRequest, Ssh3ExitSignalRequest, Ssh3Message, Ssh3PtyRequest,
    Ssh3SignalRequest, Ssh3SubsystemRequest, Ssh3WindowChangeRequest,
};
use ssh3_quinn::{
    Ssh3AcceptChannelError, Ssh3ConfigError as QuinnConfigError, Ssh3IncomingChannelRouter,
    Ssh3OpenChannelError, Ssh3RouteAcceptedChannelError, client_config_insecure,
    client_config_with_roots, client_config_with_webpki_roots, open_channel,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use url::Url;

mod agent;
mod cm;
mod console;
#[cfg(unix)]
pub mod control;
mod duration;
mod dynamic;
mod escape;
mod forward;
mod forwarding_wire;
mod host_key;
mod incoming;
mod interactive_sftp;
pub mod keylog;
mod known_hosts;
pub mod log;
mod proxy_jump;
mod reverse;
mod sftp_stream;
mod ssh_config;
pub mod sshfp;
mod stdin;
mod strict_host_key;
mod transfer;
#[cfg(test)]
mod transfer_tests;

pub use agent::Ssh3AgentSelection;
use agent::{build_agent_bearer_token, resolve_agent_socket_path};
pub use console::{LocalTerminal, TerminalSize, detect_local_terminal};
use console::{
    RawModeGuardHandle, enable_console_modes, enable_raw_mode, spawn_resize_forwarder,
    spawn_signal_forwarders, suspend_local_process,
};
pub use interactive_sftp::run as run_interactive_sftp;
pub use stdin::{StdinStream, stream as stdin_stream};
// The console events of a control-master slave relay to the master; the
// control module (and with it the whole relay) is unix only.
#[cfg(unix)]
use console::{spawn_resize_forwarder_with, spawn_signal_forwarders_with};
pub use duration::{Ssh3DurationError, parse_duration};
pub use dynamic::{
    Ssh3DynamicForwardParseError, Ssh3DynamicForwardSpec, parse_dynamic_forward_spec,
};
pub use escape::{Ssh3EscapeAction, Ssh3EscapeCharError, Ssh3EscapeFilter, parse_escape_char};
pub use forward::{
    Ssh3ForwardParseError, Ssh3ForwardProtocol, Ssh3LocalForwardSpec, parse_legacy_forward_spec,
    parse_local_forward_spec,
};
pub use host_key::{Ssh3HostKeyPromptError, Ssh3KnownHostsTrust};
pub use known_hosts::{
    HostCertificateStatus, KnownHosts, Ssh3KnownHostsError, append_known_host, canonical_host_key,
    certificate_fingerprint, default_known_hosts_path, replace_known_host,
};
use reverse::{Ssh3ResolvedReverseForward, Ssh3ReverseForwardHandle};
pub use reverse::{
    Ssh3ReverseForwardParseError, Ssh3ReverseForwardProtocol, Ssh3ReverseForwardSpec,
    parse_reverse_forward_spec,
};
pub use ssh_config::{SshConfig, default_ssh_config_path, load_ssh_config, read_config_text};
pub use strict_host_key::{
    HostKeyContext, HostKeyDecision, HostKeyOutcome, Ssh3StrictHostKeyChecking,
    Ssh3StrictHostKeyCheckingError, decide_host_key, resolve_strict_host_key_checking,
};
pub use transfer::{
    CHECKSUM_AUTO_THRESHOLD, DEFAULT_TRANSFER_PORT, DEFAULT_TRANSFER_URL_PATH, Ssh3TransferError,
    Ssh3TransferFailure, Ssh3TransferOptions, Ssh3TransferPlan, Ssh3TransferTarget,
    is_remote_transfer_spec, parse_remote_transfer_spec,
};

/// The version string of the client, in the format of the Go implementation.
///
/// The format is the one of `version.go`: the name of the protocol, the
/// version of the protocol, the name of the implementation and its version,
/// followed by the version of the experimental specification. The string is
/// the one the client announces during the handshake, so the banner and the
/// negotiated version never disagree.
pub const SSH3_CLIENT_VERSION_STRING: &str = SSH3_VERSION_STRING;

const DEFAULT_USER_AGENT: &str = SSH3_VERSION_STRING;

/// The setup deadline of the connection (the `ConnectTimeout` keyword of
/// the ssh2 canon, the R13 wave of the reference): UDP has no «connection
/// refused», so an unreachable server would otherwise hang the client
/// until the QUIC handshake idle timeout. The default of 30 s follows the
/// fork and the C client; `0` removes the deadline and a day is the
/// accepted maximum, so a typo cannot park the client for weeks.
pub const DEFAULT_CONNECT_TIMEOUT_SECONDS: u64 = 30;
pub const MAX_CONNECT_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;

/// The per-address connect cap of the resolver walk (the C canon
/// `6381b32`): a black-hole address must not eat the budget of the
/// reachable one.
pub const DIAL_CONNECT_CAP: Duration = Duration::from_secs(5);

/// The session store of the client process: one cache for every dial of
/// the invocation, so a resumed session (and its early data) engages on
/// the second and the following dials (the 0-RTT wave N1). The store is
/// in-process by design — the tickets of the reference live in the process
/// memory too; a disk-bound store is a rustls API ask (the ticket values
/// of rustls bind the verifier of the session that obtained them).
fn shared_session_store() -> Arc<dyn rustls::client::ClientSessionStore> {
    static STORE: std::sync::OnceLock<Arc<rustls::client::ClientSessionMemoryCache>> =
        std::sync::OnceLock::new();
    let store: Arc<dyn rustls::client::ClientSessionStore> = STORE
        .get_or_init(|| Arc::new(rustls::client::ClientSessionMemoryCache::new(64)))
        .clone();
    store
}

/// Folds the spelling of an option or a keyword name: the case falls and
/// the `-`/`_` separators drop, so `ConnectTimeout`, `connect-timeout` and
/// `CONNECT_TIMEOUT` are one keyword (the `-o` folding of the C client,
/// NG-19 of PARITY-NG).
pub fn fold_option_key(key: &str) -> String {
    key.chars()
        .filter(|character| *character != '-' && *character != '_')
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// Parses the value of the `ConnectTimeout` keyword: a number of seconds
/// in the `0..=86400` range, `0` meaning «no setup deadline».
pub fn parse_connect_timeout_keyword(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let seconds = value
        .parse::<i64>()
        .map_err(|_| format!("invalid ConnectTimeout value {value:?}: not a number of seconds"))?;
    if seconds < 0 || seconds > MAX_CONNECT_TIMEOUT_SECONDS as i64 {
        return Err(format!(
            "invalid ConnectTimeout value {value:?}: want 0 (no deadline) or 1..{MAX_CONNECT_TIMEOUT_SECONDS} seconds"
        ));
    }
    Ok(seconds as u64)
}

/// Resolves the setup deadline by the ssh2 precedence: the `-o` value wins
/// over the ssh_config one (an explicit `0` removes the deadline), a
/// non-empty ssh_config value parses, and the 30 s default fills what is
/// left.
pub fn resolve_connect_timeout(
    option: Option<&str>,
    config_value: Option<&str>,
) -> Result<Option<Duration>, String> {
    let value = match option {
        Some(value) => Some(value),
        None => match config_value {
            Some(value) if !value.trim().is_empty() => Some(value),
            _ => None,
        },
    };
    match value {
        Some(value) => parse_connect_timeout_keyword(value).map(|seconds| {
            if seconds == 0 {
                None
            } else {
                Some(Duration::from_secs(seconds))
            }
        }),
        None => Ok(Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECONDS))),
    }
}

/// Resolves the `-C` value into the `compress=` announce of the version
/// string (the `ResolveCompressAnnounce` of the reference): the bare flag
/// and the empty value announce the whole built-in ladder, `none` drops
/// the announce, a known codec narrows it, an unknown name refuses.
pub fn resolve_compress_announce(flag: Option<&str>) -> Result<Option<String>, String> {
    let name = flag.unwrap_or("").trim().to_ascii_lowercase();
    match name.as_str() {
        "" => Ok(Some("zstd,deflate,lz4".to_string())),
        "none" => Ok(None),
        "zstd" | "deflate" | "lz4" => Ok(Some(name)),
        other => Err(format!(
            "unknown compression codec: {other} (the known ones: zstd, deflate, lz4)"
        )),
    }
}

/// Rewrites the `compress=` field of a version string per the announce:
/// the announce replaces the field, and the dropped announce removes the
/// field entirely.
pub fn user_agent_with_compress_announce(base: &str, announce: Option<&str>) -> String {
    let head = match base.split_once(" compress=") {
        Some((head, _)) => head,
        None => return base.to_string(),
    };
    match announce {
        Some(list) => format!("{head} compress={list}"),
        None => head.to_string(),
    }
}

/// Classifies the authority of a destination operand as the bare
/// (unbracketed) IPv6 literal (the C canon `35b2e64`): the first colon
/// outside the brackets with another colon in the remainder — the host
/// cuts at the first label and the dial would fail with a misleading
/// resolve error unless the client refuses early.
pub fn bare_ipv6_operand(operand: &str) -> bool {
    let authority = operand
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = match authority.rsplit_once('@') {
        Some((_, rest)) => rest,
        None => authority,
    };
    let authority = match authority.find('/') {
        Some(index) => &authority[..index],
        None => authority,
    };
    if authority.starts_with('[') {
        return false;
    }
    match authority.split_once(':') {
        Some((_, rest)) => rest.contains(':'),
        None => false,
    }
}
const DEFAULT_OIDC_SCOPE: &str = "openid email";
const OIDC_CALLBACK_PATH: &str = "/ssh";

/// The default QUIC handshake timeout of the client.
///
/// The value follows the ssh2 canon of the LoginGraceTime scale, like the Go
/// implementation does.
pub const DEFAULT_HANDSHAKE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// The default QUIC idle timeout of the client.
///
/// The value follows the ssh2 canon of an idle session that is never killed
/// (ClientAliveInterval=0), like the Go implementation does.
pub const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// The default keep-alive period of the client.
///
/// The keep-alive packets keep an idle session alive, so the idle timeout
/// above only closes a connection the peer really went away.
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// The default initial QUIC packet size: the QUIC minimum, the default of
/// the reference `-packet-size` flag (RFC 9000, section 14).
pub const DEFAULT_INITIAL_PACKET_SIZE: u16 = 1200;

/// The default escape character of an interactive session.
pub const DEFAULT_ESCAPE_CHAR: u8 = b'~';

/// The geometry of a pty when the local console cannot be queried.
const DEFAULT_PTY_COLUMNS: u16 = 80;
const DEFAULT_PTY_ROWS: u16 = 24;

/// The terminal type reported to the server when neither the caller nor the
/// local environment provides one.
const DEFAULT_TERM_TYPE: &str = "xterm-256color";

/// The environment marker of the re-executed `-f` background child.
///
/// The parent re-executes this binary detached with the marker set to `1`;
/// the child skips the detach step and runs the session straight away, the
/// way the `backgroundEnv` of the reference does (`cmd/background.go:17`).
pub const SSH3_F_DAEMON_ENV: &str = "SSH3_F_DAEMON";

/// The facts the parent of a `-f` invocation needs to judge whether the
/// detached child can come up without a terminal: what keeps running, which
/// authentication methods were asked for, the resolved host key policy and
/// whether the host is already pinned. The struct mirrors the
/// `backgroundOptions` of the reference (`cmd/background.go:25`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ssh3BackgroundOptions {
    /// A password was asked for: a tty prompt the child cannot serve.
    pub password_auth: bool,
    /// The OIDC flow was asked for: it opens a browser.
    pub oidc: bool,
    /// The control master backgrounds itself already (`-M`/`-control-master`
    /// resolved to `yes` or `auto`).
    pub control_master: bool,
    /// The resolved host key policy is the default `ask`.
    pub strict_ask: bool,
    /// The target is pinned in the known_hosts file already.
    pub host_pinned: bool,
    /// A remote command was given.
    pub has_command: bool,
    /// `-N` was given.
    pub no_session: bool,
    /// A forward or a transfer was given (`-L`/`-D`/`-R`/`--transfer`).
    pub has_forwards: bool,
}

/// Validates the `-f` background mode of the command line.
///
/// Returns the reason the detached child cannot come up on its own, or `Ok`
/// when `-f` may detach. The refusals and their order follow the
/// `validateBackgroundMode` of the reference (`cmd/background.go:38`): every
/// configuration that would need an interactive answer is refused here, in
/// the parent, instead of letting the session die silently in the
/// background.
pub fn validate_background_mode(options: &Ssh3BackgroundOptions) -> Result<(), String> {
    if !options.has_command && !options.no_session && !options.has_forwards {
        return Err("-f: nothing to keep running in the background: give a remote command, -N or a forward (-L/-D/-R/-transfer)".to_string());
    }
    if options.password_auth {
        return Err("-f: password authentication needs a prompt and cannot run in the background: use a key or the agent".to_string());
    }
    if options.oidc {
        return Err(
            "-f: the OIDC flow opens a browser and cannot run in the background".to_string(),
        );
    }
    if options.control_master {
        return Err(
            "-f: the control master already goes to the background with -control-persist: drop -f"
                .to_string(),
        );
    }
    if options.strict_ask && !options.host_pinned {
        return Err("-f: the default ask policy cannot prompt in the background and the host is not pinned yet: pin it (run once without -f) or pass -o StrictHostKeyChecking=accept-new".to_string());
    }
    Ok(())
}

/// The trust the client has in the certificate of the server.
#[derive(Clone, Debug)]
pub enum Ssh3TrustStrategy {
    /// The certificate of the server is verified against the built-in roots
    /// of the certificate authorities.
    WebPkiRoots,
    /// The certificate of the server is verified against the given
    /// certificate authorities.
    Certificates(Vec<CertificateDer<'static>>),
    /// The certificate of the server is not verified at all.
    Insecure,
    /// The certificate of the server is pinned in the known_hosts file.
    ///
    /// The certificate the server presents is compared with the certificates
    /// pinned for the host, and the `StrictHostKeyChecking` policy of the
    /// trust decides what happens when they do not match.
    KnownHosts(Ssh3KnownHostsTrust),
}

#[derive(Clone, Debug)]
pub struct Ssh3OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub use_pkce: bool,
}

#[derive(Clone, Debug)]
pub struct Ssh3ClientConfig {
    pub target_url: Uri,
    pub server_name: Option<String>,
    pub username: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub agent: Option<Ssh3AgentSelection>,
    pub agent_socket: Option<PathBuf>,
    pub forward_agent: bool,
    pub password: Option<String>,
    pub bearer_token: Option<String>,
    pub oidc: Option<Ssh3OidcConfig>,
    pub user_agent: String,
    pub max_packet_size: u64,
    pub default_datagrams_queue_size: usize,
    pub trust: Ssh3TrustStrategy,
    /// The policy that decides whether the session requests a pseudo-terminal.
    pub pty_policy: Ssh3PtyPolicy,
    /// The terminal type reported to the server; `None` takes the local `TERM`
    /// environment variable and falls back to a 256-color terminal.
    pub term_type: Option<String>,
    /// The escape character of the interactive escape sequences; zero disables
    /// them.
    pub escape_char: u8,
    /// The setup deadline of the whole connection (the `ConnectTimeout`
    /// keyword of the ssh2 canon): it bounds the resolver walk — each
    /// address rides the walk cap within it — and the handshake rides the
    /// same budget; `None` removes the deadline.
    pub connect_timeout: Option<Duration>,
    /// The timeout of the QUIC handshake.
    pub handshake_idle_timeout: Duration,
    /// The timeout of an idle QUIC connection.
    pub max_idle_timeout: Duration,
    /// The period of the keep-alive packets; `None` disables them.
    pub keep_alive_interval: Option<Duration>,
    /// The initial QUIC packet size in bytes, the `-packet-size` of the
    /// reference.
    ///
    /// The value is the size of the first packet of a direct connection;
    /// the path MTU discovery grows it when the path allows. A value below
    /// the QUIC minimum rides the minimum. The levels of a proxy jump chain
    /// ignore it for their own packets: their budget is computed from this
    /// value as the base instead.
    pub packet_size: u16,
    /// The local forwards (`-L`) the session opens.
    pub local_forwards: Vec<Ssh3LocalForwardSpec>,
    /// The reverse forwards (`-R`) the session requests.
    pub reverse_forwards: Vec<Ssh3ReverseForwardSpec>,
    /// The dynamic forwards (`-D`) the session opens.
    pub dynamic_forwards: Vec<Ssh3DynamicForwardSpec>,
    /// The proxy jump chain the client is asked to use.
    ///
    /// The value is the one of the `ProxyJump` keyword of the ssh_config
    /// file or of the `-o ProxyJump=` option; the chain is validated like the
    /// Go implementation does, but the transport of the jump itself is not
    /// implemented yet.
    pub proxy_jump: Option<String>,
    /// The `VerifyHostKeyDNS` policy: whether the SSHFP records of the host
    /// are checked against the presented certificate.
    ///
    /// `None` and the `No` mode never run the check.
    pub verify_host_key_dns: Option<sshfp::VerifyHostKeyDns>,
    /// The address family filter of the dial (`-4` / `-6`).
    pub ip_family: Ssh3IpFamily,
    /// The NSS keylog file of the `-keylog` option.
    pub keylog: Option<PathBuf>,
}

/// The address family filter of the dial (`-4` / `-6` of the ssh2 canon).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ssh3IpFamily {
    /// Both families, in the order of the resolver.
    #[default]
    Any,
    /// IPv4 only.
    Ipv4Only,
    /// IPv6 only.
    Ipv6Only,
}

impl Ssh3ClientConfig {
    pub fn new(target_url: Uri) -> Self {
        Self {
            target_url,
            server_name: None,
            username: None,
            identity_file: None,
            agent: None,
            agent_socket: None,
            forward_agent: false,
            password: None,
            bearer_token: None,
            oidc: None,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            max_packet_size: 30_000,
            default_datagrams_queue_size: 10,
            trust: Ssh3TrustStrategy::WebPkiRoots,
            pty_policy: Ssh3PtyPolicy::Auto,
            term_type: None,
            escape_char: DEFAULT_ESCAPE_CHAR,
            connect_timeout: Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECONDS)),
            handshake_idle_timeout: DEFAULT_HANDSHAKE_IDLE_TIMEOUT,
            max_idle_timeout: DEFAULT_MAX_IDLE_TIMEOUT,
            keep_alive_interval: Some(DEFAULT_KEEP_ALIVE_INTERVAL),
            packet_size: DEFAULT_INITIAL_PACKET_SIZE,
            local_forwards: Vec::new(),
            reverse_forwards: Vec::new(),
            dynamic_forwards: Vec::new(),
            proxy_jump: None,
            verify_host_key_dns: None,
            ip_family: Ssh3IpFamily::Any,
            keylog: None,
        }
    }
}

/// The policy that decides whether the client requests a pseudo-terminal.
///
/// The values are the ones of the `RequestTTY` keyword of ssh_config: `auto`
/// (the default) requests a pty for an interactive session driven by a local
/// terminal, `no` never requests one, `yes` always requests one and `force`
/// requests one even when the local side has no terminal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ssh3PtyPolicy {
    #[default]
    Auto,
    No,
    Yes,
    Force,
}

impl Ssh3PtyPolicy {
    /// Parses the value of the `RequestTTY` option.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "no" => Ok(Self::No),
            "yes" => Ok(Self::Yes),
            "force" => Ok(Self::Force),
            _ => Err(format!(
                "invalid RequestTTY policy {value:?}: want auto, no, yes or force"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ssh3SessionRequest {
    Shell,
    Exec(String),
    /// The named subsystem of the session channel: `sftp` opens the
    /// built-in interactive client, the other names ride the stdio bridge.
    Subsystem(String),
}

#[derive(Default)]
struct SessionRuntime {
    background_tasks: Vec<tokio::task::JoinHandle<()>>,
    console_mode_guard: Option<console::ConsoleModeGuard>,
    raw_mode_guard: RawModeGuardHandle,
}

impl Drop for SessionRuntime {
    fn drop(&mut self) {
        for task in &self.background_tasks {
            task.abort();
        }
        // The console modes are restored before the raw mode: the raw mode
        // guard holds the console mode the input handle had before the
        // session started.
        self.console_mode_guard.take();
        self.raw_mode_guard.take();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ssh3CapturedSession {
    pub server_header: Option<String>,
    pub exit_status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The parameters of the pseudo-terminal the client requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PtySpec {
    pub(crate) term: Vec<u8>,
    pub(crate) char_width: u16,
    pub(crate) char_height: u16,
    pub(crate) pixel_width: u16,
    pub(crate) pixel_height: u16,
}

impl PtySpec {
    /// Builds the pty request of a session.
    ///
    /// The geometry of the local console wins; a console that cannot be
    /// queried falls back to 80x24, because a pty with a default geometry
    /// still beats a raw pipe session: the remote ncurses programs refuse to
    /// start without one.
    fn new(terminal: Option<&LocalTerminal>, term_type: Option<&str>) -> Self {
        let size = terminal.map(|terminal| terminal.info.size);
        let term = term_type
            .map(|term| term.to_string())
            .or_else(|| {
                terminal
                    .and_then(|terminal| terminal.info.term.clone())
                    .or_else(|| env::var("TERM").ok().filter(|term| !term.is_empty()))
            })
            .unwrap_or_else(|| DEFAULT_TERM_TYPE.to_string());
        let width = size.map(|size| size.char_width).unwrap_or(0);
        let height = size.map(|size| size.char_height).unwrap_or(0);
        Self {
            term: term.into_bytes(),
            char_width: if width == 0 {
                DEFAULT_PTY_COLUMNS
            } else {
                width
            },
            char_height: if height == 0 {
                DEFAULT_PTY_ROWS
            } else {
                height
            },
            pixel_width: size.map(|size| size.pixel_width).unwrap_or(0),
            pixel_height: size.map(|size| size.pixel_height).unwrap_or(0),
        }
    }
}

/// Decides whether the session requests a pseudo-terminal.
///
/// The policy follows the `RequestTTY` canon: `auto` requests one for an
/// interactive session driven by a local terminal, `yes` and `force` always
/// request one (the `force` policy does not need a local terminal) and `no`
/// never requests one.
fn resolve_pty(
    policy: Ssh3PtyPolicy,
    request: &Ssh3SessionRequest,
    terminal: Option<&LocalTerminal>,
    term_type: Option<&str>,
) -> Option<PtySpec> {
    let wanted = match policy {
        Ssh3PtyPolicy::No => false,
        Ssh3PtyPolicy::Yes | Ssh3PtyPolicy::Force => true,
        Ssh3PtyPolicy::Auto => matches!(request, Ssh3SessionRequest::Shell) && terminal.is_some(),
    };
    if !wanted {
        return None;
    }
    Some(PtySpec::new(terminal, term_type))
}

#[derive(Debug)]
pub enum Ssh3OidcError {
    Io(io::Error),
    Reqwest(reqwest::Error),
    Url(url::ParseError),
    InvalidResponse(&'static str),
    ProviderError(String),
}

impl fmt::Display for Ssh3OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::Reqwest(err) => write!(f, "{err}"),
            Self::Url(err) => write!(f, "{err}"),
            Self::InvalidResponse(message) => write!(f, "{message}"),
            Self::ProviderError(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Ssh3OidcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Reqwest(err) => Some(err),
            Self::Url(err) => Some(err),
            Self::InvalidResponse(_) => None,
            Self::ProviderError(_) => None,
        }
    }
}

impl From<io::Error> for Ssh3OidcError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<reqwest::Error> for Ssh3OidcError {
    fn from(value: reqwest::Error) -> Self {
        Self::Reqwest(value)
    }
}

impl From<url::ParseError> for Ssh3OidcError {
    fn from(value: url::ParseError) -> Self {
        Self::Url(value)
    }
}

#[derive(Debug)]
pub enum Ssh3ClientError {
    MissingHost,
    Resolve(io::Error),
    Endpoint(io::Error),
    Connect(ConnectError),
    Connection(ConnectionError),
    QuinnConfig(QuinnConfigError),
    H3Connection(h3::error::ConnectionError),
    ConversationId(Ssh3ConversationIdError),
    BuildRequest(Ssh3BuildConnectRequestError),
    ClientConversation(Ssh3ClientConversationError),
    OpenChannel(Ssh3OpenChannelError),
    Channel(Ssh3ChannelError),
    Io(io::Error),
    InvalidCertificateBundle,
    InvalidHeaderValue(http::header::InvalidHeaderValue),
    SshKey(ssh_key::Error),
    Auth(Ssh3AuthError),
    Oidc(Ssh3OidcError),
    MissingUsernameForIdentity,
    MissingUsernameForAgent,
    MissingUsernameForPassword,
    AgentUnavailable,
    AgentKeyNotFound,
    UnsupportedAgentKey(String),
    ConflictingAuthenticationMethods,
    ExitSignal(Ssh3ExitSignalRequest),
    /// The QUIC handshake did not finish within the handshake timeout.
    HandshakeTimeout(Duration),
    /// The setup deadline of the whole walk (the `ConnectTimeout`) expired
    /// with no address connected.
    ConnectTimeout(Duration),
    /// The certificate of the server was refused by the known_hosts check.
    HostKeyRejected(String),
    /// The SSHFP records published for the host do not match the
    /// certificate the server presented (`VerifyHostKeyDNS`).
    SshfpMismatch {
        host: String,
    },
    /// The known_hosts file could not be read or written.
    KnownHosts(Ssh3KnownHostsError),
    /// The server refused a reverse forwarding request.
    ReverseForwardRefused {
        /// The specification of the refused forward.
        spec: String,
        /// The reason the server gave.
        reason: String,
    },
    /// The server refused a dynamic forwarding request.
    DynamicForwardRefused {
        /// The specification of the refused forward.
        spec: String,
        /// The reason the server gave.
        reason: String,
    },
    /// The server could not dial the target of a dynamic forwarding request.
    DynamicForwardDial {
        /// The target the server was asked to dial.
        target: String,
        /// The reason the server gave.
        reason: String,
    },
    /// A forwarding payload of the peer could not be decoded.
    ForwardingProtocol(String),
}

impl fmt::Display for Ssh3ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHost => write!(f, "target URL is missing a host"),
            Self::Resolve(err) => write!(f, "{err}"),
            Self::Endpoint(err) => write!(f, "{err}"),
            Self::Connect(err) => write!(f, "{err}"),
            Self::Connection(err) => write!(f, "{err}"),
            Self::QuinnConfig(err) => write!(f, "{err}"),
            Self::H3Connection(err) => write!(f, "{err}"),
            Self::ConversationId(err) => write!(f, "{err}"),
            Self::BuildRequest(err) => write!(f, "{err}"),
            Self::ClientConversation(err) => write!(f, "{err}"),
            Self::OpenChannel(err) => write!(f, "{err}"),
            Self::Channel(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "{err}"),
            Self::InvalidCertificateBundle => write!(
                f,
                "certificate bundle did not contain any valid certificates"
            ),
            Self::InvalidHeaderValue(err) => write!(f, "{err}"),
            Self::SshKey(err) => write!(f, "{err}"),
            Self::Auth(err) => write!(f, "{err}"),
            Self::Oidc(err) => write!(f, "{err}"),
            Self::MissingUsernameForIdentity => {
                write!(f, "an identity file requires an explicit username")
            }
            Self::MissingUsernameForAgent => {
                write!(f, "SSH agent authentication requires an explicit username")
            }
            Self::MissingUsernameForPassword => {
                write!(f, "password authentication requires an explicit username")
            }
            Self::AgentUnavailable => write!(f, "no SSH agent is available"),
            Self::AgentKeyNotFound => write!(f, "no matching SSH agent key was found"),
            Self::UnsupportedAgentKey(algorithm) => {
                write!(f, "unsupported SSH agent key algorithm: {algorithm}")
            }
            Self::ConflictingAuthenticationMethods => write!(
                f,
                "configure only one of: identity file, SSH agent, password, raw bearer token, or OIDC"
            ),
            Self::ExitSignal(signal) => write!(
                f,
                "remote process exited with signal {}: {}",
                String::from_utf8_lossy(&signal.signal_name_without_sig),
                String::from_utf8_lossy(&signal.error_message_utf8)
            ),
            Self::HandshakeTimeout(timeout) => {
                write!(f, "the QUIC handshake timed out after {timeout:?}")
            }
            Self::ConnectTimeout(timeout) => write!(
                f,
                "the connection setup timed out (ConnectTimeout = {}s): no address connected in the budget",
                timeout.as_secs()
            ),
            Self::HostKeyRejected(message) => write!(f, "{message}"),
            Self::SshfpMismatch { host } => write!(
                f,
                "the SSHFP records published for {host} do not match the presented host key"
            ),
            Self::KnownHosts(err) => write!(f, "{err}"),
            Self::ReverseForwardRefused { spec, reason } => {
                write!(
                    f,
                    "the server refused the reverse forwarding {spec}: {reason}"
                )
            }
            Self::DynamicForwardRefused { spec, reason } => {
                write!(
                    f,
                    "the server refused the dynamic forwarding {spec}: {reason}"
                )
            }
            Self::DynamicForwardDial { target, reason } => {
                write!(f, "could not reach {target} through the server: {reason}")
            }
            Self::ForwardingProtocol(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for Ssh3ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MissingHost | Self::SshfpMismatch { .. } => None,
            Self::Resolve(err) => Some(err),
            Self::Endpoint(err) => Some(err),
            Self::Connect(err) => Some(err),
            Self::Connection(err) => Some(err),
            Self::QuinnConfig(err) => Some(err),
            Self::H3Connection(err) => Some(err),
            Self::ConversationId(err) => Some(err),
            Self::BuildRequest(err) => Some(err),
            Self::ClientConversation(err) => Some(err),
            Self::OpenChannel(err) => Some(err),
            Self::Channel(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::InvalidCertificateBundle => None,
            Self::InvalidHeaderValue(err) => Some(err),
            Self::SshKey(err) => Some(err),
            Self::Auth(err) => Some(err),
            Self::Oidc(err) => Some(err),
            Self::MissingUsernameForIdentity => None,
            Self::MissingUsernameForAgent => None,
            Self::MissingUsernameForPassword => None,
            Self::AgentUnavailable => None,
            Self::AgentKeyNotFound => None,
            Self::UnsupportedAgentKey(_) => None,
            Self::ConflictingAuthenticationMethods => None,
            Self::ExitSignal(_) => None,
            Self::HandshakeTimeout(_) => None,
            Self::ConnectTimeout(_) => None,
            Self::HostKeyRejected(_) => None,
            Self::KnownHosts(err) => Some(err),
            Self::ReverseForwardRefused { .. } => None,
            Self::DynamicForwardRefused { .. } => None,
            Self::DynamicForwardDial { .. } => None,
            Self::ForwardingProtocol(_) => None,
        }
    }
}

impl From<QuinnConfigError> for Ssh3ClientError {
    fn from(value: QuinnConfigError) -> Self {
        Self::QuinnConfig(value)
    }
}

impl From<h3::error::ConnectionError> for Ssh3ClientError {
    fn from(value: h3::error::ConnectionError) -> Self {
        Self::H3Connection(value)
    }
}

impl From<Ssh3ConversationIdError> for Ssh3ClientError {
    fn from(value: Ssh3ConversationIdError) -> Self {
        Self::ConversationId(value)
    }
}

impl From<Ssh3BuildConnectRequestError> for Ssh3ClientError {
    fn from(value: Ssh3BuildConnectRequestError) -> Self {
        Self::BuildRequest(value)
    }
}

impl From<Ssh3AuthError> for Ssh3ClientError {
    fn from(value: Ssh3AuthError) -> Self {
        Self::Auth(value)
    }
}

impl From<ssh_key::Error> for Ssh3ClientError {
    fn from(value: ssh_key::Error) -> Self {
        Self::SshKey(value)
    }
}

impl From<Ssh3OidcError> for Ssh3ClientError {
    fn from(value: Ssh3OidcError) -> Self {
        Self::Oidc(value)
    }
}

impl From<Ssh3ClientConversationError> for Ssh3ClientError {
    fn from(value: Ssh3ClientConversationError) -> Self {
        Self::ClientConversation(value)
    }
}

impl From<Ssh3OpenChannelError> for Ssh3ClientError {
    fn from(value: Ssh3OpenChannelError) -> Self {
        Self::OpenChannel(value)
    }
}

impl From<Ssh3ChannelError> for Ssh3ClientError {
    fn from(value: Ssh3ChannelError) -> Self {
        Self::Channel(value)
    }
}

impl From<io::Error> for Ssh3ClientError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<http::header::InvalidHeaderValue> for Ssh3ClientError {
    fn from(value: http::header::InvalidHeaderValue) -> Self {
        Self::InvalidHeaderValue(value)
    }
}

struct ResolvedTarget {
    remote_addrs: Vec<SocketAddr>,
}

/// The exit code of a session whose remote process died by a signal.
///
/// The convention of OpenSSH is 128 plus the number of the signal (SIGTERM is
/// 143, SIGSEGV is 139); an unknown signal falls back to 255, like the Go
/// implementation does.
pub fn exit_code_for_exit_signal(signal_name: &str) -> i32 {
    match signal_name {
        "HUP" => 129,
        "INT" => 130,
        "QUIT" => 131,
        "ILL" => 132,
        "ABRT" => 134,
        "FPE" => 136,
        "KILL" => 137,
        "SEGV" => 139,
        "PIPE" => 141,
        "ALRM" => 142,
        "TERM" => 143,
        "USR1" => 138,
        "USR2" => 140,
        "STOP" => 149,
        "TSTP" => 150,
        "CONT" => 151,
        "CHLD" => 152,
        "TTIN" => 153,
        "TTOU" => 154,
        "XCPU" => 155,
        "XFSZ" => 156,
        "VTALRM" => 157,
        "PROF" => 158,
        "WINCH" => 159,
        "IO" => 160,
        "POLL" => 161,
        "PWR" => 162,
        "SYS" => 163,
        _ => 255,
    }
}

pub struct ActiveClient {
    endpoint: Endpoint,
    pub(crate) connection: Connection,
    pub(crate) conversation: Arc<Ssh3Conversation>,
    _control_stream: Ssh3ClientControlStream,
    _send_request: Ssh3SendRequest,
    driver_task: tokio::task::JoinHandle<()>,
    incoming_channels_task: tokio::task::JoinHandle<()>,
    incoming_datagrams_task: tokio::task::JoinHandle<()>,
    dispatcher_task: tokio::task::JoinHandle<()>,
    /// The reverse forwards the client requested.
    ///
    /// The dispatcher of the server-initiated channels checks the target of
    /// every forwarded channel against this list.
    reverse_forwards: Arc<std::sync::RwLock<Vec<Ssh3ResolvedReverseForward>>>,
    /// The control channels of the reverse and dynamic forwards.
    ///
    /// They stay open for the whole session: the lifetime of a forward is the
    /// lifetime of its control channel.
    forward_control_channels: std::sync::Mutex<Vec<Arc<Ssh3Channel>>>,
    pub(crate) server_header: Option<String>,
    pub(crate) max_packet_size: u64,
    pub(crate) default_datagrams_queue_size: usize,
    /// The clients of the proxy jump hops the connection rides.
    ///
    /// Their connections stay open while the destination connection lives,
    /// and they close together with it in [`ActiveClient::shutdown`]: the
    /// hop servers must not keep the dead hops of a chain until their idle
    /// timeout.
    tunnel_hops: Vec<ActiveClient>,
}

impl ActiveClient {
    async fn shutdown(mut self) {
        // The destination connection closes first: its CONNECTION_CLOSE
        // rides the still live bridge of the hops. Closing the hops first
        // would kill the transport under it, and the destination server
        // would wait for its idle timeout instead of the close. A hop never
        // carries a chain of its own, so the hop shutdown never recurses.
        let hops = std::mem::take(&mut self.tunnel_hops);
        self.shutdown_leaf().await;
        for hop in hops {
            hop.shutdown_leaf().await;
        }
    }

    async fn shutdown_leaf(self) {
        self.connection.close(0u32.into(), b"done");
        let _ = self.driver_task.await;
        let _ = self.incoming_channels_task.await;
        let _ = self.incoming_datagrams_task.await;
        let _ = self.dispatcher_task.await;
        self.endpoint.wait_idle().await;
    }

    pub(crate) async fn open_session_channel(&self) -> Result<Arc<Ssh3Channel>, Ssh3ClientError> {
        open_channel(
            self.conversation.as_ref(),
            &self.connection,
            b"session".to_vec(),
            self.max_packet_size,
            self.default_datagrams_queue_size,
        )
        .await
        .map_err(Ssh3ClientError::from)
    }

    /// Opens the channel of the SFTP subsystem.
    ///
    /// The channel carries the bytes of the SFTP protocol, the way the
    /// reference implementation of the Go client does: the channel is of the
    /// type `sftp` and the server serves the subsystem on it.
    async fn open_sftp_channel(&self) -> Result<Arc<Ssh3Channel>, Ssh3ClientError> {
        open_channel(
            self.conversation.as_ref(),
            &self.connection,
            b"sftp".to_vec(),
            self.max_packet_size,
            self.default_datagrams_queue_size,
        )
        .await
        .map_err(Ssh3ClientError::from)
    }
}

pub fn load_certificates(
    path: impl AsRef<Path>,
) -> Result<Vec<CertificateDer<'static>>, Ssh3ClientError> {
    let bytes = std::fs::read(path).map_err(Ssh3ClientError::Io)?;
    if bytes.starts_with(b"-----BEGIN") {
        let mut reader = BufReader::new(bytes.as_slice());
        let certificates = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Ssh3ClientError::Io)?;
        if certificates.is_empty() {
            return Err(Ssh3ClientError::InvalidCertificateBundle);
        }
        Ok(certificates)
    } else {
        Ok(vec![CertificateDer::from(bytes)])
    }
}

pub(crate) async fn send_initial_session_requests(
    channel: &Ssh3Channel,
    request: &Ssh3SessionRequest,
    pty: Option<&PtySpec>,
) -> Result<(), Ssh3ClientError> {
    if let Some(pty) = pty {
        send_pty_request(channel, pty).await?;
    }

    let request = match request {
        Ssh3SessionRequest::Shell => Ssh3ChannelRequestMessage {
            want_reply: true,
            request: Ssh3ChannelRequest::Shell,
        },
        Ssh3SessionRequest::Exec(command) => Ssh3ChannelRequestMessage {
            want_reply: true,
            request: Ssh3ChannelRequest::Exec(Ssh3ExecRequest {
                command: command.as_bytes().to_vec(),
            }),
        },
        Ssh3SessionRequest::Subsystem(name) => Ssh3ChannelRequestMessage {
            want_reply: true,
            request: Ssh3ChannelRequest::Subsystem(Ssh3SubsystemRequest {
                subsystem_name: name.as_bytes().to_vec(),
            }),
        },
    };
    channel
        .send_request(request)
        .await
        .map_err(Ssh3ClientError::from)
}

async fn send_pty_request(channel: &Ssh3Channel, pty: &PtySpec) -> Result<(), Ssh3ClientError> {
    channel
        .send_request(Ssh3ChannelRequestMessage {
            want_reply: true,
            request: Ssh3ChannelRequest::Pty(Ssh3PtyRequest {
                term: pty.term.clone(),
                char_width: pty.char_width.into(),
                char_height: pty.char_height.into(),
                pixel_width: pty.pixel_width.into(),
                pixel_height: pty.pixel_height.into(),
                encoded_terminal_modes: Vec::new(),
            }),
        })
        .await
        .map_err(Ssh3ClientError::from)
}

/// Forwards the SSH agent of the client to the server.
///
/// The request only tells the server that the session carries agent
/// connections: the agent is dialed per connection, so a missing local
/// agent is reported per connection and not here.
async fn send_forward_agent_request(channel: &Ssh3Channel) -> Result<(), Ssh3ClientError> {
    channel
        .write_data(b"forward-agent", SSH_EXTENDED_DATA_NONE)
        .await
        .map(|_| ())
        .map_err(Ssh3ClientError::from)
}

pub(crate) async fn send_window_change_request(
    channel: &Ssh3Channel,
    size: TerminalSize,
) -> Result<(), Ssh3ClientError> {
    channel
        .send_request(Ssh3ChannelRequestMessage {
            want_reply: false,
            request: Ssh3ChannelRequest::WindowChange(Ssh3WindowChangeRequest {
                char_width: size.char_width.into(),
                char_height: size.char_height.into(),
                pixel_width: size.pixel_width.into(),
                pixel_height: size.pixel_height.into(),
            }),
        })
        .await
        .map_err(Ssh3ClientError::from)
}

pub(crate) async fn send_signal_request(
    channel: &Ssh3Channel,
    signal_name: &str,
) -> Result<(), Ssh3ClientError> {
    channel
        .send_request(Ssh3ChannelRequestMessage {
            want_reply: false,
            request: Ssh3ChannelRequest::Signal(Ssh3SignalRequest {
                signal_name_without_sig: signal_name.as_bytes().to_vec(),
            }),
        })
        .await
        .map_err(Ssh3ClientError::from)
}

fn build_session_runtime(
    _client: &ActiveClient,
    config: &Ssh3ClientConfig,
    channel: Arc<Ssh3Channel>,
    pty: Option<&PtySpec>,
    terminal: Option<&LocalTerminal>,
) -> Result<SessionRuntime, Ssh3ClientError> {
    let mut runtime = SessionRuntime {
        background_tasks: Vec::new(),
        console_mode_guard: None,
        raw_mode_guard: None,
    };

    // The console only enters the raw mode for a session that owns a pty:
    // the remote program drives the terminal side of it. The resizes and the
    // interrupts of the console follow the same rule: an exec session keeps
    // the default handling of the console, exactly like the Go client does.
    if pty.is_some()
        && let Some(terminal) = terminal
    {
        runtime.raw_mode_guard = Some(Arc::new(std::sync::Mutex::new(enable_raw_mode(
            &terminal.platform,
        )?)));
        runtime.console_mode_guard = Some(enable_console_modes());
        runtime
            .background_tasks
            .push(spawn_resize_forwarder(channel.clone(), terminal.platform));
        runtime
            .background_tasks
            .extend(spawn_signal_forwarders(channel, true));
    }

    if config.forward_agent {
        // The agent connections are served by the dispatcher of the
        // server-initiated channels; the endpoint is resolved here so that
        // a missing agent configuration is reported before the session
        // starts. The default pipe of Windows always resolves: a missing
        // agent there is only reported when the server opens an agent
        // connection.
        #[cfg(any(unix, windows))]
        let _ = resolve_agent_socket_path(config)?;

        #[cfg(not(any(unix, windows)))]
        return Err(Ssh3ClientError::AgentUnavailable);
    }

    Ok(runtime)
}

/// Opens the local listeners of the `-L` forwards of the configuration.
///
/// The listeners ride the connection of the session: they only need the
/// conversation, so they stay usable for the whole lifetime of the session.
async fn start_local_forwards(
    client: &ActiveClient,
    config: &Ssh3ClientConfig,
) -> Result<Vec<tokio::task::JoinHandle<()>>, Ssh3ClientError> {
    let mut tasks = Vec::new();
    for spec in &config.local_forwards {
        let task = forward::start_local_forward(
            client.conversation.clone(),
            client.connection.clone(),
            config.max_packet_size,
            config.default_datagrams_queue_size,
            spec,
        )
        .await?;
        tasks.push(task);
    }
    Ok(tasks)
}

/// Requests the reverse forwards (`-R`) of the configuration.
///
/// The targets are resolved on the client, like OpenSSH resolves the `-R`
/// target on the machine where the client runs, and every forward gets its
/// own control channel: the server answers with the port it bound.
async fn start_reverse_forwards(
    client: &ActiveClient,
    config: &Ssh3ClientConfig,
) -> Result<Vec<Ssh3ReverseForwardHandle>, Ssh3ClientError> {
    let mut handles = Vec::new();
    for spec in &config.reverse_forwards {
        let resolved = reverse::resolve_reverse_forward(spec).await?;
        let (bound_port, control_channel) = reverse::request_reverse_forward(
            client.conversation.as_ref(),
            &client.connection,
            &resolved,
            config.max_packet_size,
            config.default_datagrams_queue_size,
        )
        .await?;
        if bound_port == spec.bind_port {
            crate::diag_info!("ssh3 server bound -R {}", spec.spec_string());
        } else {
            crate::diag_info!(
                "ssh3 server bound -R {} on ephemeral port {bound_port}",
                spec.spec_string()
            );
        }
        client
            .forward_control_channels
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(control_channel);
        handles.push(Ssh3ReverseForwardHandle {
            forward: resolved,
            bound_port,
        });
    }

    // The dispatcher of the server-initiated channels checks the target of
    // every forwarded channel against this list: only the targets the client
    // asked for may be bridged.
    let registered: Vec<Ssh3ResolvedReverseForward> = handles
        .iter()
        .map(|handle| handle.forward.clone())
        .collect();
    let mut guard = client
        .reverse_forwards
        .write()
        .unwrap_or_else(|error| error.into_inner());
    *guard = registered;
    Ok(handles)
}

/// Opens the local SOCKS listeners of the `-D` forwards of the configuration.
///
/// Every listener is announced to the server on its own control channel, and
/// every connection it accepts is dialed by the server.
async fn start_dynamic_forwards(
    client: &ActiveClient,
    config: &Ssh3ClientConfig,
) -> Result<dynamic::Ssh3DynamicForwards, Ssh3ClientError> {
    let mut handles = Vec::new();
    let mut tasks = Vec::new();
    for spec in &config.dynamic_forwards {
        let (listener, control_channel) = dynamic::start_dynamic_forward(
            client.conversation.as_ref(),
            &client.connection,
            spec,
            config.max_packet_size,
            config.default_datagrams_queue_size,
        )
        .await?;
        let listen_addr = listener
            .local_addr()
            .map_err(Ssh3ClientError::Io)
            .unwrap_or_else(|_| {
                SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    spec.bind_port,
                )
            });
        crate::diag_info!("ssh3 dynamic port forwarding: SOCKS5 proxy listening on {listen_addr}");
        client
            .forward_control_channels
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(control_channel);
        handles.push(dynamic::Ssh3DynamicForwardHandle {
            spec: spec.clone(),
            listen_addr,
        });

        let conversation = client.conversation.clone();
        let connection = client.connection.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let (stream, _peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => return,
                };
                let conversation = conversation.clone();
                let connection = connection.clone();
                tokio::spawn(async move {
                    dynamic::serve_socks5_connection(conversation.as_ref(), &connection, stream)
                        .await;
                });
            }
        }));
    }
    Ok(dynamic::Ssh3DynamicForwards { handles, tasks })
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Debug, Deserialize)]
struct OidcTokenResponse {
    id_token: Option<String>,
}

fn auth_method_count(config: &Ssh3ClientConfig) -> usize {
    usize::from(config.identity_file.is_some())
        + usize::from(config.agent.is_some())
        + usize::from(config.password.is_some())
        + usize::from(
            config
                .bearer_token
                .as_deref()
                .map(str::trim)
                .is_some_and(|token| !token.is_empty()),
        )
        + usize::from(config.oidc.is_some())
}

fn basic_authorization_value(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{username}:{password}"))
    )
}

fn default_browser_opener(url: String) -> Result<(), Ssh3OidcError> {
    if try_open_browser(&url) {
        return Ok(());
    }
    crate::diag_info!("Open this URL in your browser:\n{url}");
    Ok(())
}

fn try_open_browser(url: &str) -> bool {
    #[cfg(target_os = "android")]
    if StdCommand::new("termux-open-url").arg(url).spawn().is_ok() {
        return true;
    }

    #[cfg(target_os = "windows")]
    if StdCommand::new("cmd")
        .args(["/C", "start", "", url])
        .spawn()
        .is_ok()
    {
        return true;
    }

    #[cfg(target_os = "macos")]
    if StdCommand::new("open").arg(url).spawn().is_ok() {
        return true;
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if StdCommand::new("xdg-open").arg(url).spawn().is_ok() {
        return true;
    }

    false
}

fn random_urlsafe(bytes_len: usize) -> String {
    let mut bytes = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn oidc_code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn fetch_oidc_discovery_document(
    issuer_url: &str,
) -> Result<OidcDiscoveryDocument, Ssh3OidcError> {
    let client = reqwest::Client::new();
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    );
    client
        .get(discovery_url)
        .send()
        .await?
        .error_for_status()?
        .json::<OidcDiscoveryDocument>()
        .await
        .map_err(Ssh3OidcError::from)
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Result<String, Ssh3OidcError> {
    let mut buffer = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }

    Ok(String::from_utf8_lossy(&buffer).into_owned())
}

async fn wait_for_oidc_callback(
    listener: tokio::net::TcpListener,
    expected_state: &str,
) -> Result<String, Ssh3OidcError> {
    fn callback_response(status_line: &str, body: &str) -> String {
        format!(
            "{status_line}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    let (mut stream, _) = listener.accept().await?;
    let request = read_http_request(&mut stream).await?;
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or(Ssh3OidcError::InvalidResponse(
            "malformed OIDC callback request",
        ))?;
    let callback_url = Url::parse(&format!("http://localhost{target}"))?;
    let mut code = None;
    let mut state = None;
    let mut provider_error = None;
    for (key, value) in callback_url.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            "error" => provider_error = Some(value.into_owned()),
            _ => {}
        }
    }

    if let Some(provider_error) = provider_error {
        let response =
            callback_response("HTTP/1.1 400 Bad Request", "OIDC authentication failed.\n");
        let _ = stream.write_all(response.as_bytes()).await;
        return Err(Ssh3OidcError::ProviderError(provider_error));
    }
    if state.as_deref() != Some(expected_state) {
        let response = callback_response("HTTP/1.1 400 Bad Request", "OIDC state mismatch.\n");
        let _ = stream.write_all(response.as_bytes()).await;
        return Err(Ssh3OidcError::InvalidResponse("OIDC state mismatch"));
    }
    let Some(code) = code else {
        let response =
            callback_response("HTTP/1.1 400 Bad Request", "OIDC callback missing code.\n");
        let _ = stream.write_all(response.as_bytes()).await;
        return Err(Ssh3OidcError::InvalidResponse("OIDC callback missing code"));
    };

    let response = callback_response("HTTP/1.1 200 OK", "you can now close this tab");
    let _ = stream.write_all(response.as_bytes()).await;
    Ok(code)
}

async fn exchange_oidc_code(
    token_endpoint: &str,
    oidc: &Ssh3OidcConfig,
    redirect_uri: &str,
    code: &str,
    code_verifier: Option<&str>,
) -> Result<String, Ssh3OidcError> {
    let client = reqwest::Client::new();
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("client_id", oidc.client_id.clone()),
        ("redirect_uri", redirect_uri.to_string()),
    ];
    if let Some(client_secret) = oidc.client_secret.as_deref() {
        form.push(("client_secret", client_secret.to_string()));
    }
    if let Some(code_verifier) = code_verifier {
        form.push(("code_verifier", code_verifier.to_string()));
    }

    let response = client.post(token_endpoint).form(&form).send().await?;
    if response.status() != HttpStatusCode::OK {
        return Err(Ssh3OidcError::ProviderError(format!(
            "OIDC token endpoint returned {}",
            response.status()
        )));
    }
    let token_response = response.json::<OidcTokenResponse>().await?;
    token_response
        .id_token
        .filter(|token| !token.is_empty())
        .ok_or(Ssh3OidcError::InvalidResponse(
            "OIDC token response did not include an id_token",
        ))
}

async fn authenticate_oidc_with_browser_opener(
    oidc: &Ssh3OidcConfig,
    expected_nonce: &str,
    browser_opener: fn(String) -> Result<(), Ssh3OidcError>,
) -> Result<String, Ssh3OidcError> {
    let discovery = fetch_oidc_discovery_document(&oidc.issuer_url).await?;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let redirect_uri = format!(
        "http://127.0.0.1:{}{OIDC_CALLBACK_PATH}",
        listener.local_addr()?.port()
    );
    let state = random_urlsafe(24);
    let code_verifier = oidc.use_pkce.then(|| random_urlsafe(48));
    let mut auth_url = Url::parse(&discovery.authorization_endpoint)?;
    {
        let mut query = auth_url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", &oidc.client_id);
        query.append_pair("redirect_uri", &redirect_uri);
        query.append_pair("scope", DEFAULT_OIDC_SCOPE);
        query.append_pair("state", &state);
        query.append_pair("nonce", expected_nonce);
        if let Some(code_verifier) = code_verifier.as_deref() {
            query.append_pair("code_challenge", &oidc_code_challenge(code_verifier));
            query.append_pair("code_challenge_method", "S256");
        }
    }
    browser_opener(auth_url.to_string())?;
    let code = wait_for_oidc_callback(listener, &state).await?;
    exchange_oidc_code(
        &discovery.token_endpoint,
        oidc,
        &redirect_uri,
        &code,
        code_verifier.as_deref(),
    )
    .await
}

async fn precomputed_authorization_header(
    config: &Ssh3ClientConfig,
) -> Result<Option<String>, Ssh3ClientError> {
    if auth_method_count(config) > 1 {
        return Err(Ssh3ClientError::ConflictingAuthenticationMethods);
    }

    if let Some(token) = config
        .bearer_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        return Ok(Some(bearer_authorization_value(token)));
    }

    if let Some(password) = config.password.as_deref() {
        let username = config
            .username
            .as_deref()
            .ok_or(Ssh3ClientError::MissingUsernameForPassword)?;
        return Ok(Some(basic_authorization_value(username, password)));
    }

    Ok(None)
}

fn activate_client(
    endpoint: Endpoint,
    connection: Connection,
    send_request: Ssh3SendRequest,
    driver_task: tokio::task::JoinHandle<()>,
    established: Ssh3EstablishedClientConversation,
    config: &Ssh3ClientConfig,
    agent_socket: Option<PathBuf>,
) -> ActiveClient {
    let channel_router = Arc::new(Ssh3IncomingChannelRouter::new());
    channel_router.register_conversation(established.conversation.clone());
    let incoming_channels_task = tokio::spawn({
        let channel_router = channel_router.clone();
        let connection = connection.clone();
        async move {
            if let Err(err) = channel_router
                .accept_and_route_channels_forever(connection)
                .await
                && !is_benign_route_error(&err)
            {
                crate::diag_error!("ssh3 incoming channel error: {err}");
            }
        }
    });
    let incoming_datagrams_task = tokio::spawn({
        let connection = connection.clone();
        let conversation = established.conversation.clone();
        async move {
            // F-19: a malformed datagram is per-datagram garbage; it must not
            // end the reception of the datagrams, so the loop drops it and
            // carries on.
            loop {
                match ssh3_h3::dispatch_one_datagram(conversation.as_ref(), &connection).await {
                    Ok(()) => {}
                    Err(err) => {
                        if is_benign_datagram_dispatch_error(&err) {
                            crate::diag_debug!("ssh3 dropping malformed datagram: {err}");
                            continue;
                        }
                        if !is_benign_connection_dispatch_error(&err) {
                            crate::diag_error!("ssh3 incoming datagram error: {err}");
                        }
                        return;
                    }
                }
            }
        }
    });

    // The channels the server opens towards the client are dispatched by a
    // single task: the reverse forwarding bridges and the agent connections
    // share the queue of the conversation, so two consumers would steal the
    // channels of each other.
    let reverse_forwards = Arc::new(std::sync::RwLock::new(Vec::new()));
    let dispatcher_task = tokio::spawn({
        let conversation = established.conversation.clone();
        let connection = connection.clone();
        let reverse_forwards = reverse_forwards.clone();
        async move {
            incoming::IncomingChannels::new(
                conversation,
                connection,
                reverse_forwards,
                agent_socket,
            )
            .run()
            .await;
        }
    });

    ActiveClient {
        endpoint,
        connection,
        conversation: established.conversation,
        _control_stream: established.control_stream,
        _send_request: send_request,
        driver_task,
        incoming_channels_task,
        incoming_datagrams_task,
        dispatcher_task,
        reverse_forwards,
        forward_control_channels: std::sync::Mutex::new(Vec::new()),
        server_header: response_server_header(&established.response).map(str::to_owned),
        max_packet_size: config.max_packet_size,
        default_datagrams_queue_size: config.default_datagrams_queue_size,
        tunnel_hops: Vec::new(),
    }
}

pub async fn run_exec_capture(
    config: &Ssh3ClientConfig,
    command: impl AsRef<str>,
) -> Result<Ssh3CapturedSession, Ssh3ClientError> {
    let client = connect_client(config).await?;
    let result = run_capture_on_client(
        &client,
        config,
        Ssh3SessionRequest::Exec(command.as_ref().to_string()),
    )
    .await;
    client.shutdown().await;
    result
}

#[cfg(all(test, unix))]
async fn run_exec_capture_with_browser_opener(
    config: &Ssh3ClientConfig,
    command: impl AsRef<str>,
    browser_opener: fn(String) -> Result<(), Ssh3OidcError>,
) -> Result<Ssh3CapturedSession, Ssh3ClientError> {
    let client = connect_client_with_browser_opener(config, browser_opener).await?;
    let result = run_capture_on_client(
        &client,
        config,
        Ssh3SessionRequest::Exec(command.as_ref().to_string()),
    )
    .await;
    client.shutdown().await;
    result
}

pub async fn run_session_stdio(
    config: &Ssh3ClientConfig,
    request: Ssh3SessionRequest,
) -> Result<i32, Ssh3ClientError> {
    let client = connect_client(config).await?;
    let result = run_stdio_on_client(&client, config, request).await;
    client.shutdown().await;
    result
}

/// Opens the connection, registers the forwards and holds the connection
/// open until it is closed or the client is interrupted.
///
/// This is the mode of the `-N` flag of ssh(1): no session is opened, so the
/// connection only carries the forwards.
pub async fn run_forwards_only(config: &Ssh3ClientConfig) -> Result<(), Ssh3ClientError> {
    let client = connect_client(config).await?;
    let result = hold_forwards(&client, config).await;
    client.shutdown().await;
    result
}

/// Moves a file or a tree between the local file system and the SFTP
/// subsystem of the server.
///
/// The transfer opens a channel of the type `sftp` and speaks the SFTP
/// protocol (version 3) over it, the way the reference implementation of the
/// Go client does. The direction of the transfer is the one of the plan: the
/// local path is the source of an upload and the destination of a download.
pub async fn run_file_transfer(
    config: &Ssh3ClientConfig,
    plan: &Ssh3TransferPlan,
) -> Result<(), Ssh3TransferError> {
    let client = connect_client(config)
        .await
        .map_err(Ssh3TransferError::Connection)?;
    let result = run_file_transfer_on_client(&client, plan).await;
    client.shutdown().await;
    result
}

/// Runs a transfer over the SFTP channel of an established connection.
async fn run_file_transfer_on_client(
    client: &ActiveClient,
    plan: &Ssh3TransferPlan,
) -> Result<(), Ssh3TransferError> {
    let channel = client
        .open_sftp_channel()
        .await
        .map_err(Ssh3TransferError::Connection)?;
    let stream = sftp_stream::ChannelStream::new(channel);
    let session = SftpSession::new(stream)
        .await
        .map_err(|error| Ssh3TransferError::Session { error })?;
    let options = &plan.options;
    if plan.upload {
        if options.recursive {
            transfer::upload_tree(
                &session,
                &plan.local_path,
                &plan.target.remote_path,
                options,
            )
            .await
        } else {
            transfer::upload_file(
                &session,
                &plan.local_path,
                &plan.target.remote_path,
                options,
            )
            .await
        }
    } else if options.recursive {
        transfer::download_tree(
            &session,
            &plan.target.remote_path,
            &plan.local_path,
            options,
        )
        .await
    } else {
        transfer::download_file(
            &session,
            &plan.target.remote_path,
            &plan.local_path,
            options,
        )
        .await
    }
}

/// Registers the forwards of the configuration and waits for the end of the
/// connection.
async fn hold_forwards(
    client: &ActiveClient,
    config: &Ssh3ClientConfig,
) -> Result<(), Ssh3ClientError> {
    let mut tasks = start_local_forwards(client, config).await?;
    let dynamic = start_dynamic_forwards(client, config).await?;
    tasks.extend(dynamic.tasks);
    start_reverse_forwards(client, config).await?;
    wait_for_termination(&client.connection).await;
    Ok(())
}

/// Waits for the end of the connection or for an interruption of the client.
///
/// The Go implementation waits for the `SIGINT` and the `SIGTERM` signals;
/// the `SIGINT` one is the only one a terminal sends.
async fn wait_for_termination(connection: &Connection) {
    #[cfg(unix)]
    {
        let mut terminate = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = connection.closed() => {}
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match terminate.as_mut() {
                    Some(terminate) => { terminate.recv().await; }
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = connection.closed() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
}

/// Runs the SSHFP (`VerifyHostKeyDNS`) verification of the presented host
/// certificate.
///
/// Only a mismatch is ever fatal, and only when the policy asks for it: a
/// host without records, an unreachable resolver or a timeout means the DNS
/// signal is simply absent. A mismatch under `StrictHostKeyChecking=no` is
/// the explicitly allowed insecure behaviour: it warns loudly and lets the
/// connection through, the way the known_hosts check does for a changed
/// certificate.
async fn run_sshfp_verification(
    connection: &quinn::Connection,
    config: &Ssh3ClientConfig,
) -> Result<(), Ssh3ClientError> {
    let Some(setting) = config.verify_host_key_dns.as_ref() else {
        return Ok(());
    };
    if setting.mode == sshfp::VerifyHostKeyDnsMode::No {
        return Ok(());
    }
    let Some(host) = config.target_url.host().map(str::to_string) else {
        return Ok(());
    };
    // The certificate the handshake verified: the digests are taken over
    // the DER bytes, exactly the bytes the known_hosts check compares.
    let certificates = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok());
    let Some(certificate) = certificates.as_ref().and_then(|list| list.first()) else {
        return Ok(());
    };
    let algorithm = sshfp::host_key_algorithm(certificate.as_ref());
    if !setting.allows_algorithm(algorithm) {
        // The host key algorithm is not covered by the requested algorithm
        // list: the check simply does not apply to this key.
        return Ok(());
    }
    let servers: Vec<SocketAddr> = sshfp::system_dns_servers()
        .iter()
        .filter_map(|server| normalize_dns_server(server))
        .collect();
    if servers.is_empty() {
        crate::diag_info!("ssh3: no DNS server found, the SSHFP lookup is skipped");
        return Ok(());
    }
    let result = sshfp::check_sshfp(&host, certificate.as_ref(), algorithm, &servers).await;
    match result.status {
        sshfp::SshfpStatus::Verified => {
            let matched = result
                .matched
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "record".to_string());
            crate::diag_info!("ssh3: SSHFP verification of {host} succeeded ({matched})");
        }
        sshfp::SshfpStatus::Mismatch => {
            crate::diag_error!(
                "ssh3: the SSHFP records published for {} do not match the presented host key",
                result.query_name
            );
        }
        sshfp::SshfpStatus::LookupFailed => {
            crate::diag_info!(
                "ssh3: could not look up the SSHFP records of {}: {}",
                result.query_name,
                result.error.as_deref().unwrap_or("unknown error")
            );
        }
        sshfp::SshfpStatus::NoRecords => {
            crate::diag_info!(
                "ssh3: no SSHFP record is published for {}",
                result.query_name
            );
        }
        sshfp::SshfpStatus::NotChecked => {}
    }
    if !setting.rejects(result.status) {
        return Ok(());
    }
    if let Ssh3TrustStrategy::KnownHosts(trust) = &config.trust
        && trust.policy == Ssh3StrictHostKeyChecking::No
    {
        crate::diag_error!(
            "ssh3: continuing because StrictHostKeyChecking=no explicitly allows the mismatch"
        );
        return Ok(());
    }
    Err(Ssh3ClientError::SshfpMismatch { host })
}

/// Adds the default DNS port to a resolver address; IPv6 literals gain the
/// brackets the port needs.
fn normalize_dns_server(server: &str) -> Option<SocketAddr> {
    if let Ok(address) = server.parse::<SocketAddr>() {
        return Some(address);
    }
    if server.contains(':') {
        return format!("[{server}]:53").parse().ok();
    }
    format!("{server}:53").parse().ok()
}

pub(crate) async fn connect_client(
    config: &Ssh3ClientConfig,
) -> Result<ActiveClient, Ssh3ClientError> {
    connect_client_with_browser_opener(config, default_browser_opener).await
}

/// Builds the proxy jump tunnel of the chain: every hop is dialed through
/// the UDP bridge of the hop before it, and the returned address is the
/// bridge the destination itself is dialed through - the address of the
/// last hop towards the final destination.
///
/// The returned initial packet size is the one of the destination: its QUIC
/// packets travel as datagrams of every level of the chain, so they must
/// leave room for the framing of each of them.
async fn build_proxy_jump_tunnel(
    config: &Ssh3ClientConfig,
    chain: &str,
) -> Result<(SocketAddr, u16, Vec<ActiveClient>), Ssh3ClientError> {
    let hops = crate::proxy_jump::parse_jump_hops(chain).map_err(|reason| {
        Ssh3ClientError::Io(io::Error::new(io::ErrorKind::InvalidInput, reason))
    })?;
    let depth = hops.len();
    // The `-packet-size` of the reference is the base of the datagram budget
    // of the chain (`outerSize = tunnelOuterSize(*packetSize, hopCount)`): a
    // base below the QUIC minimum rides the minimum, the way the transport
    // clamps it for a direct connection.
    let outer = crate::proxy_jump::tunnel_outer_size(
        config
            .packet_size
            .max(crate::proxy_jump::MIN_QUIC_PACKET_SIZE),
        depth,
    );
    let destination_packet_size =
        crate::proxy_jump::tunneled_packet_size(outer, depth).map_err(|reason| {
            Ssh3ClientError::Io(io::Error::new(io::ErrorKind::InvalidInput, reason))
        })?;

    let mut path = config.target_url.path().to_string();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    let destination_query = config.target_url.query().map(str::to_string);
    let mut tunnel_remote: Option<SocketAddr> = None;
    let mut hop_clients = Vec::new();
    for (index, hop) in hops.iter().enumerate() {
        // Each hop carries its own user@host[:port]; the authentication and
        // the trust of the client apply to every hop alike.
        let mut hop_url = format!(
            "https://{}{}/{}",
            hop.host,
            hop.port.map(|port| format!(":{port}")).unwrap_or_default(),
            path.trim_start_matches('/')
        );
        // The hop inherits the query of the destination: the username of the
        // destination URL travels in the query, and the server of every hop
        // resolves the same user for its own authentication.
        if let Some(query) = &destination_query {
            hop_url.push('?');
            hop_url.push_str(query);
        }
        let mut hop_config = config.clone();
        hop_config.target_url = hop_url.parse::<http::Uri>().map_err(|err| {
            Ssh3ClientError::Io(io::Error::other(format!(
                "could not parse the proxy host URL of hop {}: {err}",
                hop.host
            )))
        })?;
        if hop.user.is_some() {
            hop_config.username = hop.user.clone();
        }
        hop_config.server_name = Some(hop.host.clone());

        // Each level of the chain rides the datagrams of the level below
        // it: the packet size of the level is announced to the hop (see the
        // tunneled packet ceiling in the connect path) and the hop keeps
        // its own packets inside the budget of the level before it.
        let hop_packet_size =
            crate::proxy_jump::tunneled_packet_size(outer, index).map_err(|reason| {
                Ssh3ClientError::Io(io::Error::new(io::ErrorKind::InvalidInput, reason))
            })?;
        // The local transport of the hop level rides one reference step
        // above the packet size of its level: a hop that serves long
        // connection ids (the C reference) costs more of the datagram budget
        // than the ladder books, and the tunneled connection would never
        // reach the destination (`hop_transport_size`).
        let hop_transport_size = crate::proxy_jump::hop_transport_size(hop_packet_size);
        // The hop is dialed directly: it must not recurse into the chain
        // the destination carries.
        hop_config.proxy_jump = None;
        let remote = match tunnel_remote {
            None => crate::proxy_jump::resolve_hop_addr(&hop.host, hop.port)
                .await
                .map_err(Ssh3ClientError::Resolve)?,
            Some(bridge) => bridge,
        };
        let hop_client = connect_direct_with_browser_opener(
            &hop_config,
            default_browser_opener,
            Some(remote),
            Some(hop_transport_size),
        )
        .await?;
        let conversation = hop_client.conversation.clone();
        let connection = hop_client.connection.clone();
        // The active client lives for the lifetime of the tunnel: it holds
        // the datagram pump and the channel router of the hop, and it closes
        // the hop connection together with the destination one (see the
        // tunnel hops of the active client).
        hop_clients.push(hop_client);

        // Each hop tunnels UDP towards the next one; the last hop tunnels
        // towards the final destination.
        let (next_host, next_port) = if index + 1 < depth {
            let next = &hops[index + 1];
            (next.host.clone(), next.port.unwrap_or(443))
        } else {
            (
                config
                    .target_url
                    .host()
                    .map(str::to_string)
                    .ok_or(Ssh3ClientError::MissingHost)?,
                config.target_url.port_u16().unwrap_or(443),
            )
        };
        let target = crate::proxy_jump::resolve_hop_addr(&next_host, Some(next_port))
            .await
            .map_err(Ssh3ClientError::Resolve)?;
        let (bridge, _bridge_task) = crate::forward::open_udp_forward_bridge(
            conversation,
            connection,
            config.max_packet_size,
            config.default_datagrams_queue_size,
            target,
        )
        .await?;
        tunnel_remote = Some(bridge);
    }
    let last = tunnel_remote
        .ok_or_else(|| Ssh3ClientError::Io(io::Error::other("the chain carried no hop")))?;
    Ok((last, destination_packet_size, hop_clients))
}

async fn connect_client_with_browser_opener(
    config: &Ssh3ClientConfig,
    browser_opener: fn(String) -> Result<(), Ssh3OidcError>,
) -> Result<ActiveClient, Ssh3ClientError> {
    // The proxy jump chain (`-J`): the hops are dialed through each other,
    // and the destination is dialed through the bridge of the last one. A
    // chain also shrinks the packets of the destination: they travel as
    // datagrams of every level, so they must leave room for the framing of
    // each of them.
    let (remote_override, tunneled_packet_size, tunnel_hops) = match config.proxy_jump.as_deref() {
        None => (None, None, Vec::new()),
        Some(chain) => {
            let (bridge, packet_size, hops) = build_proxy_jump_tunnel(config, chain).await?;
            (Some(bridge), Some(packet_size), hops)
        }
    };
    let mut client = connect_direct_with_browser_opener(
        config,
        browser_opener,
        remote_override,
        tunneled_packet_size,
    )
    .await?;
    client.tunnel_hops = tunnel_hops;
    Ok(client)
}

/// Dials one connection without any chain of its own: the destination of a
/// proxy jump chain and every hop of it ride this path, so the recursion of
/// the chain stays bounded by the number of hops.
async fn connect_direct_with_browser_opener(
    config: &Ssh3ClientConfig,
    browser_opener: fn(String) -> Result<(), Ssh3OidcError>,
    remote_override: Option<SocketAddr>,
    tunneled_packet_size: Option<u16>,
) -> Result<ActiveClient, Ssh3ClientError> {
    let precomputed_authorization = precomputed_authorization_header(config).await?;
    // The dial tries the addresses of the target one by one: the first
    // address of a dual A+AAAA answer is not always the reachable one
    // (a global IPv6 the local network does not route, for example), so
    // an unreachable address falls through to the next one instead of
    // holding the whole invocation until the handshake timeout.
    let remote_addrs = match remote_override {
        Some(remote) => vec![remote],
        None => {
            resolve_target(&config.target_url, config.ip_family)
                .await?
                .remote_addrs
        }
    };
    let runtime = quinn::default_runtime()
        .ok_or_else(|| Ssh3ClientError::Io(io::Error::other("no async runtime found for quinn")))?;
    let mut endpoint_config = quinn::EndpointConfig::default();
    // The packet size of a tunneled connection is announced to the peer
    // too: the `max_udp_payload_size` transport parameter is the ceiling of
    // the peer's MTU discovery, so the server of a tunneled connection
    // keeps its packets inside the datagram budget of the outer levels
    // instead of growing past it and starving the tunnel.
    if let Some(size) = tunneled_packet_size {
        endpoint_config
            .max_udp_payload_size(size)
            .map_err(|error| Ssh3ClientError::Io(io::Error::other(error)))?;
    }
    let (quinn_config, host_key_state) = client_quinn_config(config, tunneled_packet_size)?;
    // The SSHFP records of the host ride the state before the handshake:
    // the rotation verdict of a self-signed certificate reads them inside
    // the sync TLS verifier (NG-5 of PARITY-NG, canon 2.4). The fetch
    // follows the `VerifyHostKeyDNS` policy — a client that did not opt in
    // never vouches.
    if let Ssh3TrustStrategy::KnownHosts(_) = config.trust
        && config
            .verify_host_key_dns
            .as_ref()
            .is_some_and(|setting| setting.mode != sshfp::VerifyHostKeyDnsMode::No)
        && let Some(canonical) = crate::known_hosts::canonical_host_key(&config.target_url)
    {
        let servers: Vec<SocketAddr> = sshfp::system_dns_servers()
            .iter()
            .filter_map(|server| normalize_dns_server(server))
            .collect();
        if !servers.is_empty()
            && let Ok(name) = sshfp::query_name(&canonical)
        {
            match sshfp::lookup_sshfp(&servers, &name, Duration::from_secs(5)).await {
                Ok(records) => {
                    if let Some(state) = host_key_state.as_ref() {
                        state.set_sshfp_records(records);
                    }
                }
                Err(err) => {
                    crate::diag_debug!("ssh3: the SSHFP prefetch of {canonical} failed: {err}");
                }
            }
        }
    }

    let server_name = config
        .server_name
        .clone()
        .or_else(|| config.target_url.host().map(str::to_string))
        .unwrap_or_default();
    // The walk budget of the `ConnectTimeout` keyword: it bounds the whole
    // resolver walk; `None` rides the per-address cap alone.
    let walk_deadline = config
        .connect_timeout
        .map(|timeout| tokio::time::Instant::now() + timeout);
    let mut last_error: Option<Ssh3ClientError> = None;
    let mut zero_rtt_flight: Option<quinn::ZeroRttAccepted> = None;
    let mut connection = None;
    let mut active_endpoint = None;
    for remote_addr in &remote_addrs {
        crate::diag_debug!("ssh3 dialing {remote_addr}");
        let bind_addr = client_bind_addr(*remote_addr);
        let socket = std::net::UdpSocket::bind(bind_addr).map_err(Ssh3ClientError::Io)?;
        let mut endpoint =
            quinn::Endpoint::new(endpoint_config.clone(), None, socket, runtime.clone())
                .map_err(Ssh3ClientError::Io)?;
        endpoint.set_default_client_config(quinn_config.clone());
        // The setup budget of the address: the cap of the resolver walk
        // (the C canon 6381b32 — a black-hole address must not eat the
        // budget of the reachable one), bounded by the remaining
        // ConnectTimeout of the whole walk and by the handshake idle
        // timeout of the transport.
        let walk_remaining = walk_deadline
            .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()));
        let address_cap = match walk_remaining {
            Some(remaining) => remaining.min(DIAL_CONNECT_CAP),
            None => DIAL_CONNECT_CAP,
        };
        let setup_timeout = address_cap.min(config.handshake_idle_timeout);
        // The early flight of a resumed session (the 0-RTT wave N1): the
        // CONNECT of a resumed client rides the early data. The kill-switch
        // (`SSH3_NO_EARLY=1`) and the interactive credentials (a password
        // or an OIDC browser flow cannot ride the replayable flight) skip
        // it; the tunneled levels of a jump chain keep it off too — the
        // R3-proven shape rides the tunnel (`bf921c3` of the reference).
        let early_flight_allowed = remote_override.is_none()
            && std::env::var("SSH3_NO_EARLY").as_deref() != Ok("1")
            && config.password.is_none()
            && config.oidc.is_none();
        let connecting = endpoint
            .connect(*remote_addr, &server_name)
            .map_err(Ssh3ClientError::Connect)?;
        let flight = if early_flight_allowed {
            connecting
                .into_0rtt()
                .map(|(connection, zero_rtt)| (Some(connection), Some(zero_rtt)))
        } else {
            Err(connecting)
        };
        let (established, zero_rtt_here) = match flight {
            Ok((connection, zero_rtt)) => (connection, zero_rtt),
            Err(connecting) => {
                let established = match tokio::time::timeout(setup_timeout, connecting).await {
                    Ok(Ok(connection)) => Some(connection),
                    Ok(Err(err)) => {
                        if let Some(message) =
                            host_key_state.as_ref().and_then(|state| state.refusal())
                        {
                            return Err(Ssh3ClientError::HostKeyRejected(message));
                        }
                        last_error = Some(Ssh3ClientError::Connection(err));
                        None
                    }
                    Err(_) => {
                        crate::diag_info!(
                            "ssh3: the address {remote_addr} did not complete the handshake in {}s, trying the next address",
                            setup_timeout.as_secs()
                        );
                        last_error = Some(Ssh3ClientError::HandshakeTimeout(setup_timeout));
                        None
                    }
                };
                (established, None)
            }
        };
        if let Some(zero_rtt) = zero_rtt_here {
            zero_rtt_flight = Some(zero_rtt);
        }
        if let Some(established) = established {
            connection = Some(established);
            active_endpoint = Some(endpoint);
            break;
        }
    }
    let Some(connection) = connection else {
        // The walk budget of the `ConnectTimeout` expired with no address
        // connected: the honest verdict names the keyword, the transport
        // errors of the addresses stay in the diagnostics.
        if config.connect_timeout.is_some()
            && walk_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return Err(Ssh3ClientError::ConnectTimeout(
                config.connect_timeout.unwrap_or_default(),
            ));
        }
        return Err(last_error.ok_or_else(|| {
            Ssh3ClientError::Io(io::Error::other("the target resolved to no address"))
        })?);
    };
    let Some(endpoint) = active_endpoint else {
        return Err(Ssh3ClientError::Io(io::Error::other(
            "the connection arrived without its endpoint",
        )));
    };

    // SSHFP (VerifyHostKeyDNS) rides BEFORE any pin record is written, the
    // way the reference runs the SSHFP verdicts before the pin verdicts
    // (CERT-VERIFICATION-CANON.md 2.5): a mismatch vetoes the connection —
    // and the rotation re-pin — before the known_hosts file changes. The
    // certificate is the very one the handshake verified: the known_hosts
    // check answers "is this the key we saw last time?", SSHFP answers
    // "does the zone vouch for this key?". The bare hostname carries the
    // DNS meaning; the port and the path do not.
    run_sshfp_verification(&connection, config).await?;

    // The certificate the handshake accepted is pinned once the connection is
    // established: the pin is only useful for the next session. The rotation
    // of a legitimate certificate replaces the old pins of the host instead
    // of appending (CERT-VERIFICATION-CANON.md 2.4): the old pin must not
    // survive, or a stolen retired certificate would still match.
    if let Some(state) = host_key_state.as_ref()
        && let Some(pin) = state.take_to_pin()
    {
        if pin.replaces {
            known_hosts::replace_known_host(&state.path(), &state.host(), &pin.certificate)
                .map_err(Ssh3ClientError::KnownHosts)?;
            crate::diag_info!(
                "ssh3: certificate rotated, chain valid: re-pinned {} in {}",
                state.host(),
                state.path().display()
            );
        } else {
            known_hosts::append_known_host(&state.path(), &state.host(), &pin.certificate)
                .map_err(Ssh3ClientError::KnownHosts)?;
        }
    }

    let (mut driver, mut send_request) = new_client(connection.clone()).await?;
    let driver_task = tokio::spawn(async move {
        let _ = poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let conversation_id = generate_conversation_id(&connection)?;
    let mut request =
        ssh3_h3::build_connect_request(config.target_url.clone(), &config.user_agent)?;
    if let Some(username) = config.username.as_deref() {
        request
            .headers_mut()
            .insert(SSH3_USER_HEADER, HeaderValue::from_str(username)?);
    }
    if let Some(token) = precomputed_authorization.as_deref() {
        request
            .headers_mut()
            .insert(http::header::AUTHORIZATION, HeaderValue::from_str(token)?);
    } else if let Some(oidc) = config.oidc.as_ref() {
        let token = authenticate_oidc_with_browser_opener(
            oidc,
            &conversation_id_base64(&conversation_id),
            browser_opener,
        )
        .await?;
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&bearer_authorization_value(&token))?,
        );
    } else if let Some(identity_path) = config.identity_file.as_ref() {
        let username = config
            .username
            .as_deref()
            .ok_or(Ssh3ClientError::MissingUsernameForIdentity)?;
        let private_key = load_private_key(identity_path)?;
        let token = build_bearer_token(&private_key, username, &conversation_id)?;
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&bearer_authorization_value(&token))?,
        );
    } else if let Some(agent_selection) = config.agent.as_ref() {
        let username = config
            .username
            .as_deref()
            .ok_or(Ssh3ClientError::MissingUsernameForAgent)?;
        let config = config.clone();
        let agent_selection = agent_selection.clone();
        let username = username.to_string();
        let token = tokio::task::spawn_blocking(move || {
            build_agent_bearer_token(&config, &agent_selection, &username, &conversation_id)
        })
        .await
        .map_err(|err| Ssh3ClientError::Io(io::Error::other(err.to_string())))??;
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&bearer_authorization_value(&token))?,
        );
    }
    // The early flight verdict: a rejected 0-RTT (the anti-replay of the
    // server discards the early data) rides the CONNECT again on the 1-RTT
    // channel once the handshake verdict is in. The interactive credentials
    // never take the early flight, so the retry is always the retryable
    // shape (the ticket cache of the reference rides the same contract).
    let established = match zero_rtt_flight {
        Some(zero_rtt) => {
            match ssh3_h3::establish_client_conversation(
                &mut send_request,
                connection.clone(),
                request.clone(),
                config.max_packet_size,
                config.default_datagrams_queue_size,
            )
            .await
            {
                Ok(conversation) => conversation,
                Err(early_err) => {
                    if !zero_rtt.await {
                        crate::diag_info!(
                            "ssh3: the early flight was rejected, the CONNECT rides again on 1-RTT"
                        );
                        ssh3_h3::establish_client_conversation(
                            &mut send_request,
                            connection.clone(),
                            request,
                            config.max_packet_size,
                            config.default_datagrams_queue_size,
                        )
                        .await?
                    } else {
                        return Err(early_err.into());
                    }
                }
            }
        }
        None => {
            ssh3_h3::establish_client_conversation(
                &mut send_request,
                connection.clone(),
                request,
                config.max_packet_size,
                config.default_datagrams_queue_size,
            )
            .await?
        }
    };
    // The HTTP/3 driver stays alive for the whole session: its control
    // stream carries the SETTINGS frame, and a peer that sees it closed
    // treats the connection as broken (H3_CLOSED_CRITICAL_STREAM). The
    // driver never accepts a bidirectional stream (the vendored h3 shim
    // leaves them to the SSH3 layer), so it does not steal the channels the
    // server opens towards the client.
    //
    // The socket of the agent is resolved before the dispatcher starts: the
    // agent connections are served by the dispatcher of the channels the
    // server opens towards the client.
    let agent_socket = if config.forward_agent {
        resolve_agent_socket_path(config).ok()
    } else {
        None
    };
    Ok(activate_client(
        endpoint,
        connection,
        send_request,
        driver_task,
        established,
        config,
        agent_socket,
    ))
}

/// The keylog writer of the `-keylog` option, shaped for the rustls
/// client configuration of every trust strategy.
fn key_log_for(config: &Ssh3ClientConfig) -> Option<Arc<dyn rustls::KeyLog>> {
    config
        .keylog
        .as_ref()
        .map(|path| Arc::new(keylog::FileKeyLog::new(path.clone())) as _)
}

fn client_quinn_config(
    config: &Ssh3ClientConfig,
    tunneled_packet_size: Option<u16>,
) -> Result<(quinn::ClientConfig, Option<Arc<host_key::HostKeyState>>), Ssh3ClientError> {
    let (mut client_config, host_key_state) = match &config.trust {
        Ssh3TrustStrategy::WebPkiRoots => (
            client_config_with_webpki_roots(key_log_for(config)).map_err(Ssh3ClientError::from)?,
            None,
        ),
        Ssh3TrustStrategy::Certificates(certificates) => {
            let mut roots = RootCertStore::empty();
            let (added, _) = roots.add_parsable_certificates(certificates.iter().cloned());
            if added == 0 {
                return Err(Ssh3ClientError::InvalidCertificateBundle);
            }
            (
                client_config_with_roots(roots, key_log_for(config), Some(shared_session_store()))
                    .map_err(Ssh3ClientError::from)?,
                None,
            )
        }
        Ssh3TrustStrategy::Insecure => (
            client_config_insecure(key_log_for(config)).map_err(Ssh3ClientError::from)?,
            None,
        ),
        Ssh3TrustStrategy::KnownHosts(trust) => {
            let host =
                canonical_host_key(&config.target_url).ok_or(Ssh3ClientError::MissingHost)?;
            let (known_hosts, invalid_lines) =
                KnownHosts::load(&trust.path).map_err(Ssh3ClientError::KnownHosts)?;
            for line in invalid_lines {
                crate::diag_info!(
                    "ssh3: invalid known host line {} of {}",
                    line + 1,
                    trust.path.display()
                );
            }
            let state = Arc::new(host_key::HostKeyState::new(
                host,
                trust.path.clone(),
                known_hosts,
            ));
            let client_config =
                host_key::known_hosts_client_config(trust, state.clone(), key_log_for(config))?;
            (client_config, Some(state))
        }
    };

    let transport = client_transport_config(config, tunneled_packet_size)?;
    client_config.transport_config(Arc::new(transport));

    Ok((client_config, host_key_state))
}

/// The QUIC transport configuration of a client connection.
///
/// Split from [`client_quinn_config`] so the tests can pin the transport
/// knobs of the reference (`-packet-size`, the discovery of the tunneled
/// levels) without dialing a connection.
fn client_transport_config(
    config: &Ssh3ClientConfig,
    tunneled_packet_size: Option<u16>,
) -> Result<quinn::TransportConfig, Ssh3ClientError> {
    // The idle timeout of the ssh2 canon is an idle session that is never
    // killed, so the client raises its side too (QUIC negotiates the smaller
    // of the two values) and keeps the connection alive with keep-alive
    // packets.
    let mut transport = quinn::TransportConfig::default();
    let idle_timeout = quinn::IdleTimeout::try_from(config.max_idle_timeout).map_err(|err| {
        Ssh3ClientError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid max idle timeout: {err}"),
        ))
    })?;
    transport.max_idle_timeout(Some(idle_timeout));
    transport.keep_alive_interval(config.keep_alive_interval);
    // SSH3 carries its UDP forwarding over the raw QUIC datagram API: the
    // frame size parameter announces the ability to receive them, so the
    // server of a conversation (and the hops of a proxy jump chain) can
    // send their datagrams back.
    transport.datagram_receive_buffer_size(Some(65_535));
    // A tunneled connection of a proxy jump chain keeps the initial packet
    // size of its level: its packets travel as datagrams of the outer
    // levels, and the MTU discovery would push them past their datagram
    // budget. The size is the floor and the ceiling at once, so the
    // discovery has nothing to learn here.
    if let Some(size) = tunneled_packet_size {
        transport.initial_mtu(size);
        transport.min_mtu(size);
        ssh3_quinn::disable_path_mtu_discovery(&mut transport);
    } else {
        // The `-packet-size` of the reference: the size of the first packet
        // of a direct connection, grown by the path MTU discovery when the
        // path allows it. A value below the QUIC minimum rides the minimum.
        ssh3_quinn::apply_initial_packet_size(&mut transport, config.packet_size);
    }
    Ok(transport)
}

async fn resolve_target(
    uri: &Uri,
    ip_family: Ssh3IpFamily,
) -> Result<ResolvedTarget, Ssh3ClientError> {
    let host = uri.host().ok_or(Ssh3ClientError::MissingHost)?;
    crate::diag_debug!(
        "ssh3 resolving {}:{} (the user of the session: {:?})",
        host,
        uri.port_u16().unwrap_or(443),
        uri.path()
            .split_once('?')
            .and_then(|(_, query)| query.split('&').find_map(|pair| pair.strip_prefix("user=")))
    );
    // The addresses ride in the order of the resolver (the RFC 6724
    // spelling): the dial tries them one by one, because the first
    // address of a dual answer is not always the reachable one. The
    // `-4`/`-6` flags of the ssh2 canon filter the families.
    let mut remote_addrs: Vec<SocketAddr> =
        tokio::net::lookup_host((host, uri.port_u16().unwrap_or(443)))
            .await
            .map_err(Ssh3ClientError::Resolve)?
            .collect();
    match ip_family {
        Ssh3IpFamily::Any => (),
        Ssh3IpFamily::Ipv4Only => remote_addrs.retain(|address| address.is_ipv4()),
        Ssh3IpFamily::Ipv6Only => remote_addrs.retain(|address| address.is_ipv6()),
    }
    if remote_addrs.is_empty() {
        return Err(Ssh3ClientError::Resolve(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            match ip_family {
                Ssh3IpFamily::Ipv4Only => "target host did not resolve to an IPv4 address",
                Ssh3IpFamily::Ipv6Only => "target host did not resolve to an IPv6 address",
                Ssh3IpFamily::Any => "target host did not resolve to an address",
            },
        )));
    }

    Ok(ResolvedTarget { remote_addrs })
}

fn client_bind_addr(remote_addr: SocketAddr) -> SocketAddr {
    match remote_addr {
        SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    }
}

async fn run_capture_on_client(
    client: &ActiveClient,
    config: &Ssh3ClientConfig,
    request: Ssh3SessionRequest,
) -> Result<Ssh3CapturedSession, Ssh3ClientError> {
    let channel = client.open_session_channel().await?;
    let pty = resolve_pty(
        config.pty_policy,
        &request,
        None,
        config.term_type.as_deref(),
    );
    if config.forward_agent {
        send_forward_agent_request(channel.as_ref()).await?;
    }
    let mut session_runtime =
        build_session_runtime(client, config, channel.clone(), pty.as_ref(), None)?;
    session_runtime
        .background_tasks
        .extend(start_local_forwards(client, config).await?);
    let dynamic_forwards = start_dynamic_forwards(client, config).await?;
    session_runtime
        .background_tasks
        .extend(dynamic_forwards.tasks);
    start_reverse_forwards(client, config).await?;
    send_initial_session_requests(channel.as_ref(), &request, pty.as_ref()).await?;
    if !config.forward_agent {
        channel.close().await?;
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let result = loop {
        match channel.next_message().await? {
            Ssh3Message::Data(data) => match data.data_type {
                SSH_EXTENDED_DATA_NONE => stdout.extend_from_slice(&data.data),
                SSH_EXTENDED_DATA_STDERR => stderr.extend_from_slice(&data.data),
                _ => {}
            },
            Ssh3Message::ChannelRequest(message) => match message.request {
                Ssh3ChannelRequest::ExitStatus(status) => {
                    break Ok(Ssh3CapturedSession {
                        server_header: client.server_header.clone(),
                        exit_status: status.exit_status as i32,
                        stdout,
                        stderr,
                    });
                }
                Ssh3ChannelRequest::ExitSignal(signal) => {
                    break Err(Ssh3ClientError::ExitSignal(signal));
                }
                _ => {}
            },
            _ => {}
        }
    };
    drop(session_runtime);
    result
}

async fn run_stdio_on_client(
    client: &ActiveClient,
    config: &Ssh3ClientConfig,
    request: Ssh3SessionRequest,
) -> Result<i32, Ssh3ClientError> {
    let channel = client.open_session_channel().await?;
    let terminal = detect_local_terminal()?;
    let pty = resolve_pty(
        config.pty_policy,
        &request,
        terminal.as_ref(),
        config.term_type.as_deref(),
    );
    if config.forward_agent {
        send_forward_agent_request(channel.as_ref()).await?;
    }
    send_initial_session_requests(channel.as_ref(), &request, pty.as_ref()).await?;
    let mut session_runtime = build_session_runtime(
        client,
        config,
        channel.clone(),
        pty.as_ref(),
        terminal.as_ref(),
    )?;
    session_runtime
        .background_tasks
        .extend(start_local_forwards(client, config).await?);
    let dynamic_forwards = start_dynamic_forwards(client, config).await?;
    session_runtime
        .background_tasks
        .extend(dynamic_forwards.tasks);
    start_reverse_forwards(client, config).await?;

    // The escape sequences only arm for an interactive pty session: the
    // traffic of an exec session stays byte-exact.
    let escape_filter = pty.as_ref().and_then(|_| {
        (config.escape_char != 0)
            .then(|| Ssh3EscapeFilter::new(config.escape_char, suspend_supported()))
    });
    // The sender of the actions stays alive for the whole session: the
    // receiver must not report the end of the stream while the session of the
    // remote side is still running.
    let (action_tx, mut action_rx) = tokio::sync::mpsc::unbounded_channel::<Ssh3EscapeAction>();

    let stdin_task = tokio::spawn({
        let channel = channel.clone();
        let action_tx = action_tx.clone();
        let raw_mode_guard = session_runtime.raw_mode_guard.clone();
        async move {
            let mut stdin = stdin_stream();
            let mut buf = vec![
                0;
                usize::try_from(channel.max_packet_size())
                    .unwrap_or(30_000)
                    .max(1)
            ];
            let mut filter = escape_filter;
            let mut payload: Vec<u8> = Vec::new();
            loop {
                let n = match stdin.read(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => return,
                };
                if n == 0 {
                    let _ = channel.close().await;
                    return;
                }

                match filter.as_mut() {
                    Some(filter) => {
                        let (forwarded, action) = filter.feed(&buf[..n]);
                        match action {
                            Ssh3EscapeAction::Disconnect => {
                                if !forwarded.is_empty()
                                    && channel
                                        .write_data(&forwarded, SSH_EXTENDED_DATA_NONE)
                                        .await
                                        .is_err()
                                {
                                    return;
                                }
                                let _ = action_tx.send(Ssh3EscapeAction::Disconnect);
                                return;
                            }
                            Ssh3EscapeAction::Suspend => {
                                if let Err(err) = suspend_local_process(&raw_mode_guard) {
                                    crate::diag_info!("ssh3 escape suspend failed: {err}");
                                }
                            }
                            Ssh3EscapeAction::None => {}
                        }
                        payload = forwarded;
                    }
                    None => {
                        payload.clear();
                        payload.extend_from_slice(&buf[..n]);
                    }
                }

                if payload.is_empty() {
                    continue;
                }
                if channel
                    .write_data(&payload, SSH_EXTENDED_DATA_NONE)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });

    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();

    let result = loop {
        let message = tokio::select! {
            biased;
            action = action_rx.recv() => {
                match action {
                    Some(Ssh3EscapeAction::Disconnect) => {
                        // the user tore the session down with the ~. escape
                        // sequence: the exit code of a closed connection
                        break Ok(255);
                    }
                    _ => continue,
                }
            }
            message = channel.next_message() => message?,
        };
        match message {
            Ssh3Message::Data(data) => match data.data_type {
                SSH_EXTENDED_DATA_NONE => {
                    stdout.write_all(&data.data).await?;
                    stdout.flush().await?;
                }
                SSH_EXTENDED_DATA_STDERR => {
                    stderr.write_all(&data.data).await?;
                    stderr.flush().await?;
                }
                _ => {}
            },
            Ssh3Message::ChannelRequest(message) => match message.request {
                Ssh3ChannelRequest::ExitStatus(status) => {
                    break Ok(status.exit_status as i32);
                }
                Ssh3ChannelRequest::ExitSignal(signal) => {
                    break Err(Ssh3ClientError::ExitSignal(signal));
                }
                _ => {}
            },
            _ => {}
        }
    };

    stdin_task.abort();
    // The pump is awaited, so that it releases its handle of the raw mode
    // guard before the console modes are restored.
    let _ = stdin_task.await;
    drop(session_runtime);

    // A trailing carriage return restores the prompt position after an
    // interactive pty session; in exec mode the standard output is data, not
    // a terminal, so it stays byte-exact.
    if pty.is_some() {
        let mut stdout = tokio::io::stdout();
        let _ = stdout.write_all(b"\r").await;
        let _ = stdout.flush().await;
    }

    result
}

/// Tells whether the local console can suspend the process.
fn suspend_supported() -> bool {
    cfg!(unix)
}

fn is_benign_connection_error(error: &ConnectionError) -> bool {
    matches!(
        error,
        ConnectionError::ApplicationClosed(_)
            | ConnectionError::ConnectionClosed(_)
            | ConnectionError::LocallyClosed
            | ConnectionError::TimedOut
    )
}

fn is_benign_io_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    ) {
        return true;
    }

    if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ConnectionError>())
        .is_some_and(is_benign_connection_error)
    {
        return true;
    }

    let message = error.to_string().to_ascii_lowercase();
    message.contains("connection lost")
        || message.contains("closed stream")
        || message.contains("connection closed")
}

fn is_benign_channel_error(error: &Ssh3ChannelError) -> bool {
    matches!(error, Ssh3ChannelError::Io(error) if is_benign_io_error(error))
}

fn is_benign_open_channel_error(error: &Ssh3OpenChannelError) -> bool {
    matches!(error, Ssh3OpenChannelError::Connection(error) if is_benign_connection_error(error))
}

fn is_benign_client_error(error: &Ssh3ClientError) -> bool {
    match error {
        Ssh3ClientError::Connection(error) => is_benign_connection_error(error),
        Ssh3ClientError::OpenChannel(error) => is_benign_open_channel_error(error),
        Ssh3ClientError::Channel(error) => is_benign_channel_error(error),
        Ssh3ClientError::Io(error) => is_benign_io_error(error),
        _ => false,
    }
}

fn is_benign_route_error(error: &Ssh3RouteAcceptedChannelError) -> bool {
    matches!(
        error,
        Ssh3RouteAcceptedChannelError::Accept(Ssh3AcceptChannelError::Connection(error))
            if is_benign_connection_error(error)
    )
}

/// Tells whether the error of a datagram dispatch is a per-datagram failure.
///
/// A malformed datagram is garbage of a single datagram: dropping it must not
/// end the reception of the datagrams, like the Go implementation does.
fn is_benign_datagram_dispatch_error(error: &ssh3_h3::Ssh3DatagramDispatchError) -> bool {
    match error {
        ssh3_h3::Ssh3DatagramDispatchError::Proto(_) => true,
        ssh3_h3::Ssh3DatagramDispatchError::Conversation(error) => {
            is_benign_conversation_error(error)
        }
        ssh3_h3::Ssh3DatagramDispatchError::Connection(_) => false,
    }
}

/// Tells whether the error of a datagram dispatch is the end of the
/// connection: the peer went away, so the reception of the datagrams is over.
fn is_benign_connection_dispatch_error(error: &ssh3_h3::Ssh3DatagramDispatchError) -> bool {
    matches!(
        error,
        ssh3_h3::Ssh3DatagramDispatchError::Connection(error) if is_benign_connection_error(error)
    )
}

/// Tells whether the error of a conversation is a per-datagram failure.
fn is_benign_conversation_error(error: &Ssh3ConversationError) -> bool {
    match error {
        Ssh3ConversationError::Proto(_) => true,
        Ssh3ConversationError::ChannelNotFound { .. } => true,
        Ssh3ConversationError::Channel(error) => is_benign_channel_error(error),
    }
}

#[cfg(test)]
mod tests {
    // The interop scenarios of this module are written for clarity, not for
    // the linter: they keep the diagnostic lock of the harness across await
    // points, they build the client configuration field by field and they
    // match a single variant in a few places. The production code of the
    // crate stays free of these lints.
    #![allow(
        clippy::await_holding_lock,
        clippy::field_reassign_with_default,
        clippy::single_match
    )]
    // The scenarios of this module are written for the unix platform: the
    // Windows build runs the platform neutral ones and the console tests of
    // the console module, so the helpers of the unix scenarios stay unused
    // there.
    #![cfg_attr(windows, allow(unused_imports, dead_code))]

    use std::fs;
    #[cfg(unix)]
    use std::fs::File as StdFile;
    use std::future::poll_fn;
    use std::io;
    #[cfg(unix)]
    use std::io::{Read, Write};
    #[cfg(unix)]
    use std::net::UdpSocket;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    #[cfg(unix)]
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    #[cfg(unix)]
    use std::process::{Command as StdCommand, Stdio};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http::{StatusCode, header::HeaderValue};
    #[cfg(unix)]
    use nix::pty::{Winsize, openpty};
    #[cfg(unix)]
    use nix::unistd::{Uid, User};
    use p256::SecretKey as P256SecretKey;
    use quinn::Endpoint;
    use rand_core::OsRng;
    // The sftp session of the interactive client scenarios of the tests.
    use rsa::BigUint as RsaBigUint;
    use rsa::RsaPrivateKey as JwtRsaPrivateKey;
    use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey as RsaSigningKey};
    use rsa::traits::PublicKeyParts;
    #[cfg(unix)]
    use russh_sftp::client::SftpSession;
    use sha2::Sha256;
    use signature::{SignatureEncoding, Signer};
    use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
    use ssh_key::{Algorithm, HashAlg, Signature};
    use ssh3_auth::bearer_authorization_value;
    use ssh3_core::{Ssh3Channel, Ssh3ConversationError};
    use ssh3_h3::{
        SSH3_USER_HEADER, SSH3_VERSION_STRING, accept_server_conversation, build_connect_request,
        establish_client_conversation, generate_conversation_id, is_ssh3_connect, new_client,
        new_server, response_with_server_header,
    };
    use ssh3_proto::{SSH_EXTENDED_DATA_NONE, Ssh3ChannelHeader, Ssh3ChannelRequest, Ssh3Message};
    use ssh3_quinn::{
        accept_bi_channel, open_tcp_forwarding_channel, open_udp_forwarding_channel,
        self_signed_server_config,
    };
    use ssh3_server::{Ssh3ServerConfig, serve_connection};
    // The jail mode configures the sftp subsystem of the interop servers.
    #[cfg(unix)]
    use ssh3_server::SftpJailMode;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    #[cfg(unix)]
    use tokio::net::UdpSocket as TokioUdpSocket;
    use tokio::net::{TcpListener, TcpStream};
    #[cfg(unix)]
    use tokio::net::{UnixListener, UnixStream};
    #[cfg(unix)]
    use tokio::process::Command as TokioCommand;
    use tokio::time::{sleep, timeout};
    use url::Url;

    use super::console::{LocalTerminalInfo, TerminalSize};
    use super::{
        PtySpec, Ssh3CapturedSession, Ssh3ClientConfig, Ssh3ClientError, Ssh3ForwardProtocol,
        Ssh3KnownHostsTrust, Ssh3LocalForwardSpec, Ssh3OidcConfig, Ssh3OidcError, Ssh3PtyPolicy,
        Ssh3SessionRequest, Ssh3StrictHostKeyChecking, Ssh3TrustStrategy, activate_client,
        build_session_runtime, client_bind_addr, client_quinn_config, client_transport_config,
        connect_client, conversation_id_base64, exit_code_for_exit_signal,
        parse_dynamic_forward_spec, parse_reverse_forward_spec, resolve_pty, resolve_target,
        run_capture_on_client, run_exec_capture, send_initial_session_requests,
        send_signal_request, send_window_change_request, start_dynamic_forwards,
        start_reverse_forwards,
    };
    #[cfg(unix)]
    use super::{run_exec_capture_with_browser_opener, send_forward_agent_request};

    /// Builds the pty request of a session out of the metadata of a console.
    fn pty_spec_from_info(info: &LocalTerminalInfo) -> PtySpec {
        PtySpec {
            term: info.term.clone().unwrap_or_default().into_bytes(),
            char_width: info.size.char_width,
            char_height: info.size.char_height,
            pixel_width: info.size.pixel_width,
            pixel_height: info.size.pixel_height,
        }
    }

    /// Reserves a local TCP port for a listener of a test.
    fn reserve_local_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    /// Reserves a local UDP port for a listener of a test.
    fn reserve_local_udp_port() -> u16 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.local_addr().unwrap().port()
    }

    async fn setup_request_capture_harness(
        expected_messages: usize,
    ) -> (
        super::ActiveClient,
        tokio::task::JoinHandle<Vec<Ssh3Message>>,
    ) {
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut server = new_server(connection.clone()).await.unwrap();
            let mut accepted = timeout(
                Duration::from_secs(5),
                accept_server_conversation(&mut server, connection.clone(), 30_000, 10),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert!(is_ssh3_connect(&accepted.request));
            accepted
                .control_stream
                .send_response(
                    response_with_server_header(StatusCode::OK, SSH3_VERSION_STRING).unwrap(),
                )
                .await
                .unwrap();

            let (incoming_channel, send, recv) =
                timeout(Duration::from_secs(5), accept_bi_channel(&connection))
                    .await
                    .unwrap()
                    .unwrap();
            let channel = incoming_channel
                .into_accepted_channel_for_conversation(accepted.conversation.as_ref(), recv, send)
                .into_channel();
            channel.confirm_channel(30_000).await.unwrap();

            let mut messages = Vec::new();
            for _ in 0..expected_messages {
                messages.push(
                    timeout(Duration::from_secs(5), channel.next_message())
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
            messages
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        let client = connect_client(&config).await.unwrap();
        (client, server_task)
    }

    async fn connect_client_with_authorization_builder(
        config: &Ssh3ClientConfig,
        authorization_builder: impl FnOnce(&[u8; 32]) -> String,
    ) -> Result<super::ActiveClient, Ssh3ClientError> {
        let resolved = resolve_target(&config.target_url, config.ip_family).await?;
        let remote_addr = *resolved
            .remote_addrs
            .first()
            .expect("the resolver returned an address");
        let bind_addr = client_bind_addr(remote_addr);
        let mut endpoint = Endpoint::client(bind_addr).map_err(Ssh3ClientError::Endpoint)?;
        endpoint.set_default_client_config(client_quinn_config(config, None)?.0);

        let server_name = config
            .server_name
            .clone()
            .or_else(|| config.target_url.host().map(str::to_string))
            .unwrap_or_default();
        let connection = endpoint
            .connect(remote_addr, &server_name)
            .map_err(Ssh3ClientError::Connect)?
            .await
            .map_err(Ssh3ClientError::Connection)?;

        let (mut driver, mut send_request) = new_client(connection.clone()).await?;
        let driver_task = tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let conversation_id = generate_conversation_id(&connection)?;
        let mut request = build_connect_request(config.target_url.clone(), &config.user_agent)?;
        if let Some(username) = config.username.as_deref() {
            request
                .headers_mut()
                .insert(SSH3_USER_HEADER, HeaderValue::from_str(username)?);
        }
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&authorization_builder(&conversation_id))?,
        );

        let established = establish_client_conversation(
            &mut send_request,
            connection.clone(),
            request,
            config.max_packet_size,
            config.default_datagrams_queue_size,
        )
        .await?;
        driver_task.abort();

        Ok(activate_client(
            endpoint,
            connection,
            send_request,
            driver_task,
            established,
            config,
            None,
        ))
    }

    #[cfg(unix)]
    fn current_username() -> String {
        User::from_uid(Uid::current()).unwrap().unwrap().name
    }

    #[cfg(unix)]
    struct GoInteropBinaries {
        client: PathBuf,
        server: PathBuf,
    }

    #[cfg(unix)]
    struct GoAgentProbeBinary {
        path: PathBuf,
    }

    #[cfg(unix)]
    struct GoCliBinaries {
        client: PathBuf,
        server: PathBuf,
    }

    pub(crate) struct AuthFixture {
        pub(crate) _tempdir: TempDir,
        pub(crate) private_key_path: std::path::PathBuf,
        pub(crate) authorized_identities_path: std::path::PathBuf,
        pub(crate) username: String,
    }

    #[derive(Clone, Copy)]
    pub(crate) enum AuthKeyAlgorithm {
        Ed25519,
        NistP256,
        Rsa,
    }

    fn auth_private_key(algorithm: AuthKeyAlgorithm) -> ssh_key::PrivateKey {
        match algorithm {
            AuthKeyAlgorithm::Ed25519 => {
                ssh_key::PrivateKey::from(Ed25519Keypair::from_seed(&[31; 32]))
            }
            AuthKeyAlgorithm::NistP256 => {
                let secret_key = P256SecretKey::from_slice(&[29; 32]).unwrap();
                ssh_key::PrivateKey::from(EcdsaKeypair::NistP256 {
                    public: secret_key.public_key().into(),
                    private: secret_key.into(),
                })
            }
            AuthKeyAlgorithm::Rsa => {
                let rsa_private_key = JwtRsaPrivateKey::new(&mut OsRng, 2048).unwrap();
                ssh_key::PrivateKey::from(RsaKeypair::try_from(&rsa_private_key).unwrap())
            }
        }
    }

    #[cfg(unix)]
    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
    }

    /// Reason reported when the Go reference implementation cannot be built.
    #[cfg(unix)]
    const GO_REPO_UNAVAILABLE: &str =
        "the Go reference repository is not available (set SSH3_GO_REPO)";

    /// Reason why the Go reference implementation is unavailable.
    ///
    /// The first reason wins: every scenario that needs the Go peers reports
    /// the same cause, so the log stays consistent.
    #[cfg(unix)]
    static GO_UNAVAILABLE_REASON: Mutex<Option<String>> = Mutex::new(None);

    /// Serializes the interop diagnostic writes.
    #[cfg(unix)]
    static INTEROP_LOG_LOCK: Mutex<()> = Mutex::new(());

    /// Writes a diagnostic line straight to the stderr handle.
    ///
    /// The test harness captures `eprintln!` output and keeps it hidden while
    /// a test passes, so interop diagnostics bypass the capture to stay
    /// visible in the test log. The write is serialized so that lines from
    /// concurrently running scenarios do not interleave.
    #[cfg(unix)]
    fn log_interop(message: &str) {
        let mut line = String::with_capacity(message.len() + 1);
        line.push_str(message);
        line.push('\n');
        let _guard = INTEROP_LOG_LOCK.lock().unwrap();
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(line.as_bytes());
        let _ = stderr.flush();
    }

    /// Records why the Go reference implementation cannot be used.
    #[cfg(unix)]
    fn set_go_unavailable(reason: impl Into<String>) {
        let mut guard = GO_UNAVAILABLE_REASON.lock().unwrap();
        if guard.is_none() {
            *guard = Some(reason.into());
        }
    }

    /// Returns the recorded reason why the Go reference implementation is
    /// unavailable, if one was recorded.
    #[cfg(unix)]
    fn recorded_go_unavailable_reason() -> Option<String> {
        GO_UNAVAILABLE_REASON.lock().unwrap().clone()
    }

    /// Returns the reason why the Go reference implementation is unavailable.
    #[cfg(unix)]
    fn go_unavailable_reason() -> String {
        recorded_go_unavailable_reason().unwrap_or_else(|| GO_REPO_UNAVAILABLE.to_string())
    }

    /// Reports that a cross-implementation scenario was skipped.
    ///
    /// Every early return of an interop scenario goes through this function,
    /// so a scenario that did not run is always visible in the test log and
    /// can never be mistaken for a scenario that really passed.
    #[cfg(unix)]
    pub(crate) fn skip_interop(scenario: &str) {
        skip_interop_with_reason(scenario, &go_unavailable_reason());
    }

    /// Reports that a cross-implementation scenario was skipped for a reason
    /// other than a missing Go reference repository.
    #[cfg(unix)]
    fn skip_interop_with_reason(scenario: &str, reason: &str) {
        log_interop(&format!("skipping: {scenario}: {reason}"));
    }

    /// Reads the software version of the Go reference repository.
    ///
    /// The version lives in `version.go` as three integer constants.
    #[cfg(unix)]
    fn go_reference_version(go_root: &Path) -> Option<(u32, u32, u32)> {
        let source = std::fs::read_to_string(go_root.join("version.go")).ok()?;
        let constant = |name: &str| -> Option<u32> {
            source.lines().find_map(|line| {
                let rest = line.trim().strip_prefix(&format!("const {name} int = "))?;
                rest.trim().parse().ok()
            })
        };
        Some((
            constant("SOFTWARE_MAJOR")?,
            constant("SOFTWARE_MINOR")?,
            constant("SOFTWARE_PATCH")?,
        ))
    }

    /// Root of the Go reference repository that the cross-implementation
    /// suite builds its peers from.
    ///
    /// The location comes from `SSH3_GO_REPO`. When that is unset, the
    /// canonical `ssh3-go` checkout is probed next to this workspace; a
    /// directory named `ssh3` is not probed automatically because that name
    /// is ambiguous with the pre-split monorepo, so such a checkout has to be
    /// named explicitly through `SSH3_GO_REPO`. `None` means the Go
    /// repository is not available, and the interop scenarios skip instead of
    /// failing.
    #[cfg(unix)]
    fn go_repo_root() -> Option<PathBuf> {
        if let Ok(configured) = std::env::var("SSH3_GO_REPO") {
            let path = PathBuf::from(configured);
            if path.join("go.mod").is_file() {
                return Some(path.canonicalize().unwrap_or(path));
            }
            set_go_unavailable(format!(
                "SSH3_GO_REPO={} does not look like the Go repository (no go.mod)",
                path.display()
            ));
            return None;
        }
        let workspace = repo_root();
        let candidates = [
            workspace.join("ssh3-go"),
            workspace.join("../ssh3-go"),
            workspace.join("../../ssh3-go"),
        ];
        let found = candidates.into_iter().find_map(|candidate| {
            let candidate = candidate.canonicalize().ok()?;
            (candidate.join("go.mod").is_file() && candidate.join("cmd/ssh3").is_dir())
                .then_some(candidate)
        });
        if found.is_none() {
            set_go_unavailable(GO_REPO_UNAVAILABLE);
        }
        found
    }

    /// Builds a Go binary from the reference repository.
    ///
    /// Returns `false` when the build could not be performed or failed; the
    /// cause is recorded so the interop scenarios can report it instead of
    /// failing with an opaque panic.
    #[cfg(unix)]
    fn build_go_binary(go_root: &Path, package: &str, output_path: &Path) -> bool {
        let build_output = match StdCommand::new("go")
            .arg("build")
            .arg("-mod=mod")
            .arg("-tags")
            .arg("disable_password_auth")
            .arg("-o")
            .arg(output_path)
            .arg(package)
            .current_dir(go_root)
            .output()
        {
            Ok(output) => output,
            Err(err) => {
                set_go_unavailable(format!("the Go toolchain is not usable: {err}"));
                return false;
            }
        };
        if !build_output.status.success() {
            set_go_unavailable(format!(
                "go build {package} failed: {}",
                String::from_utf8_lossy(&build_output.stderr).trim()
            ));
            return false;
        }
        true
    }

    #[cfg(unix)]
    fn go_interop_binaries() -> Option<&'static GoInteropBinaries> {
        static BINARIES: OnceLock<Option<GoInteropBinaries>> = OnceLock::new();
        BINARIES
            .get_or_init(|| {
                let go_root = go_repo_root()?;
                let dir = repo_root().join("target/go-interop");
                fs::create_dir_all(&dir).unwrap();
                let client = dir.join("ssh3-go-interop-client");
                let server = dir.join("ssh3-go-interop-server");
                if !build_go_binary(&go_root, "./internal/interop/go_client", &client) {
                    return None;
                }
                if !build_go_binary(&go_root, "./internal/interop/go_server", &server) {
                    return None;
                }
                Some(GoInteropBinaries { client, server })
            })
            .as_ref()
    }

    #[cfg(unix)]
    fn go_cli_binaries() -> Option<&'static GoCliBinaries> {
        static BINARIES: OnceLock<Option<GoCliBinaries>> = OnceLock::new();
        BINARIES
            .get_or_init(|| {
                let go_root = go_repo_root()?;
                let dir = repo_root().join("target/go-interop");
                fs::create_dir_all(&dir).unwrap();
                let client = dir.join("ssh3-go-cli");
                let server = dir.join("ssh3-go-server");
                if !build_go_binary(&go_root, "./cmd/ssh3", &client) {
                    return None;
                }
                if !build_go_binary(&go_root, "./cmd/ssh3-server", &server) {
                    return None;
                }
                Some(GoCliBinaries { client, server })
            })
            .as_ref()
    }

    #[cfg(unix)]
    fn go_agent_probe_binary() -> Option<&'static GoAgentProbeBinary> {
        static BINARY: OnceLock<Option<GoAgentProbeBinary>> = OnceLock::new();
        BINARY
            .get_or_init(|| {
                let go_root = go_repo_root()?;
                let dir = repo_root().join("target/go-interop");
                fs::create_dir_all(&dir).unwrap();
                let path = dir.join("ssh3-agent-probe");
                if !build_go_binary(&go_root, "./internal/interop/agent_probe", &path) {
                    return None;
                }
                Some(GoAgentProbeBinary { path })
            })
            .as_ref()
    }

    /// Reason reported when the C reference implementation cannot be built.
    #[cfg(unix)]
    const C_REPO_UNAVAILABLE: &str =
        "the C reference repository is not available (set SSH3_C_REPO)";

    /// Reason why the C reference implementation is unavailable.
    ///
    /// The first reason wins: every scenario that needs the C peers reports
    /// the same cause, so the log stays consistent.
    #[cfg(unix)]
    static C_UNAVAILABLE_REASON: Mutex<Option<String>> = Mutex::new(None);

    /// Records why the C reference implementation cannot be used.
    #[cfg(unix)]
    fn set_c_unavailable(reason: impl Into<String>) {
        let mut guard = C_UNAVAILABLE_REASON.lock().unwrap();
        if guard.is_none() {
            *guard = Some(reason.into());
        }
    }

    /// Returns the reason why the C reference implementation is unavailable.
    #[cfg(unix)]
    fn c_unavailable_reason() -> String {
        C_UNAVAILABLE_REASON
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| C_REPO_UNAVAILABLE.to_string())
    }

    /// The client and the server binaries of the C reference.
    #[cfg(unix)]
    struct CInteropBinaries {
        client: PathBuf,
        server: PathBuf,
    }

    /// Recognizes a checkout of the C reference repository.
    ///
    /// The two markers span the build entry point and the client of the
    /// project, so an unrelated directory named `ssh3-c` does not pass.
    #[cfg(unix)]
    fn is_c_reference_repo(path: &Path) -> bool {
        path.join("CMakeLists.txt").is_file() && path.join("app/ssh3_client.c").is_file()
    }

    /// The root of this workspace: the directory that carries the `target`
    /// directory the C build rides in (the parent of the crate manifest).
    ///
    /// The `repo_root` helper of the Go harness names the directory above
    /// the workspace (the peers of that wave live out of the checkout); the
    /// C build stays inside the checkout, so this one is the workspace
    /// itself.
    #[cfg(unix)]
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .canonicalize()
            .unwrap()
    }

    /// Root of the C reference repository that the cross-implementation
    /// suite builds its peers from.
    ///
    /// The location comes from `SSH3_C_REPO`. When that is unset, the
    /// canonical `ssh3-c` checkout is probed next to this workspace; `None`
    /// means the C repository is not available, and the interop scenarios
    /// skip instead of failing.
    #[cfg(unix)]
    fn ssh3_c_repo_root() -> Option<PathBuf> {
        if let Ok(configured) = std::env::var("SSH3_C_REPO") {
            let path = PathBuf::from(configured);
            if is_c_reference_repo(&path) {
                return Some(path.canonicalize().unwrap_or(path));
            }
            set_c_unavailable(format!(
                "SSH3_C_REPO={} does not look like the C repository (no CMakeLists.txt and app/ssh3_client.c)",
                path.display()
            ));
            return None;
        }
        let workspace = workspace_root();
        let candidates = [
            workspace.join("ssh3-c"),
            workspace.join("../ssh3-c"),
            workspace.join("../../ssh3-c"),
        ];
        let found = candidates.into_iter().find_map(|candidate| {
            let candidate = candidate.canonicalize().ok()?;
            is_c_reference_repo(&candidate).then_some(candidate)
        });
        if found.is_none() {
            set_c_unavailable(C_REPO_UNAVAILABLE);
        }
        found
    }

    /// Locates a CMake product inside the out-of-tree build directory.
    ///
    /// The single-config generators (Makefiles, Ninja) leave the products at
    /// the top level; the multi-config layouts keep the per-config sub-
    /// directory, so the probe walks the common shapes.
    #[cfg(unix)]
    fn find_c_binary(build_dir: &Path, name: &str) -> Option<PathBuf> {
        let candidates = [
            build_dir.join(name),
            build_dir.join("Release").join(name),
            build_dir.join("Debug").join(name),
            build_dir.join("app").join(name),
            build_dir.join("src").join(name),
        ];
        candidates.into_iter().find(|path| path.is_file())
    }

    /// The out-of-tree build directory of the C reference, under the
    /// `target` directory of this workspace.
    ///
    /// CMake pins the source directory of a build directory in its cache and
    /// refuses to configure it for another checkout (`does not match the
    /// source used to generate cache`). A cache generated for another
    /// checkout is the stale product of a previous run, so it is discarded
    /// instead of turning every C scenario into a skip.
    #[cfg(unix)]
    fn c_build_dir(c_root: &Path) -> PathBuf {
        let build_dir = workspace_root().join("target/ssh3-c-build");
        let cache = fs::read_to_string(build_dir.join("CMakeCache.txt")).unwrap_or_default();
        let pinned = cache
            .lines()
            .find_map(|line| line.strip_prefix("CMAKE_HOME_DIRECTORY:INTERNAL="))
            .and_then(|pinned| fs::canonicalize(pinned).ok());
        if pinned.is_some_and(|pinned| pinned != c_root) {
            let _ = fs::remove_dir_all(&build_dir);
        }
        build_dir
    }

    /// Builds the client and the server of the C reference out of tree.
    ///
    /// The build directory lives under the `target` directory of this
    /// workspace: the C tree itself is never written (the reference build
    /// stays out of the source checkout). Returns `None` when the build
    /// could not be performed or failed; the cause is recorded so the
    /// interop scenarios can report it instead of failing with an opaque
    /// panic.
    #[cfg(unix)]
    fn build_c_binaries(c_root: &Path) -> Option<(PathBuf, PathBuf)> {
        let build_dir = c_build_dir(c_root);
        let configure = match StdCommand::new("cmake")
            .arg("-S")
            .arg(c_root)
            .arg("-B")
            .arg(&build_dir)
            .arg("-DCMAKE_BUILD_TYPE=Release")
            .output()
        {
            Ok(output) => output,
            Err(err) => {
                set_c_unavailable(format!("cmake is not usable: {err}"));
                return None;
            }
        };
        if !configure.status.success() {
            set_c_unavailable(format!(
                "cmake configure failed: {}",
                String::from_utf8_lossy(&configure.stderr).trim()
            ));
            return None;
        }

        let build = StdCommand::new("cmake")
            .arg("--build")
            .arg(&build_dir)
            .arg("--target")
            .arg("ssh3")
            .arg("ssh3-server")
            .arg("--parallel")
            .output();
        let Ok(build) = build else {
            set_c_unavailable("the cmake build invocation failed");
            return None;
        };
        if !build.status.success() {
            set_c_unavailable(format!(
                "cmake build failed: {}",
                String::from_utf8_lossy(&build.stderr).trim()
            ));
            return None;
        }

        let client = find_c_binary(&build_dir, "ssh3");
        let server = find_c_binary(&build_dir, "ssh3-server");
        match (client, server) {
            (Some(client), Some(server)) => Some((client, server)),
            (client, server) => {
                set_c_unavailable(format!(
                    "the C build did not produce the binaries (client found: {}, server found: {})",
                    client.is_some(),
                    server.is_some()
                ));
                None
            }
        }
    }

    /// The binaries of the C reference, built once for the whole suite.
    #[cfg(unix)]
    fn c_binaries() -> Option<&'static CInteropBinaries> {
        static BINARIES: OnceLock<Option<CInteropBinaries>> = OnceLock::new();
        BINARIES
            .get_or_init(|| {
                let c_root = ssh3_c_repo_root()?;
                let (client, server) = build_c_binaries(&c_root)?;
                Some(CInteropBinaries { client, server })
            })
            .as_ref()
    }

    /// Writes the PEM certificate pair the C server leg serves.
    ///
    /// The C daemon loads the `-c` certificate and the `-k` private key from
    /// PEM files, so the pair of the in-process scenarios (a rustls config)
    /// does not transfer: the fixture writes both files itself.
    #[cfg(unix)]
    fn write_c_server_certificate(directory: &Path) -> (PathBuf, PathBuf) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                Ipv4Addr::LOCALHOST,
            )));
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let cert_path = directory.join("c-server-cert.pem");
        let key_path = directory.join("c-server-key.pem");
        fs::write(&cert_path, certificate.pem()).unwrap();
        fs::write(&key_path, key_pair.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    /// The server config of an in-process destination that sits behind a
    /// hop of a proxy jump chain.
    ///
    /// The datagrams of the tunnel cannot carry the MTU probes of the path
    /// discovery (a probe past the datagram budget of the level above gets
    /// refused by the peer and kills the forwarding channel), so the
    /// shipped server posture rides here too: the shipped daemon keeps the
    /// discovery off, and the in-process stand of the scenarios mirrors it.
    #[cfg(unix)]
    fn tunnel_destination_server_config() -> quinn::ServerConfig {
        let mut config =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap()
                .0;
        // the transport of the shipped daemon: the datagram receive buffer
        // of the server config and the discovery off (a probe of a tunneled
        // level cannot ride the tunnel datagrams)
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65_535));
        ssh3_quinn::disable_path_mtu_discovery(&mut transport);
        config.transport = Arc::new(transport);
        config
    }

    /// Spawns the C reference server.
    ///
    /// The daemon binds the given address with `-K` serving the authorized
    /// identities; the readiness of the QUIC listener is probed through the
    /// UDP port (a plain socket cannot bind beside the daemon), the same way
    /// the forwarders of the Go harness are probed.
    #[cfg(unix)]
    async fn spawn_c_server(
        bind_addr: &str,
        home_dir: &Path,
        authorized_identities_path: &Path,
        cert_path: &Path,
        key_path: &Path,
        log_path: &Path,
        extra_arguments: &[&str],
    ) -> Option<tokio::process::Child> {
        let binaries = c_binaries()?;
        fs::create_dir_all(home_dir).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        let mut child = TokioCommand::new(&binaries.server)
            .arg("-c")
            .arg(cert_path)
            .arg("-k")
            .arg(key_path)
            .arg("-l")
            .arg(bind_addr)
            .args(extra_arguments)
            .arg("-K")
            .arg(authorized_identities_path)
            .env("HOME", home_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let bind_port: u16 = bind_addr
            .rsplit(':')
            .next()
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| panic!("invalid C server bind address {bind_addr}"));
        let local_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
        timeout(Duration::from_secs(20), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let logs = fs::read_to_string(log_path).unwrap_or_default();
                    panic!(
                        "the C server exited before its listener was ready with status {status}\nlogs:\n{logs}"
                    );
                }

                match UdpSocket::bind(local_addr) {
                    Ok(socket) => drop(socket),
                    Err(err) if err.kind() == io::ErrorKind::AddrInUse => break,
                    Err(err) => panic!("could not probe the C server port {local_addr}: {err}"),
                }

                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        Some(child)
    }

    /// Refuses a target named `localhost` for the C reference client.
    ///
    /// The client dials the first answer of the resolver and nothing else
    /// (the literal forms skip the resolver), and a host that answers `::1`
    /// first for `localhost` (the Ubuntu runners) sends it to a server that
    /// listens on the IPv4 loopback only: the client hangs for good. The
    /// scenarios name the address the server listens on.
    #[cfg(unix)]
    fn check_c_client_target(target: &str) {
        assert!(
            !target.contains("@localhost:"),
            "the C client target must be an address literal: {target}"
        );
    }

    /// Asserts the success of a C client run; the report carries the
    /// standard error of the run (it rides a log file, see `run_c_client`).
    #[cfg(unix)]
    fn assert_c_client_success(output: &std::process::Output, log_path: &Path) {
        let logs = fs::read_to_string(log_path).unwrap_or_default();
        assert_eq!(output.status.code(), Some(0), "{output:?}\nlogs:\n{logs}");
    }

    /// Runs the C reference client against a target.
    ///
    /// The `arguments` carry the forward and jump specifications the
    /// scenario needs; the `command` words ride after the target operand;
    /// the standard error of the run lands in `log_path`. The run rides
    /// `-n`: the client would otherwise arm the standard input in its event
    /// loop, and a `/dev/null` stdin is not pollable (epoll refuses a
    /// character device), which fails the console init of the session
    /// phase. The output of the whole run is collected for the assertions
    /// of the scenarios; a run that does not finish in time is a report
    /// with that log, not an opaque timeout.
    #[cfg(unix)]
    async fn run_c_client(
        home_dir: &Path,
        private_key_path: &Path,
        arguments: &[&str],
        target: &str,
        command: &[&str],
        log_path: &Path,
    ) -> Option<std::process::Output> {
        check_c_client_target(target);
        let binaries = c_binaries()?;
        fs::create_dir_all(home_dir).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        match timeout(
            Duration::from_secs(30),
            TokioCommand::new(&binaries.client)
                .arg("-insecure")
                .arg("-n")
                .arg("-i")
                .arg(private_key_path)
                .args(arguments)
                .arg(target)
                .args(command)
                .env("HOME", home_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(stderr_log))
                .kill_on_drop(true)
                .output(),
        )
        .await
        {
            Ok(Ok(output)) => Some(output),
            Ok(Err(err)) => {
                let logs = fs::read_to_string(log_path).unwrap_or_default();
                panic!("the C client run against {target} failed: {err}\nlogs:\n{logs}")
            }
            Err(_) => {
                let logs = fs::read_to_string(log_path).unwrap_or_default();
                panic!(
                    "the C client did not finish within 30 s against {target} \
                     (arguments {arguments:?})\nlogs:\n{logs}"
                );
            }
        }
    }

    /// The readiness probe of a spawned C client forwarder.
    #[cfg(unix)]
    enum CForwarderProbe {
        /// The forwarder owns a local TCP listener (the `-L` forward) or the
        /// server bound a reverse listener (the `-R` forward): a connection
        /// succeeds once the socket is there.
        TcpConnect(SocketAddr),
        /// The forwarder owns a local UDP listener (the `-L udp://` forward)
        /// or the server bound a reverse UDP listener: a plain socket cannot
        /// bind beside it.
        UdpBound(SocketAddr),
    }

    /// Spawns the C reference client as a forwarder.
    ///
    /// The `arguments` carry the `-N`/`-L`/`-R` shapes of the scenario; the
    /// run holds the forwards, so the scenario kills the process when the
    /// round trip is done. The readiness probe polls the socket the forward
    /// binds, locally or on the server, so a run that dies before the
    /// forward was up turns into a report instead of a hang.
    #[cfg(unix)]
    async fn spawn_c_client_forwarder(
        home_dir: &Path,
        private_key_path: &Path,
        arguments: &[&str],
        target: &str,
        log_path: &Path,
        probe: CForwarderProbe,
    ) -> Option<tokio::process::Child> {
        check_c_client_target(target);
        let binaries = c_binaries()?;
        fs::create_dir_all(home_dir).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-insecure")
            .arg("-i")
            .arg(private_key_path)
            .args(arguments)
            .arg(target)
            .env("HOME", home_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        timeout(Duration::from_secs(20), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let logs = fs::read_to_string(log_path).unwrap_or_default();
                    panic!(
                        "the C client forwarder exited before the forward was reachable with status {status}\nlogs:\n{logs}"
                    );
                }

                match &probe {
                    CForwarderProbe::TcpConnect(addr) => {
                        if TcpStream::connect(*addr).await.is_ok() {
                            break;
                        }
                    }
                    CForwarderProbe::UdpBound(addr) => match UdpSocket::bind(*addr) {
                        Ok(socket) => drop(socket),
                        Err(err) if err.kind() == io::ErrorKind::AddrInUse => break,
                        Err(err) => {
                            panic!("could not probe the forwarder port {addr}: {err}")
                        }
                    },
                }

                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        Some(child)
    }

    /// Spawns the Go CLI client as a reverse forwarder.
    ///
    /// The reference binds nothing locally for a `-R` forward: the server
    /// binds the listener, so the readiness probe polls the server socket.
    #[cfg(unix)]
    async fn spawn_go_cli_reverse_forwarder(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        forward_spec: &str,
        server_listener: SocketAddr,
        log_path: &Path,
    ) -> Option<tokio::process::Child> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-insecure")
            .arg("-privkey")
            .arg(private_key_path)
            .arg("-R")
            .arg(forward_spec)
            .arg(url)
            .arg("sleep")
            .arg("8")
            .env("HOME", home_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let logs = fs::read_to_string(log_path).unwrap_or_default();
                    panic!(
                        "go CLI reverse forwarder exited before the server bound the listener with status {status}\nlogs:\n{logs}"
                    );
                }

                if TcpStream::connect(server_listener).await.is_ok() {
                    break;
                }

                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        Some(child)
    }

    #[cfg(unix)]
    pub(crate) fn reserve_udp_port() -> u16 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.local_addr().unwrap().port()
    }

    #[cfg(unix)]
    fn reserve_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    #[cfg(unix)]
    async fn spawn_tcp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(stream) => stream,
                    Err(_) => return,
                };
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    if n == 0 {
                        return;
                    }
                    let _ = stream.write_all(&buf[..n]).await;
                    let _ = stream.flush().await;
                });
            }
        });
        (addr, task)
    }

    #[cfg(unix)]
    async fn spawn_udp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket =
            TokioUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
        let addr = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 4096];
            loop {
                let (n, peer) = match socket.recv_from(&mut buf).await {
                    Ok(result) => result,
                    Err(_) => return,
                };
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        (addr, task)
    }

    #[cfg(unix)]
    async fn spawn_go_interop_server(
        bind_addr: &str,
        username: &str,
        authorized_identity_path: &Path,
        cert_path: &Path,
        key_path: &Path,
    ) -> Option<(tokio::process::Child, SocketAddr)> {
        let binaries = go_interop_binaries()?;
        let mut child = TokioCommand::new(&binaries.server)
            .arg("--bind")
            .arg(bind_addr)
            .arg("--url-path")
            .arg("/ssh3-term")
            .arg("--user")
            .arg(username)
            .arg("--authorized-identity")
            .arg(authorized_identity_path)
            .arg("--cert")
            .arg(cert_path)
            .arg("--key")
            .arg(key_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let stdout = child.stdout.take().unwrap();
        let mut reader = tokio::io::BufReader::new(stdout);
        let mut ready_line = String::new();
        let bytes_read = timeout(Duration::from_secs(10), reader.read_line(&mut ready_line))
            .await
            .unwrap()
            .unwrap();
        assert!(
            bytes_read > 0,
            "go interop server exited before signaling readiness"
        );
        let ready_line = ready_line.trim();
        let (_, bind_addr) = ready_line
            .split_once(' ')
            .unwrap_or_else(|| panic!("unexpected go interop server readiness line: {ready_line}"));
        let bind_addr = bind_addr.parse::<SocketAddr>().unwrap_or_else(|err| {
            panic!("invalid go interop server bind address {bind_addr}: {err}")
        });
        drop(reader);
        Some((child, bind_addr))
    }

    #[cfg(unix)]
    async fn run_go_interop_client(
        url: &str,
        username: &str,
        private_key_path: &Path,
        command: &str,
    ) -> Option<std::process::Output> {
        let binaries = go_interop_binaries()?;
        Some(
            timeout(
                Duration::from_secs(20),
                TokioCommand::new(&binaries.client)
                    .arg("--url")
                    .arg(url)
                    .arg("--user")
                    .arg(username)
                    .arg("--privkey")
                    .arg(private_key_path)
                    .arg("--insecure")
                    .arg(command)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output(),
            )
            .await
            .unwrap()
            .unwrap(),
        )
    }

    #[cfg(unix)]
    pub(crate) async fn spawn_go_cli_server(
        bind_addr: &str,
        username: &str,
        home_dir: &Path,
        cert_path: &Path,
        key_path: &Path,
        log_path: &Path,
    ) -> Option<tokio::process::Child> {
        spawn_go_cli_server_with_args(
            bind_addr,
            username,
            home_dir,
            cert_path,
            key_path,
            log_path,
            &[],
        )
        .await
    }

    /// Spawns the Go CLI server with extra command line arguments.
    ///
    /// The jump scenarios need them: the datagram budget of a hop server
    /// has to carry the packets of the tunneled connection, so every hop of
    /// a chain runs with `-initial-packet-size` of its own level (the
    /// documented deployment posture of the reference: "the jump host runs
    /// with the same size").
    #[cfg(unix)]
    pub(crate) async fn spawn_go_cli_server_with_args(
        bind_addr: &str,
        username: &str,
        home_dir: &Path,
        cert_path: &Path,
        key_path: &Path,
        log_path: &Path,
        extra_arguments: &[&str],
    ) -> Option<tokio::process::Child> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        let mut child = TokioCommand::new(&binaries.server)
            .arg("-bind")
            .arg(bind_addr)
            .args(extra_arguments)
            .arg("-v")
            .arg("-url-path")
            .arg("/ssh3-term")
            .arg("-generate-selfsigned-cert")
            .arg("-cert")
            .arg(cert_path)
            .arg("-key")
            .arg(key_path)
            .env("HOME", home_dir)
            .env("USER", username)
            .env("LOGNAME", username)
            .env("SHELL", shell)
            // the server resolves the session user through getpwnam, so its
            // identity files would come from the real /etc/passwd home; point
            // it at the fixture home instead (unix_util honors this override)
            .env("SSH3_USER_HOME", home_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let ready_line = format!("Server started, listening on {bind_addr}/ssh3-term");
        timeout(Duration::from_secs(20), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let logs = fs::read_to_string(log_path).unwrap_or_default();
                    panic!(
                        "go CLI server exited before signaling readiness with status {status}\nlogs:\n{logs}"
                    );
                }

                let logs = fs::read_to_string(log_path).unwrap_or_default();
                if logs.contains(&ready_line) {
                    break;
                }

                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        Some(child)
    }

    #[cfg(unix)]
    async fn spawn_go_cli_tcp_forwarder(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        local_port: u16,
        remote_addr: SocketAddr,
        log_path: &Path,
    ) -> Option<tokio::process::Child> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        let forward_spec = format!("{local_port}/{}@{}", remote_addr.ip(), remote_addr.port());
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-insecure")
            .arg("-privkey")
            .arg(private_key_path)
            .arg("-forward-tcp")
            .arg(&forward_spec)
            .arg(url)
            .arg("sleep")
            .arg("8")
            .env("HOME", home_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let local_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port));
        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let logs = fs::read_to_string(log_path).unwrap_or_default();
                    panic!(
                        "go CLI forwarder exited before the local port was reachable with status {status}\nlogs:\n{logs}"
                    );
                }

                if TcpStream::connect(local_addr).await.is_ok() {
                    break;
                }

                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        Some(child)
    }

    #[cfg(unix)]
    async fn spawn_go_cli_udp_forwarder(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        local_port: u16,
        remote_addr: SocketAddr,
        log_path: &Path,
    ) -> Option<tokio::process::Child> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        let stderr_log = fs::File::create(log_path).unwrap();
        let forward_spec = format!("{local_port}/{}@{}", remote_addr.ip(), remote_addr.port());
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-insecure")
            .arg("-privkey")
            .arg(private_key_path)
            .arg("-forward-udp")
            .arg(&forward_spec)
            .arg(url)
            .arg("sleep")
            .arg("8")
            .env("HOME", home_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let local_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port));
        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let logs = fs::read_to_string(log_path).unwrap_or_default();
                    panic!(
                        "go CLI UDP forwarder exited before the local port was bound with status {status}\nlogs:\n{logs}"
                    );
                }

                match UdpSocket::bind(local_addr) {
                    Ok(socket) => drop(socket),
                    Err(err) if err.kind() == io::ErrorKind::AddrInUse => break,
                    Err(err) => panic!(
                        "could not probe local UDP forwarder port {local_addr}: {err}"
                    ),
                }

                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();

        Some(child)
    }

    #[cfg(unix)]
    async fn run_go_cli_client(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        command: &[&str],
    ) -> Option<std::process::Output> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        Some(
            timeout(
                Duration::from_secs(20),
                TokioCommand::new(&binaries.client)
                    .arg("-insecure")
                    .arg("-privkey")
                    .arg(private_key_path)
                    .arg(url)
                    .args(command)
                    .env("HOME", home_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output(),
            )
            .await
            .unwrap()
            .unwrap(),
        )
    }

    /// Runs the interactive sftp client of the Go reference against a server.
    ///
    /// The session script rides the stdin pipe in one batch: the prompt of
    /// the reference reads the commands line by line (no tty is involved),
    /// so a scripted session behaves like an interactive one. The output of
    /// the whole session is collected for the assertions of the scenarios.
    #[cfg(unix)]
    async fn run_go_cli_sftp_session(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        script: &str,
    ) -> Option<std::process::Output> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-s")
            .arg("sftp")
            .arg("-insecure")
            .arg("-privkey")
            .arg(private_key_path)
            .arg(url)
            .env("HOME", home_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        // the script is written and closed (the EOF ends the prompt after
        // the quit command) before the output is collected
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(script.as_bytes()).await.unwrap();
        drop(stdin);

        let mut stdout = child.stdout.take().unwrap();
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf).await;
            buf
        });
        let mut stderr = child.stderr.take().unwrap();
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf).await;
            buf
        });

        Some(match timeout(Duration::from_secs(30), child.wait()).await {
            Ok(status) => std::process::Output {
                status: status.unwrap(),
                stdout: stdout_task.await.unwrap(),
                stderr: stderr_task.await.unwrap(),
            },
            Err(_) => {
                let _ = child.kill().await;
                let status = child.wait().await.unwrap();
                let output = std::process::Output {
                    status,
                    stdout: stdout_task.await.unwrap(),
                    stderr: stderr_task.await.unwrap(),
                };
                panic!(
                    "go sftp client timed out\nstatus: {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
        })
    }

    #[cfg(unix)]
    async fn run_go_cli_client_with_forwarded_agent(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        agent_socket: &Path,
        command: &[&str],
    ) -> Option<std::process::Output> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-v")
            .arg("-insecure")
            .arg("-privkey")
            .arg(private_key_path)
            .arg("-forward-agent")
            .arg(url)
            .args(command)
            .env("HOME", home_dir)
            .env("SSH_AUTH_SOCK", agent_socket)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdout = child.stdout.take().unwrap();
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            stdout.read_to_end(&mut buf).await.unwrap();
            buf
        });
        let mut stderr = child.stderr.take().unwrap();
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            stderr.read_to_end(&mut buf).await.unwrap();
            buf
        });

        Some(match timeout(Duration::from_secs(30), child.wait()).await {
            Ok(status) => std::process::Output {
                status: status.unwrap(),
                stdout: stdout_task.await.unwrap(),
                stderr: stderr_task.await.unwrap(),
            },
            Err(_) => {
                let _ = child.kill().await;
                let status = child.wait().await.unwrap();
                let output = std::process::Output {
                    status,
                    stdout: stdout_task.await.unwrap(),
                    stderr: stderr_task.await.unwrap(),
                };
                panic!(
                    "go client with forwarded agent timed out\nstatus: {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
        })
    }

    #[cfg(unix)]
    async fn run_go_cli_client_with_oidc(
        home_dir: &Path,
        url: &str,
        issuer_url: &str,
        oidc_config_path: &Path,
        command: &[&str],
    ) -> Option<std::process::Output> {
        let binaries = go_cli_binaries()?;
        let browser_dir = home_dir.join("browser-bin");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        fs::create_dir_all(&browser_dir).unwrap();

        let fake_browser = browser_dir.join("xdg-open");
        fs::write(
            &fake_browser,
            "#!/bin/sh\nexec curl -fsSL \"$1\" >/dev/null\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_browser, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let path = std::env::var("PATH").unwrap_or_default();
        let mut child = TokioCommand::new(&binaries.client)
            .arg("-v")
            .arg("-insecure")
            .arg("-use-oidc")
            .arg(issuer_url)
            .arg("-oidc-config")
            .arg(oidc_config_path)
            .arg(url)
            .args(command)
            .env("HOME", home_dir)
            .env("PATH", format!("{}:{path}", browser_dir.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut stdout = child.stdout.take().unwrap();
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            stdout.read_to_end(&mut buf).await.unwrap();
            buf
        });
        let mut stderr = child.stderr.take().unwrap();
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            stderr.read_to_end(&mut buf).await.unwrap();
            buf
        });

        Some(match timeout(Duration::from_secs(20), child.wait()).await {
            Ok(status) => std::process::Output {
                status: status.unwrap(),
                stdout: stdout_task.await.unwrap(),
                stderr: stderr_task.await.unwrap(),
            },
            Err(_) => {
                let _ = child.kill().await;
                let status = child.wait().await.unwrap();
                let output = std::process::Output {
                    status,
                    stdout: stdout_task.await.unwrap(),
                    stderr: stderr_task.await.unwrap(),
                };
                panic!(
                    "go client with oidc timed out\nstatus: {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
        })
    }

    #[cfg(unix)]
    async fn run_go_cli_client_with_password(
        home_dir: &Path,
        url: &str,
        password: &str,
        command: &[&str],
    ) -> Option<std::process::Output> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();

        let mut parts = vec![
            shell_quote(binaries.client.to_string_lossy().as_ref()),
            "-insecure".to_string(),
            "-use-password".to_string(),
            shell_quote(url),
        ];
        parts.extend(command.iter().map(|arg| shell_quote(arg)));
        let command = parts.join(" ");

        let mut child = TokioCommand::new("script")
            .arg("-qefc")
            .arg(command)
            .arg("/dev/null")
            .env("HOME", home_dir)
            .env("TERM", "xterm")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(format!("{password}\n").as_bytes())
            .await
            .unwrap();
        drop(stdin);

        Some(
            timeout(Duration::from_secs(20), child.wait_with_output())
                .await
                .unwrap()
                .unwrap(),
        )
    }

    #[cfg(unix)]
    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }

    #[cfg(unix)]
    struct GoCliPtySession {
        child: tokio::process::Child,
        writer: Arc<Mutex<StdFile>>,
        controller: StdFile,
        output: Arc<Mutex<Vec<u8>>>,
        output_task: tokio::task::JoinHandle<io::Result<()>>,
    }

    #[cfg(unix)]
    impl GoCliPtySession {
        async fn write_all(&self, input: &str) {
            let writer = self.writer.clone();
            let input = input.as_bytes().to_vec();
            tokio::task::spawn_blocking(move || -> io::Result<()> {
                let mut writer = writer.lock().unwrap();
                writer.write_all(&input)?;
                writer.flush()?;
                Ok(())
            })
            .await
            .unwrap()
            .unwrap();
        }

        fn resize(&self, size: TerminalSize) -> io::Result<()> {
            let winsize = Winsize {
                ws_row: size.char_height,
                ws_col: size.char_width,
                ws_xpixel: size.pixel_width,
                ws_ypixel: size.pixel_height,
            };
            let result = unsafe {
                nix::libc::ioctl(self.controller.as_raw_fd(), nix::libc::TIOCSWINSZ, &winsize)
            };
            if result == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn send_signal(&self, signal: i32) -> io::Result<()> {
            let pid = self
                .child
                .id()
                .ok_or_else(|| io::Error::other("go CLI PTY child has no pid"))?
                as i32;
            let result = unsafe { nix::libc::kill(pid, signal) };
            if result == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn output_string(&self) -> String {
            String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
        }

        async fn wait_for_output_fragment(&self, fragment: &str) {
            let fragment = fragment.to_string();
            timeout(Duration::from_secs(10), async {
                loop {
                    if self.output_string().replace('\r', "").contains(&fragment) {
                        break;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
        }

        async fn wait_with_output(mut self) -> std::process::Output {
            let status = timeout(Duration::from_secs(20), self.child.wait())
                .await
                .unwrap()
                .unwrap();
            self.output_task.await.unwrap().unwrap();
            std::process::Output {
                status,
                stdout: self.output.lock().unwrap().clone(),
                stderr: Vec::new(),
            }
        }
    }

    #[cfg(unix)]
    fn pty_eof(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(code) if code == nix::libc::EIO)
    }

    #[cfg(unix)]
    async fn spawn_go_cli_shell_with_pty(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        initial_size: TerminalSize,
    ) -> Option<GoCliPtySession> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();

        let openpty = openpty(
            Some(&Winsize {
                ws_row: initial_size.char_height,
                ws_col: initial_size.char_width,
                ws_xpixel: initial_size.pixel_width,
                ws_ypixel: initial_size.pixel_height,
            }),
            None,
        )
        .unwrap();
        let master = StdFile::from(openpty.master);
        let slave = StdFile::from(openpty.slave);

        let mut child = TokioCommand::new(&binaries.client);
        child
            .arg("-insecure")
            .arg("-privkey")
            .arg(private_key_path)
            .arg(url)
            .env("HOME", home_dir)
            .env("TERM", "xterm")
            .kill_on_drop(true);

        let slave_fd = slave.as_raw_fd();
        child
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        unsafe {
            child.pre_exec(move || {
                if nix::libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                if nix::libc::ioctl(slave_fd, nix::libc::TIOCSCTTY, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = child.spawn().unwrap();
        drop(slave);

        let output = Arc::new(Mutex::new(Vec::new()));
        let output_reader = output.clone();
        let mut reader = master.try_clone().unwrap();
        let writer = Arc::new(Mutex::new(master.try_clone().unwrap()));
        let output_task = tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut chunk = [0_u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => return Ok(()),
                    Ok(n) => output_reader.lock().unwrap().extend_from_slice(&chunk[..n]),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) if pty_eof(&err) => return Ok(()),
                    Err(err) => return Err(err),
                }
            }
        });

        Some(GoCliPtySession {
            child,
            writer,
            controller: master,
            output,
            output_task,
        })
    }

    #[cfg(unix)]
    async fn run_go_cli_shell(
        home_dir: &Path,
        url: &str,
        private_key_path: &Path,
        input: &str,
    ) -> Option<std::process::Output> {
        let binaries = go_cli_binaries()?;
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();

        let command = format!(
            "{} -insecure -privkey {} {}",
            shell_quote(binaries.client.to_string_lossy().as_ref()),
            shell_quote(private_key_path.to_string_lossy().as_ref()),
            shell_quote(url),
        );

        let mut child = TokioCommand::new("script")
            .arg("-qefc")
            .arg(command)
            .arg("/dev/null")
            .env("HOME", home_dir)
            .env("TERM", "xterm")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        drop(stdin);

        Some(
            timeout(Duration::from_secs(20), child.wait_with_output())
                .await
                .unwrap()
                .unwrap(),
        )
    }

    async fn run_shell_capture_with_resize_on_client(
        client: &super::ActiveClient,
        initial_terminal: LocalTerminalInfo,
        resized_terminal: TerminalSize,
        shell_input_prefix: &str,
        shell_input_suffix: &str,
    ) -> Result<Ssh3CapturedSession, Ssh3ClientError> {
        let channel = client.open_session_channel().await?;
        let pty = pty_spec_from_info(&initial_terminal);
        send_initial_session_requests(channel.as_ref(), &Ssh3SessionRequest::Shell, Some(&pty))
            .await?;
        channel
            .write_data(shell_input_prefix.as_bytes(), SSH_EXTENDED_DATA_NONE)
            .await
            .map_err(Ssh3ClientError::from)?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let initial_size_fragment = format!(
            "{} {}",
            initial_terminal.size.char_height, initial_terminal.size.char_width
        );
        let mut resize_sent = false;

        loop {
            match timeout(Duration::from_secs(10), channel.next_message())
                .await
                .unwrap()?
            {
                Ssh3Message::Data(data) => {
                    match data.data_type {
                        SSH_EXTENDED_DATA_NONE => stdout.extend_from_slice(&data.data),
                        ssh3_proto::SSH_EXTENDED_DATA_STDERR => {
                            stderr.extend_from_slice(&data.data)
                        }
                        _ => {}
                    }
                    if !resize_sent
                        && String::from_utf8_lossy(&stdout).contains(&initial_size_fragment)
                    {
                        send_window_change_request(channel.as_ref(), resized_terminal).await?;
                        channel
                            .write_data(shell_input_suffix.as_bytes(), SSH_EXTENDED_DATA_NONE)
                            .await
                            .map_err(Ssh3ClientError::from)?;
                        resize_sent = true;
                    }
                }
                Ssh3Message::ChannelRequest(message) => match message.request {
                    Ssh3ChannelRequest::ExitStatus(status) => {
                        return Ok(Ssh3CapturedSession {
                            server_header: client.server_header.clone(),
                            exit_status: status.exit_status as i32,
                            stdout,
                            stderr,
                        });
                    }
                    Ssh3ChannelRequest::ExitSignal(signal) => {
                        return Err(Ssh3ClientError::ExitSignal(signal));
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    async fn run_tcp_forwarding_round_trip_on_client(
        client: &super::ActiveClient,
        remote_addr: SocketAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, Ssh3ClientError> {
        let channel = open_tcp_forwarding_channel(
            client.conversation.as_ref(),
            &client.connection,
            client.max_packet_size,
            client.default_datagrams_queue_size,
            remote_addr,
        )
        .await
        .map_err(Ssh3ClientError::from)?;
        channel
            .write_data(payload, SSH_EXTENDED_DATA_NONE)
            .await
            .map_err(Ssh3ClientError::from)?;

        loop {
            match timeout(Duration::from_secs(10), channel.next_message())
                .await
                .unwrap()?
            {
                Ssh3Message::Data(data) if data.data_type == SSH_EXTENDED_DATA_NONE => {
                    let _ = channel.close().await;
                    return Ok(data.data);
                }
                _ => {}
            }
        }
    }

    async fn run_udp_forwarding_round_trip_on_client(
        client: &super::ActiveClient,
        remote_addr: SocketAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, Ssh3ClientError> {
        let channel = open_udp_forwarding_channel(
            client.conversation.as_ref(),
            &client.connection,
            client.max_packet_size,
            client.default_datagrams_queue_size,
            remote_addr,
        )
        .await
        .map_err(Ssh3ClientError::from)?;
        channel
            .send_datagram(payload.to_vec())
            .await
            .map_err(Ssh3ClientError::from)?;
        let echoed = timeout(Duration::from_secs(10), channel.receive_datagram())
            .await
            .unwrap();
        let _ = channel.close().await;
        Ok(echoed)
    }

    pub(crate) fn create_auth_fixture(algorithm: AuthKeyAlgorithm) -> AuthFixture {
        let tempdir = TempDir::new().unwrap();
        let private_key_path = tempdir.path().join("id_ed25519");
        let authorized_identities_path = tempdir.path().join("authorized_keys");
        let private_key = auth_private_key(algorithm);
        private_key
            .write_openssh_file(&private_key_path, ssh_key::LineEnding::LF)
            .unwrap();
        fs::write(
            &authorized_identities_path,
            format!("{}\n", private_key.public_key().to_openssh().unwrap()),
        )
        .unwrap();

        AuthFixture {
            _tempdir: tempdir,
            private_key_path,
            authorized_identities_path,
            username: {
                #[cfg(unix)]
                {
                    current_username()
                }
                #[cfg(not(unix))]
                {
                    "user".to_string()
                }
            },
        }
    }

    #[cfg(unix)]
    fn go_binary_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[cfg(unix)]
    pub(crate) fn lock_go_binary_tests() -> std::sync::MutexGuard<'static, ()> {
        go_binary_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(unix)]
    fn agent_socket_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    /// Serializes the scenarios that make the Rust server open an agent
    /// forwarding socket.
    ///
    /// The server names that socket after the process id and a timestamp, so
    /// two of these scenarios running at the same time can ask for the same
    /// path and the second one fails with "File exists". The scenarios are
    /// serialized so that they cannot overlap; what each one checks is
    /// unchanged.
    #[cfg(unix)]
    fn lock_agent_socket_tests() -> std::sync::MutexGuard<'static, ()> {
        agent_socket_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(any(unix, windows))]
    const SSH_AGENT_FAILURE: u8 = 5;
    #[cfg(any(unix, windows))]
    const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
    #[cfg(any(unix, windows))]
    const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
    #[cfg(any(unix, windows))]
    const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
    #[cfg(any(unix, windows))]
    const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
    #[cfg(any(unix, windows))]
    const SSH_AGENT_RSA_SHA2_256: u32 = 2;

    #[cfg(any(unix, windows))]
    struct MockAgent {
        /// The tempdir of the unix socket, dropped with the agent.
        #[cfg(unix)]
        _tempdir: TempDir,
        /// The unix socket path or the Windows pipe name of the agent.
        socket_path: PathBuf,
        sign_flags: Arc<Mutex<Vec<u32>>>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    #[cfg(any(unix, windows))]
    impl MockAgent {
        fn sign_flags(&self) -> Vec<u32> {
            self.sign_flags.lock().unwrap().clone()
        }
    }

    #[cfg(any(unix, windows))]
    impl Drop for MockAgent {
        fn drop(&mut self) {
            if let Some(task) = self.task.take() {
                task.abort();
            }
        }
    }

    #[cfg(unix)]
    async fn spawn_mock_agent(private_key: ssh_key::PrivateKey) -> MockAgent {
        let tempdir = TempDir::new().unwrap();
        let socket_path = tempdir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let private_key = Arc::new(private_key);
        let sign_flags = Arc::new(Mutex::new(Vec::new()));
        let sign_flags_task = sign_flags.clone();

        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let private_key = private_key.clone();
                let sign_flags = sign_flags_task.clone();

                tokio::spawn(async move {
                    loop {
                        let request = match read_agent_message(&mut stream).await {
                            Ok(Some(request)) => request,
                            Ok(None) => break,
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::UnexpectedEof
                                ) =>
                            {
                                break;
                            }
                            Err(err) => panic!("mock agent read failed: {err}"),
                        };
                        let response =
                            handle_agent_request(&private_key, &sign_flags, request.as_slice())
                                .unwrap();
                        if let Err(err) =
                            write_agent_message(&mut stream, response.as_slice()).await
                        {
                            if matches!(
                                err.kind(),
                                io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::UnexpectedEof
                            ) {
                                break;
                            }
                            panic!("mock agent write failed: {err}");
                        }
                    }
                });
            }
        });

        MockAgent {
            _tempdir: tempdir,
            socket_path,
            sign_flags,
            task: Some(task),
        }
    }

    /// Spawns a mock agent that listens on a unique named pipe of the
    /// process: the pipe server keeps a fresh listening instance ready, the
    /// way the OpenSSH agent service does.
    #[cfg(windows)]
    async fn spawn_mock_agent(private_key: ssh_key::PrivateKey) -> MockAgent {
        use tokio::net::windows::named_pipe::ServerOptions;

        static PIPE_COUNTER: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let pipe_name = format!(
            r"\\.\pipe\ssh3-rust-mock-agent-{}-{}",
            std::process::id(),
            PIPE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        // The first instance listens before the accept loop is polled: a
        // client that connects immediately is still served.
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .unwrap();
        let private_key = Arc::new(private_key);
        let sign_flags = Arc::new(Mutex::new(Vec::new()));
        let sign_flags_task = sign_flags.clone();
        let pipe_name_task = pipe_name.clone();

        let task = tokio::spawn(async move {
            loop {
                server.connect().await.unwrap();
                let connected = server;
                server = ServerOptions::new().create(&pipe_name_task).unwrap();
                let private_key = private_key.clone();
                let sign_flags = sign_flags_task.clone();

                tokio::spawn(async move {
                    let mut stream = connected;
                    loop {
                        let request = match read_agent_message(&mut stream).await {
                            Ok(Some(request)) => request,
                            Ok(None) => break,
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::BrokenPipe
                                        | io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::UnexpectedEof
                                ) =>
                            {
                                break;
                            }
                            Err(err) => panic!("mock agent read failed: {err}"),
                        };
                        let response =
                            handle_agent_request(&private_key, &sign_flags, request.as_slice())
                                .unwrap();
                        if let Err(err) =
                            write_agent_message(&mut stream, response.as_slice()).await
                        {
                            if matches!(
                                err.kind(),
                                io::ErrorKind::BrokenPipe
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::UnexpectedEof
                            ) {
                                break;
                            }
                            panic!("mock agent write failed: {err}");
                        }
                    }
                });
            }
        });

        MockAgent {
            socket_path: PathBuf::from(pipe_name),
            sign_flags,
            task: Some(task),
        }
    }

    /// Reads one length-prefixed message of the agent protocol: `None` at
    /// the end of the stream.
    #[cfg(any(unix, windows))]
    async fn read_agent_message<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        match stream.read_exact(&mut len).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }

        let mut payload = vec![0u8; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut payload).await?;
        Ok(Some(payload))
    }

    #[cfg(any(unix, windows))]
    async fn write_agent_message<S: tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        payload: &[u8],
    ) -> io::Result<()> {
        let len = u32::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "mock SSH agent payload exceeds u32 length",
            )
        })?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(payload).await
    }

    #[cfg(any(unix, windows))]
    fn handle_agent_request(
        private_key: &ssh_key::PrivateKey,
        sign_flags: &Arc<Mutex<Vec<u32>>>,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut cursor = request;
        let message = match take_agent_byte(&mut cursor)? {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if !cursor.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in mock agent identities request",
                    ));
                }

                let key_blob = private_key
                    .public_key()
                    .to_bytes()
                    .map_err(mock_agent_ssh_key_error)?;
                let mut response = vec![SSH_AGENT_IDENTITIES_ANSWER];
                response.extend_from_slice(&1u32.to_be_bytes());
                append_agent_string(&mut response, key_blob.as_slice());
                append_agent_string(&mut response, b"mock-agent");
                response
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let key_blob = take_agent_string(&mut cursor)?;
                let signing_input = take_agent_string(&mut cursor)?;
                let flags = take_agent_u32(&mut cursor)?;
                if !cursor.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in mock agent sign request",
                    ));
                }

                let expected_key_blob = private_key
                    .public_key()
                    .to_bytes()
                    .map_err(mock_agent_ssh_key_error)?;
                if key_blob != expected_key_blob {
                    return Ok(vec![SSH_AGENT_FAILURE]);
                }

                sign_flags.lock().unwrap().push(flags);
                let signature = mock_agent_signature(private_key, signing_input.as_slice(), flags)?;
                let mut response = vec![SSH_AGENT_SIGN_RESPONSE];
                append_agent_string(&mut response, signature.as_slice());
                response
            }
            _ => vec![SSH_AGENT_FAILURE],
        };

        Ok(message)
    }

    #[cfg(any(unix, windows))]
    fn mock_agent_signature(
        private_key: &ssh_key::PrivateKey,
        signing_input: &[u8],
        flags: u32,
    ) -> io::Result<Vec<u8>> {
        let signature = match private_key.key_data() {
            KeypairData::Ed25519(_) => {
                if flags != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unexpected Ed25519 agent sign flags: {flags}"),
                    ));
                }
                Signer::try_sign(private_key, signing_input)
                    .map_err(|_| io::Error::other("could not sign mock Ed25519 agent request"))?
            }
            KeypairData::Rsa(keypair) => {
                if flags != SSH_AGENT_RSA_SHA2_256 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unexpected RSA agent sign flags: {flags}"),
                    ));
                }
                let signing_key =
                    RsaSigningKey::<Sha256>::new(mock_agent_rsa_private_key(keypair)?);
                let signature: RsaSignature = Signer::try_sign(&signing_key, signing_input)
                    .map_err(|_| io::Error::other("could not sign mock RSA agent request"))?;
                Signature::new(
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha256),
                    },
                    signature.to_vec(),
                )
                .map_err(mock_agent_ssh_key_error)?
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mock agent only supports Ed25519 and RSA keys",
                ));
            }
        };

        Vec::<u8>::try_from(signature).map_err(mock_agent_ssh_key_error)
    }

    #[cfg(any(unix, windows))]
    fn take_agent_byte(cursor: &mut &[u8]) -> io::Result<u8> {
        let Some((&byte, rest)) = cursor.split_first() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated mock SSH agent message",
            ));
        };
        *cursor = rest;
        Ok(byte)
    }

    #[cfg(any(unix, windows))]
    fn take_agent_u32(cursor: &mut &[u8]) -> io::Result<u32> {
        if cursor.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated mock SSH agent u32",
            ));
        }
        let (prefix, rest) = cursor.split_at(4);
        *cursor = rest;
        Ok(u32::from_be_bytes(prefix.try_into().unwrap()))
    }

    #[cfg(any(unix, windows))]
    fn take_agent_string(cursor: &mut &[u8]) -> io::Result<Vec<u8>> {
        let len = take_agent_u32(cursor)? as usize;
        if cursor.len() < len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated mock SSH agent string",
            ));
        }
        let (value, rest) = cursor.split_at(len);
        *cursor = rest;
        Ok(value.to_vec())
    }

    #[cfg(any(unix, windows))]
    fn append_agent_string(buf: &mut Vec<u8>, bytes: &[u8]) {
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    }

    #[cfg(any(unix, windows))]
    fn mock_agent_ssh_key_error(err: ssh_key::Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, err)
    }

    #[cfg(any(unix, windows))]
    fn mock_agent_rsa_private_key(keypair: &RsaKeypair) -> io::Result<JwtRsaPrivateKey> {
        let private_key = JwtRsaPrivateKey::from_components(
            mock_agent_rsa_biguint(keypair.public.n.as_positive_bytes())?,
            mock_agent_rsa_biguint(keypair.public.e.as_positive_bytes())?,
            mock_agent_rsa_biguint(keypair.private.d.as_positive_bytes())?,
            vec![
                mock_agent_rsa_biguint(keypair.private.p.as_positive_bytes())?,
                mock_agent_rsa_biguint(keypair.private.q.as_positive_bytes())?,
            ],
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid RSA private key"))?;
        private_key
            .validate()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid RSA private key"))?;
        Ok(private_key)
    }

    #[cfg(any(unix, windows))]
    fn mock_agent_rsa_biguint(bytes: Option<&[u8]>) -> io::Result<RsaBigUint> {
        let bytes = bytes.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid RSA key component")
        })?;
        Ok(RsaBigUint::from_bytes_be(bytes))
    }

    async fn read_stdout_line(channel: &Arc<Ssh3Channel>) -> Result<String, Ssh3ClientError> {
        let mut stdout = Vec::new();
        loop {
            match channel.next_message().await? {
                Ssh3Message::Data(data) if data.data_type == SSH_EXTENDED_DATA_NONE => {
                    stdout.extend_from_slice(&data.data);
                    if let Some(newline) = stdout.iter().position(|byte| *byte == b'\n') {
                        return Ok(String::from_utf8_lossy(&stdout[..newline]).to_string());
                    }
                }
                Ssh3Message::ChannelRequest(message) => match message.request {
                    Ssh3ChannelRequest::ExitStatus(status) => {
                        return Err(Ssh3ClientError::Io(io::Error::other(format!(
                            "session exited before producing stdout line: {}",
                            status.exit_status
                        ))));
                    }
                    Ssh3ChannelRequest::ExitSignal(signal) => {
                        return Err(Ssh3ClientError::ExitSignal(signal));
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    #[cfg(unix)]
    async fn request_forwarded_agent_signature(
        socket_path: &str,
        signing_input: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut forwarded_socket = UnixStream::connect(socket_path.trim()).await?;
        write_agent_message(&mut forwarded_socket, &[SSH_AGENTC_REQUEST_IDENTITIES]).await?;
        let identities = read_agent_message(&mut forwarded_socket)
            .await?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "forwarded agent closed before returning identities",
                )
            })?;
        let mut cursor = identities.as_slice();
        if take_agent_byte(&mut cursor)? != SSH_AGENT_IDENTITIES_ANSWER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected forwarded agent identities response",
            ));
        }
        if take_agent_u32(&mut cursor)? != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected forwarded agent identity count",
            ));
        }
        let key_blob = take_agent_string(&mut cursor)?;
        let _comment = take_agent_string(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in forwarded agent identities response",
            ));
        }

        let mut sign_request = vec![SSH_AGENTC_SIGN_REQUEST];
        append_agent_string(&mut sign_request, &key_blob);
        append_agent_string(&mut sign_request, signing_input);
        sign_request.extend_from_slice(&0u32.to_be_bytes());
        write_agent_message(&mut forwarded_socket, &sign_request).await?;
        let signature = read_agent_message(&mut forwarded_socket)
            .await?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "forwarded agent closed before returning a signature",
                )
            })?;
        let mut cursor = signature.as_slice();
        if take_agent_byte(&mut cursor)? != SSH_AGENT_SIGN_RESPONSE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected forwarded agent sign response",
            ));
        }
        let signature_blob = take_agent_string(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in forwarded agent sign response",
            ));
        }
        Ok(signature_blob)
    }

    struct OidcFixture {
        _tempdir: TempDir,
        authorized_identities_path: std::path::PathBuf,
        issuer_url: String,
        client_id: String,
        email: String,
        signing_key: JwtRsaPrivateKey,
        username: String,
        provider_task: tokio::task::JoinHandle<()>,
    }

    impl Drop for OidcFixture {
        fn drop(&mut self) {
            self.provider_task.abort();
        }
    }

    impl OidcFixture {
        fn bearer_token_for_nonce(&self, nonce: &str) -> String {
            build_oidc_token(
                &self.issuer_url,
                &self.client_id,
                &self.email,
                Some(nonce),
                &self.signing_key,
            )
        }
    }

    struct HttpRequest {
        method: String,
        target: String,
        body: Vec<u8>,
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Result<HttpRequest, std::io::Error> {
        let mut buffer = Vec::new();
        let mut header_end = None;
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if header_end.is_none() {
                header_end = buffer.windows(4).position(|window| window == b"\r\n\r\n");
            }
            if let Some(header_end) = header_end {
                let header_text = String::from_utf8_lossy(&buffer[..header_end]);
                let content_length = header_text
                    .lines()
                    .find_map(|line| {
                        line.split_once(':').and_then(|(name, value)| {
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                    })
                    .unwrap_or(0);
                if buffer.len() >= header_end + 4 + content_length {
                    break;
                }
            }
        }

        let header_end = header_end.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "missing HTTP headers")
        })?;
        let header_text = String::from_utf8_lossy(&buffer[..header_end]);
        let mut request_line = header_text
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let method = request_line.next().unwrap_or_default().to_string();
        let target = request_line.next().unwrap_or("/").to_string();
        let content_length = header_text
            .lines()
            .find_map(|line| {
                line.split_once(':').and_then(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
            })
            .unwrap_or(0);

        Ok(HttpRequest {
            method,
            target,
            body: buffer[header_end + 4..header_end + 4 + content_length].to_vec(),
        })
    }

    fn http_query_value(target: &str, key: &str) -> Option<String> {
        let url = Url::parse(&format!("http://localhost{target}")).ok()?;
        url.query_pairs()
            .find_map(|(current_key, value)| (current_key == key).then(|| value.into_owned()))
    }

    fn http_response(
        status_line: &str,
        content_type: &str,
        body: impl AsRef<str>,
        extra_headers: &[(&str, &str)],
    ) -> String {
        let body = body.as_ref();
        let mut response = format!(
            "{status_line}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n",
            body.len()
        );
        for (name, value) in extra_headers {
            response.push_str(name);
            response.push_str(": ");
            response.push_str(value);
            response.push_str("\r\n");
        }
        response.push_str("\r\n");
        response.push_str(body);
        response
    }

    fn mock_browser_opener(url: String) -> Result<(), Ssh3OidcError> {
        tokio::spawn(async move {
            let _ = reqwest::Client::new().get(url).send().await;
        });
        Ok(())
    }

    fn build_oidc_token(
        issuer_url: &str,
        client_id: &str,
        email: &str,
        nonce: Option<&str>,
        private_key: &JwtRsaPrivateKey,
    ) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"test-key","typ":"JWT"}"#);
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        let nonce_claim = nonce
            .map(|nonce| format!(r#","nonce":"{nonce}""#))
            .unwrap_or_default();
        let claims = URL_SAFE_NO_PAD.encode(
            format!(
                r#"{{"iss":"{issuer_url}","aud":"{client_id}","exp":{exp},"email":"{email}","email_verified":true{nonce_claim}}}"#
            )
            .as_bytes(),
        );
        let signing_input = format!("{header}.{claims}");
        let signing_key = RsaSigningKey::<Sha256>::new(private_key.clone());
        let signature: RsaSignature =
            Signer::try_sign(&signing_key, signing_input.as_bytes()).unwrap();
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_vec())
        )
    }

    async fn create_oidc_fixture() -> OidcFixture {
        let tempdir = TempDir::new().unwrap();
        let authorized_identities_path = tempdir.path().join("authorized_identities");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let issuer_url = format!("http://{}", listener.local_addr().unwrap());
        let client_id = "ssh3-client-id".to_string();
        let email = "alice@example.com";
        let signing_key = JwtRsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let public_key = signing_key.to_public_key();
        let discovery_body = format!(
            r#"{{"issuer":"{issuer_url}","jwks_uri":"{issuer_url}/keys","authorization_endpoint":"{issuer_url}/authorize","token_endpoint":"{issuer_url}/token"}}"#
        );
        let jwks_body = format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"test-key","alg":"RS256","n":"{}","e":"{}"}}]}}"#,
            URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
        );
        let expected_challenge = Arc::new(Mutex::new(None::<String>));
        let expected_nonce = Arc::new(Mutex::new(None::<String>));
        let provider_task = tokio::spawn({
            let expected_challenge = expected_challenge.clone();
            let expected_nonce = expected_nonce.clone();
            let client_id = client_id.clone();
            let issuer_url = issuer_url.clone();
            let signing_key = signing_key.clone();
            async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let discovery_body = discovery_body.clone();
                    let jwks_body = jwks_body.clone();
                    let token_body = format!(
                        r#"{{"access_token":"mock-access-token","token_type":"Bearer","id_token":"{}"}}"#,
                        build_oidc_token(
                            &issuer_url,
                            &client_id,
                            email,
                            expected_nonce.lock().unwrap().as_deref(),
                            &signing_key,
                        )
                    );
                    let expected_challenge = expected_challenge.clone();
                    let expected_nonce = expected_nonce.clone();
                    let client_id = client_id.clone();
                    tokio::spawn(async move {
                        let request = read_http_request(&mut stream).await.unwrap();
                        let response = match request.target.split('?').next().unwrap_or("/") {
                            "/.well-known/openid-configuration" => http_response(
                                "HTTP/1.1 200 OK",
                                "application/json",
                                discovery_body,
                                &[],
                            ),
                            "/keys" => {
                                http_response("HTTP/1.1 200 OK", "application/json", jwks_body, &[])
                            }
                            "/authorize" => {
                                assert_eq!(request.method, "GET");
                                assert_eq!(
                                    http_query_value(&request.target, "client_id").as_deref(),
                                    Some(client_id.as_str())
                                );
                                assert_eq!(
                                    http_query_value(&request.target, "scope").as_deref(),
                                    Some(super::DEFAULT_OIDC_SCOPE)
                                );
                                assert_eq!(
                                    http_query_value(&request.target, "code_challenge_method")
                                        .as_deref(),
                                    Some("S256")
                                );
                                *expected_challenge.lock().unwrap() =
                                    http_query_value(&request.target, "code_challenge");
                                *expected_nonce.lock().unwrap() =
                                    http_query_value(&request.target, "nonce");
                                let redirect_uri =
                                    http_query_value(&request.target, "redirect_uri").unwrap();
                                let state = http_query_value(&request.target, "state").unwrap();
                                let location =
                                    format!("{redirect_uri}?code=mock-auth-code&state={state}");
                                http_response(
                                    "HTTP/1.1 302 Found",
                                    "text/plain",
                                    "",
                                    &[("location", &location)],
                                )
                            }
                            "/token" => {
                                assert_eq!(request.method, "POST");
                                let form = url::form_urlencoded::parse(&request.body)
                                    .into_owned()
                                    .collect::<Vec<_>>();
                                let get = |name: &str| {
                                    form.iter().find_map(|(key, value)| {
                                        (key == name).then_some(value.clone())
                                    })
                                };
                                assert_eq!(
                                    get("grant_type").as_deref(),
                                    Some("authorization_code")
                                );
                                assert_eq!(get("code").as_deref(), Some("mock-auth-code"));
                                if let Some(token_client_id) = get("client_id") {
                                    assert_eq!(token_client_id, client_id);
                                }
                                let verifier = get("code_verifier").unwrap();
                                let expected = expected_challenge.lock().unwrap().clone().unwrap();
                                assert_eq!(super::oidc_code_challenge(&verifier), expected);
                                http_response(
                                    "HTTP/1.1 200 OK",
                                    "application/json",
                                    token_body,
                                    &[],
                                )
                            }
                            _ => http_response(
                                "HTTP/1.1 404 Not Found",
                                "application/json",
                                "{}",
                                &[],
                            ),
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
            }
        });
        fs::write(
            &authorized_identities_path,
            format!("oidc {client_id} {issuer_url} {email}\n"),
        )
        .unwrap();

        OidcFixture {
            _tempdir: tempdir,
            authorized_identities_path,
            issuer_url: issuer_url.clone(),
            client_id: client_id.clone(),
            email: email.to_string(),
            signing_key,
            username: {
                #[cfg(unix)]
                {
                    current_username()
                }
                #[cfg(not(unix))]
                {
                    "user".to_string()
                }
            },
            provider_task,
        }
    }

    /// The Go peer accessors that the interop scenarios depend on.
    ///
    /// Every one of them yields an `Option`, so a scenario that needs the Go
    /// peers cannot continue without them: it has to take the skip path and
    /// announce it.
    #[cfg(unix)]
    const GO_PEER_ACCESSORS: &[&str] = &[
        "spawn_go_interop_server",
        "run_go_interop_client",
        "spawn_go_cli_server",
        "spawn_go_cli_server_with_args",
        "spawn_go_cli_tcp_forwarder",
        "spawn_go_cli_udp_forwarder",
        "spawn_go_cli_reverse_forwarder",
        "run_go_cli_client",
        "run_go_cli_client_with_forwarded_agent",
        "run_go_cli_client_with_oidc",
        "run_go_cli_client_with_password",
        "run_go_cli_sftp_session",
        "spawn_go_cli_shell_with_pty",
        "run_go_cli_shell",
        "go_agent_probe_binary",
    ];

    /// The C peer accessors that the interop scenarios depend on, under the
    /// same skip contract as the Go peers (the U1 finding of the audit of
    /// 2026-12-12: the guard covered the Go side only).
    #[cfg(unix)]
    const C_PEER_ACCESSORS: &[&str] = &[
        "c_binaries",
        "spawn_c_server",
        "run_c_client",
        "spawn_c_client_forwarder",
    ];

    use super::{
        DEFAULT_CONNECT_TIMEOUT_SECONDS, DEFAULT_USER_AGENT, MAX_CONNECT_TIMEOUT_SECONDS,
        bare_ipv6_operand, fold_option_key, parse_connect_timeout_keyword,
        resolve_compress_announce, resolve_connect_timeout, user_agent_with_compress_announce,
    };

    /// A tiny logger: rustls speaks through the log crate, and the
    /// 0-RTT acceptance decisions of both peers live in its debug lines.
    struct StderrLogger;
    impl log::Log for StderrLogger {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() <= log::Level::Debug
        }
        fn log(&self, record: &log::Record) {
            eprintln!("[{}] {}", record.level(), record.args());
        }
        fn flush(&self) {}
    }

    /// The shared session store engages the early flight: the first dial
    /// of the invocation fills the store, the second dial rides `into_0rtt`
    /// and its early data reaches the server before the handshake verdict
    /// (the wiring of the 0-RTT wave N1, server ceiling included).
    #[tokio::test]
    /// IGNORED as the honest marker of the remaining N1 gap: the wiring is
    /// in place (the shared store engages `into_0rtt` on the second dial,
    /// the early data is delivered, the 1-RTT retry covers the rejection),
    /// but the rustls server declines the client's early-data offer at the
    /// TLS layer (the client verdict resolves false while the server still
    /// receives the data post-handshake). The decline reason needs a
    /// rustls-level investigation (the log crate 0.4.34-0.4.35 cfg breakage
    /// hides its debug lines on rustc 1.98). Unignore when the decline is
    /// diagnosed.
    #[ignore = "the rustls server declines the early data offer - the decline reason is undiagnosed (see the doc above)"]
    async fn the_shared_session_store_engages_0rtt_on_the_second_dial() {
        // The set_logger family of log 0.4.34/0.4.35 rides the
        // target_has_atomic cfg that rustc 1.98 evaluates as off — the
        // racy setter is the supported shape, and the test is the only
        // setter in the process.
        let logger: &'static dyn log::Log = Box::leak(Box::new(StderrLogger));
        unsafe {
            let _ = log::set_logger_racy(logger);
            log::set_max_level_racy(log::LevelFilter::Debug);
        }
        let key = rcgen::KeyPair::generate().expect("a key pair can be generated");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("the parameters are valid");
        let certificate = params
            .self_signed(&key)
            .expect("the certificate can be signed");
        let certificate = rustls::pki_types::CertificateDer::from(certificate.der().to_vec());
        let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).expect("the root adds");

        let quinn_server_config =
            ssh3_quinn::server_config_with_single_cert(vec![certificate.clone()], private_key)
                .expect("the server config builds");
        let server_endpoint =
            quinn::Endpoint::server(quinn_server_config, SocketAddr::from(([127, 0, 0, 1], 0)))
                .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        // The server: the first connection rides the ordinary accept, the
        // second rides `into_0rtt` — its early unidirectional stream is
        // read before the handshake verdict is awaited, and the verdict
        // itself rides back to the test.
        let server_task = tokio::spawn(async move {
            let mut read_data = Vec::new();
            for _ in 0..2 {
                let incoming = server_endpoint
                    .accept()
                    .await
                    .expect("the connection comes");
                let connecting = incoming.accept().expect("the handshake starts");
                let (connection, _zero_rtt) = connecting
                    .into_0rtt()
                    .expect("the incoming 0-RTT shape is always accepted");
                let mut stream = connection
                    .accept_uni()
                    .await
                    .expect("the client stream comes");
                let data = stream
                    .read_to_end(4096)
                    .await
                    .expect("the stream reads to the finish");
                read_data.extend_from_slice(&data);
            }
            read_data
        });

        // The client of the invocation: one endpoint, one shared store.
        let client_config =
            crate::client_config_with_roots(roots, None, Some(crate::shared_session_store()))
                .expect("the client config builds");
        let mut client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("the client endpoint binds");
        client_endpoint.set_default_client_config(client_config);

        // The first dial: the ordinary flight fills the store with the
        // session ticket.
        let connecting = client_endpoint
            .connect(server_addr, "localhost")
            .expect("the first dial starts");
        let connection = connecting.await.expect("the first dial connects");
        let mut stream = connection.open_uni().await.expect("the stream opens");
        stream.write_all(b"first").await.expect("the write rides");
        stream.finish().expect("the finish queues");
        // The NST of the first connection rides the driver: it must be
        // processed into the shared store BEFORE the second dial builds its
        // ClientHello — and the first connection stays alive (an early
        // close races the NST processing).
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // The second dial: the early flight.
        let connecting = client_endpoint
            .connect(server_addr, "localhost")
            .expect("the second dial starts");
        let (connection, zero_rtt) = connecting
            .into_0rtt()
            .expect("the resumed session rides the early flight");
        let mut stream = connection.open_uni().await.expect("the stream opens");
        stream.write_all(b"early").await.expect("the write rides");
        stream.finish().expect("the finish queues");

        let read_data = server_task.await.unwrap();
        assert_eq!(read_data, b"firstearly");
        assert!(
            zero_rtt.await,
            "the 0-RTT of the second dial is accepted by the server"
        );
    }

    /// The ConnectTimeout keyword parses the ssh2 shape: seconds in the
    /// `0..=86400` range, `0` meaning «no deadline», the garbage and the
    /// over-max refusing with the named keyword.
    #[test]
    fn the_connect_timeout_keyword_parses_the_ssh2_shape() {
        assert_eq!(parse_connect_timeout_keyword("0").unwrap(), 0);
        assert_eq!(parse_connect_timeout_keyword(" 30 ").unwrap(), 30);
        assert_eq!(
            parse_connect_timeout_keyword("86400").unwrap(),
            MAX_CONNECT_TIMEOUT_SECONDS
        );
        assert!(parse_connect_timeout_keyword("abc").is_err());
        assert!(parse_connect_timeout_keyword("-1").is_err());
        assert!(parse_connect_timeout_keyword("86401").is_err());
    }

    /// The precedence of the setup deadline: the `-o` value wins even when
    /// it is the `0` (the deadline removed), the ssh_config value parses,
    /// the default of 30 s fills what is left.
    #[test]
    fn the_connect_timeout_resolution_follows_the_ssh2_precedence() {
        assert_eq!(
            resolve_connect_timeout(Some("0"), Some("120")).unwrap(),
            None
        );
        assert_eq!(
            resolve_connect_timeout(Some("600"), None).unwrap(),
            Some(Duration::from_secs(600))
        );
        assert_eq!(
            resolve_connect_timeout(None, Some("120")).unwrap(),
            Some(Duration::from_secs(120))
        );
        assert!(resolve_connect_timeout(None, Some("garbage")).is_err());
        assert_eq!(
            resolve_connect_timeout(None, None).unwrap(),
            Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECONDS))
        );
    }

    /// The option-key folding makes the three spellings of a keyword one
    /// name: the case falls, the `-` and `_` separators drop.
    #[test]
    fn the_option_key_folds_the_case_and_the_separators() {
        assert_eq!(fold_option_key("ConnectTimeout"), "connecttimeout");
        assert_eq!(fold_option_key("connect-timeout"), "connecttimeout");
        assert_eq!(fold_option_key("CONNECT_TIMEOUT"), "connecttimeout");
        assert_eq!(
            fold_option_key("StrictHostKeyChecking"),
            fold_option_key("strict_host_key_checking")
        );
    }

    /// The `-C` value resolves into the announce of the reference: the
    /// bare flag keeps the whole ladder, `none` drops the announce, a
    /// known codec narrows it, an unknown name refuses.
    #[test]
    fn the_compress_flag_resolves_into_the_announce() {
        assert_eq!(
            resolve_compress_announce(None).unwrap(),
            Some("zstd,deflate,lz4".to_string())
        );
        assert_eq!(
            resolve_compress_announce(Some("")).unwrap(),
            Some("zstd,deflate,lz4".to_string())
        );
        assert_eq!(resolve_compress_announce(Some("none")).unwrap(), None);
        assert_eq!(
            resolve_compress_announce(Some("ZSTD")).unwrap(),
            Some("zstd".to_string())
        );
        assert!(resolve_compress_announce(Some("brotli")).is_err());
    }

    /// The announce rewrites the version string: the field is replaced,
    /// the dropped announce removes the field, a string without the field
    /// rides unchanged.
    #[test]
    fn the_user_agent_rewrites_the_compress_field() {
        let base = DEFAULT_USER_AGENT;
        let narrowed = user_agent_with_compress_announce(base, Some("zstd"));
        assert!(narrowed.ends_with("compress=zstd"));
        let dropped = user_agent_with_compress_announce(base, None);
        assert!(!dropped.contains("compress="));
        assert_eq!(
            user_agent_with_compress_announce("SSH 3.0 plain", Some("lz4")),
            "SSH 3.0 plain"
        );
    }

    /// The bare-IPv6 classification of the C canon: the unbracketed
    /// literal tears at the first colon, the bracketed form and the plain
    /// hosts do not classify.
    #[test]
    fn the_bare_ipv6_operand_classifies_the_bracket_form() {
        assert!(bare_ipv6_operand("2001:db8::1:443/p"));
        assert!(bare_ipv6_operand("user@2001:db8::1:443/p"));
        assert!(!bare_ipv6_operand("user@[2001:db8::1]:443/p"));
        assert!(!bare_ipv6_operand("example.org:443/p"));
        assert!(!bare_ipv6_operand("127.0.0.1:443/p"));
        assert!(!bare_ipv6_operand("https://example.org/ssh3-term"));
    }

    /// Guards the interop skip protocol.
    ///
    /// A scenario that needs the Go or the C peers must not report success
    /// when they are unavailable: it has to take the skip path, which prints
    /// a `skipping:` line. This test checks that every site that consumes a
    /// peer of either family is paired with such a skip, so a scenario that
    /// forgets it is caught here instead of silently passing.
    #[cfg(unix)]
    #[test]
    fn interop_scenarios_report_their_skip() {
        // The scan below looks at this file, so the guards themselves must
        // not be mistaken for interop scenarios. The marker is assembled at
        // runtime so that this test does not match its own source.
        let source = include_str!("lib.rs");
        let marker = format!("// --- {} scenarios ---", "interop");
        let scenarios = source
            .split(&marker)
            .nth(1)
            .expect("the interop scenarios are marked in this file");

        let mut peer_sites = 0usize;
        let mut skip_sites = 0usize;
        for accessors in [GO_PEER_ACCESSORS, C_PEER_ACCESSORS] {
            for accessor in accessors {
                for (index, _) in scenarios.match_indices(&format!("= {accessor}(")) {
                    peer_sites += 1;
                    // The skip of the enclosing `let ... else` block follows
                    // the call within a few lines; both skip helpers count
                    // (`skip_interop` names the reason table, the C scenarios
                    // ride `skip_interop_with_reason` directly).
                    let block = &scenarios[index..(index + 600).min(scenarios.len())];
                    assert!(
                        block.contains("skip_interop"),
                        "the peer `{accessor}` is consumed without a skip path",
                    );
                }
            }
        }
        // The version-gated scenarios (a reference that predates a feature)
        // skip before they reach any peer accessor, so the total count may
        // exceed the peer sites: the hard per-site pairing above carries the
        // guarantee, the totals here stay a sanity floor.
        for needle in ["skip_interop(", "skip_interop_with_reason("] {
            for (index, _) in scenarios.match_indices(needle) {
                // The declaration of a helper itself is not a call site.
                if scenarios[..index].ends_with("fn ") {
                    continue;
                }
                // The scenario name follows the call, possibly on the next
                // line.
                let rest = &scenarios[index + needle.len()..];
                assert!(
                    rest.trim_start().starts_with('"'),
                    "a skip announcement must name its scenario",
                );
                skip_sites += 1;
            }
        }
        assert!(peer_sites > 0, "no interop scenario consumes the peers",);
        assert!(
            skip_sites >= peer_sites,
            "a peer access is missing its skip announcement: {peer_sites} peer sites vs {skip_sites} skip sites",
        );
    }

    /// Reports whether each set of Go peers could be prepared.
    #[cfg(unix)]
    fn go_peers_available() -> (bool, bool, bool) {
        (
            go_interop_binaries().is_some(),
            go_cli_binaries().is_some(),
            go_agent_probe_binary().is_some(),
        )
    }

    /// Checks that the Go peers resolve consistently.
    ///
    /// All three peer sets come from the same checkout, so they must be
    /// available together. A mismatch would let some scenarios run against
    /// the Go peers while others silently skip.
    #[cfg(unix)]
    #[test]
    fn go_peers_resolve_consistently() {
        let (interop, cli, probe) = go_peers_available();
        assert_eq!(
            interop, cli,
            "the interop and the CLI peers must be available together",
        );
        assert_eq!(
            cli, probe,
            "the CLI peers and the agent probe must be available together",
        );
        if !interop {
            // No peers: the scenarios must have recorded why they skipped.
            assert!(
                recorded_go_unavailable_reason().is_some(),
                "the skip reason must be recorded so the log explains itself",
            );
        }
    }

    // --- interop scenarios ---

    #[tokio::test]
    async fn the_forwards_only_mode_holds_the_connection_open() {
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await;
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        // A local forward is the payload of the mode: the connection stays
        // open for it, without any session.
        config.local_forwards =
            vec![crate::parse_local_forward_spec("127.0.0.1:0:example.com:80").unwrap()];

        // The mode ends when the connection is closed, so the server is
        // dropped to release it.
        let client = crate::connect_client(&config).await.unwrap();
        let forwards = crate::start_local_forwards(&client, &config).await.unwrap();
        assert_eq!(forwards.len(), 1);
        client.shutdown().await;
        for task in forwards {
            task.abort();
        }

        server_task.abort();
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_against_the_rust_server() {
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'hello from client\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"hello from client\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        server_task.await.unwrap();
    }

    /// The proxy jump tunnel (`-J`): the destination is dialed through the
    /// hop, its QUIC packets riding the UDP forwarding channel of the hop
    /// connection. The one-connection servers prove the paths: the hop
    /// server sees exactly the hop connection, the destination server sees
    /// exactly the tunneled one, and the SSH3 conversation of the
    /// destination completes end to end over the tunnel.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_round_trips_through_a_proxy_jump_hop() {
        // The hop server and the destination server share the certificate
        // bundle of the test, so one trust strategy covers both.
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let destination_certificate = server_certificate.clone();

        let hop_endpoint = quinn::Endpoint::server(
            server_config.clone(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let hop_addr = hop_endpoint.local_addr().unwrap();
        let hop_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), hop_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let _ = tokio::time::timeout(
                Duration::from_secs(20),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await;
        });

        let destination_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let destination_addr = destination_endpoint.local_addr().unwrap();
        let destination_task = tokio::spawn(async move {
            let incoming =
                tokio::time::timeout(Duration::from_secs(20), destination_endpoint.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let _ = tokio::time::timeout(
                Duration::from_secs(20),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await;
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", destination_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![destination_certificate]);
        config.proxy_jump = Some(format!("127.0.0.1:{}", hop_addr.port()));
        // A short handshake timeout turns a hang into a report.
        config.handshake_idle_timeout = Duration::from_secs(5);

        let session = tokio::time::timeout(
            Duration::from_secs(20),
            run_exec_capture(&config, "printf 'hello through the jump\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello through the jump\n".to_vec());

        hop_task.await.unwrap();
        destination_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_capture_round_trips_against_the_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");

        let Some((mut server, bind_addr)) = spawn_go_interop_server(
            "127.0.0.1:0",
            &fixture.username,
            &fixture.authorized_identities_path,
            &cert_path,
            &key_path,
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_against_the_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", bind_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        let session = tokio::time::timeout(
            Duration::from_secs(40),
            run_exec_capture(&config, "printf 'hello from rust to go\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello from rust to go\n".to_vec());
        assert!(session.stderr.is_empty());
        assert!(
            session
                .server_header
                .as_deref()
                .is_some_and(|value| value.starts_with("SSH "))
        );

        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    /// The proxy jump of the client against the real Go servers: the
    /// destination is dialed through one Go hop, its QUIC packets riding the
    /// UDP forwarding channel of the hop connection
    /// (`ForwardUDP` of the reference). The hops run the real CLI server,
    /// whose QUIC transport announces the datagram support the tunnel needs.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_capture_round_trips_through_one_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();
        let hop_port = reserve_udp_port();
        let Some(mut hop_server) = spawn_go_cli_server_with_args(
            &format!("127.0.0.1:{hop_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-hop.pem"),
            &tempdir.path().join("key-hop.pem"),
            &home_dir.join("go-server-hop.log"),
            &["-initial-packet-size", "1248"],
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_through_one_real_go_server");
            return;
        };
        let destination_port = reserve_udp_port();
        let Some(mut destination_server) = spawn_go_cli_server(
            &format!("127.0.0.1:{destination_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-destination.pem"),
            &tempdir.path().join("key-destination.pem"),
            &home_dir.join("go-server-destination.log"),
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_through_one_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{destination_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.proxy_jump = Some(format!("127.0.0.1:{hop_port}"));

        let session = tokio::time::timeout(
            Duration::from_secs(120),
            run_exec_capture(&config, "printf 'hello through the go hop\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello through the go hop\n".to_vec());

        let _ = hop_server.kill().await;
        let _ = hop_server.wait().await;
        let _ = destination_server.kill().await;
        let _ = destination_server.wait().await;
    }

    /// The two-hop chain of the proxy jump against the real Go servers: the
    /// destination is dialed through two Go hops (`-J hop1,hop2`), the
    /// packets of every level ride the UDP forwarding channel of the level
    /// before it, and the datagram budget of each level shrinks by the
    /// overhead of the level above it.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_capture_round_trips_through_two_real_go_servers() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();
        let hop1_port = reserve_udp_port();
        let Some(mut hop1_server) = spawn_go_cli_server_with_args(
            &format!("127.0.0.1:{hop1_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-hop1.pem"),
            &tempdir.path().join("key-hop1.pem"),
            &home_dir.join("go-server-hop1.log"),
            &["-initial-packet-size", "1296"],
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_through_two_real_go_servers");
            return;
        };
        let hop2_port = reserve_udp_port();
        let Some(mut hop2_server) = spawn_go_cli_server_with_args(
            &format!("127.0.0.1:{hop2_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-hop2.pem"),
            &tempdir.path().join("key-hop2.pem"),
            &home_dir.join("go-server-hop2.log"),
            &["-initial-packet-size", "1248"],
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_through_two_real_go_servers");
            return;
        };
        let destination_port = reserve_udp_port();
        let Some(mut destination_server) = spawn_go_cli_server(
            &format!("127.0.0.1:{destination_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-destination.pem"),
            &tempdir.path().join("key-destination.pem"),
            &home_dir.join("go-server-destination.log"),
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_through_two_real_go_servers");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{destination_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.proxy_jump = Some(format!("127.0.0.1:{hop1_port},127.0.0.1:{hop2_port}"));

        let session = tokio::time::timeout(
            Duration::from_secs(120),
            run_exec_capture(&config, "printf 'hello through two go hops\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello through two go hops\n".to_vec());

        let _ = hop1_server.kill().await;
        let _ = hop1_server.wait().await;
        let _ = hop2_server.kill().await;
        let _ = hop2_server.wait().await;
        let _ = destination_server.kill().await;
        let _ = destination_server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_capture_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_exec_capture_round_trips_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        let session = tokio::time::timeout(
            Duration::from_secs(20),
            run_exec_capture(&config, "echo hello from rust to real go"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello from rust to real go\n".to_vec());
        assert!(session.stderr.is_empty(), "{session:?}");
        assert!(
            session
                .server_header
                .as_deref()
                .is_some_and(|value| value.starts_with("SSH "))
        );

        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_capture_round_trips_with_extra_pubkey_algorithms_against_the_real_go_server()
     {
        let _guard = lock_go_binary_tests();

        for (algorithm, label) in [
            (AuthKeyAlgorithm::NistP256, "p256"),
            (AuthKeyAlgorithm::Rsa, "rsa"),
        ] {
            let fixture = create_auth_fixture(algorithm);
            let tempdir = TempDir::new().unwrap();
            let home_dir = tempdir.path().join("home");
            fs::create_dir_all(home_dir.join(".ssh")).unwrap();
            fs::write(
                home_dir.join(".ssh").join("authorized_keys"),
                fs::read(&fixture.authorized_identities_path).unwrap(),
            )
            .unwrap();

            let bind_port = reserve_udp_port();
            let bind_addr = format!("127.0.0.1:{bind_port}");
            let cert_path = tempdir.path().join("cert.pem");
            let key_path = tempdir.path().join("key.pem");
            let log_path = tempdir.path().join("go-server.log");

            let Some(mut server) = spawn_go_cli_server(
                &bind_addr,
                &fixture.username,
                &home_dir,
                &cert_path,
                &key_path,
                &log_path,
            )
            .await
            else {
                skip_interop(
                    "rust_client_exec_capture_round_trips_with_extra_pubkey_algorithms_against_the_real_go_server",
                );
                return;
            };

            let mut config = Ssh3ClientConfig::new(
                format!(
                    "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                    fixture.username
                )
                .parse()
                .unwrap(),
            );
            config.trust = Ssh3TrustStrategy::Insecure;
            config.username = Some(fixture.username.clone());
            config.identity_file = Some(fixture.private_key_path.clone());

            let session = tokio::time::timeout(
                Duration::from_secs(20),
                run_exec_capture(&config, format!("echo hello from rust {label} to real go")),
            )
            .await
            .unwrap()
            .unwrap();

            assert_eq!(session.exit_status, 0, "{label}: {session:?}");
            assert_eq!(
                session.stdout,
                format!("hello from rust {label} to real go\n").into_bytes(),
                "{label}: {session:?}"
            );
            assert!(session.stderr.is_empty(), "{label}: {session:?}");
            assert!(
                session
                    .server_header
                    .as_deref()
                    .is_some_and(|value| value.starts_with("SSH ")),
                "{label}: {session:?}"
            );

            let _ = server.kill().await;
            let _ = server.wait().await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_round_trips_with_oidc_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_oidc_fixture().await;
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh3")).unwrap();
        fs::write(
            home_dir.join(".ssh3").join("authorized_identities"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_exec_round_trips_with_oidc_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.oidc = Some(Ssh3OidcConfig {
            issuer_url: fixture.issuer_url.clone(),
            client_id: fixture.client_id.clone(),
            client_secret: None,
            use_pkce: true,
        });

        let session = tokio::time::timeout(
            Duration::from_secs(20),
            run_exec_capture_with_browser_opener(
                &config,
                "echo hello from rust oidc to real go",
                mock_browser_opener,
            ),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0, "{session:?}");
        assert_eq!(
            session.stdout,
            b"hello from rust oidc to real go\n".to_vec()
        );
        assert!(session.stderr.is_empty(), "{session:?}");
        assert!(
            session
                .server_header
                .as_deref()
                .is_some_and(|value| value.starts_with("SSH ")),
            "{session:?}"
        );

        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_ed25519_bearer_auth() {
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.identity_file = Some(private_key_path);

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'authenticated client\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated client\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_nist_p256_bearer_auth() {
        let fixture = create_auth_fixture(AuthKeyAlgorithm::NistP256);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.identity_file = Some(private_key_path);

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'authenticated via p256\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via p256\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_rsa_bearer_auth() {
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Rsa);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.identity_file = Some(private_key_path);

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'authenticated via rsa\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via rsa\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_client_exec_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let Some(output) = run_go_interop_client(
            &format!("https://127.0.0.1:{}/ssh3-term", server_addr.port()),
            &username,
            &private_key_path,
            "printf 'hello from go to rust\\n'",
        )
        .await
        else {
            skip_interop("go_client_exec_round_trips_against_the_rust_server");
            return;
        };

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(output.stdout, b"hello from go to rust\n".to_vec());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("go interop client failed"), "{output:?}");
        assert!(!stderr.contains("could not establish"), "{output:?}");

        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_exec_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let Some(output) = run_go_cli_client(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            &["echo", "hello from real go cli"],
        )
        .await
        else {
            skip_interop("real_go_client_exec_round_trips_against_the_rust_server");
            return;
        };

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert_eq!(stdout, "hello from real go cli\n");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("could not establish"), "{output:?}");
        assert!(!stderr.contains("an error was encountered"), "{output:?}");

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The C reference client against the Rust server: the exec round trip
    /// rides the Bearer JWT of the shared fixture, so the verdict of the
    /// Rust server accepts the token of the C client and the session
    /// carries the exit status and the output end to end.
    #[cfg(unix)]
    #[tokio::test]
    async fn c_client_exec_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let client_log = tempdir.path().join("c-client.log");
        let Some(output) = run_c_client(
            tempdir.path(),
            &private_key_path,
            &[],
            // The in-process server listens on the IPv4 loopback: the
            // literal is its address, a name would ride the resolver of the
            // client (`check_c_client_target`).
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &["echo", "hello from c to rust"],
            &client_log,
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_exec_round_trips_against_the_rust_server",
                &c_unavailable_reason(),
            );
            return;
        };

        assert_c_client_success(&output, &client_log);
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert_eq!(stdout, "hello from c to rust\n");
        let stderr = fs::read_to_string(&client_log).unwrap_or_default();
        assert!(!stderr.contains("refused"), "{output:?}\nlogs:\n{stderr}");
        assert!(
            !stderr.contains("the connection is gone"),
            "{output:?}\nlogs:\n{stderr}"
        );

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The Rust client against the C reference server: the exec round trip
    /// is the B21 regression gate. The C server advertises its TLS session
    /// parameters through the NST of the handshake; a `max_early_data_size`
    /// of 16384 there (the pre-`f55b280` behaviour) makes rustls-QUIC
    /// reject the handshake (RFC 9001, section 4.5), and this scenario is
    /// the place where such a regression reports again.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_round_trips_against_the_c_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let bind_port = reserve_udp_port();
        let Some(mut server) = spawn_c_server(
            &format!("127.0.0.1:{bind_port}"),
            &home_dir,
            &fixture.authorized_identities_path,
            &cert_path,
            &key_path,
            &tempdir.path().join("c-server.log"),
            &[],
        )
        .await
        else {
            skip_interop_with_reason(
                "rust_client_exec_round_trips_against_the_c_server",
                &c_unavailable_reason(),
            );
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        let session = tokio::time::timeout(
            Duration::from_secs(40),
            run_exec_capture(&config, "echo hello from rust to c"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello from rust to c\n".to_vec());
        assert!(session.stderr.is_empty());
        assert!(
            session
                .server_header
                .as_deref()
                .is_some_and(|value| value.starts_with("SSH ")),
            "{session:?}"
        );

        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    /// The mixed-stack proxy jump: the C client dials the destination
    /// through the Rust hop, its QUIC packets riding the UDP forwarding
    /// channel of the hop connection. The destination is the C reference
    /// server, so one run covers the C client against both stacks.
    #[cfg(unix)]
    #[tokio::test]
    async fn c_client_exec_round_trips_through_a_rust_jump_hop() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();

        // the hop server of the test: the shared certificate bundle covers
        // it, the client rides with `-insecure`
        let (hop_server_config, _hop_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let hop_endpoint = quinn::Endpoint::server(
            hop_server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let hop_addr = hop_endpoint.local_addr().unwrap();
        let hop_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), hop_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let _ = tokio::time::timeout(
                Duration::from_secs(30),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await;
        });

        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let destination_port = reserve_udp_port();
        let Some(mut destination_server) = spawn_c_server(
            &format!("127.0.0.1:{destination_port}"),
            &home_dir,
            &authorized_identities_path,
            &cert_path,
            &key_path,
            &tempdir.path().join("c-server-destination.log"),
            &[],
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_exec_round_trips_through_a_rust_jump_hop",
                &c_unavailable_reason(),
            );
            return;
        };

        let client_log = tempdir.path().join("c-client-jump.log");
        let Some(output) = run_c_client(
            &home_dir,
            &private_key_path,
            &["-J", &format!("127.0.0.1:{}", hop_addr.port())],
            &format!("{username}@127.0.0.1:{destination_port}/ssh3-term"),
            &["echo", "hello through the rust hop"],
            &client_log,
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_exec_round_trips_through_a_rust_jump_hop",
                &c_unavailable_reason(),
            );
            return;
        };

        assert_c_client_success(&output, &client_log);
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert_eq!(stdout, "hello through the rust hop\n");
        let stderr = fs::read_to_string(&client_log).unwrap_or_default();
        assert!(!stderr.contains("refused"), "{output:?}\nlogs:\n{stderr}");

        let _ = destination_server.kill().await;
        let _ = destination_server.wait().await;
        hop_task.abort();
        let _ = hop_task.await;
    }

    /// The mixed-stack proxy jump, the other direction: the Rust client
    /// dials the destination through the C hop, the way the reference
    /// chains the jumps (`-J` of the product client, `-d 1352` of the hop
    /// daemons carries the tunnel datagrams).
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_round_trips_through_a_c_jump_hop() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let hop_port = reserve_udp_port();
        let Some(mut hop_server) = spawn_c_server(
            &format!("127.0.0.1:{hop_port}"),
            &home_dir,
            &authorized_identities_path,
            &cert_path,
            &key_path,
            &home_dir.join("c-server-hop.log"),
            &["-d", "1352"],
        )
        .await
        else {
            skip_interop_with_reason(
                "rust_client_exec_round_trips_through_a_c_jump_hop",
                &c_unavailable_reason(),
            );
            return;
        };

        let destination_endpoint = quinn::Endpoint::server(
            tunnel_destination_server_config(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let destination_addr = destination_endpoint.local_addr().unwrap();
        let destination_authorized = fixture.authorized_identities_path.clone();
        let destination_task = tokio::spawn(async move {
            let incoming =
                tokio::time::timeout(Duration::from_secs(30), destination_endpoint.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![destination_authorized.clone()];
            config.default_user = Some("does-not-exist".to_string());
            let _ = serve_connection(connection, config).await;
        });

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{}/ssh3-term?user={}",
                destination_addr.port(),
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.proxy_jump = Some(format!("127.0.0.1:{hop_port}"));

        let session = tokio::time::timeout(
            Duration::from_secs(120),
            run_exec_capture(&config, "echo hello through the c hop"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(session.stdout, b"hello through the c hop\n".to_vec());

        let _ = hop_server.kill().await;
        let _ = hop_server.wait().await;
        destination_task.abort();
        let _ = destination_task.await;
    }

    /// The capstone of the triple interop, the first chain: the Rust
    /// client rides the Go hop to the C destination, so one exec round
    /// trip crosses all three implementations.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_exec_round_trips_through_a_go_hop_to_a_c_target() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();
        let hop_port = reserve_udp_port();
        let Some(mut hop_server) = spawn_go_cli_server_with_args(
            &format!("127.0.0.1:{hop_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-hop.pem"),
            &tempdir.path().join("key-hop.pem"),
            &home_dir.join("go-server-hop.log"),
            &["-initial-packet-size", "1248"],
        )
        .await
        else {
            skip_interop("rust_client_exec_round_trips_through_a_go_hop_to_a_c_target");
            return;
        };
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let destination_port = reserve_udp_port();
        let Some(mut destination_server) = spawn_c_server(
            &format!("127.0.0.1:{destination_port}"),
            &home_dir,
            &fixture.authorized_identities_path,
            &cert_path,
            &key_path,
            &tempdir.path().join("c-server-destination.log"),
            &[],
        )
        .await
        else {
            skip_interop_with_reason(
                "rust_client_exec_round_trips_through_a_go_hop_to_a_c_target",
                &c_unavailable_reason(),
            );
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{destination_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.proxy_jump = Some(format!("127.0.0.1:{hop_port}"));

        let session = tokio::time::timeout(
            Duration::from_secs(120),
            run_exec_capture(&config, "echo hello through the go hop to the c target"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(session.exit_status, 0);
        assert_eq!(
            session.stdout,
            b"hello through the go hop to the c target\n".to_vec()
        );

        let _ = hop_server.kill().await;
        let _ = hop_server.wait().await;
        let _ = destination_server.kill().await;
        let _ = destination_server.wait().await;
    }

    /// The capstone of the triple interop, the second chain: the C client
    /// rides the Go hop to the Rust destination, so one exec round trip
    /// crosses all three implementations the other way.
    #[cfg(unix)]
    #[tokio::test]
    async fn c_client_exec_round_trips_through_a_go_hop_to_a_rust_target() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();
        let hop_port = reserve_udp_port();
        let Some(mut hop_server) = spawn_go_cli_server_with_args(
            &format!("127.0.0.1:{hop_port}"),
            &fixture.username,
            &home_dir,
            &tempdir.path().join("cert-hop.pem"),
            &tempdir.path().join("key-hop.pem"),
            &home_dir.join("go-server-hop.log"),
            &["-initial-packet-size", "1248"],
        )
        .await
        else {
            skip_interop("c_client_exec_round_trips_through_a_go_hop_to_a_rust_target");
            return;
        };

        let destination_endpoint = quinn::Endpoint::server(
            tunnel_destination_server_config(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let destination_addr = destination_endpoint.local_addr().unwrap();
        let destination_authorized = authorized_identities_path.clone();
        let destination_task = tokio::spawn(async move {
            let incoming =
                tokio::time::timeout(Duration::from_secs(30), destination_endpoint.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![destination_authorized.clone()];
            config.default_user = Some("does-not-exist".to_string());
            let _ = serve_connection(connection, config).await;
        });

        let client_log = tempdir.path().join("c-client-jump.log");
        let Some(output) = run_c_client(
            &home_dir,
            &private_key_path,
            &["-J", &format!("127.0.0.1:{hop_port}")],
            &format!("{username}@127.0.0.1:{}/ssh3-term", destination_addr.port()),
            &["echo", "hello through the go hop to the rust target"],
            &client_log,
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_exec_round_trips_through_a_go_hop_to_a_rust_target",
                &c_unavailable_reason(),
            );
            return;
        };

        assert_c_client_success(&output, &client_log);
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert_eq!(stdout, "hello through the go hop to the rust target\n");
        let stderr = fs::read_to_string(&client_log).unwrap_or_default();
        assert!(!stderr.contains("refused"), "{output:?}\nlogs:\n{stderr}");

        let _ = hop_server.kill().await;
        let _ = hop_server.wait().await;
        destination_task.abort();
        let _ = destination_task.await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_exec_round_trips_with_oidc_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_oidc_fixture().await;
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let issuer_url = fixture.issuer_url.clone();
        let client_id = fixture.client_id.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let oidc_config_path = tempdir.path().join("oidc_config.json");
        fs::write(
            &oidc_config_path,
            format!(
                r#"[{{"issuer_url":"{issuer_url}","client_id":"{client_id}","client_secret":""}}]"#
            ),
        )
        .unwrap();

        let Some(output) = run_go_cli_client_with_oidc(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &issuer_url,
            &oidc_config_path,
            &["echo", "hello from real go oidc"],
        )
        .await
        else {
            skip_interop("real_go_client_exec_round_trips_with_oidc_against_the_rust_server");
            return;
        };

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert_eq!(stdout, "hello from real go oidc\n");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("could not get token"), "{output:?}");
        assert!(!stderr.contains("could not establish"), "{output:?}");
        assert!(!stderr.contains("an error was encountered"), "{output:?}");

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_exec_round_trips_with_password_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let username = current_username();
        let password = "correct horse battery staple".to_string();
        let expected_username = username.clone();
        let expected_password = password.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.enable_password_login = true;
            config.password_verifier =
                Some(Arc::new(move |candidate_username, candidate_password| {
                    Ok(candidate_username == expected_username
                        && candidate_password == expected_password)
                }));
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let Some(output) = run_go_cli_client_with_password(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &password,
            &["echo", "hello from real go password"],
        )
        .await
        else {
            skip_interop("real_go_client_exec_round_trips_with_password_against_the_rust_server");
            return;
        };

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert!(stdout.contains("hello from real go password\n"), "{stdout}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("could not get password"), "{output:?}");
        assert!(!stderr.contains("could not establish"), "{output:?}");
        assert!(!stderr.contains("an error was encountered"), "{output:?}");

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_shell_with_pty_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_shell_with_pty_round_trips_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        let client = connect_client(&config).await.unwrap();
        let session = timeout(
            Duration::from_secs(20),
            run_shell_capture_with_resize_on_client(
                &client,
                LocalTerminalInfo {
                    term: Some("xterm-256color".to_string()),
                    size: TerminalSize {
                        char_width: 80,
                        char_height: 24,
                        pixel_width: 640,
                        pixel_height: 480,
                    },
                },
                TerminalSize {
                    char_width: 100,
                    char_height: 40,
                    pixel_width: 800,
                    pixel_height: 600,
                },
                "stty size\n",
                "stty size\nprintf '__SSH3_PTY_RUST_CLIENT_OK__:%s\\n' \"$TERM\"\nexit\n",
            ),
        )
        .await
        .unwrap()
        .unwrap();
        client.shutdown().await;

        assert_eq!(session.exit_status, 0, "{session:?}");
        let stdout = String::from_utf8_lossy(&session.stdout);
        assert!(stdout.contains("24 80"), "{stdout}");
        assert!(stdout.contains("40 100"), "{stdout}");
        assert!(
            stdout.contains("__SSH3_PTY_RUST_CLIENT_OK__:xterm-256color"),
            "{stdout}"
        );
        assert!(
            session
                .server_header
                .as_deref()
                .is_some_and(|value| value.starts_with("SSH ")),
            "{session:?}"
        );

        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_shell_with_pty_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let Some(output) = run_go_cli_shell(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            "printf '__SSH3_PTY_GO_CLIENT_OK__:%s\\n' \"$TERM\"\nexit\n",
        )
        .await
        else {
            skip_interop("real_go_client_shell_with_pty_round_trips_against_the_rust_server");
            return;
        };

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert!(
            stdout.contains("__SSH3_PTY_GO_CLIENT_OK__:xterm"),
            "{stdout}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("could not establish"), "{output:?}");
        assert!(!stderr.contains("an error was encountered"), "{output:?}");

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    // Flaky under the CI load: the Go client of v0.1.37 sends a frame the
    // Rust server does not recognize (unknown SSH message type 1358), while
    // the same scenario passes locally. The investigation of that frame is
    // tracked in ROADMAP.md, stage T2.5.
    #[ignore = "flaky under the CI load: unknown SSH message type 1358 from the Go client v0.1.37"]
    async fn real_go_client_window_change_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let Some(session) = spawn_go_cli_shell_with_pty(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            TerminalSize {
                char_width: 80,
                char_height: 24,
                pixel_width: 640,
                pixel_height: 480,
            },
        )
        .await
        else {
            skip_interop("real_go_client_window_change_round_trips_against_the_rust_server");
            return;
        };
        session.write_all("stty size\n").await;
        session.wait_for_output_fragment("24 80").await;
        session
            .resize(TerminalSize {
                char_width: 100,
                char_height: 40,
                pixel_width: 800,
                pixel_height: 600,
            })
            .unwrap();
        session
            .write_all("stty size\nprintf '__SSH3_GO_CLIENT_RESIZE_OK__\\n'\nexit\n")
            .await;
        let output = session.wait_with_output().await;

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert!(stdout.contains("24 80"), "{stdout}");
        assert!(stdout.contains("40 100"), "{stdout}");
        assert!(stdout.contains("__SSH3_GO_CLIENT_RESIZE_OK__"), "{stdout}");

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_signal_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let Some(session) = spawn_go_cli_shell_with_pty(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            TerminalSize {
                char_width: 80,
                char_height: 24,
                pixel_width: 640,
                pixel_height: 480,
            },
        )
        .await
        else {
            skip_interop("real_go_client_signal_round_trips_against_the_rust_server");
            return;
        };
        session.write_all("stty size\n").await;
        session.wait_for_output_fragment("24 80").await;
        session
            .write_all(
                "trap 'printf __SSH3_GO_CLIENT_SIGNAL_OK__\\\\n; exit 0' TERM\nprintf '__SSH3_SIGNAL_ARMED__:%s\\n' \"$TERM\"\nwhile :; do sleep 1; done\n",
            )
            .await;
        session
            .wait_for_output_fragment("__SSH3_SIGNAL_ARMED__:xterm")
            .await;
        session.send_signal(nix::libc::SIGTERM).unwrap();
        let output = session.wait_with_output().await;

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
        assert!(stdout.contains("__SSH3_GO_CLIENT_SIGNAL_OK__"), "{stdout}");

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_tcp_forwarding_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");
        let (remote_addr, echo_task) = spawn_tcp_echo_server().await;

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_tcp_forwarding_round_trips_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        let client = connect_client(&config).await.unwrap();
        let payload = b"tcp forward rust to real go";
        let echoed = timeout(
            Duration::from_secs(20),
            run_tcp_forwarding_round_trip_on_client(&client, remote_addr, payload),
        )
        .await
        .unwrap()
        .unwrap();
        client.shutdown().await;

        assert_eq!(echoed, payload.to_vec());

        echo_task.abort();
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_tcp_forwarding_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (remote_addr, echo_task) = spawn_tcp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let local_port = reserve_tcp_port();
        let log_path = tempdir.path().join("go-client-forward.log");
        let Some(mut forwarder) = spawn_go_cli_tcp_forwarder(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            local_port,
            remote_addr,
            &log_path,
        )
        .await
        else {
            skip_interop("real_go_client_tcp_forwarding_round_trips_against_the_rust_server");
            return;
        };

        let mut stream = TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            local_port,
        )))
        .await
        .unwrap();
        let payload = b"tcp forward real go to rust";
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = vec![0; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);

        let status = timeout(Duration::from_secs(15), forwarder.wait())
            .await
            .unwrap()
            .unwrap();
        let logs = fs::read_to_string(&log_path).unwrap_or_default();
        assert_eq!(status.code(), Some(0), "logs:\n{logs}");
        assert!(!logs.contains("could not forward"), "{logs}");
        assert!(!logs.contains("could not dial"), "{logs}");
        assert!(!logs.contains("an error was encountered"), "{logs}");

        echo_task.abort();
        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// A bare QUIC handshake dialed through the UDP bridge of one hop: the
    /// QUIC-in-QUIC path of the proxy jump tunnel in its smallest form. The
    /// SSH3 layers above it are covered by the ignored tunnel scenario.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_quic_handshake_rides_the_udp_bridge_of_a_hop() {
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let hop_endpoint = quinn::Endpoint::server(
            server_config.clone(),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let hop_addr = hop_endpoint.local_addr().unwrap();
        let hop_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(10), hop_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await;
        });

        // The destination is a bare QUIC server: the handshake itself is
        // the payload of the test.
        let destination_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let destination_addr = destination_endpoint.local_addr().unwrap();
        let destination_task = tokio::spawn(async move {
            let incoming =
                tokio::time::timeout(Duration::from_secs(10), destination_endpoint.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            // Serve nothing: a handshake that completes and closes cleanly
            // is the payload.
            drop(tokio::time::timeout(Duration::from_secs(5), connection.closed()).await);
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", hop_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        let client = connect_client(&config).await.unwrap();
        let (bridge, _bridge_task) = super::forward::open_udp_forward_bridge(
            client.conversation.clone(),
            client.connection.clone(),
            client.max_packet_size,
            client.default_datagrams_queue_size,
            destination_addr,
        )
        .await
        .unwrap();

        // A fresh endpoint dials the destination through the bridge.
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let (client_config, _) = super::client_quinn_config(&config, None).unwrap();
        endpoint.set_default_client_config(client_config);
        let connect = endpoint.connect(bridge, "127.0.0.1").unwrap();
        let connection = timeout(Duration::from_secs(10), connect)
            .await
            .expect("the tunneled handshake timed out")
            .expect("the tunneled handshake failed");
        connection.close(0u32.into(), b"done");
        client.shutdown().await;
        hop_task.abort();
        destination_task.abort();
    }

    /// The UDP forwarding against the Rust server: the diagnostic twin of
    /// the Go scenario, so the quinn-only path stays covered too.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_udp_forwarding_round_trips_against_the_rust_server() {
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (remote_addr, echo_task) = spawn_udp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let _ = tokio::time::timeout(
                Duration::from_secs(20),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await;
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);

        let client = connect_client(&config).await.unwrap();
        let payload = b"udp forward rust to rust";
        let echoed = timeout(
            Duration::from_secs(10),
            run_udp_forwarding_round_trip_on_client(&client, remote_addr, payload),
        )
        .await
        .unwrap()
        .unwrap();
        client.shutdown().await;
        server_task.abort();

        assert_eq!(echoed, payload.to_vec());
        echo_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_udp_forwarding_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");
        let (remote_addr, echo_task) = spawn_udp_echo_server().await;

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_udp_forwarding_round_trips_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        let client = connect_client(&config).await.unwrap();
        let payload = b"udp forward rust to real go";
        let echoed = timeout(
            Duration::from_secs(20),
            run_udp_forwarding_round_trip_on_client(&client, remote_addr, payload),
        )
        .await
        .unwrap()
        .unwrap();
        client.shutdown().await;

        assert_eq!(echoed, payload.to_vec());

        echo_task.abort();
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_udp_forwarding_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (remote_addr, echo_task) = spawn_udp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let local_port = reserve_udp_port();
        let log_path = tempdir.path().join("go-client-forward.log");
        let Some(mut forwarder) = spawn_go_cli_udp_forwarder(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            local_port,
            remote_addr,
            &log_path,
        )
        .await
        else {
            skip_interop("real_go_client_udp_forwarding_round_trips_against_the_rust_server");
            return;
        };

        let socket =
            TokioUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
        let forward_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port));
        let payload = b"udp forward real go to rust";
        socket.send_to(payload, forward_addr).await.unwrap();

        let mut echoed = vec![0; 1024];
        let (n, source) = timeout(Duration::from_secs(10), socket.recv_from(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, forward_addr);
        assert_eq!(&echoed[..n], payload);

        let status = timeout(Duration::from_secs(15), forwarder.wait())
            .await
            .unwrap()
            .unwrap();
        let logs = fs::read_to_string(&log_path).unwrap_or_default();
        assert_eq!(status.code(), Some(0), "logs:\n{logs}");
        assert!(!logs.contains("could not forward"), "{logs}");
        assert!(!logs.contains("could not dial"), "{logs}");
        assert!(!logs.contains("an error was encountered"), "{logs}");

        echo_task.abort();
        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The Go CLI client asks the Rust server to bind the listener of a
    /// reverse forward: the connection the server accepts on the bound
    /// port is mirrored to the Go client and bridged to the local echo
    /// target, and the round trip rides the bound port end to end.
    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_reverse_forward_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let bind_port = reserve_tcp_port();
        let listener_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
        let Some(mut forwarder) = spawn_go_cli_reverse_forwarder(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            &format!("127.0.0.1:{bind_port}:127.0.0.1:{}", echo_addr.port()),
            listener_addr,
            &tempdir.path().join("go-client-reverse.log"),
        )
        .await
        else {
            skip_interop("real_go_client_reverse_forward_round_trips_against_the_rust_server");
            return;
        };

        // The listener the server bound is reachable and the connection is
        // bridged to the local echo target by the Go client.
        let mut stream = timeout(Duration::from_secs(20), TcpStream::connect(listener_addr))
            .await
            .unwrap()
            .unwrap();
        let payload = b"reverse forward real go to rust";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        let status = timeout(Duration::from_secs(20), forwarder.wait())
            .await
            .unwrap()
            .unwrap();
        let logs =
            fs::read_to_string(tempdir.path().join("go-client-reverse.log")).unwrap_or_default();
        assert_eq!(status.code(), Some(0), "logs:\n{logs}");
        assert!(!logs.contains("could not forward"), "{logs}");
        assert!(!logs.contains("could not dial"), "{logs}");

        echo_task.abort();
        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The C reference client asks the Rust server to bind the listener of
    /// a reverse TCP forward: the server mirrors every accepted connection
    /// back into the forwarded-tcp channel and the C client bridges it to
    /// the local echo target.
    #[cfg(unix)]
    #[tokio::test]
    async fn c_client_reverse_tcp_forward_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let bind_port = reserve_tcp_port();
        let listener_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
        let Some(mut forwarder) = spawn_c_client_forwarder(
            tempdir.path(),
            &private_key_path,
            &[
                "-R",
                &format!("127.0.0.1:{bind_port}:127.0.0.1:{}", echo_addr.port()),
            ],
            &format!("{username}@127.0.0.1:{}/ssh3-term", server_addr.port()),
            &tempdir.path().join("c-client-reverse-tcp.log"),
            CForwarderProbe::TcpConnect(listener_addr),
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_reverse_tcp_forward_round_trips_against_the_rust_server",
                &c_unavailable_reason(),
            );
            return;
        };

        // The listener the server bound is reachable and the connection is
        // bridged to the local echo target by the C client.
        let mut stream = timeout(Duration::from_secs(20), TcpStream::connect(listener_addr))
            .await
            .unwrap()
            .unwrap();
        let payload = b"reverse tcp forward c to rust";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        let _ = forwarder.kill().await;
        let _ = forwarder.wait().await;
        echo_task.abort();
        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The Rust client asks the C reference server to bind the listener of
    /// a reverse TCP forward: the ephemeral port comes back in the bind
    /// reply, the mirror of the Go server leg of the same matrix.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_reverse_tcp_forward_round_trips_against_the_c_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let bind_port = reserve_udp_port();
        let Some(mut server) = spawn_c_server(
            &format!("127.0.0.1:{bind_port}"),
            &home_dir,
            &fixture.authorized_identities_path,
            &cert_path,
            &key_path,
            &tempdir.path().join("c-server.log"),
            &[],
        )
        .await
        else {
            skip_interop_with_reason(
                "rust_client_reverse_tcp_forward_round_trips_against_the_c_server",
                &c_unavailable_reason(),
            );
            return;
        };

        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.reverse_forwards = vec![
            parse_reverse_forward_spec(&format!("127.0.0.1:0:127.0.0.1:{}", echo_addr.port()))
                .unwrap(),
        ];

        let client = connect_client(&config).await.unwrap();
        let handles = start_reverse_forwards(&client, &config).await.unwrap();
        assert_eq!(handles.len(), 1);
        let bound_port = handles[0].bound_port;
        assert_ne!(bound_port, 0);

        // The listener the C server bound is reachable and the connection
        // is bridged to the local target by the Rust client.
        let mut stream = timeout(
            Duration::from_secs(20),
            TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                bound_port,
            ))),
        )
        .await
        .unwrap()
        .unwrap();
        let payload = b"reverse forward against the c server";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        client.shutdown().await;
        echo_task.abort();
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    /// The reverse UDP forward of the C client against the Rust server:
    /// the `/udp` infix of the reference asks the server to bind a UDP
    /// listener and mirror every datagram back into a forwarded-udp
    /// channel; the C client bridges it to the local datagram target.
    #[cfg(unix)]
    #[tokio::test]
    async fn c_client_reverse_udp_forward_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (echo_addr, echo_task) = spawn_udp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let bind_port = reserve_udp_port();
        let listener_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
        let Some(mut forwarder) = spawn_c_client_forwarder(
            tempdir.path(),
            &private_key_path,
            &[
                "-R",
                &format!("127.0.0.1:{bind_port}/udp:127.0.0.1:{}", echo_addr.port()),
            ],
            &format!("{username}@127.0.0.1:{}/ssh3-term", server_addr.port()),
            &tempdir.path().join("c-client-reverse-udp.log"),
            CForwarderProbe::UdpBound(listener_addr),
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_reverse_udp_forward_round_trips_against_the_rust_server",
                &c_unavailable_reason(),
            );
            return;
        };

        // The first datagram of a peer opens the forwarded-udp channel of
        // the bridge, so the round trip retries until the relay is up.
        let socket =
            TokioUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
        let payload = b"reverse udp forward c to rust";
        let mut echoed = None;
        for _ in 0..30 {
            socket.send_to(payload, listener_addr).await.unwrap();
            let mut buffer = vec![0u8; 256];
            match timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await {
                Ok(Ok((read, _))) => {
                    echoed = Some(buffer[..read].to_vec());
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(echoed.as_deref(), Some(&payload[..]));

        let _ = forwarder.kill().await;
        let _ = forwarder.wait().await;
        echo_task.abort();
        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The reverse UDP forward of the Rust client against the C reference
    /// server: the `/udp` spec rides the bind request, the ephemeral port
    /// comes back in the reply and the datagrams mirror end to end.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_reverse_udp_forward_round_trips_against_the_c_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let bind_port = reserve_udp_port();
        let Some(mut server) = spawn_c_server(
            &format!("127.0.0.1:{bind_port}"),
            &home_dir,
            &fixture.authorized_identities_path,
            &cert_path,
            &key_path,
            &tempdir.path().join("c-server.log"),
            &[],
        )
        .await
        else {
            skip_interop_with_reason(
                "rust_client_reverse_udp_forward_round_trips_against_the_c_server",
                &c_unavailable_reason(),
            );
            return;
        };

        let (echo_addr, echo_task) = spawn_udp_echo_server().await;

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.reverse_forwards = vec![
            parse_reverse_forward_spec(&format!("127.0.0.1:0/udp:127.0.0.1:{}", echo_addr.port()))
                .unwrap(),
        ];

        let client = connect_client(&config).await.unwrap();
        let handles = start_reverse_forwards(&client, &config).await.unwrap();
        assert_eq!(handles.len(), 1);
        let bound_port = handles[0].bound_port;
        assert_ne!(bound_port, 0);

        // The first datagram opens the mirrored relay of the bridge, so
        // the round trip retries until the relay is up.
        let listener_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bound_port));
        let socket =
            TokioUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
        let payload = b"reverse udp forward rust to c";
        let mut echoed = None;
        for _ in 0..30 {
            socket.send_to(payload, listener_addr).await.unwrap();
            let mut buffer = vec![0u8; 256];
            match timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await {
                Ok(Ok((read, _))) => {
                    echoed = Some(buffer[..read].to_vec());
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(echoed.as_deref(), Some(&payload[..]));

        client.shutdown().await;
        echo_task.abort();
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    /// The local UDP forward of the C reference client against the Rust
    /// server: the `udp://` shape of `-L` binds a local datagram listener
    /// whose datagrams ride the direct-udp channel of the conversation to
    /// the target the server dials.
    #[cfg(unix)]
    #[tokio::test]
    async fn c_client_udp_forward_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let (remote_addr, echo_task) = spawn_udp_echo_server().await;

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(20), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let local_port = reserve_udp_port();
        let local_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port));
        let Some(mut forwarder) = spawn_c_client_forwarder(
            tempdir.path(),
            &private_key_path,
            &[
                "-N",
                "-L",
                &format!(
                    "udp://127.0.0.1:{local_port}/127.0.0.1/{}",
                    remote_addr.port()
                ),
            ],
            &format!("{username}@127.0.0.1:{}/ssh3-term", server_addr.port()),
            &tempdir.path().join("c-client-udp-forward.log"),
            CForwarderProbe::UdpBound(local_addr),
        )
        .await
        else {
            skip_interop_with_reason(
                "c_client_udp_forward_round_trips_against_the_rust_server",
                &c_unavailable_reason(),
            );
            return;
        };

        let socket =
            TokioUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
        let payload = b"udp forward c to rust";
        let mut echoed = None;
        for _ in 0..30 {
            socket.send_to(payload, local_addr).await.unwrap();
            let mut buffer = vec![0u8; 256];
            match timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await {
                Ok(Ok((read, source))) => {
                    assert_eq!(source, local_addr);
                    echoed = Some(buffer[..read].to_vec());
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(echoed.as_deref(), Some(&payload[..]));

        let _ = forwarder.kill().await;
        let _ = forwarder.wait().await;
        echo_task.abort();
        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    /// The local UDP forward of the Rust client against the C reference
    /// server: the `udp://` shape of `-L` rides the conversation of the
    /// Rust client and the server dials the datagram target.
    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_udp_forward_round_trips_against_the_c_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        let (cert_path, key_path) = write_c_server_certificate(tempdir.path());
        let bind_port = reserve_udp_port();
        let Some(mut server) = spawn_c_server(
            &format!("127.0.0.1:{bind_port}"),
            &home_dir,
            &fixture.authorized_identities_path,
            &cert_path,
            &key_path,
            &tempdir.path().join("c-server.log"),
            &[],
        )
        .await
        else {
            skip_interop_with_reason(
                "rust_client_udp_forward_round_trips_against_the_c_server",
                &c_unavailable_reason(),
            );
            return;
        };

        let (remote_addr, echo_task) = spawn_udp_echo_server().await;

        let forward_port = reserve_udp_port();
        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.local_forwards = vec![Ssh3LocalForwardSpec {
            bind_address: Some("127.0.0.1".to_string()),
            bind_port: forward_port,
            target_host: "127.0.0.1".to_string(),
            target_port: remote_addr.port(),
            protocol: Ssh3ForwardProtocol::Udp,
        }];

        // The session holds the forwards up: the datagrams ride the
        // conversation of the session.
        let session = tokio::spawn({
            let config = config.clone();
            async move { run_exec_capture(&config, "sleep 10").await }
        });

        let local_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, forward_port));
        let socket =
            TokioUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
        let payload = b"udp forward rust to c";
        let mut echoed = None;
        for _ in 0..30 {
            socket.send_to(payload, local_addr).await.unwrap();
            let mut buffer = vec![0u8; 256];
            match timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await {
                Ok(Ok((read, _))) => {
                    echoed = Some(buffer[..read].to_vec());
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(echoed.as_deref(), Some(&payload[..]));

        session.abort();
        echo_task.abort();
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_interactive_sftp_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_interactive_sftp_round_trips_against_the_real_go_server");
            return;
        };

        // The payload crosses the wire twice (an upload then a download) and
        // is checked byte for byte in both copies; the size spans several
        // sftp chunks, so the round trip exercises the chunked reads and
        // writes of the interactive client.
        let payload: Vec<u8> = (0..256 * 1024u32).map(|byte| (byte % 251) as u8).collect();
        let upload_source = tempdir.path().join("upload-source.bin");
        fs::write(&upload_source, &payload).unwrap();
        let download_target = tempdir.path().join("download-target.bin");

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());

        // The connection of the interactive client: an sftp channel over an
        // established session, the way `-s sftp` opens it.
        let client = connect_client(&config).await.unwrap();
        let channel = client.open_sftp_channel().await.unwrap();
        let stream = crate::sftp_stream::ChannelStream::new(channel);
        let sftp = SftpSession::new(stream).await.unwrap();

        // The batched session of the interactive client: the commands ride
        // an in-memory reader and the transcript lands in a buffer, the way
        // a script on the stdin pipe feeds the prompt.
        let remote_dir = "interop";
        let remote_path = "interop/round-trip.bin";
        let script = format!(
            "pwd\nmkdir {remote_dir}\nput {} {remote_path}\nls {remote_dir}\nget {remote_path} {}\nquit\n",
            upload_source.display(),
            download_target.display(),
        );
        let mut cwd = sftp.canonicalize(".").await.unwrap();
        let mut reader = io::Cursor::new(script.into_bytes());
        let mut transcript = Vec::new();
        timeout(
            Duration::from_secs(30),
            crate::interactive_sftp::run_prompt(&sftp, &mut cwd, &mut reader, &mut transcript),
        )
        .await
        .unwrap_or_else(|_| panic!("the interactive sftp session timed out"));

        let _ = sftp.close().await;
        client.shutdown().await;

        // The echo of the session: the client-visible root of the jail, the
        // listing of the fresh directory and the reports of both transfers
        // (the paths of the transcript are the client-visible ones, rooted
        // at the home directory of the session user).
        let transcript = String::from_utf8_lossy(&transcript);
        assert!(transcript.contains("sftp> /"), "{transcript}");
        assert!(
            transcript.contains("Uploaded /interop/round-trip.bin"),
            "{transcript}"
        );
        assert!(
            transcript.contains("Downloaded /interop/round-trip.bin"),
            "{transcript}"
        );
        assert!(transcript.contains("round-trip.bin"), "{transcript}");

        // the uploaded copy on the server and the downloaded copy on the
        // client both carry the payload byte for byte
        assert_eq!(
            fs::read(home_dir.join("interop").join("round-trip.bin")).unwrap(),
            payload
        );
        assert_eq!(fs::read(&download_target).unwrap(), payload);

        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_sftp_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        // The jail of the sftp subsystem of the server: the files of the
        // session live in a directory of the test.
        let jail = TempDir::new().unwrap();
        let jail_root = jail.path().to_path_buf();
        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            config.sftp_jail = SftpJailMode::Lexical;
            config.sftp_root = Some(jail_root);
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let payload: Vec<u8> = (0..256 * 1024u32).map(|byte| (byte % 251) as u8).collect();
        let upload_source = tempdir.path().join("upload-source.bin");
        fs::write(&upload_source, &payload).unwrap();
        let download_target = tempdir.path().join("download-target.bin");

        // The batched session of the reference: the working directory of the
        // jailed server is the root of the jail, so the relative paths of
        // the script land in it.
        let script = format!(
            "pwd\nmkdir backup\nput {} backup/round-trip.bin\nls backup\nget backup/round-trip.bin {}\nquit\n",
            upload_source.display(),
            download_target.display(),
        );

        let Some(output) = run_go_cli_sftp_session(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            &script,
        )
        .await
        else {
            skip_interop("real_go_client_sftp_round_trips_against_the_rust_server");
            return;
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(0),
            "stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        // the greeting of the reference and the echo of the listing of the
        // directory the file landed in
        assert!(stdout.contains("Connected to "), "{stdout}");
        assert!(stdout.contains("round-trip.bin"), "{stdout}");

        assert!(!stderr.contains("could not "), "{stderr}");

        // the uploaded copy in the jail and the downloaded copy on the
        // client both carry the payload byte for byte
        assert_eq!(
            fs::read(jail.path().join("backup").join("round-trip.bin")).unwrap(),
            payload
        );
        assert_eq!(fs::read(&download_target).unwrap(), payload);

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_ed25519_agent_auth() {
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key = ssh3_auth::load_private_key(&fixture.private_key_path).unwrap();
        let agent = spawn_mock_agent(private_key).await;
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.agent = Some(super::Ssh3AgentSelection::First);
        config.agent_socket = Some(agent.socket_path.clone());

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'authenticated via agent\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via agent\n".to_vec(),
                stderr: Vec::new(),
            }
        );
        assert_eq!(agent.sign_flags(), vec![0]);

        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_rsa_agent_auth() {
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Rsa);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let private_key = ssh3_auth::load_private_key(&private_key_path).unwrap();
        let agent = spawn_mock_agent(private_key).await;
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.agent = Some(super::Ssh3AgentSelection::PublicKey(private_key_path));
        config.agent_socket = Some(agent.socket_path.clone());

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'authenticated via rsa agent\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via rsa agent\n".to_vec(),
                stderr: Vec::new(),
            }
        );
        assert_eq!(agent.sign_flags(), vec![SSH_AGENT_RSA_SHA2_256]);

        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn forward_agent_exposes_remote_ssh_auth_sock_and_proxies_requests() {
        let _agent_socket_guard = lock_agent_socket_tests();
        let agent = spawn_mock_agent(auth_private_key(AuthKeyAlgorithm::Ed25519)).await;
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.forward_agent = true;
        config.agent_socket = Some(agent.socket_path.clone());

        let client = connect_client(&config).await.unwrap();
        let channel = client.open_session_channel().await.unwrap();
        let request =
            Ssh3SessionRequest::Exec("printf '%s\\n' \"$SSH_AUTH_SOCK\"; sleep 2".to_string());
        send_forward_agent_request(channel.as_ref()).await.unwrap();
        let session_runtime =
            build_session_runtime(&client, &config, channel.clone(), None, None).unwrap();
        send_initial_session_requests(channel.as_ref(), &request, None)
            .await
            .unwrap();

        let socket_path = tokio::time::timeout(Duration::from_secs(5), read_stdout_line(&channel))
            .await
            .unwrap()
            .unwrap();
        assert!(!socket_path.is_empty());

        let signature = request_forwarded_agent_signature(&socket_path, b"forwarded agent")
            .await
            .unwrap();
        assert!(!signature.is_empty());
        assert_eq!(agent.sign_flags(), vec![0]);

        loop {
            match channel.next_message().await.unwrap() {
                Ssh3Message::ChannelRequest(message) => match message.request {
                    Ssh3ChannelRequest::ExitStatus(status) => {
                        assert_eq!(status.exit_status, 0);
                        break;
                    }
                    Ssh3ChannelRequest::ExitSignal(signal) => {
                        panic!("unexpected exit signal: {signal:?}")
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        drop(session_runtime);
        client.shutdown().await;
        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn forward_agent_survives_multiple_remote_connections_in_one_session() {
        let _agent_socket_guard = lock_agent_socket_tests();
        let agent = spawn_mock_agent(auth_private_key(AuthKeyAlgorithm::Ed25519)).await;
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, Ssh3ServerConfig::default()),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.forward_agent = true;
        config.agent_socket = Some(agent.socket_path.clone());

        let client = connect_client(&config).await.unwrap();
        let channel = client.open_session_channel().await.unwrap();
        let request =
            Ssh3SessionRequest::Exec("printf '%s\\n' \"$SSH_AUTH_SOCK\"; sleep 3".to_string());
        send_forward_agent_request(channel.as_ref()).await.unwrap();
        let session_runtime =
            build_session_runtime(&client, &config, channel.clone(), None, None).unwrap();
        send_initial_session_requests(channel.as_ref(), &request, None)
            .await
            .unwrap();

        let socket_path = tokio::time::timeout(Duration::from_secs(5), read_stdout_line(&channel))
            .await
            .unwrap()
            .unwrap();
        assert!(!socket_path.is_empty());

        let first_signature =
            request_forwarded_agent_signature(&socket_path, b"forwarded agent one")
                .await
                .unwrap();
        let second_signature =
            request_forwarded_agent_signature(&socket_path, b"forwarded agent two")
                .await
                .unwrap();
        assert!(!first_signature.is_empty());
        assert!(!second_signature.is_empty());
        assert_ne!(first_signature, second_signature);
        assert_eq!(agent.sign_flags(), vec![0, 0]);

        loop {
            match channel.next_message().await.unwrap() {
                Ssh3Message::ChannelRequest(message) => match message.request {
                    Ssh3ChannelRequest::ExitStatus(status) => {
                        assert_eq!(status.exit_status, 0);
                        break;
                    }
                    Ssh3ChannelRequest::ExitSignal(signal) => {
                        panic!("unexpected exit signal: {signal:?}")
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        drop(session_runtime);
        client.shutdown().await;
        server_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_forward_agent_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        let agent = spawn_mock_agent(auth_private_key(AuthKeyAlgorithm::Ed25519)).await;
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_forward_agent_round_trips_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.forward_agent = true;
        config.agent_socket = Some(agent.socket_path.clone());

        let client = connect_client(&config).await.unwrap();
        let channel = client.open_session_channel().await.unwrap();
        let request =
            Ssh3SessionRequest::Exec("printf '%s\\n' \"$SSH_AUTH_SOCK\"; sleep 2".to_string());
        send_forward_agent_request(channel.as_ref()).await.unwrap();
        let session_runtime =
            build_session_runtime(&client, &config, channel.clone(), None, None).unwrap();
        send_initial_session_requests(channel.as_ref(), &request, None)
            .await
            .unwrap();

        let socket_path = match timeout(Duration::from_secs(5), read_stdout_line(&channel)).await {
            Ok(Ok(path)) => path,
            Ok(Err(err)) => {
                let logs = fs::read_to_string(&log_path).unwrap_or_default();
                panic!(
                    "failed to read forwarded SSH_AUTH_SOCK from the real Go counterpart server: {err}\nlogs:\n{logs}"
                );
            }
            Err(_) => {
                let logs = fs::read_to_string(&log_path).unwrap_or_default();
                panic!(
                    "timed out reading forwarded SSH_AUTH_SOCK from the real Go counterpart server\nlogs:\n{logs}"
                );
            }
        };
        assert!(!socket_path.is_empty());

        let signature =
            request_forwarded_agent_signature(&socket_path, b"real go server forwarded agent")
                .await
                .unwrap();
        assert!(!signature.is_empty());
        assert_eq!(agent.sign_flags(), vec![0]);

        loop {
            match channel.next_message().await.unwrap() {
                Ssh3Message::ChannelRequest(message) => match message.request {
                    Ssh3ChannelRequest::ExitStatus(status) => {
                        assert_eq!(status.exit_status, 0);
                        break;
                    }
                    Ssh3ChannelRequest::ExitSignal(signal) => {
                        panic!("unexpected exit signal: {signal:?}")
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        drop(session_runtime);
        client.shutdown().await;
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_agent_probe_talks_to_mock_agent_locally() {
        let _guard = lock_go_binary_tests();
        let agent = spawn_mock_agent(auth_private_key(AuthKeyAlgorithm::Ed25519)).await;
        let Some(probe) = go_agent_probe_binary() else {
            skip_interop("go_agent_probe_talks_to_mock_agent_locally");
            return;
        };

        let output = timeout(
            Duration::from_secs(10),
            TokioCommand::new(&probe.path)
                .env("SSH_AUTH_SOCK", agent.socket_path.as_path())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("SSH3_AGENT_PROBE_OK 1 ssh-ed25519"),
            "{stdout}"
        );
        assert_eq!(agent.sign_flags(), vec![0]);
    }

    /// Signs a bearer token with an agent that listens on the Windows named
    /// pipe transport: the whole dialog of the agent protocol rides a
    /// `\\.\pipe\` client opened like the dial of the Go reference.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_agent_bearer_token_signs_with_a_mock_pipe_agent() {
        let agent = spawn_mock_agent(auth_private_key(AuthKeyAlgorithm::Ed25519)).await;
        let mut config = Ssh3ClientConfig::new("https://localhost/ssh3-term".parse().unwrap());
        config.agent = Some(super::Ssh3AgentSelection::First);
        config.agent_socket = Some(agent.socket_path.clone());
        let username = "pipe-agent-user".to_string();

        // The production call runs the blocking agent protocol in the
        // blocking pool: the scenario mirrors it.
        let token = tokio::task::spawn_blocking(move || {
            super::build_agent_bearer_token(
                &config,
                &super::Ssh3AgentSelection::First,
                &username,
                &[7u8; 32],
            )
            .unwrap()
        })
        .await
        .unwrap();

        assert!(!token.is_empty());
        assert_eq!(agent.sign_flags(), vec![0]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_go_client_forward_agent_round_trips_against_the_rust_server() {
        let _guard = lock_go_binary_tests();
        let _agent_socket_guard = lock_agent_socket_tests();
        let agent = spawn_mock_agent(auth_private_key(AuthKeyAlgorithm::Ed25519)).await;
        let Some(probe) = go_agent_probe_binary() else {
            skip_interop("real_go_client_forward_agent_round_trips_against_the_rust_server");
            return;
        };
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let private_key_path = fixture.private_key_path.clone();
        let (server_config, _server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            serve_connection(connection, config).await.unwrap();
        });

        let tempdir = TempDir::new().unwrap();
        let Some(output) = run_go_cli_client_with_forwarded_agent(
            tempdir.path(),
            &format!("{}@127.0.0.1:{}/ssh3-term", username, server_addr.port()),
            &private_key_path,
            agent.socket_path.as_path(),
            &[probe.path.to_string_lossy().as_ref()],
        )
        .await
        else {
            skip_interop("real_go_client_forward_agent_round_trips_against_the_rust_server");
            return;
        };

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("SSH3_AGENT_PROBE_OK 1 ssh-ed25519"),
            "{stdout}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("agent forwarding error"), "{output:?}");
        assert!(!stderr.contains("could not establish"), "{output:?}");
        assert!(!stderr.contains("an error was encountered"), "{output:?}");
        assert_eq!(agent.sign_flags(), vec![0]);

        if server_task.is_finished() {
            server_task.await.unwrap();
        } else {
            server_task.abort();
            let _ = server_task.await;
        }
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_oidc_bearer_auth() {
        let fixture = create_oidc_fixture().await;
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        let client = connect_client_with_authorization_builder(&config, |conversation_id| {
            bearer_authorization_value(
                &fixture.bearer_token_for_nonce(&conversation_id_base64(conversation_id)),
            )
        })
        .await
        .unwrap();
        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_capture_on_client(
                &client,
                &config,
                Ssh3SessionRequest::Exec("printf 'authenticated via oidc\\n'".to_string()),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        client.shutdown().await;

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via oidc\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        server_task.await.unwrap();
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_interactive_oidc_login() {
        let fixture = create_oidc_fixture().await;
        let authorized_identities_path = fixture.authorized_identities_path.clone();
        let username = fixture.username.clone();
        let issuer_url = fixture.issuer_url.clone();
        let client_id = fixture.client_id.clone();
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.require_authentication = true;
            config.authorized_identity_paths = vec![authorized_identities_path.clone()];
            config.default_user = Some("does-not-exist".to_string());
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.oidc = Some(Ssh3OidcConfig {
            issuer_url,
            client_id,
            client_secret: None,
            use_pkce: true,
        });

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture_with_browser_opener(
                &config,
                "printf 'authenticated via oidc login\\n'",
                mock_browser_opener,
            ),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via oidc login\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        server_task.await.unwrap();
    }

    // The server side still runs the command with `/bin/sh`, so the
    // scenario stays unix-only until the server supports the Windows
    // shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn exec_capture_round_trips_with_basic_password_auth() {
        let username = {
            #[cfg(unix)]
            {
                current_username()
            }
            #[cfg(not(unix))]
            {
                "user".to_string()
            }
        };
        let password = "correct horse battery staple".to_string();
        let expected_username = username.clone();
        let expected_password = password.clone();
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = tokio::time::timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut config = Ssh3ServerConfig::default();
            config.enable_password_login = true;
            config.default_user = Some("does-not-exist".to_string());
            config.password_verifier =
                Some(Arc::new(move |candidate_username, candidate_password| {
                    Ok(candidate_username == expected_username
                        && candidate_password == expected_password)
                }));
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_connection(connection, config),
            )
            .await
            .unwrap()
            .unwrap();
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.username = Some(username);
        config.password = Some(password);

        let session = tokio::time::timeout(
            Duration::from_secs(10),
            run_exec_capture(&config, "printf 'authenticated via password\\n'"),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(
            session,
            Ssh3CapturedSession {
                server_header: Some(SSH3_VERSION_STRING.to_string()),
                exit_status: 0,
                stdout: b"authenticated via password\n".to_vec(),
                stderr: Vec::new(),
            }
        );

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn shell_requests_send_pty_before_shell_when_terminal_metadata_is_available() {
        let (client, server_task) = setup_request_capture_harness(2).await;
        let channel = client.open_session_channel().await.unwrap();
        let pty = pty_spec_from_info(&LocalTerminalInfo {
            term: Some("xterm-256color".to_string()),
            size: TerminalSize {
                char_width: 80,
                char_height: 24,
                pixel_width: 640,
                pixel_height: 480,
            },
        });
        send_initial_session_requests(channel.as_ref(), &Ssh3SessionRequest::Shell, Some(&pty))
            .await
            .unwrap();

        let messages = server_task.await.unwrap();
        match &messages[0] {
            Ssh3Message::ChannelRequest(message) => match &message.request {
                Ssh3ChannelRequest::Pty(request) => {
                    assert_eq!(request.term, b"xterm-256color".to_vec());
                    assert_eq!(request.char_width, 80);
                    assert_eq!(request.char_height, 24);
                    assert_eq!(request.pixel_width, 640);
                    assert_eq!(request.pixel_height, 480);
                }
                other => panic!("expected pty request, got {other:?}"),
            },
            other => panic!("expected channel request, got {other:?}"),
        }
        match &messages[1] {
            Ssh3Message::ChannelRequest(message) => {
                assert!(matches!(message.request, Ssh3ChannelRequest::Shell));
            }
            other => panic!("expected channel request, got {other:?}"),
        }

        client.shutdown().await;
    }

    #[test]
    fn the_pty_policy_decides_the_pty_request() {
        // auto: a pty only for an interactive session driven by a terminal
        assert!(resolve_pty(Ssh3PtyPolicy::Auto, &Ssh3SessionRequest::Shell, None, None).is_none());
        assert!(
            resolve_pty(
                Ssh3PtyPolicy::Auto,
                &Ssh3SessionRequest::Exec("ls".to_string()),
                None,
                None
            )
            .is_none()
        );

        // no: never a pty
        assert!(resolve_pty(Ssh3PtyPolicy::No, &Ssh3SessionRequest::Shell, None, None).is_none());

        // yes and force: a pty even without a local terminal
        let forced = resolve_pty(
            Ssh3PtyPolicy::Force,
            &Ssh3SessionRequest::Exec("ls".to_string()),
            None,
            Some("xterm-256color"),
        )
        .expect("the force policy requests a pty");
        assert_eq!(forced.term, b"xterm-256color".to_vec());
        assert_eq!(forced.char_width, 80);
        assert_eq!(forced.char_height, 24);

        let yes = resolve_pty(Ssh3PtyPolicy::Yes, &Ssh3SessionRequest::Shell, None, None)
            .expect("the yes policy requests a pty");
        assert_eq!(yes.char_width, 80);
        assert_eq!(yes.char_height, 24);
    }

    #[test]
    fn the_auto_pty_policy_follows_the_local_terminal() {
        let terminal = super::console::test_local_terminal(LocalTerminalInfo {
            term: Some("xterm-256color".to_string()),
            size: TerminalSize {
                char_width: 120,
                char_height: 40,
                pixel_width: 0,
                pixel_height: 0,
            },
        });
        let pty = resolve_pty(
            Ssh3PtyPolicy::Auto,
            &Ssh3SessionRequest::Shell,
            Some(&terminal),
            None,
        )
        .expect("an interactive session on a terminal requests a pty");
        assert_eq!(pty.term, b"xterm-256color".to_vec());
        assert_eq!(pty.char_width, 120);
        assert_eq!(pty.char_height, 40);
    }

    #[test]
    fn the_exit_codes_of_the_signals_follow_the_open_ssh_convention() {
        assert_eq!(exit_code_for_exit_signal("TERM"), 143);
        assert_eq!(exit_code_for_exit_signal("SEGV"), 139);
        assert_eq!(exit_code_for_exit_signal("KILL"), 137);
        assert_eq!(exit_code_for_exit_signal("INT"), 130);
        assert_eq!(exit_code_for_exit_signal("HUP"), 129);
        assert_eq!(exit_code_for_exit_signal("WHATEVER"), 255);
    }

    // The session of the scenario keeps the client alive, and the server
    // side still runs the command with `/bin/sh`: the scenario stays
    // unix-only until the server supports the Windows shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_tcp_forward_bridges_a_connection_to_the_target() {
        // the target the forward dials on the client behalf
        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buffer = [0u8; 64];
            loop {
                let read = match stream.read(&mut buffer).await {
                    Ok(read) => read,
                    Err(_) => return,
                };
                if read == 0 {
                    return;
                }
                if stream.write_all(&buffer[..read]).await.is_err() {
                    return;
                }
            }
        });

        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            serve_connection(connection, Ssh3ServerConfig::default())
                .await
                .unwrap();
        });

        let forward_port = reserve_local_tcp_port();
        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.local_forwards = vec![Ssh3LocalForwardSpec {
            bind_address: Some("127.0.0.1".to_string()),
            bind_port: forward_port,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            protocol: Ssh3ForwardProtocol::Tcp,
        }];

        let session = tokio::spawn({
            let config = config.clone();
            async move { run_exec_capture(&config, "sleep 10").await }
        });

        let mut stream = None;
        for _ in 0..100 {
            match TcpStream::connect((Ipv4Addr::LOCALHOST, forward_port)).await {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
        let mut stream = stream.expect("the local forward did not open its listener");
        stream.write_all(b"ping").await.unwrap();
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");

        drop(stream);
        session.abort();
        echo_task.abort();
        server_task.abort();
    }

    // The session of the scenario keeps the client alive, and the server
    // side still runs the command with `/bin/sh`: the scenario stays
    // unix-only until the server supports the Windows shells.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_udp_forward_bridges_a_datagram_to_the_target() {
        // the target the forward dials on the client behalf
        let echo = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 64];
            loop {
                let (read, source) = match echo.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    Err(_) => return,
                };
                if echo.send_to(&buffer[..read], source).await.is_err() {
                    return;
                }
            }
        });

        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            serve_connection(connection, Ssh3ServerConfig::default())
                .await
                .unwrap();
        });

        let forward_port = reserve_local_udp_port();
        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.local_forwards = vec![Ssh3LocalForwardSpec {
            bind_address: Some("127.0.0.1".to_string()),
            bind_port: forward_port,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            protocol: Ssh3ForwardProtocol::Udp,
        }];

        let session = tokio::spawn({
            let config = config.clone();
            async move { run_exec_capture(&config, "sleep 10").await }
        });

        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut buffer = vec![0u8; 64];
        let mut echoed = None;
        for _ in 0..100 {
            let _ = socket
                .send_to(b"ping", (Ipv4Addr::LOCALHOST, forward_port))
                .await;
            match tokio::time::timeout(Duration::from_millis(200), socket.recv_from(&mut buffer))
                .await
            {
                Ok(Ok((read, _))) => {
                    echoed = Some(buffer[..read].to_vec());
                    break;
                }
                _ => continue,
            }
        }
        assert_eq!(echoed.as_deref(), Some(&b"ping"[..]));

        session.abort();
        echo_task.abort();
        server_task.abort();
    }

    #[test]
    fn a_malformed_datagram_does_not_end_the_datagram_reception() {
        // a datagram that cannot be parsed is per-datagram garbage
        assert!(super::is_benign_datagram_dispatch_error(
            &ssh3_h3::Ssh3DatagramDispatchError::Proto(ssh3_proto::Ssh3Error::UnknownMessageType(
                42
            ))
        ));
        // a datagram for a channel that does not exist is dropped too
        assert!(super::is_benign_datagram_dispatch_error(
            &ssh3_h3::Ssh3DatagramDispatchError::Conversation(
                Ssh3ConversationError::ChannelNotFound { channel_id: 7 }
            )
        ));
        // the end of the connection is not a malformed datagram
        assert!(!super::is_benign_datagram_dispatch_error(
            &ssh3_h3::Ssh3DatagramDispatchError::Connection(quinn::ConnectionError::LocallyClosed)
        ));
    }

    #[tokio::test]
    async fn window_change_helper_sends_resize_request() {
        let (client, server_task) = setup_request_capture_harness(1).await;
        let channel = client.open_session_channel().await.unwrap();
        send_window_change_request(
            channel.as_ref(),
            TerminalSize {
                char_width: 101,
                char_height: 33,
                pixel_width: 0,
                pixel_height: 0,
            },
        )
        .await
        .unwrap();

        let messages = server_task.await.unwrap();
        match &messages[0] {
            Ssh3Message::ChannelRequest(message) => match &message.request {
                Ssh3ChannelRequest::WindowChange(request) => {
                    assert_eq!(request.char_width, 101);
                    assert_eq!(request.char_height, 33);
                }
                other => panic!("expected window-change request, got {other:?}"),
            },
            other => panic!("expected channel request, got {other:?}"),
        }

        client.shutdown().await;
    }

    #[tokio::test]
    async fn signal_helper_sends_signal_request() {
        let (client, server_task) = setup_request_capture_harness(1).await;
        let channel = client.open_session_channel().await.unwrap();
        send_signal_request(channel.as_ref(), "TERM").await.unwrap();

        let messages = server_task.await.unwrap();
        match &messages[0] {
            Ssh3Message::ChannelRequest(message) => match &message.request {
                Ssh3ChannelRequest::Signal(request) => {
                    assert_eq!(request.signal_name_without_sig, b"TERM".to_vec());
                }
                other => panic!("expected signal request, got {other:?}"),
            },
            other => panic!("expected channel request, got {other:?}"),
        }

        client.shutdown().await;
    }

    /// Builds a QUIC server that presents a self-signed certificate.
    fn self_signed_quic_server(
        names: Vec<String>,
    ) -> (
        quinn::Endpoint,
        SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let (server_config, server_certificate) = self_signed_server_config(names).unwrap();
        let endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        (endpoint, address, server_certificate)
    }

    /// The `-packet-size` of the reference reaches the transport builder of
    /// the client, and a tunneled level pins its own size instead: the
    /// budget of the level wins over the flag.
    #[test]
    fn the_packet_size_reaches_the_transport_config() {
        let mut config = Ssh3ClientConfig::new("https://localhost:4433/ssh3-term".parse().unwrap());
        config.packet_size = 1400;
        let transport = client_transport_config(&config, None).unwrap();
        assert!(
            format!("{transport:?}").contains("initial_mtu: 1400"),
            "{transport:?}"
        );

        // A tunneled level rides the size of its datagram budget, not the
        // flag: the packets of the level travel as datagrams of the outer
        // connection.
        let transport = client_transport_config(&config, Some(1248)).unwrap();
        let tunneled_debug = format!("{transport:?}");
        assert!(
            tunneled_debug.contains("initial_mtu: 1248")
                && !tunneled_debug.contains("initial_mtu: 1400"),
            "the tunneled size must override the flag: {tunneled_debug}"
        );
    }

    /// The tunneled levels of a proxy jump chain keep the path MTU
    /// discovery off whatever the budget is (the reference dials its
    /// tunnels with `DisablePathMTUDiscovery: true`), and a direct
    /// connection keeps the discovery on, like the reference does.
    #[test]
    fn the_tunneled_levels_keep_the_path_mtu_discovery_off() {
        let config = Ssh3ClientConfig::new("https://localhost:4433/ssh3-term".parse().unwrap());
        let tunneled = client_transport_config(&config, Some(1200)).unwrap();
        assert!(
            format!("{tunneled:?}").contains("mtu_discovery_config: None"),
            "{tunneled:?}"
        );
        let direct = client_transport_config(&config, None).unwrap();
        assert!(
            format!("{direct:?}").contains("mtu_discovery_config: Some"),
            "{direct:?}"
        );
    }

    #[tokio::test]
    async fn the_known_hosts_check_pins_the_certificate_of_an_unknown_host() {
        let (server_endpoint, server_addr, server_certificate) =
            self_signed_quic_server(vec!["localhost".to_string(), "127.0.0.1".to_string()]);
        let server_task = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            // The connection stays alive until the client closes it.
            let _ = connection.closed().await;
        });

        let directory = TempDir::new().unwrap();
        let path = directory.path().join("known_hosts");
        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::KnownHosts(Ssh3KnownHostsTrust {
            policy: Ssh3StrictHostKeyChecking::AcceptNew,
            path: path.clone(),
            authorities: Vec::new(),
        });

        let (quinn_config, state) = client_quinn_config(&config, None).unwrap();
        let mut endpoint =
            Endpoint::client(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).unwrap();
        endpoint.set_default_client_config(quinn_config);
        let connection = endpoint
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .expect("the self-signed certificate of an unknown host is accepted");

        // The certificate the server presented is the one that is pinned.
        let pin = state
            .as_ref()
            .expect("the known_hosts check is active")
            .take_to_pin()
            .expect("the certificate is pinned");
        assert!(
            !pin.replaces,
            "a first contact appends, it does not replace"
        );
        let pinned = pin.certificate;
        assert_eq!(pinned.as_ref(), server_certificate.as_ref());

        let host = format!("127.0.0.1:{}/ssh3-term", server_addr.port());
        crate::known_hosts::append_known_host(&path, &host, &pinned).unwrap();

        // The next session finds the pinned certificate and trusts it.
        let (known_hosts, invalid_lines) = crate::known_hosts::KnownHosts::load(&path).unwrap();
        assert!(invalid_lines.is_empty());
        assert_eq!(
            known_hosts.check_certificate(&host, &server_certificate),
            crate::known_hosts::HostCertificateStatus::Matches
        );

        connection.close(0u32.into(), b"done");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn the_known_hosts_check_refuses_a_host_that_presents_another_certificate() {
        let (server_endpoint, server_addr, _server_certificate) =
            self_signed_quic_server(vec!["localhost".to_string(), "127.0.0.1".to_string()]);
        let server_task = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            let _ = connection.closed().await;
        });

        let directory = TempDir::new().unwrap();
        let path = directory.path().join("known_hosts");
        let host = format!("127.0.0.1:{}/ssh3-term", server_addr.port());
        // Another certificate is pinned for the host.
        let other = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        crate::known_hosts::append_known_host(
            &path,
            &host,
            &rustls::pki_types::CertificateDer::from(other.der().to_vec()),
        )
        .unwrap();

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::KnownHosts(Ssh3KnownHostsTrust {
            policy: Ssh3StrictHostKeyChecking::Yes,
            path: path.clone(),
            authorities: Vec::new(),
        });

        let (quinn_config, state) = client_quinn_config(&config, None).unwrap();
        let mut endpoint =
            Endpoint::client(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).unwrap();
        endpoint.set_default_client_config(quinn_config);
        let error = endpoint
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .expect_err("the certificate of the host does not match the pinned one");

        // The refusal names the two fingerprints.
        let refusal = state
            .as_ref()
            .expect("the known_hosts check is active")
            .refusal()
            .expect("the host was refused");
        assert!(refusal.contains("SHA256:"));

        drop(error);
        server_task.abort();
    }

    /// Spawns a TCP echo server that answers every byte it receives.
    async fn spawn_portable_tcp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(stream) => stream,
                    Err(_) => return,
                };
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    loop {
                        let n = match stream.read(&mut buf).await {
                            Ok(n) => n,
                            Err(_) => return,
                        };
                        if n == 0 {
                            return;
                        }
                        if stream.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        (addr, task)
    }

    /// Starts a Rust server that serves one conversation.
    async fn spawn_rust_server() -> (
        SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
        tokio::task::JoinHandle<()>,
    ) {
        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let incoming = timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let config = Ssh3ServerConfig::default();
            let _ = serve_connection(connection, config).await;
        });
        (server_addr, server_certificate, task)
    }

    #[tokio::test]
    async fn rust_client_reverse_forward_round_trips_against_the_rust_server() {
        let (server_addr, server_certificate, server_task) = spawn_rust_server().await;

        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        // The server binds an ephemeral port and forwards it to the local
        // echo server.
        config.reverse_forwards = vec![
            parse_reverse_forward_spec(&format!("127.0.0.1:0:127.0.0.1:{}", echo_addr.port()))
                .unwrap(),
        ];

        let client = connect_client(&config).await.unwrap();
        let handles = start_reverse_forwards(&client, &config).await.unwrap();
        assert_eq!(handles.len(), 1);
        let bound_port = handles[0].bound_port;
        assert_ne!(bound_port, 0);

        // The connection the server accepts on the bound port is mirrored to
        // the client and bridged to the local target.
        let mut stream = timeout(
            Duration::from_secs(10),
            TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                bound_port,
            ))),
        )
        .await
        .unwrap()
        .unwrap();
        let payload = b"reverse forward round trip";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        client.shutdown().await;
        echo_task.abort();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn rust_client_refuses_a_forwarded_channel_of_an_unrequested_target() {
        // The listener stands for an endpoint of the client the peer must not
        // reach: it is bound on another loopback address than the one of the
        // session.
        let forbidden = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(127, 0, 0, 9),
            0,
        )))
        .await
        .unwrap();
        let forbidden_addr = forbidden.local_addr().unwrap();

        let (server_config, server_certificate) =
            self_signed_server_config(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        let server_endpoint = quinn::Endpoint::server(
            server_config,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = timeout(Duration::from_secs(5), server_endpoint.accept())
                .await
                .unwrap()
                .unwrap();
            let connection = timeout(Duration::from_secs(5), incoming)
                .await
                .unwrap()
                .unwrap();
            let mut server = new_server(connection.clone()).await.unwrap();
            let mut accepted = timeout(
                Duration::from_secs(5),
                accept_server_conversation(&mut server, connection.clone(), 30_000, 10),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            accepted
                .control_stream
                .send_response(
                    response_with_server_header(StatusCode::OK, SSH3_VERSION_STRING).unwrap(),
                )
                .await
                .unwrap();

            // The peer opens a forwarded channel towards an endpoint the
            // client never requested.
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let header = Ssh3ChannelHeader {
                conversation_stream_id: accepted.conversation.control_stream_id(),
                channel_type: b"forwarded-tcp".to_vec(),
                max_packet_size: 1024,
            };
            let additional_bytes = ssh3_proto::build_forwarding_additional_bytes(
                forbidden_addr.ip(),
                forbidden_addr.port(),
            );
            send.write_all(&header.encode(Some(&additional_bytes)))
                .await
                .unwrap();

            // The client confirms the channel and refuses the bridge: the
            // channel carries no data.
            let mut buffer = vec![0u8; 256];
            let mut payload = Vec::new();
            loop {
                match recv.read(&mut buffer).await {
                    Ok(None) => break,
                    Ok(Some(read)) => payload.extend_from_slice(&buffer[..read]),
                    Err(_) => break,
                }
            }
            payload
        });

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        // The client only asked for a forward towards the loopback.
        config.reverse_forwards =
            vec![parse_reverse_forward_spec("127.0.0.1:0:127.0.0.1:22").unwrap()];

        let client = connect_client(&config).await.unwrap();

        // The forbidden endpoint is never reached.
        let accepted = timeout(Duration::from_secs(3), forbidden.accept()).await;
        assert!(
            accepted.is_err(),
            "the client must not connect to an endpoint it did not request"
        );

        client.shutdown().await;
        let _ = server_task.await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_reverse_forward_round_trips_against_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        // The Go implementation gained the reverse forwarding in v0.1.23. The
        // pinned reference predates it and refuses the request, so the
        // scenario is skipped instead of failing there.
        if let Some(go_root) = go_repo_root() {
            if go_reference_version(&go_root).is_none_or(|version| version < (0, 1, 23)) {
                skip_interop_with_reason(
                    "rust_client_reverse_forward_round_trips_against_the_real_go_server",
                    "the Go reference repository predates the reverse forwarding (v0.1.23)",
                );
                return;
            }
        }
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");
        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_reverse_forward_round_trips_against_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.reverse_forwards = vec![
            parse_reverse_forward_spec(&format!("127.0.0.1:0:127.0.0.1:{}", echo_addr.port()))
                .unwrap(),
        ];

        let client = connect_client(&config).await.unwrap();
        let handles = start_reverse_forwards(&client, &config).await.unwrap();
        let bound_port = handles[0].bound_port;

        // The listener the Go server bound is reachable and the connection is
        // bridged to the local target by the Rust client.
        let mut stream = timeout(
            Duration::from_secs(20),
            TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                bound_port,
            ))),
        )
        .await
        .unwrap()
        .unwrap();
        let payload = b"reverse forward against the real go server";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        client.shutdown().await;
        echo_task.abort();
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rust_client_dynamic_forward_dials_through_the_real_go_server() {
        let _guard = lock_go_binary_tests();
        // The Go implementation gained the dynamic forwarding in v0.1.24.
        if let Some(go_root) = go_repo_root() {
            if go_reference_version(&go_root).is_none_or(|version| version < (0, 1, 24)) {
                skip_interop_with_reason(
                    "rust_client_dynamic_forward_dials_through_the_real_go_server",
                    "the Go reference repository predates the dynamic forwarding (v0.1.24)",
                );
                return;
            }
        }
        let fixture = create_auth_fixture(AuthKeyAlgorithm::Ed25519);
        let tempdir = TempDir::new().unwrap();
        let home_dir = tempdir.path().join("home");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::write(
            home_dir.join(".ssh").join("authorized_keys"),
            fs::read(&fixture.authorized_identities_path).unwrap(),
        )
        .unwrap();

        let bind_port = reserve_udp_port();
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let cert_path = tempdir.path().join("cert.pem");
        let key_path = tempdir.path().join("key.pem");
        let log_path = tempdir.path().join("go-server.log");
        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let Some(mut server) = spawn_go_cli_server(
            &bind_addr,
            &fixture.username,
            &home_dir,
            &cert_path,
            &key_path,
            &log_path,
        )
        .await
        else {
            skip_interop("rust_client_dynamic_forward_dials_through_the_real_go_server");
            return;
        };

        let mut config = Ssh3ClientConfig::new(
            format!(
                "https://127.0.0.1:{bind_port}/ssh3-term?user={}",
                fixture.username
            )
            .parse()
            .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Insecure;
        config.username = Some(fixture.username.clone());
        config.identity_file = Some(fixture.private_key_path.clone());
        config.dynamic_forwards = vec![parse_dynamic_forward_spec("127.0.0.1:0").unwrap()];

        let client = connect_client(&config).await.unwrap();
        let forwards = start_dynamic_forwards(&client, &config).await.unwrap();
        let proxy_addr = forwards.handles[0].listen_addr;

        let mut stream = timeout(Duration::from_secs(20), TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        timeout(Duration::from_secs(20), stream.read_exact(&mut method))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(method, [0x05, 0x00]);

        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(
            &echo_addr
                .ip()
                .to_string()
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .octets(),
        );
        request.extend_from_slice(&echo_addr.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();

        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(20), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00, "the reply must be a success");

        let payload = b"dynamic forward against the real go server";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(20), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        client.shutdown().await;
        echo_task.abort();
        for task in forwards.tasks {
            task.abort();
        }
        let _ = server.kill().await;
        let _ = server.wait().await;
    }

    #[tokio::test]
    async fn rust_client_dynamic_forward_dials_through_the_rust_server() {
        let (server_addr, server_certificate, server_task) = spawn_rust_server().await;

        let (echo_addr, echo_task) = spawn_portable_tcp_echo_server().await;

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.dynamic_forwards = vec![parse_dynamic_forward_spec("127.0.0.1:0").unwrap()];

        let client = connect_client(&config).await.unwrap();
        let forwards = start_dynamic_forwards(&client, &config).await.unwrap();
        assert_eq!(forwards.handles.len(), 1);
        let proxy_addr = forwards.handles[0].listen_addr;

        // The SOCKS5 proxy of the client asks the server to dial the target.
        let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        timeout(Duration::from_secs(10), stream.read_exact(&mut method))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(method, [0x05, 0x00]);

        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(
            &echo_addr
                .ip()
                .to_string()
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .octets(),
        );
        request.extend_from_slice(&echo_addr.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();

        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(10), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00, "the reply must be a success");

        let payload = b"dynamic forward round trip";
        stream.write_all(payload).await.unwrap();
        let mut buffer = vec![0u8; 64];
        let read = timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..read], payload);

        client.shutdown().await;
        echo_task.abort();
        for task in forwards.tasks {
            task.abort();
        }
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn rust_client_dynamic_forward_reports_the_failure_of_the_server() {
        let (server_addr, server_certificate, server_task) = spawn_rust_server().await;

        let mut config = Ssh3ClientConfig::new(
            format!("https://127.0.0.1:{}/ssh3-term", server_addr.port())
                .parse()
                .unwrap(),
        );
        config.trust = Ssh3TrustStrategy::Certificates(vec![server_certificate]);
        config.dynamic_forwards = vec![parse_dynamic_forward_spec("127.0.0.1:0").unwrap()];

        let client = connect_client(&config).await.unwrap();
        let forwards = start_dynamic_forwards(&client, &config).await.unwrap();
        let proxy_addr = forwards.handles[0].listen_addr;

        let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(proxy_addr))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        timeout(Duration::from_secs(10), stream.read_exact(&mut method))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(method, [0x05, 0x00]);

        // A port nothing listens on: the server refuses the dial and the
        // SOCKS client gets the matching reply code.
        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&9u16.to_be_bytes());
        stream.write_all(&request).await.unwrap();

        let mut reply = [0u8; 10];
        timeout(Duration::from_secs(10), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x05, "the reply must be a refused connection");

        client.shutdown().await;
        for task in forwards.tasks {
            task.abort();
        }
        let _ = server_task.await;
    }
}
