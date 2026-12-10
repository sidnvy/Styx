//! Android Host composition: the shared identity, WSS, settings and Core lifetime
//! with an Android executor supplied by the app. No local HTTP or desktop runtime.
pub mod adb_tls;

use crate::{
    enrollment::client::ReadyCredentials,
    host::{
        android::AndroidPlatform,
        coordinator::{HostAuthority, HostCoordinator},
        link::{HostWssLink, LinkAuthentication, LinkEndpoint, LinkError, SecretBearer},
        protocol::{
            HostProtocol, PairedTrustedProfile, ProtocolError, wire::TransportDrainOutcome,
        },
        settings::{Capabilities, CapabilityRuntime, HostSettings},
    },
    tls::{GatewayClientTls, TlsError, TrustAnchorPin, paired_gateway_namespace},
};
use futures_util::future::BoxFuture;
use serde::Serialize;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use styx_contracts::{
    capability::{Authorization, Availability, CapabilityDescriptor, CapabilityId, Scope},
    error::{ErrorCategory, Recovery},
    identity::{ConnectionGeneration, DeviceId, HostGeneration},
};
use styx_core::{operations::OperationLedger, policy::AdmissionFacts};
use tokio::{net::TcpStream, sync::Notify};
use tokio_util::sync::CancellationToken;

const BACKOFF_SCHEDULE_MS: [u64; 6] = [500, 1_000, 2_000, 4_000, 8_000, 15_000];
const BACKOFF_JITTER_RANGE_MS: u64 = 250;
const HEALTHY_SESSION_RESET_SECS: u64 = 3;

/// Out-of-band OS network transition controller from Android `ConnectivityManager`.
#[derive(Default)]
pub struct AndroidNetworkControl {
    generation: AtomicU64,
    force_generation: AtomicU64,
    notify: Notify,
}
impl AndroidNetworkControl {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn notify_network_changed(&self, force_reconnect: bool) -> u64 {
        let next = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        if force_reconnect {
            self.force_generation.store(next, Ordering::Release);
        }
        self.notify.notify_waiters();
        next
    }
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub fn force_generation(&self) -> u64 {
        self.force_generation.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RunStatus {
    pub state: String,
    pub code: Option<String>,
    pub environment_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_drain: Option<TransportDrainOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_generation: Option<u64>,
}
type Reporter = Arc<dyn Fn(RunStatus) + Send + Sync>;

#[derive(Clone, Copy)]
struct StatusMeta {
    transport_drain: Option<TransportDrainOutcome>,
    attempt: Option<u32>,
    backoff_ms: Option<u64>,
    network_generation: Option<u64>,
}
impl StatusMeta {
    fn plain(net_gen: u64, drain: Option<TransportDrainOutcome>) -> Self {
        Self {
            transport_drain: drain,
            attempt: None,
            backoff_ms: None,
            network_generation: (net_gen > 0).then_some(net_gen),
        }
    }
}

fn report(cb: &Reporter, device: &DeviceId, state: &str, code: Option<&str>, meta: StatusMeta) {
    cb(RunStatus {
        state: state.into(),
        code: code.map(str::to_owned),
        environment_id: device.as_str().to_owned(),
        transport_drain: meta.transport_drain,
        attempt: meta.attempt,
        backoff_ms: meta.backoff_ms,
        network_generation: meta.network_generation,
    });
}

pub(crate) fn compute_backoff_ms(attempt: u32, jitter_seed: u8) -> u64 {
    let idx = (attempt.saturating_sub(1) as usize).min(BACKOFF_SCHEDULE_MS.len() - 1);
    BACKOFF_SCHEDULE_MS[idx] + (u64::from(jitter_seed) * BACKOFF_JITTER_RANGE_MS) / 256
}

fn next_backoff_ms(attempt: u32) -> u64 {
    let mut byte = [0u8; 1];
    let _ = getrandom::fill(&mut byte);
    compute_backoff_ms(attempt, byte[0])
}

struct AndroidCapabilities {
    authority: Arc<HostAuthority>,
    platform: Arc<dyn AndroidPlatform>,
}
impl CapabilityRuntime for AndroidCapabilities {
    fn apply(
        &self,
        before: Capabilities,
        after: Capabilities,
    ) -> BoxFuture<'_, Result<(), ErrorCategory>> {
        Box::pin(async move {
            if after.exec || after.browser || after.computer {
                return Err(ErrorCategory::CapabilityUnsupported);
            }
            if before.android && !after.android {
                clear(self.platform.clone()).await?;
                self.authority.stop_disabled_capabilities(after).await?;
            }
            Ok(())
        })
    }
}
async fn clear(platform: Arc<dyn AndroidPlatform>) -> Result<(), ErrorCategory> {
    tokio::task::spawn_blocking(move || platform.execute("clear", serde_json::json!({})))
        .await
        .map_err(|_| ErrorCategory::ResultUnknown)??;
    Ok(())
}
fn facts(device: &DeviceId, configured: bool) -> AdmissionFacts {
    AdmissionFacts {
        device_id: device.clone(),
        grant_revision: 1,
        local_policy_allowed: true,
        descriptor: CapabilityDescriptor {
            contract_version: styx_contracts::CONTRACT_VERSION,
            capability_id: CapabilityId::AndroidObserve,
            scope: Scope::Host,
            provider_id: "android".try_into().expect("static provider identity"),
            configured,
            remote_grant: true,
            availability: Availability::Unknown,
            authorization: Authorization::Unknown,
            target_session: None,
            reason: None,
            observed_at: 0,
            observation_generation: 1,
            recovery: Recovery::None,
        },
        session_state: None,
        current_observation: None,
    }
}

struct ConnectFailure {
    code: &'static str,
    retryable: bool,
    revoked: bool,
}
impl ConnectFailure {
    fn network(code: &'static str) -> Self {
        Self {
            code,
            retryable: true,
            revoked: false,
        }
    }
    fn terminal(code: &'static str) -> Self {
        Self {
            code,
            retryable: false,
            revoked: false,
        }
    }
}
impl From<LinkError> for ConnectFailure {
    fn from(error: LinkError) -> Self {
        match error {
            LinkError::UpgradeStatus(401 | 403) => Self {
                code: "gateway_pairing_revoked",
                retryable: false,
                revoked: true,
            },
            LinkError::UpgradeStatus(408 | 409 | 425 | 429 | 500..=599) => {
                Self::network("gateway_wss_unavailable")
            }
            LinkError::UpgradeStatus(_) => Self::network("gateway_upgrade_transient"),
            LinkError::Deadline | LinkError::Tls(TlsError::HandshakeTimeout) => {
                Self::network("gateway_transport_deadline")
            }
            LinkError::TooLarge => Self::network("gateway_frame_too_large"),
            LinkError::Tls(TlsError::CertificateRejected(cause)) => Self::terminal(cause.code()),
            LinkError::Tls(
                TlsError::InvalidMaterial
                | TlsError::MaterialTooLarge
                | TlsError::UnexpectedPemItems
                | TlsError::PinMismatch
                | TlsError::ConfigurationRejected
                | TlsError::InvalidServerName,
            ) => Self::terminal("gateway_tls_rejected"),
            LinkError::InvalidEndpoint
            | LinkError::InvalidBearer
            | LinkError::UnsupportedMutualTls => Self::terminal("gateway_wss_rejected"),
            _ => Self::network("gateway_connect_failed"),
        }
    }
}

async fn connect(
    endpoint: &LinkEndpoint,
    tls: &GatewayClientTls,
    bearer: &SecretBearer,
) -> Result<HostWssLink, ConnectFailure> {
    let url = url::Url::parse(endpoint.as_str()).expect("validated WSS endpoint");
    let host = match url.host().expect("validated WSS hostname") {
        url::Host::Domain(v) => v.to_owned(),
        url::Host::Ipv4(v) => v.to_string(),
        url::Host::Ipv6(v) => v.to_string(),
    };
    let tcp = tokio::time::timeout(
        Duration::from_secs(6),
        TcpStream::connect((
            host.as_str(),
            url.port_or_known_default().expect("WSS port"),
        )),
    )
    .await
    .map_err(|_| ConnectFailure::network("gateway_connect_timeout"))?
    .map_err(|_| ConnectFailure::network("gateway_connect_failed"))?;
    let generation: ConnectionGeneration = uuid::Uuid::new_v4()
        .to_string()
        .try_into()
        .expect("UUID identity");
    HostWssLink::connect(
        endpoint,
        tls,
        tcp,
        LinkAuthentication::Bearer(bearer),
        generation,
    )
    .await
    .map_err(ConnectFailure::from)
}

pub async fn run(
    credentials: ReadyCredentials,
    files_dir: &Path,
    platform: Arc<dyn AndroidPlatform>,
    stop: CancellationToken,
    callback: Reporter,
) -> Result<(), ErrorCategory> {
    run_with_network(
        credentials,
        files_dir,
        platform,
        stop,
        Arc::new(AndroidNetworkControl::new()),
        callback,
    )
    .await
}

pub async fn run_with_network(
    credentials: ReadyCredentials,
    files_dir: &Path,
    platform: Arc<dyn AndroidPlatform>,
    stop: CancellationToken,
    network: Arc<AndroidNetworkControl>,
    callback: Reporter,
) -> Result<(), ErrorCategory> {
    let device = credentials.device_id.clone();
    let mut endpoint =
        url::Url::parse(&credentials.gateway_origin).map_err(|_| ErrorCategory::InvalidRequest)?;
    endpoint
        .set_scheme("wss")
        .map_err(|_| ErrorCategory::InvalidRequest)?;
    endpoint.set_path(&format!("/styx/host/v3/{}/exec", device.as_str()));
    let endpoint =
        LinkEndpoint::parse(endpoint.as_str()).map_err(|_| ErrorCategory::InvalidRequest)?;
    let pin = TrustAnchorPin::parse_hex(&credentials.anchor_sha256.to_hex())
        .map_err(|_| ErrorCategory::IntegrityFailure)?;
    let namespace = paired_gateway_namespace(&pin);
    let tls = GatewayClientTls::from_pinned_ca_pem(credentials.ca_pem.as_bytes(), pin, None)
        .map_err(|_| ErrorCategory::IntegrityFailure)?;
    let bearer = SecretBearer::from_protected_reader(credentials.credential.to_string())
        .map_err(|_| ErrorCategory::IntegrityFailure)?;
    let generation: HostGeneration = uuid::Uuid::new_v4()
        .to_string()
        .try_into()
        .expect("UUID identity");
    let settings = HostSettings::open(
        files_dir,
        Capabilities {
            exec: false,
            browser: false,
            computer: false,
            android: true,
        },
    )?;
    if settings.current().exec || settings.current().browser || settings.current().computer {
        return Err(ErrorCategory::CapabilityUnsupported);
    }
    let (coordinator, authority) = HostCoordinator::new_mobile(
        OperationLedger::new(generation.clone()),
        facts(&device, settings.current().android),
    )
    .map_err(|_| ErrorCategory::StateConflict)?;
    let authority = Arc::new(authority);
    settings.attach(Arc::new(AndroidCapabilities {
        authority: authority.clone(),
        platform: platform.clone(),
    }))?;
    let protocol = HostProtocol::new_paired(
        PairedTrustedProfile {
            endpoint: endpoint.as_str().to_owned(),
            gateway_namespace: namespace,
            device_id: device.clone(),
            host_generation: generation,
        },
        coordinator,
        &authority,
    )
    .map_err(|_| ErrorCategory::StateConflict)?
    .with_android(platform.clone())
    .with_settings(settings.clone());

    let mut reconnect = false;
    let mut attempt: u32 = 0;
    let mut seen_net = network.generation();
    let mut seen_force = network.force_generation();
    let mut terminal = None;
    let mut transport_drain = None;

    loop {
        if stop.is_cancelled() {
            break;
        }
        report(
            &callback,
            &device,
            if reconnect {
                "reconnecting"
            } else {
                "connecting"
            },
            None,
            StatusMeta {
                transport_drain: None,
                attempt: (attempt > 0).then_some(attempt),
                backoff_ms: None,
                network_generation: (seen_net > 0).then_some(seen_net),
            },
        );
        let dialed = {
            let notified = network.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if network.force_generation() > seen_force {
                seen_net = network.generation();
                seen_force = network.force_generation();
                attempt = 0;
                reconnect = true;
                continue;
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                _ = &mut notified => {
                    seen_net = network.generation();
                    if network.force_generation() > seen_force {
                        seen_force = network.force_generation();
                        attempt = 0;
                        reconnect = true;
                        continue;
                    }
                    connect(&endpoint, &tls, &bearer).await
                }
                res = connect(&endpoint, &tls, &bearer) => res,
            }
        };

        let mut cutover = false;
        let disconnect_code = match dialed {
            Ok(mut link) => {
                let probe = link.probe();
                let abort = link.abort_handle();
                let (ready, mut readiness) = tokio::sync::oneshot::channel();
                let mut ready_at: Option<tokio::time::Instant> = None;
                let result = {
                    let running =
                        protocol.run_connection_with_readiness(&mut link, &stop, Some(ready));
                    tokio::pin!(running);
                    let mut awaiting_ready = true;
                    loop {
                        let notified = network.notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if network.generation() > seen_net {
                            seen_net = network.generation();
                            if network.force_generation() > seen_force {
                                seen_force = network.force_generation();
                                cutover = true;
                                abort.cancel();
                            } else {
                                probe.probe_now();
                            }
                        }
                        tokio::select! {
                            biased;
                            res = &mut running => break res,
                            obs = &mut readiness, if awaiting_ready => {
                                awaiting_ready = false;
                                if obs.is_ok() && !stop.is_cancelled() {
                                    ready_at = Some(tokio::time::Instant::now());
                                    report(&callback, &device, "connected", None, StatusMeta::plain(seen_net, None));
                                }
                            },
                            _ = &mut notified => {
                                seen_net = network.generation();
                                if network.force_generation() > seen_force {
                                    seen_force = network.force_generation();
                                    cutover = true;
                                    abort.cancel();
                                } else {
                                    probe.probe_now();
                                }
                            },
                        }
                    }
                };
                if stop.is_cancelled() {
                    transport_drain = Some(match &result {
                        Ok(Some(outcome)) => *outcome,
                        _ => TransportDrainOutcome::Unknown,
                    });
                }
                let close = link.shutdown(Duration::from_secs(2)).await;
                if matches!(result, Err(ProtocolError::PairingRevoked)) {
                    terminal = Some((
                        ErrorCategory::Unauthorized,
                        "revoked",
                        "gateway_pairing_revoked",
                    ));
                    break;
                }
                if stop.is_cancelled() {
                    break;
                }
                if matches!(result, Err(ProtocolError::BootstrapMismatch)) {
                    terminal = Some((
                        ErrorCategory::ProtocolMismatch,
                        "failed",
                        "gateway_protocol_rejected",
                    ));
                    break;
                }
                if cutover
                    || ready_at.is_some_and(|t| {
                        t.elapsed() >= Duration::from_secs(HEALTHY_SESSION_RESET_SECS)
                    })
                {
                    attempt = 0;
                }
                match result {
                    Err(
                        ProtocolError::NegotiationRejected
                        | ProtocolError::InvalidFrame
                        | ProtocolError::OwnerRegistrationRejected,
                    ) => "gateway_protocol_transient",
                    Err(ProtocolError::Busy) => "gateway_busy",
                    _ if cutover => "network_changed",
                    _ if close.is_err() => "link_close_deadline",
                    _ => "gateway_connection_lost",
                }
            }
            Err(err) if !err.retryable => {
                terminal = Some((
                    if err.revoked {
                        ErrorCategory::Unauthorized
                    } else {
                        ErrorCategory::ProtocolMismatch
                    },
                    if err.revoked { "revoked" } else { "failed" },
                    err.code,
                ));
                break;
            }
            Err(err) => err.code,
        };

        reconnect = true;
        if cutover {
            attempt = 1;
            report(
                &callback,
                &device,
                "disconnected",
                Some(disconnect_code),
                StatusMeta {
                    transport_drain: None,
                    attempt: Some(1),
                    backoff_ms: Some(0),
                    network_generation: (seen_net > 0).then_some(seen_net),
                },
            );
            continue;
        }
        attempt = attempt.saturating_add(1);
        let delay_ms = next_backoff_ms(attempt);
        report(
            &callback,
            &device,
            "disconnected",
            Some(disconnect_code),
            StatusMeta {
                transport_drain: None,
                attempt: Some(attempt),
                backoff_ms: Some(delay_ms),
                network_generation: (seen_net > 0).then_some(seen_net),
            },
        );
        let notified = network.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if network.generation() > seen_net {
            seen_net = network.generation();
            seen_force = network.force_generation();
            attempt = 1;
            continue;
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = &mut notified => {
                seen_net = network.generation();
                seen_force = network.force_generation();
                attempt = 1;
            }
            _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
        }
    }

    report(
        &callback,
        &device,
        "stopping",
        terminal.as_ref().map(|(_, _, c)| *c),
        StatusMeta::plain(seen_net, transport_drain),
    );
    let cleared = clear(platform).await;
    settings.close().await;
    loop {
        if let Ok(cleanup) = authority.shutdown_owned(Duration::from_secs(10)).await
            && cleanup.supervised_jobs_joined
            && cleanup.ancillary_providers_settled()
        {
            break;
        }
        report(
            &callback,
            &device,
            "stopping",
            Some("host_cleanup_pending"),
            StatusMeta::plain(seen_net, transport_drain),
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if let Some((category, state, code)) = terminal {
        report(
            &callback,
            &device,
            state,
            Some(code),
            StatusMeta::plain(seen_net, transport_drain),
        );
        return Err(category);
    }
    if let Err(error) = cleared {
        report(
            &callback,
            &device,
            "failed",
            Some("android_cleanup_unknown"),
            StatusMeta::plain(seen_net, transport_drain),
        );
        return Err(error);
    }
    report(
        &callback,
        &device,
        "stopped",
        None,
        StatusMeta::plain(seen_net, transport_drain),
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod tests;
