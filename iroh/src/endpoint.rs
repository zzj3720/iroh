//! The [`Endpoint`] allows establishing connections to other iroh endpoints.
//!
//! The [`Endpoint`] is the main API interface to manage a local iroh endpoint.  It allows
//! connecting to and accepting connections from other endpoints.  See the [module docs] for
//! more details on how iroh connections work.
//!
//! The main items in this module are:
//!
//! - [`Endpoint`] to establish iroh connections with other endpoints.
//! - [`Builder`] to create an [`Endpoint`].
//!
//! [module docs]: crate

use std::{collections::BTreeSet, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

#[cfg(not(wasm_browser))]
use ipnet::{Ipv4Net, Ipv6Net};
use iroh_base::{EndpointAddr, EndpointId, RelayUrl, SecretKey, TransportAddr};
use iroh_relay::{RelayConfig, RelayMap, tls::CaTlsConfig};
#[cfg(not(wasm_browser))]
use n0_error::bail;
use n0_error::{AnyError, e, ensure, stack_error};
use n0_watcher::Watcher;
use pin_project::pin_project;
use tokio_util::sync::WaitForCancellationFutureOwned;
use tracing::{Instrument, Span, debug, event, info_span, instrument, warn};
use url::Url;

#[cfg(feature = "unstable-custom-transports")]
pub mod transports {
    //! Types for defining custom transports and path selectors.
    //!
    //! <div class="warning">
    //!
    //! These items are unstable and gated behind the `unstable-custom-transport` feature.
    //! They are not covered by semantic versioning guarantees and may change in any release
    //! without a major version bump.
    //!
    //! </div>

    pub use super::socket::{
        remote_map::{PathSelection, PathSelectionConnection, PathSelectionContext, PathSelectionData, PathSelector},
        transports::{
            Addr, AddrKind, FourTuple, RecvInfo, Transmit,
            custom::{CustomEndpoint, CustomSender, CustomTransport},
        },
    };
}

use self::hooks::EndpointHooksList;
pub use super::socket::{
    BindError, DirectAddr, DirectAddrType,
    remote_map::{
        Path, PathEvent, PathEventStream, PathList, PathListIter, PathListStream, RemoteInfo,
        TransportAddrInfo, TransportAddrUsage,
    },
    transports::LocalTransportAddr,
};
#[cfg(wasm_browser)]
use crate::address_lookup::PkarrResolver;
#[cfg(not(wasm_browser))]
use crate::dns::DnsResolver;
#[cfg(feature = "unstable-custom-transports")]
use crate::endpoint::transports::CustomTransport;
#[cfg(feature = "unstable-net-report")]
use crate::net_report::Report as NetReport;
pub use crate::tls::TlsConfigError;
use crate::{
    address_lookup::{
        AddrFilter, AddressLookupBuilder, AddressLookupFailed, AddressLookupServices,
        DynAddressLookupBuilder, UserData,
    },
    endpoint::presets::Preset,
    metrics::EndpointMetrics,
    socket::{
        self, EndpointInner, RemoteStateActorStoppedError, StaticConfig,
        biased_rtt_path_selector::BiasedRttPathSelector,
        mapped_addrs::MappedAddr,
        remote_map::PathSelector,
        transports::{RelayConnectionState, WakeKind},
    },
    tls::{self, DEFAULT_MAX_TLS_TICKETS, misc::RustlsTokenKey},
};

#[cfg(not(wasm_browser))]
mod bind;
mod connection;
pub(crate) mod hooks;
pub mod presets;
pub(crate) mod quic;

#[cfg(not(wasm_browser))]
pub use bind::{BindOpts, InvalidSocketAddr, ToSocketAddr};
pub use hooks::{AfterHandshakeOutcome, BeforeConnectOutcome, EndpointHooks};

#[cfg(feature = "qlog")]
pub use self::quic::{QlogConfig, QlogFactory, QlogFileFactory};
pub use self::{
    connection::{
        Accept, Accepting, AlpnError, AuthenticationError, Connecting, ConnectingError, Connection,
        ConnectionState, HandshakeCompleted, Incoming, IncomingAddr, IncomingZeroRtt,
        IncomingZeroRttConnection, OutgoingZeroRtt, OutgoingZeroRttConnection,
        RemoteEndpointIdError, RetryError, WeakConnectionHandle, ZeroRttStatus,
    },
    quic::{
        AcceptBi, AcceptUni, AckFrequencyConfig, ApplicationClose, Chunk, Closed, ClosedStream,
        ConnectionClose, ConnectionError, ConnectionStats, Controller, ControllerFactory,
        ControllerMetrics, CryptoError, DecryptedInitial, Dir, ExportKeyingMaterialError,
        FrameStats, FrameType, HandshakeTokenKey, HeaderKey, IdleTimeout, IncomingAlpns, Keys,
        MtuDiscoveryConfig, OpenBi, OpenUni, PacketKey, PathId, PathStats, QuicConnectError,
        QuicTransportConfig, QuicTransportConfigBuilder, ReadDatagram, ReadError, ReadExactError,
        ReadToEndError, RecvStream, ResetError, RttEstimator, SendDatagram, SendDatagramError,
        SendStream, ServerConfig, ServerConfigBuilder, Side, StoppedError, StreamId, TimeSource,
        TokenLog, TokenReuseError, TransportError, TransportErrorCode, TransportParameters,
        UdpStats, UnorderedRecvStream, UnsupportedVersion, ValidationTokenConfig, VarInt,
        VarIntBoundsExceeded, WriteError,
    },
};
#[cfg(not(wasm_browser))]
use crate::socket::transports::IpConfig;
use crate::socket::transports::TransportConfig;
pub use crate::{net_report::NetReportConfig, portmapper::PortmapperConfig};

/// Builder for [`Endpoint`].
///
/// By default the endpoint will generate a new random [`SecretKey`], which will result in a
/// new [`EndpointId`].
///
/// To create the [`Endpoint`] call [`Builder::bind`].
#[derive(Debug)]
pub struct Builder {
    secret_key: Option<SecretKey>,
    alpn_protocols: Vec<Vec<u8>>,
    transport_config: QuicTransportConfig,
    keylog: bool,
    address_lookup: Vec<Box<dyn DynAddressLookupBuilder>>,
    address_lookup_user_data: Option<UserData>,
    /// Default address filter applied to all address lookup services added via
    /// [`Builder::address_lookup`].
    addr_filter: Option<AddrFilter>,
    proxy_url: Option<Url>,
    /// ember: [`Builder::relay_udp`].
    relay_udp: bool,
    relay_allowlist: Option<BTreeSet<RelayUrl>>,
    home_on_every_relay: bool,
    /// ember: [`Builder::backup_path_timing`].
    backup_path_timing: Option<(Duration, Duration)>,
    ca_tls_config: Option<CaTlsConfig>,
    #[cfg(not(wasm_browser))]
    dns_resolver: Option<DnsResolver>,
    transports: Vec<TransportConfig>,
    max_tls_tickets: usize,
    hooks: EndpointHooksList,
    path_selector: Arc<dyn PathSelector>,
    portmapper_config: PortmapperConfig,
    net_report_config: NetReportConfig,
    crypto_provider: Option<Arc<rustls::crypto::CryptoProvider>>,
    configured_addrs: BTreeSet<SocketAddr>,
}

impl From<RelayMode> for Option<TransportConfig> {
    fn from(mode: RelayMode) -> Self {
        match mode {
            RelayMode::Disabled => None,
            RelayMode::Default => Some(TransportConfig::Relay {
                relay_map: mode.relay_map(),
                is_user_defined: true,
            }),
            RelayMode::Staging => Some(TransportConfig::Relay {
                relay_map: mode.relay_map(),
                is_user_defined: true,
            }),
            RelayMode::Custom(relay_map) => Some(TransportConfig::Relay {
                relay_map,
                is_user_defined: true,
            }),
        }
    }
}

impl Builder {
    // The ordering of public methods is reflected directly in the documentation.  This is
    // roughly ordered by what is most commonly needed by users.

    /// Creates a new [`Builder`] using the given [`Preset`].
    ///
    /// See [`presets`] for more.
    pub fn new(preset: impl Preset) -> Self {
        Self::empty().preset(preset)
    }

    /// Applies the given [`Preset`].
    pub fn preset(mut self, preset: impl Preset) -> Self {
        self = preset.apply(self);
        self
    }

    /// Creates an empty builder with no address lookup services, and [`RelayMode::Disabled`].
    pub fn empty() -> Self {
        let transports = vec![
            #[cfg(not(wasm_browser))]
            TransportConfig::default_ipv4(),
            #[cfg(not(wasm_browser))]
            TransportConfig::default_ipv6(),
        ];

        Self {
            secret_key: Default::default(),
            alpn_protocols: Default::default(),
            transport_config: QuicTransportConfig::default(),
            keylog: Default::default(),
            address_lookup: Default::default(),
            address_lookup_user_data: Default::default(),
            addr_filter: None,
            proxy_url: None,
            relay_udp: false,
            relay_allowlist: None,
            home_on_every_relay: false,
            backup_path_timing: None,
            ca_tls_config: None,
            #[cfg(not(wasm_browser))]
            dns_resolver: None,
            max_tls_tickets: DEFAULT_MAX_TLS_TICKETS,
            transports,
            hooks: Default::default(),
            path_selector: Arc::new(BiasedRttPathSelector::default()),
            portmapper_config: Default::default(),
            net_report_config: Default::default(),
            crypto_provider: None,
            configured_addrs: Default::default(),
        }
    }

    // # The final constructor that everyone needs.

    /// Binds the endpoint.
    pub async fn bind(self) -> Result<Endpoint, BindError> {
        let secret_key = self.secret_key.unwrap_or_else(SecretKey::generate);

        let crypto_provider = self
            .crypto_provider
            .ok_or_else(|| e!(BindError::InvalidCryptoProvider))?;

        let token_key = Arc::new(
            RustlsTokenKey::new(&mut rand::rng(), &crypto_provider)
                .ok_or_else(|| e!(BindError::InvalidCryptoProvider))?,
        );

        let span = info_span!("endpoint", id = %secret_key.public().fmt_short());
        let _guard = span.enter();

        let tls_config = tls::TlsConfig::new(
            secret_key.clone(),
            self.max_tls_tickets,
            crypto_provider.clone(),
        );
        let static_config = StaticConfig {
            server_config: tls_config.make_server_config(self.keylog)?,
            client_config: tls_config.make_client_config(self.keylog)?,
            tls_config,
            transport_config: self.transport_config.clone(),
            token_key,
            token_store: Arc::new(noq::TokenMemoryCache::default()),
        };
        let alpns = self.alpn_protocols.clone();
        let server_config = static_config.create_server_config(self.alpn_protocols);

        #[cfg(not(wasm_browser))]
        let dns_resolver = self.dns_resolver.unwrap_or_default();

        let metrics = EndpointMetrics::default();

        let ca_tls_config = self.ca_tls_config.unwrap_or_default();
        let tls_config = ca_tls_config
            .client_config(crypto_provider.clone())
            .map_err(|err| e!(BindError::InvalidCaRootConfig, err))?;
        #[cfg(not(wasm_browser))]
        let qad_tls_config = iroh_relay::quic::qad_client_config(&ca_tls_config, crypto_provider)
            .map_err(|err| e!(BindError::InvalidCaRootConfig, err))?;

        let sock_opts = socket::Options {
            transports: self.transports,
            secret_key,
            address_lookup_user_data: self.address_lookup_user_data,
            proxy_url: self.proxy_url,
            relay_udp: self.relay_udp,
            relay_allowlist: self.relay_allowlist,
            home_on_every_relay: self.home_on_every_relay,
            backup_path_timing: self.backup_path_timing,
            #[cfg(not(wasm_browser))]
            dns_resolver,
            server_config,
            tls_config,
            #[cfg(not(wasm_browser))]
            qad_tls_config,
            metrics,
            hooks: self.hooks,
            path_selector: self.path_selector,
            portmapper_config: self.portmapper_config,
            net_report_config: self.net_report_config,
            static_config,
            configured_addrs: self.configured_addrs,
        };

        let inner = socket::EndpointInner::bind(sock_opts)
            .instrument(Span::current())
            .await?;
        debug!(
            id = %inner.static_config.tls_config.secret_key.public(),
            iroh_version = %env!("CARGO_PKG_VERSION"),
            "iroh endpoint bound"
        );

        inner.live.lock().expect("poisoned").alpns = alpns;
        let ep = Endpoint {
            inner: Arc::new(inner),
        };

        // Add Address Lookup mechanisms
        let address_lookup = ep.address_lookup().expect("just created the endpoint");
        if let Some(filter) = self.addr_filter {
            address_lookup.set_addr_filter(filter);
        }
        for create_service in self.address_lookup {
            let service = create_service.into_address_lookup(&ep)?;
            address_lookup.add_boxed(service);
        }

        Ok(ep)
    }

    // # The very common methods everyone basically needs.

    /// Binds an IP socket at the provided socket address.
    ///
    /// This is an advanced API to tightly control the sockets used by the endpoint. Most
    /// uses do not need to explicitly bind sockets.
    ///
    /// # Warning
    ///
    /// - The builder always comes pre-configured with an IPv4 socket to be bound on the
    ///   *unspecified* address: `0.0.0.0`. This is the equivalent of using `INADDR_ANY`
    ///   special bind address and results in a socket listening on *all* interfaces
    ///   available.
    ///
    /// - Likewise the builder always comes pre-configured with an IPv6 socket to be bound
    ///   on the *unspecified* address: `[::]`. This bind is allowed to fail however.
    ///
    /// - Adding a bind address removes the pre-configured unspecified bind address for this
    ///   address family. Use [`Self::bind_addr_with_opts`] to bind additional addresses without
    ///   replacing the default bind address.
    ///
    /// - This should be called at most once for each address family: once for IPv4 and/or
    ///   once for IPv6. Calling it multiple times for the same address family will result
    ///   in undefined routing behaviour. To bind multiple sockets of the same address
    ///   family, use [`Self::bind_addr_with_opts`].
    ///
    /// # Description
    ///
    /// Requests a socket to be bound on a specific address, with an implied netmask of
    /// `/0`. This allows restricting binding to only one network interface for a given
    /// address family.
    ///
    /// If the port specified is already in use, binding the endpoint will fail. Using
    /// port `0` in the socket address assigns a random free port.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// # #[tokio::main]
    /// # async fn main() -> n0_error::Result<()> {
    /// # use iroh::{Endpoint, endpoint::presets};
    /// let endpoint = Endpoint::builder(presets::N0)
    ///     .clear_ip_transports()
    ///     .bind_addr("127.0.0.1:0")?
    ///     .bind_addr("[::1]:0")?
    ///     .bind()
    ///     .await?;
    /// # Ok(()) }
    /// # }
    /// ```
    #[cfg(not(wasm_browser))]
    pub fn bind_addr<A>(self, addr: A) -> Result<Self, InvalidSocketAddr>
    where
        A: ToSocketAddr,
        <A as ToSocketAddr>::Err: Into<InvalidSocketAddr>,
    {
        self.bind_addr_with_opts(addr, BindOpts::default())
    }

    /// Binds an IP socket at the provided socket address.
    ///
    /// This is an advanced API to tightly control the sockets used by the endpoint. Most
    /// uses do not need to explicitly bind sockets.
    ///
    /// # Warning
    ///
    /// - The builder always comes pre-configured with an IPv4 socket to be bound on the
    ///   *unspecified* address: `0.0.0.0`. This is the equivalent of using `INADDR_ANY`
    ///   special bind address and results in a socket listening on *all* interfaces
    ///   available.
    ///
    /// - Likewise the builder always comes pre-configured with an IPv6 socket to be bound
    ///   on the *unspecified* address: `[::]`. This bind is allowed to fail however.
    ///
    /// # Description
    ///
    /// Requests a socket to be bound on a specific address. This allows restricting binding
    /// to only one network interface for a given address family.
    ///
    /// [`BindOpts::set_prefix_len`] **should** be used to configure the netmask of the
    /// network interface. This allows outgoing datagrams that start a new network flow to
    /// be sent over the socket which is attached to the subnet of the destination
    /// address. If multiple sockets are bound the standard routing-table semantics are
    /// used: the socket attached to the subnet with the longest prefix matching the
    /// destination is used. Practically this means the smallest subnets are at the top of
    /// the routing table, and the first subnet containing the destination address is
    /// chosen.
    ///
    /// If no socket is bound to a subnet that contains the destination address, the notion
    /// of "default route" is used. At most one socket per address family may be marked as
    /// the default route using [`BindOpts::set_is_default_route`], and this will be used
    /// for destinations not contained by the subnets of the bound sockets. This network is
    /// expected to have a default gateway configured. A socket with a prefix length of `/0`
    /// will be set as a "default route" implicitly, unless [`BindOpts::set_is_default_route`]
    /// is set to `false` explicitly.
    ///
    /// Be aware that using a subnet with a prefix length of `/0` will always contain all
    /// destination addresses. It is valid to configure this, but no more than one such
    /// socket should be bound or the routing will be non-deterministic.
    ///
    /// To use a subnet with a non-zero prefix length as the default route in addition to
    /// being routed when its prefix matches, use [`BindOpts::set_is_default_route`].
    /// Subnets with a prefix length of zero are always marked as default routes.
    ///
    /// Finally note that most outgoing datagrams are part of an existing network flow. That
    /// is, they are in response to an incoming datagram. In this case the outgoing datagram
    /// will be sent over the same socket as the incoming datagram was received on, and the
    /// routing with the prefix length and default route as described above does not apply.
    ///
    /// Using port `0` in the socket address assigns a random free port.
    ///
    /// If the port specified is already in use, binding the endpoint will fail, unless
    /// [`BindOpts::set_is_required`] is set to `false`
    ///
    /// # Example
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// # #[tokio::main]
    /// # async fn main() -> n0_error::Result<()> {
    /// # use iroh::{Endpoint, endpoint::{BindOpts, presets}};
    /// let endpoint = Endpoint::builder(presets::N0)
    ///     .clear_ip_transports()
    ///     .bind_addr_with_opts("127.0.0.1:0", BindOpts::default().set_prefix_len(24))?
    ///     .bind_addr_with_opts("[::1]:0", BindOpts::default().set_prefix_len(48))?
    ///     .bind()
    ///     .await?;
    /// # Ok(()) }
    /// # }
    /// ```
    #[cfg(not(wasm_browser))]
    pub fn bind_addr_with_opts<A>(
        mut self,
        addr: A,
        opts: BindOpts,
    ) -> Result<Self, InvalidSocketAddr>
    where
        A: ToSocketAddr,
        <A as ToSocketAddr>::Err: Into<InvalidSocketAddr>,
    {
        let addr = addr.to_socket_addr().map_err(Into::into)?;
        match addr {
            SocketAddr::V4(addr) => {
                if self
                    .transports
                    .iter()
                    .any(|t| t.is_ipv4_default() && t.is_user_defined())
                {
                    bail!(InvalidSocketAddr::DuplicateDefaultAddr);
                }

                let ip_net = Ipv4Net::new(*addr.ip(), opts.prefix_len())
                    .map_err(|_| e!(InvalidSocketAddr::InvalidPrefixLength))?;
                self.transports.push(TransportConfig::Ip {
                    config: IpConfig::V4 {
                        ip_net,
                        port: addr.port(),
                        is_required: opts.is_required(),
                        is_default: opts.is_default_route(),
                    },
                    is_user_defined: true,
                });
            }
            SocketAddr::V6(addr) => {
                if self
                    .transports
                    .iter()
                    .any(|t| t.is_ipv6_default() && t.is_user_defined())
                {
                    bail!(InvalidSocketAddr::DuplicateDefaultAddr);
                }

                let ip_net = Ipv6Net::new(*addr.ip(), opts.prefix_len())
                    .map_err(|_| e!(InvalidSocketAddr::InvalidPrefixLength))?;
                self.transports.push(TransportConfig::Ip {
                    config: IpConfig::V6 {
                        ip_net,
                        scope_id: addr.scope_id(),
                        port: addr.port(),
                        is_required: opts.is_required(),
                        is_default: opts.is_default_route(),
                    },
                    is_user_defined: true,
                });
            }
        }
        Ok(self)
    }

    /// Removes all IP based transports.
    #[cfg(not(wasm_browser))]
    pub fn clear_ip_transports(mut self) -> Self {
        self.transports
            .retain(|t| !matches!(t, TransportConfig::Ip { .. }));
        self
    }

    /// ember: restrict every relay connection and send to these URLs for this endpoint's lifetime.
    ///
    /// Without this option, learned relay URLs are allowed as before. An empty set permits only
    /// IP and custom transports. This ceiling also applies to home relays, forwarding entrances,
    /// address lookup, cached addresses, and relays inserted after binding. IP and custom
    /// transports are unchanged. The ceiling cannot be widened after binding.
    pub fn relay_allowlist(mut self, relays: impl IntoIterator<Item = RelayUrl>) -> Self {
        self.relay_allowlist = Some(relays.into_iter().collect());
        self
    }

    /// ember: one relay transport for each relay of the relay transports given so far (`relay_mode`), each one's home its
    /// relay: the endpoint is reachable on all of them at once, its address naming each, and a connection to it has a
    /// path through each (multipath), so a relay going away moves the connection's packets to another and nothing on
    /// it ends. Without it an endpoint is reachable on one relay (its home) alone, and reaching it through another
    /// took an endpoint of its own, a connection of its own.
    pub fn home_on_every_relay(mut self) -> Self {
        let mut each = Vec::new();
        self.transports.retain(|t| {
            let TransportConfig::Relay {
                relay_map,
                is_user_defined,
            } = t
            else {
                return true;
            };
            for relay in relay_map.relays::<Vec<_>>() {
                each.push(TransportConfig::Relay {
                    relay_map: RelayMap::from_iter([relay]),
                    is_user_defined: *is_user_defined,
                });
            }
            false
        });
        self.transports.extend(each);
        self.home_on_every_relay = true;
        self
    }

    /// Removes all relay based transports.
    pub fn clear_relay_transports(mut self) -> Self {
        self.transports
            .retain(|t| !matches!(t, TransportConfig::Relay { .. }));
        self.home_on_every_relay = false;
        self
    }

    /// Sets a secret key to authenticate with other peers.
    ///
    /// This secret key's public key will be the [`PublicKey`] of this endpoint and thus
    /// also its [`EndpointId`]
    ///
    /// If not set, a new secret key will be generated.
    ///
    /// [`PublicKey`]: iroh_base::PublicKey
    pub fn secret_key(mut self, secret_key: SecretKey) -> Self {
        self.secret_key = Some(secret_key);
        self
    }

    /// Sets the [ALPN] protocols that this endpoint will accept on incoming connections.
    ///
    /// Not setting this will still allow creating connections, but to accept incoming
    /// connections at least one [ALPN] must be set.
    ///
    /// [ALPN]: https://en.wikipedia.org/wiki/Application-Layer_Protocol_Negotiation
    pub fn alpns(mut self, alpn_protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = alpn_protocols;
        self
    }

    // # Methods for common customisation items.

    /// Sets the relay servers to assist in establishing connectivity.
    ///
    /// Relay servers are used to establish initial connection with another iroh endpoint.
    /// They also perform various functions related to hole punching, see the [crate docs]
    /// for more details.
    ///
    /// By default the [number 0] relay servers are used, see [`RelayMode::Default`].
    ///
    /// When using [RelayMode::Custom], the provided `relay_map` must contain at least one
    /// configured relay endpoint.  If an invalid RelayMap is provided [`bind`]
    /// will result in an error.
    ///
    /// [`bind`]: Builder::bind
    /// [crate docs]: crate
    /// [number 0]: https://n0.computer
    pub fn relay_mode(mut self, relay_mode: RelayMode) -> Self {
        let transport: Option<_> = relay_mode.into();
        match transport {
            Some(transport) => {
                if let Some(og) = self
                    .transports
                    .iter_mut()
                    .find(|t| matches!(t, TransportConfig::Relay { .. }))
                {
                    *og = transport;
                } else {
                    self.transports.push(transport);
                }
            }
            None => {
                self.transports
                    .retain(|t| !matches!(t, TransportConfig::Relay { .. }));
            }
        }
        self
    }

    /// Removes all Address Lookup services from the builder.
    ///
    /// If no Address Lookup is set, connecting to an endpoint without providing its
    /// direct addresses or relay URLs will fail.
    ///
    /// See the documentation of the [`crate::address_lookup::AddressLookup`] trait for details.
    pub fn clear_address_lookup(mut self) -> Self {
        self.address_lookup.clear();
        self
    }

    /// Adds an additional Address Lookup for this endpoint.
    ///
    /// Once the endpoint is created the provided [`AddressLookupBuilder::into_address_lookup`] will be
    /// called. This allows Address Lookup's to finalize their configuration by e.g. using
    /// the secret key from the endpoint which can be needed to sign published information.
    ///
    /// This method can be called multiple times and all the Address Lookup's passed in
    /// will be combined using an internal instance of the
    /// [`crate::address_lookup::AddressLookupServices`]. To clear all Address Lookup's, use
    /// [`Self::clear_address_lookup`].
    ///
    /// If no Address Lookup is set, connecting to an endpoint without providing its
    /// direct addresses or relay URLs will fail.
    ///
    /// See the documentation of the [`crate::address_lookup::AddressLookup`] trait for details.
    pub fn address_lookup(mut self, address_lookup: impl AddressLookupBuilder) -> Self {
        self.address_lookup.push(Box::new(address_lookup));
        self
    }

    /// Sets the address filter applied to all address data before publishing.
    ///
    /// This filter is applied once, at the [`AddressLookupServices`] level, before
    /// distributing data to any individual address lookup service. This ensures
    /// consistent filtering regardless of how the services are configured.
    ///
    /// [`AddressLookupServices`]: crate::address_lookup::AddressLookupServices
    pub fn addr_filter(mut self, filter: AddrFilter) -> Self {
        self.addr_filter = Some(filter);
        self
    }

    /// Clears the address filter, allowing all addresses to be published.
    ///
    /// This removes any filter previously set via [`Self::addr_filter`], including
    /// filters set by presets.
    pub fn clear_addr_filter(mut self) -> Self {
        self.addr_filter = None;
        self
    }

    /// Sets the initial user-defined data to be published in Address Lookup's for this node.
    ///
    /// When using Address Lookup's, this string of [`UserData`] will be published together
    /// with the endpoint's addresses and relay URL. When other endpoints discover this endpoint,
    /// they retrieve the [`UserData`] in addition to the addressing info.
    ///
    /// Iroh itself does not interpret the user-defined data in any way, it is purely left
    /// for applications to parse and use.
    pub fn user_data_for_address_lookup(mut self, user_data: UserData) -> Self {
        self.address_lookup_user_data = Some(user_data);
        self
    }

    /// Adds an external address on which this endpoint is directly reachable.
    ///
    /// This address will be advertised to peers together with any discovered external addresses
    /// and will be used in NAT traversal and to establish direct connections.
    ///
    /// Can be called multiple times. See also [`Endpoint::add_external_addr`] for
    /// adding addresses at runtime.
    pub fn external_addr(mut self, addr: SocketAddr) -> Self {
        self.configured_addrs.insert(addr);
        self
    }

    // # Methods for more specialist customisation.

    /// Sets a custom [`QuicTransportConfig`] for this endpoint.
    ///
    /// The transport config contains parameters governing the QUIC state machine.
    ///
    /// If unset, the default config is used. Default values should be suitable for most
    /// internet applications. Applications protocols which forbid remotely-initiated
    /// streams should set `max_concurrent_bidi_streams` and `max_concurrent_uni_streams` to
    /// zero.
    ///
    /// Please be aware that changing some settings may have adverse effects on establishing
    /// and maintaining direct connections.
    pub fn transport_config(mut self, transport_config: QuicTransportConfig) -> Self {
        self.transport_config = transport_config;
        self
    }

    /// Optionally sets a custom DNS resolver to use for this endpoint.
    ///
    /// The DNS resolver is used to resolve relay hostnames, and endpoint addresses if
    /// [`crate::address_lookup::DnsAddressLookup`] is configured.
    ///
    /// By default, a new DNS resolver is created which is configured to use the
    /// host system's DNS configuration. You can pass a custom instance of [`DnsResolver`]
    /// here to use a differently configured DNS resolver for this endpoint, or to share
    /// a [`DnsResolver`] between multiple endpoints.
    #[cfg(not(wasm_browser))]
    pub fn dns_resolver(mut self, dns_resolver: DnsResolver) -> Self {
        self.dns_resolver = Some(dns_resolver);
        self
    }

    /// ember: asks each relay for its UDP way (iroh-relay's `ClientBuilder::udp`): a relay that offers one carries this
    /// endpoint's datagrams over UDP only, never by its WebSocket, which stays the connection; one that offers none
    /// relays them by the WebSocket as before. Off by default; not in browsers.
    pub fn relay_udp(mut self, relay_udp: bool) -> Self {
        self.relay_udp = relay_udp;
        self
    }

    /// ember: a slower keep-alive interval and idle timeout for each path that is a `Backup` while its connection has
    /// an `Available` one (the selected path) open, in place of the transport config's
    /// ([`QuicTransportConfigBuilder::default_path_keep_alive_interval`],
    /// [`QuicTransportConfigBuilder::default_path_max_idle_timeout`]): a standby path costs fewer keep-alive packets,
    /// and one that dies is still given up within `max_idle_timeout`. A path selected again gets its timing back at
    /// once and is pinged. The timing changes only as a path opens or its status changes. A path is never slowed
    /// while the connection has no other `Available` path, nor a relay path of an endpoint on one relay (it keeps its
    /// longer relay idle timeout). Off (none) by default: every path keeps the transport config's timing.
    ///
    /// `max_idle_timeout` must be at least twice `keep_alive_interval`, so one lost keep-alive does not give a working
    /// backup path up; a shorter one is raised to that.
    pub fn backup_path_timing(
        mut self,
        keep_alive_interval: Duration,
        max_idle_timeout: Duration,
    ) -> Self {
        let floor = keep_alive_interval.saturating_mul(2);
        let max_idle_timeout = if max_idle_timeout < floor {
            warn!(
                ?keep_alive_interval,
                ?max_idle_timeout,
                "backup_path_timing: max_idle_timeout below twice keep_alive_interval, raised to it"
            );
            floor
        } else {
            max_idle_timeout
        };
        self.backup_path_timing = Some((keep_alive_interval, max_idle_timeout));
        self
    }

    /// Sets an explicit proxy url to proxy all HTTP(S) traffic through.
    pub fn proxy_url(mut self, url: Url) -> Self {
        self.proxy_url.replace(url);
        self
    }

    /// Sets the proxy url from the environment, in this order:
    ///
    /// - `HTTP_PROXY`
    /// - `http_proxy`
    /// - `HTTPS_PROXY`
    /// - `https_proxy`
    pub fn proxy_from_env(mut self) -> Self {
        self.proxy_url = proxy_url_from_env();
        self
    }

    /// Sets the trusted CA root certificates for non-iroh TLS connections.
    ///
    /// These Certificate Authority roots are used as trust anchors for verifying
    /// the validity of TLS certificates presented by external services, such as
    /// iroh relays, pkarr servers, or DNS-over-HTTPS resolvers.
    /// They don't need to be trusted for the integrity or authenticity of native
    /// iroh connections, which rely on iroh's own cryptographic authentication mechanisms.
    pub fn ca_tls_config(mut self, ca_tls_config: CaTlsConfig) -> Self {
        self.ca_tls_config = Some(ca_tls_config);
        self
    }

    /// Renamed to [`Builder::ca_tls_config`].
    #[deprecated(since = "1.0.0", note = "Renamed to `ca_tls_config`")]
    pub fn ca_roots_config(self, ca_roots_config: CaTlsConfig) -> Self {
        self.ca_tls_config(ca_roots_config)
    }

    /// Enables saving the TLS pre-master key for connections.
    ///
    /// This key should normally remain secret but can be useful to debug networking issues
    /// by decrypting captured traffic.
    ///
    /// If *keylog* is `true` then setting the `SSLKEYLOGFILE` environment variable to a
    /// filename will result in this file being used to log the TLS pre-master keys.
    pub fn keylog(mut self, keylog: bool) -> Self {
        self.keylog = keylog;
        self
    }

    /// Set the maximum number of TLS tickets to cache.
    ///
    /// Set this to a larger value if you want to do 0rtt connections to a large
    /// number of clients.
    ///
    /// The default is 256, taking about 150 KiB in memory.
    pub fn max_tls_tickets(mut self, n: usize) -> Self {
        self.max_tls_tickets = n;
        self
    }

    /// Specify the rustls cryptography to use for all TLS operations.
    ///
    /// This includes
    /// - TLS for encryption and authentication of iroh connections themselves, but also
    /// - HTTPS connections to relays
    /// - Pkarr relay publishing HTTPS connections
    /// - and any other Address Lookup services that decide to use [`Endpoint::tls_config`].
    ///
    /// The two most common crypto providers in use today are `ring` as well as `aws-lc-rs`.
    ///
    /// If either the `tls-ring` or `tls-aws-lc-rs` feature is set in iroh, this function doesn't
    /// need to be called.
    ///
    /// If none of these features are set, then calling this function in the builder is mandatory.
    pub fn crypto_provider(mut self, crypto_provider: Arc<rustls::crypto::CryptoProvider>) -> Self {
        self.crypto_provider = Some(crypto_provider);
        self
    }

    /// Install hooks onto the endpoint.
    ///
    /// Endpoint hooks intercept the connection establishment process of an [`Endpoint`].
    ///
    /// You can install multiple [`EndpointHooks`] by calling this function multiple times.
    /// Order matters: hooks are invoked in the order they were installed onto the endpoint
    /// builder. Once a hook returns reject, further processing
    /// is aborted and other hooks won't be invoked.
    ///
    /// See [`EndpointHooks`] for details on the possible interception points in the connection lifecycle.
    pub fn hooks(mut self, hooks: impl EndpointHooks + 'static) -> Self {
        self.hooks.push(hooks);
        self
    }

    /// Configures the portmapper service (UPnP, PCP, NAT-PMP).
    ///
    /// Defaults to [`PortmapperConfig::Enabled`]. Pass
    /// [`PortmapperConfig::Disabled`] to avoid gateway probing (e.g. if it
    /// triggers firewall prompts).
    pub fn portmapper_config(mut self, config: PortmapperConfig) -> Self {
        self.portmapper_config = config;
        self
    }

    /// Configures the net report.
    ///
    /// The net report component is responsible for figuring out if and how the endpoint is connected to the internet.
    /// It does this by doing various probes to the configured relay servers to get public addresses, NAT behaviour, and
    /// relay latencies. In addition it tries to detect captive portals.
    ///
    /// Some non-essential features of the net report component can be disabled via this configuration.
    pub fn net_report_config(mut self, config: NetReportConfig) -> Self {
        self.net_report_config = config;
        self
    }

    /// Adds a custom transport to the endpoint.
    ///
    /// <div class="warning">
    ///
    /// This API is unstable and gated behind the `unstable-custom-transport` feature.
    /// It is not covered by semantic versioning guarantees and may change in any release
    /// without a major version bump.
    ///
    /// </div>
    #[cfg(feature = "unstable-custom-transports")]
    pub fn add_custom_transport(mut self, factory: Arc<dyn CustomTransport>) -> Self {
        self.transports.push(TransportConfig::Custom(factory));
        self
    }

    /// ember: chooses among direct paths and the relay by RTT, and a custom transport only while none of them has
    /// been measured, however fast it is. By default a custom transport ranks with them by its RTT.
    pub fn custom_transports_last(mut self) -> Self {
        self.path_selector = Arc::new(BiasedRttPathSelector::custom_transports_last());
        self
    }

    /// ember: chooses among direct paths and custom transports by RTT, and the relay only while none of them has
    /// been measured, however fast the relay is: a backup, not a peer of the others. This is a trade made on purpose:
    /// a custom transport that answers slowly (two seconds, say, a link that its own traffic fills) keeps the
    /// connection though the relay answers faster, so a connection does not move back and forth between two paths
    /// whose round trips each rise when they carry it. A path that stops answering leaves the choice only when it is
    /// given up (the transport config's `default_path_max_idle_timeout`, which this does not change); the relay is
    /// taken then. By default the relay ranks with the others by its RTT.
    pub fn relay_last(mut self) -> Self {
        self.path_selector = Arc::new(BiasedRttPathSelector::relay_last());
        self
    }

    /// Sets a custom [`PathSelector`] for this endpoint.
    ///
    /// The path selector decides which path to use among the candidate paths to a
    /// remote endpoint.  By default iroh uses a built-in selector that sorts paths by
    /// biased RTT (with a small preference for IPv6) and is sticky to avoid flapping.
    /// Pass a custom [`PathSelector`] here to override that
    /// policy — for example, to make a custom transport always win over IP.
    ///
    /// Takes an `Arc<dyn PathSelector>` so the same selector instance can be shared
    /// across multiple endpoints if desired.  See `examples/custom-transport.rs` for
    /// an example implementation.
    ///
    /// <div class="warning">
    ///
    /// This API is unstable and gated behind the `unstable-custom-transport` feature.
    /// It is not covered by semantic versioning guarantees and may change in any release
    /// without a major version bump.
    ///
    /// </div>
    ///
    /// [`PathSelector`]: socket::remote_map::PathSelector
    #[cfg(feature = "unstable-custom-transports")]
    pub fn path_selector(mut self, selector: Arc<dyn PathSelector>) -> Self {
        self.path_selector = selector;
        self
    }
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum EndpointError {
    #[error("Endpoint is closed")]
    Closed,
}

/// Controls an iroh endpoint, establishing connections with other endpoints.
///
/// This is the main API interface to create connections to, and accept connections from
/// other iroh endpoints.  The connections are peer-to-peer and encrypted, a Relay server is
/// used to make the connections reliable.  See the [crate docs] for a more detailed
/// overview of iroh.
///
/// It is recommended to only create a single instance per application.  This ensures all
/// the connections made share the same peer-to-peer connections to other iroh endpoints,
/// while still remaining independent connections.  This will result in more optimal network
/// behaviour.
///
/// The endpoint is created using the [`Builder`], which can be created using
/// [`Endpoint::builder`].
///
/// Once an endpoint exists, new connections are typically created using the
/// [`Endpoint::connect`] and [`Endpoint::accept`] methods.  Once established, the
/// [`Connection`] gives access to most [QUIC] features.  Individual streams to send data to
/// the peer are created using the [`Connection::open_bi`], [`Connection::accept_bi`],
/// [`Connection::open_uni`] and [`Connection::accept_uni`] functions.
///
/// Note that due to the light-weight properties of streams a stream will only be accepted
/// once the initiating peer has sent some data on it.
///
/// # Usage on Android
///
/// The endpoint's default [`DnsResolver`] reads the system DNS configuration
/// through JNI, which needs a JVM context published to [`ndk_context`]. Apps
/// should initialize that context before constructing the endpoint. See
/// [`iroh_dns::install_android_jni_context`] for details (the function is also
/// exported as `iroh::dns::install_android_jni_context`).
///
/// If no JNI context is installed, iroh relies on panic unwinding to detect
/// the error, and will then use Google's fallback DNS servers. Note that if
/// your compilation profile sets `panic = "abort"`, this can't work, and thus
/// your app will panic if using a default `DnsResolver` without first initializing
/// the JNI context.
///
/// [QUIC]: https://quicwg.org
/// [`DnsResolver`]: crate::dns::DnsResolver
/// [`ndk_context`]: https://docs.rs/ndk-context
/// [`iroh_dns::install_android_jni_context`]: https://docs.rs/iroh-dns/latest/iroh_dns/fn.install_android_jni_context.html
// The last link can't be a normal doclink, because #[cfg(doc)] can't cross crate boundaries unfortunately.
#[derive(Clone, Debug)]
pub struct Endpoint {
    inner: Arc<EndpointInner>,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
#[allow(private_interfaces)]
pub enum ConnectWithOptsError {
    #[error("Connecting to ourself is not supported")]
    SelfConnect,
    #[error("No addressing information available")]
    NoAddress { source: AddressLookupFailed },
    #[error("Unable to connect to remote")]
    Noq {
        #[error(std_err)]
        source: QuicConnectError,
    },
    #[error("Internal consistency error")]
    InternalConsistencyError {
        /// Private source type, cannot be created publicly.
        source: RemoteStateActorStoppedError,
    },
    #[error("Connection was rejected locally")]
    LocallyRejected,
    #[error("Endpoint is closed")]
    EndpointClosed,
    #[error("Invalid ALPN")]
    InvalidAlpn,
}

#[allow(missing_docs)]
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum ConnectError {
    #[error(transparent)]
    Connect { source: ConnectWithOptsError },
    #[error(transparent)]
    Connecting { source: ConnectingError },
    #[error(transparent)]
    Connection {
        #[error(std_err)]
        source: ConnectionError,
    },
}

impl Endpoint {
    // The ordering of public methods is reflected directly in the documentation.  This is
    // roughly ordered by what is most commonly needed by users, but grouped in similar
    // items.

    // # Methods relating to construction.

    /// Returns the builder for an [`Endpoint`], with the given [`Preset`] configuration.
    pub fn builder(preset: impl Preset) -> Builder {
        Builder::new(preset)
    }

    /// Constructs a default [`Endpoint`] using the provided [`Preset`] and binds it immediately.
    pub async fn bind(preset: impl Preset) -> Result<Self, BindError> {
        Self::builder(preset).bind().await
    }

    /// Sets the list of accepted ALPN protocols.
    ///
    /// This will only affect new incoming connections.
    /// Note that this *overrides* the current list of ALPNs.
    ///
    /// If the endpoint is closed, this method will log a warning and ignore
    /// the request to set new ALPNs.
    pub fn set_alpns(&self, alpns: Vec<Vec<u8>>) {
        if self.is_closed() {
            warn!("Attempting to set ALPNs for a closed endpoint. Ignoring.");
            return;
        }
        let mut live = self.inner.live.lock().expect("poisoned");
        live.alpns = alpns.clone();
        let mut server_config = self.inner.static_config.create_server_config(alpns);
        if let Some(transport) = &live.transport_config {
            server_config.transport_config(transport.to_inner_arc());
        }
        self.inner
            .noq_endpoint()
            .set_server_config(Some(server_config));
    }

    /// ember: the transport configuration (its congestion controller among it) of the connections made from now on,
    /// dialed and accepted: one made already keeps its own. As [`Builder::transport_config`] gave it at the start.
    ///
    /// If the endpoint is closed, this logs a warning and does nothing.
    pub fn set_transport_config(&self, transport_config: QuicTransportConfig) {
        if self.is_closed() {
            warn!("Attempting to set the transport config of a closed endpoint. Ignoring.");
            return;
        }
        let mut live = self.inner.live.lock().expect("poisoned");
        let mut server_config = self
            .inner
            .static_config
            .create_server_config(live.alpns.clone());
        server_config.transport_config(transport_config.to_inner_arc());
        live.transport_config = Some(transport_config);
        self.inner
            .noq_endpoint()
            .set_server_config(Some(server_config));
    }

    /// ember: whether relays are asked for their UDP way ([`Builder::relay_udp`]), from now on: each relay link
    /// is dialed again when it changes, its connections going on over the new way.
    pub async fn set_relay_udp(&self, relay_udp: bool) {
        self.inner.set_relay_udp(relay_udp).await;
    }

    /// Replace the forwarding entrances for the endpoint's relays without closing its peer connections.
    pub async fn set_relay_entries(&self, entries: Vec<(RelayUrl, Vec<RelayUrl>)>) {
        self.inner.set_relay_entries(entries).await;
    }

    /// Adds the provided configuration to the [`RelayMap`].
    ///
    /// Replacing and returning any existing configuration for [`RelayUrl`].
    ///
    /// Will also return `None` if the endpoint is closed or the URL is outside
    /// the ceiling set by [`Builder::relay_allowlist`].
    pub async fn insert_relay(
        &self,
        relay: RelayUrl,
        config: Arc<RelayConfig>,
    ) -> Option<Arc<RelayConfig>> {
        if self.is_closed() {
            return None;
        }
        self.inner.insert_relay(relay, config).await
    }

    /// Removes the configuration from the [`RelayMap`] for the provided [`RelayUrl`].
    ///
    /// Returns any existing configuration if it exists. Will also return `None` if the endpoint is closed.
    pub async fn remove_relay(&self, relay: &RelayUrl) -> Option<Arc<RelayConfig>> {
        if self.is_closed() {
            return None;
        }
        self.inner.remove_relay(relay).await
    }

    /// Adds an external address on which this endpoint is directly reachable.
    ///
    /// This address will be advertised to peers together with any discovered external addresses
    /// and will be used in NAT traversal and to establish direct connections.
    ///
    /// See also [`Builder::external_addr`] for setting addresses at build time.
    pub async fn add_external_addr(&self, addr: SocketAddr) {
        if self.is_closed() {
            warn!("Attempting to add external addr for a closed endpoint. Ignoring.");
            return;
        }
        self.inner.add_external_addr(addr).await;
    }

    /// Removes a configured external address. Returns `true` if it was present.
    pub async fn remove_external_addr(&self, addr: &SocketAddr) -> bool {
        if self.is_closed() {
            return false;
        }
        self.inner.remove_external_addr(addr).await
    }

    // # Methods for establishing connectivity.

    /// Connects to a remote [`Endpoint`].
    ///
    /// A value that can be converted into an [`EndpointAddr`] is required. This can be either an
    /// [`EndpointAddr`] or an [`EndpointId`].
    ///
    /// The [`EndpointAddr`] must contain the [`EndpointId`] to dial and may also contain a [`RelayUrl`]
    /// and direct addresses. If direct addresses are provided, they will be used to try and
    /// establish a direct connection without involving a relay server.
    ///
    /// If neither a [`RelayUrl`] or direct addresses are configured in the [`EndpointAddr`] it
    /// may still be possible a connection can be established.  This depends on which, if any,
    /// [`crate::address_lookup::AddressLookup`]s were configured using [`Builder::address_lookup`].  The Address Lookup
    /// service will also be used if the remote endpoint is not reachable on the provided direct
    /// addresses and there is no [`RelayUrl`].
    ///
    /// If addresses or relay servers are neither provided nor can be discovered, the
    /// connection attempt will fail with an error.
    ///
    /// The `alpn`, or application-level protocol identifier, is also required. The remote
    /// endpoint must support this `alpn`, otherwise the connection attempt will fail with
    /// an error.
    ///
    /// [`RelayUrl`]: crate::RelayUrl
    pub async fn connect(
        &self,
        endpoint_addr: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<Connection, ConnectError> {
        let endpoint_addr = endpoint_addr.into();
        let remote = endpoint_addr.id;
        let connecting = self
            .connect_with_opts(endpoint_addr, alpn, Default::default())
            .await?;
        let conn = connecting.await?;

        debug!(
            me = %self.id().fmt_short(),
            remote = %remote.fmt_short(),
            alpn = %String::from_utf8_lossy(alpn),
            "Connection established."
        );
        Ok(conn)
    }

    /// Starts a connection attempt with a remote [`Endpoint`].
    ///
    /// Like [`Endpoint::connect`] (see also its docs for general details), but allows for a more
    /// advanced connection setup with more customization in two aspects:
    /// 1. The returned future resolves to a [`Connecting`], which can be further processed into
    ///    a [`Connection`] by awaiting, or alternatively allows connecting with 0-RTT via
    ///    [`Connecting::into_0rtt`].
    ///    **Note:** Please read the documentation for `into_0rtt` carefully to assess
    ///    security concerns.
    /// 2. The [`QuicTransportConfig`] for the connection can be modified via the provided
    ///    [`ConnectOptions`].
    ///    **Note:** Please be aware that changing transport config settings may have adverse effects on
    ///    establishing and maintaining direct connections.  Carefully test settings you use and
    ///    consider this currently as still rather experimental.
    #[instrument(name = "connect", skip_all, fields(
        me = %self.id().fmt_short(),
        remote = tracing::field::Empty,
        alpn = %String::from_utf8_lossy(alpn).to_string(),
    ))]
    pub async fn connect_with_opts(
        &self,
        endpoint_addr: impl Into<EndpointAddr>,
        alpn: &[u8],
        options: ConnectOptions,
    ) -> Result<Connecting, ConnectWithOptsError> {
        if self.is_closed() {
            return Err(e!(ConnectWithOptsError::EndpointClosed));
        }

        let endpoint_addr: EndpointAddr = endpoint_addr.into();
        let endpoint_id = endpoint_addr.id;

        Span::current().record("remote", tracing::field::display(endpoint_id.fmt_short()));

        if let BeforeConnectOutcome::Reject =
            self.inner.hooks.before_connect(&endpoint_addr, alpn).await
        {
            return Err(e!(ConnectWithOptsError::LocallyRejected));
        }

        // Connecting to ourselves is not supported.
        ensure!(endpoint_id != self.id(), ConnectWithOptsError::SelfConnect);
        ensure!(!alpn.is_empty(), ConnectWithOptsError::InvalidAlpn);

        event!(
            target: "iroh::_events::conn::connecting",
            tracing::Level::DEBUG,
            remote_id = %endpoint_id.fmt_short(),
            alpn = %String::from_utf8_lossy(alpn),
        );

        debug!(
            relay_url = ?endpoint_addr.relay_urls().next().cloned(),
            ip_addresses = ?endpoint_addr.ip_addrs().cloned().collect::<Vec<_>>(),
            "connecting",
        );

        let mapped_addr = self
            .inner
            .resolve_remote_disabled(endpoint_addr, options.disabled_relays)
            .await??;

        let transport_config = options
            .transport_config
            .or_else(|| {
                self.inner
                    .live
                    .lock()
                    .expect("poisoned")
                    .transport_config
                    .clone()
            })
            .map(|cfg| cfg.to_inner_arc())
            .unwrap_or(self.inner.static_config.transport_config.to_inner_arc());

        // Start connecting via noq. This will time out after 10 seconds if no reachable
        // address is available.

        let mut alpn_protocols = vec![alpn.to_vec()];
        alpn_protocols.extend(options.additional_alpns);
        let client_config = self
            .inner
            .static_config
            .create_client_config(alpn_protocols, transport_config.clone());

        let dest_addr = mapped_addr.private_socket_addr();
        let server_name = &tls::name::encode(endpoint_id);
        let connect =
            self.inner
                .noq_endpoint()
                .connect_with(client_config, dest_addr, server_name)?;

        Ok(Connecting::new(connect, self.clone(), endpoint_id))
    }

    /// Accepts an incoming connection on the endpoint.
    ///
    /// Only connections with the ALPNs configured in [`Builder::alpns`] will be accepted.
    /// If multiple ALPNs have been configured the ALPN can be inspected before accepting
    /// the connection using [`Connecting::alpn`].
    ///
    /// The returned future will yield `None` if the endpoint is closed by calling
    /// [`Endpoint::close`].
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            inner: self.inner.noq_endpoint().accept(),
            ep: self.clone(),
        }
    }

    // # Getter methods for properties of this Endpoint itself.

    /// Returns the secret_key of this endpoint.
    pub fn secret_key(&self) -> &SecretKey {
        &self.inner.static_config.tls_config.secret_key
    }

    /// Returns the endpoint id of this endpoint.
    ///
    /// This ID is the unique addressing information of this endpoint and other peers must know
    /// it to be able to connect to this endpoint.
    pub fn id(&self) -> EndpointId {
        self.inner.static_config.tls_config.secret_key.public()
    }

    /// ember: runs `remote`'s path selection `times` over at once (tests).
    #[cfg(test)]
    pub(crate) async fn replay_path_selection(&self, remote: EndpointId, times: u32) -> bool {
        self.inner.replay_path_selection(remote, times).await
    }

    /// ember: returns `(pending_slow, slowed)` path ids for `conn_stable_id` on `remote` (tests).
    #[cfg(test)]
    pub(crate) async fn backup_timing_state(
        &self,
        remote: EndpointId,
        conn_stable_id: usize,
    ) -> Option<(Vec<noq::PathId>, Vec<noq::PathId>)> {
        self.inner.backup_timing_state(remote, conn_stable_id).await
    }

    /// Returns the current [`EndpointAddr`].
    /// As long as the endpoint was able to bind to a network interface, some
    /// local addresses will be available.
    ///
    /// The state of other fields depends on the state of networking and connectivity.
    /// Use the [`Endpoint::online`] method to ensure that the endpoint is considered
    /// "online" (has contacted a relay server) before calling this method, if you want
    /// to ensure that the `EndpointAddr` will contain enough information to allow this endpoint
    /// to be dialable by a remote endpoint over the internet.
    ///
    /// You can use the [`Endpoint::watch_addr`] method to get updates when the `EndpointAddr`
    /// changes.
    pub fn addr(&self) -> EndpointAddr {
        self.watch_addr().get()
    }

    /// Returns a [`Watcher`] for the current [`EndpointAddr`] for this endpoint.
    ///
    /// The observed [`EndpointAddr`] will have the current [`RelayUrl`] and direct addresses.
    ///
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// use iroh::{Endpoint, Watcher, endpoint::presets};
    ///
    /// let endpoint = Endpoint::builder(presets::N0)
    ///     .alpns(vec![b"my-alpn".to_vec()])
    ///     .bind()
    ///     .await?;
    /// let endpoint_addr = endpoint.watch_addr().get();
    /// # let _ = endpoint_addr;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    ///
    /// The [`Endpoint::online`] method can be used as a convenience method to
    /// understand if the endpoint has ever been considered "online". But after
    /// that initial call to [`Endpoint::online`], to understand if your
    /// endpoint is no longer able to be connected to by endpoints outside
    /// of the private or local network, watch for changes in its [`EndpointAddr`].
    /// If there are no `addrs` in the [`EndpointAddr`], you may not be dialable by other endpoints
    /// on the internet.
    ///
    /// The `EndpointAddr` will change as:
    /// - network conditions change
    /// - the endpoint connects to a relay server
    /// - the endpoint changes its preferred relay server
    /// - more addresses are discovered for this endpoint
    ///
    /// ## Closing behavior
    ///
    /// The returned watcher only becomes disconnected once the last clone of the [`Endpoint`]
    /// is dropped. Closing the endpoint does not disconnect the watcher. Thus, a stream created
    /// via [`Watcher::stream`] only terminates once the endpoint is fully dropped. To stop a task
    /// that loops over a watcher stream once the endpoint stops, combine with [`Self::closed`]:
    ///
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// # use iroh::{Watcher, Endpoint, endpoint::presets};
    /// # use n0_future::StreamExt;
    /// # use tracing::info;
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    /// // We want to watch address changes in a different task, and stop our task
    /// // once the endpoint stops.
    /// let mut addr_stream = endpoint.watch_addr().stream();
    /// let endpoint_closed = endpoint.closed();
    /// tokio::spawn(endpoint_closed.run_until(async move {
    ///     while let Some(addr) = addr_stream.next().await {
    ///         info!("our address changed: {addr:?}");
    ///     }
    ///     info!("endpoint closed");
    /// }));
    /// // Do fancy things, then close the endpoint.
    /// // Our task above will stop even if there are still clones of `Endpoint` alive somewhere.
    /// endpoint.close().await;
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    ///
    /// [`RelayUrl`]: crate::RelayUrl
    #[cfg(not(wasm_browser))]
    pub fn watch_addr(&self) -> impl n0_watcher::Watcher<Value = EndpointAddr> + use<> {
        let watch_addrs = self.inner.ip_addrs();
        let watch_relay = self.inner.home_relay();
        let endpoint_id = self.id();

        watch_addrs.or(watch_relay).map(move |(addrs, relays)| {
            EndpointAddr::from_parts(
                endpoint_id,
                relays
                    .into_iter()
                    .map(TransportAddr::Relay)
                    .chain(addrs.into_iter().map(|x| TransportAddr::Ip(x.addr))),
            )
        })
    }

    /// Returns a [`Watcher`] for the current [`EndpointAddr`] for this endpoint.
    ///
    /// When compiled to Wasm, this function returns a watcher that initializes
    /// with an [`EndpointAddr`] that only contains a relay URL, but no direct addresses,
    /// as there are no APIs for directly using sockets in browsers.
    ///
    /// The returned watcher only becomes disconnected once the last clone of the [`Endpoint`]
    /// is dropped. Closing the endpoint does not disconnect the watcher. Thus, a stream created
    /// via [`Watcher::stream`] only terminates once the endpoint stops. If you want to stop a
    /// task once the endpoint stops combine with [`Self::closed`].
    #[cfg(wasm_browser)]
    pub fn watch_addr(&self) -> impl n0_watcher::Watcher<Value = EndpointAddr> + use<> {
        // In browsers, there will never be any direct addresses, so we wait
        // for the home relay instead. This makes the `EndpointAddr` have *some* way
        // of connecting to us.
        let watch_relay = self.inner.home_relay();
        let endpoint_id = self.id();
        watch_relay.map(move |mut relays| {
            EndpointAddr::from_parts(endpoint_id, relays.into_iter().map(TransportAddr::Relay))
        })
    }

    /// A convenience method that waits for the endpoint to be considered "online".
    ///
    /// This currently means at least one relay server has completed its
    /// connection handshake (i.e. the endpoint is registered and reachable
    /// via that relay). Merely selecting a relay URL is not sufficient.
    ///
    /// If no relays are configured, this will pend forever.
    ///
    /// This has no timeout, so if that is needed, you need to wrap it in a
    /// timeout. We recommend using a timeout close to
    /// [`crate::NET_REPORT_TIMEOUT`]s, so you can be sure that at least one
    /// net report has been attempted.
    ///
    /// To understand if the endpoint has gone back "offline",
    /// you must use the [`Endpoint::watch_addr`] method, to
    /// get information on the current relay and direct address information.
    ///
    /// In the common case where the endpoint's configured relay servers are
    /// only accessible via a wide area network (WAN) connection, this method
    /// will await indefinitely when the endpoint has no WAN connection. If you're
    /// writing an app that's designed to work without a WAN connection, defer
    /// any calls to `online` as long as possible, or avoid calling `online`
    /// entirely.
    ///
    /// The online method does not interact with [`crate::address_lookup::AddressLookup`]
    /// services, which means that any Address Lookup that relies on a WAN
    /// connection is independent of the endpoint's online status.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// # #[tokio::main]
    /// # async fn main() -> n0_error::Result<()> {
    /// # use iroh::{Endpoint, endpoint::presets};
    /// // After this await returns, the endpoint is bound to a local socket.
    /// // It can be dialed, but almost certainly hasn't finished picking a
    /// // relay.
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    ///
    /// // After this await returns we have a connection to at least one relay
    /// // and holepunching should work as expected.
    /// endpoint.online().await;
    /// # Ok(()) }
    /// # }
    /// ```
    pub async fn online(&self) {
        let mut watcher = self.inner.home_relay_status();
        let mut value = watcher.get();
        loop {
            if value.into_iter().any(|status| status.is_connected()) {
                return;
            }
            value = match watcher.updated().await {
                Ok(value) => value,
                Err(_disconnected) => {
                    std::future::pending::<()>().await;
                    break;
                }
            }
        }
    }

    /// Returns a [`Watcher`] over the connection status of the endpoint's home relays.
    ///
    /// The watched value has one entry per home relay whose URL is known,
    /// and is empty when no relays are configured or before the endpoint has
    /// selected a home relay from the list of configured relays.
    /// The watcher updates whenever any home relay's connection status changes.
    /// See [`RelayStatus`] for the information available on each entry.
    ///
    /// The returned watcher only becomes disconnected once the last clone of
    /// the [`Endpoint`] is dropped. Closing the endpoint does not disconnect
    /// the watcher. To stop a task once the endpoint stops, combine with
    /// [`Self::closed`].
    pub fn home_relay_status(&self) -> impl Watcher<Value = Vec<RelayStatus>> + use<> {
        self.inner.home_relay_status()
    }

    /// Returns a [`Watcher`] for any net report runs from this [`Endpoint`].
    ///
    /// <div class="warning">
    ///
    /// This API is unstable and gated behind the `unstable-net-report` feature.
    /// It is not covered by semantic versioning guarantees and may change in any release
    /// without a major version bump.
    ///
    /// </div>
    ///
    /// A net report checks the network conditions of the [`Endpoint`], such as
    /// whether it is connected to the internet via IPv4 and/or IPv6, its NAT
    /// status, its latency to the relay servers, and its public addresses.
    ///
    /// The [`Endpoint`] continuously runs net reports to monitor if network
    /// conditions have changed. This [`Watcher`] will return the latest
    /// net report.
    ///
    /// When issuing the first call to this method the first report might
    /// still be underway, in this case the [`Watcher`] might not be initialized
    /// with [`Some`] value yet.  Once the net report has been successfully
    /// run, the [`Watcher`] will always return [`Some`] immediately, which
    /// is the most recently run net report.
    ///
    /// The returned watcher only becomes disconnected once the last clone of the [`Endpoint`]
    /// is dropped. Closing the endpoint does not disconnect the watcher. Thus, a stream created
    /// via [`Watcher::stream`] only terminates once the endpoint stops. If you want to stop a
    /// task once the endpoint stops combine with [`Self::closed`].
    ///
    /// # Examples
    ///
    /// To get the first report use [`Watcher::initialized`]:
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// use iroh::{Endpoint, Watcher as _, endpoint::presets};
    ///
    /// # let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// # rt.block_on(async move {
    /// let ep = Endpoint::bind(presets::N0).await.unwrap();
    /// let _report = ep.net_report().initialized().await;
    /// # });
    /// # }
    /// ```
    #[cfg(feature = "unstable-net-report")]
    pub fn net_report(&self) -> impl Watcher<Value = Option<NetReport>> + use<> {
        self.inner.net_report()
    }

    /// Returns the local socket addresses on which the underlying sockets are bound.
    ///
    /// The [`Endpoint`] always binds on an IPv4 address and also tries to bind on an IPv6
    /// address if available.
    #[cfg(not(wasm_browser))]
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.inner
            .local_addr()
            .into_iter()
            .filter_map(|addr| addr.into_socket_addr())
            .collect()
    }

    // # Methods for less common getters.
    //
    // Partially they return things passed into the builder.

    /// Returns the DNS resolver used in this [`Endpoint`].
    ///
    /// # Errors
    ///
    /// Returns an `EndpointError::Closed` error if the endpoint is closed.
    ///
    /// See [`Builder::dns_resolver`].
    #[cfg(not(wasm_browser))]
    pub fn dns_resolver(&self) -> Result<&DnsResolver, EndpointError> {
        if self.is_closed() {
            return Err(e!(EndpointError::Closed));
        }
        Ok(self.inner.dns_resolver())
    }

    /// Returns the [`rustls::ClientConfig`] used by the endpoint for connecting to external services.
    ///
    /// This might be useful for address lookup services or other functions
    /// that want to use the same trust anchors as iroh does for verifying the
    /// validity of TLS certificates presented by external services.
    ///
    /// Note that this TLS config is unrelated to how iroh validates the authenticity
    /// of iroh connections itself.
    ///
    /// The config is based on the trust anchors set via [`Builder::ca_tls_config`].
    pub fn tls_config(&self) -> &rustls::ClientConfig {
        &self.inner.tls_config
    }

    /// Returns the Address Lookup service, if configured.
    ///
    /// # Errors
    ///
    /// Returns a `EndpointError::Closed` error if the endpoint is closed.
    ///
    /// See [`Builder::address_lookup`].
    pub fn address_lookup(&self) -> Result<&AddressLookupServices, EndpointError> {
        if self.is_closed() {
            return Err(e!(EndpointError::Closed));
        }
        Ok(self.inner.address_lookup())
    }

    /// Returns metrics collected for this endpoint.
    ///
    /// The endpoint internally collects various metrics about its operation.
    /// The returned [`EndpointMetrics`] struct contains all of these metrics.
    ///
    /// You can access individual metrics directly by using the public fields:
    /// ```rust
    /// # use std::collections::BTreeMap;
    /// # use iroh::endpoint::{Endpoint, presets};
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    /// assert_eq!(endpoint.metrics().socket.recv_datagrams.get(), 0);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`EndpointMetrics`] implements [`MetricsGroupSet`], and each field
    /// implements [`MetricsGroup`]. These traits provide methods to iterate over
    /// the groups in the set, and over the individual metrics in each group, without having
    /// to access each field manually. With these methods, it is straightforward to collect
    /// all metrics into a map or push their values to a metrics collector.
    ///
    /// For example, the following snippet collects all metrics into a map:
    /// ```rust
    /// # use std::collections::BTreeMap;
    /// # use iroh_metrics::{Metric, MetricsGroup, MetricValue, MetricsGroupSet};
    /// # use iroh::endpoint::{Endpoint, presets};
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    /// let metrics: BTreeMap<String, MetricValue> = endpoint
    ///     .metrics()
    ///     .iter()
    ///     .map(|(group, metric)| {
    ///         let name = [group, metric.name()].join(":");
    ///         (name, metric.value())
    ///     })
    ///     .collect();
    ///
    /// assert_eq!(metrics["socket:recv_datagrams"], MetricValue::Counter(0));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The metrics can also be encoded into the OpenMetrics text format, as used by Prometheus.
    /// To do so, use the [`iroh_metrics::Registry`], add the endpoint metrics to the
    /// registry with [`Registry::register_all`], and encode the metrics to a string with
    /// [`encode_openmetrics_to_string`]:
    /// ```rust
    /// # use iroh_metrics::{Registry, MetricsSource};
    /// # use iroh::endpoint::{Endpoint, presets};
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    /// let mut registry = Registry::default();
    /// registry.register_all(endpoint.metrics());
    /// let s = registry.encode_openmetrics_to_string()?;
    /// assert!(s.contains(r#"TYPE socket_recv_datagrams counter"#));
    /// assert!(s.contains(r#"socket_recv_datagrams_total 0"#));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Through a registry, you can also add labels or prefixes to metrics with
    /// [`Registry::sub_registry_with_label`] or [`Registry::sub_registry_with_prefix`].
    /// Furthermore, [`iroh_metrics::service`] provides functions to easily start services
    /// to serve the metrics with a HTTP server, dump them to a file, or push them
    /// to a Prometheus gateway.
    ///
    /// For example, the following snippet launches an HTTP server that serves the metrics in the
    /// OpenMetrics text format:
    /// ```no_run
    /// # use std::sync::{Arc, RwLock};
    /// # use iroh_metrics::{Registry, MetricsSource};
    /// # use iroh::endpoint::{Endpoint, presets};
    /// # use n0_error::{StackResultExt, StdResultExt};
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// // Create a registry, wrapped in a read-write lock so that we can register and serve
    /// // the metrics independently.
    /// let registry = Arc::new(RwLock::new(Registry::default()));
    /// // Spawn an OpenMetrics HTTP server backed by the registry.
    /// let addr = "0.0.0.0:9100".parse().unwrap();
    /// let metrics_server = iroh_metrics::service::MetricsServer::spawn(addr, registry.clone())
    ///     .await
    ///     .std_context("spawn metrics server")?;
    ///
    /// // Spawn an endpoint and add the metrics to the registry.
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    /// registry.write().unwrap().register_all(endpoint.metrics());
    ///
    /// // Fetch the metrics via HTTP.
    /// let res = reqwest::get("http://localhost:9100/metrics")
    ///     .await
    ///     .std_context("get")?
    ///     .text()
    ///     .await
    ///     .std_context("text")?;
    ///
    /// assert!(res.contains(r#"TYPE socket_recv_datagrams counter"#));
    /// assert!(res.contains(r#"socket_recv_datagrams_total 0"#));
    /// # metrics_server.shutdown().await;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`Registry`]: iroh_metrics::Registry
    /// [`Registry::register_all`]: iroh_metrics::Registry::register_all
    /// [`Registry::sub_registry_with_label`]: iroh_metrics::Registry::sub_registry_with_label
    /// [`Registry::sub_registry_with_prefix`]: iroh_metrics::Registry::sub_registry_with_prefix
    /// [`encode_openmetrics_to_string`]: iroh_metrics::MetricsSource::encode_openmetrics_to_string
    /// [`MetricsGroup`]: iroh_metrics::MetricsGroup
    /// [`MetricsGroupSet`]: iroh_metrics::MetricsGroupSet
    #[cfg(feature = "metrics")]
    pub fn metrics(&self) -> &EndpointMetrics {
        &self.inner.metrics
    }

    /// Returns addressing information about a recently used remote endpoint.
    ///
    /// The returned [`RemoteInfo`] contains a list of all transport addresses for the remote
    /// that we know about. This is a snapshot in time and not a watcher.
    ///
    /// Returns `None` if the endpoint doesn't have information about the remote or if the endpoint is closed.
    /// When remote endpoints are no longer used, our endpoint will keep information around
    /// for a little while, and then drop it. Afterwards, this will return `None`.
    pub async fn remote_info(&self, endpoint_id: EndpointId) -> Option<RemoteInfo> {
        if self.is_closed() {
            return None;
        }
        self.inner.remote_info(endpoint_id).await
    }

    /// ember: the relays `remote` is not to be reached through; none, any (as with no call). As
    /// [`ConnectOptions::with_disabled_relays`] says them, with no dial: what a connection to `remote` has already is
    /// held to them too.
    ///
    /// Once this resolves, nothing is sent `remote` through one of them: a datagram for it through one is dropped where
    /// datagrams are handed to the relay transports (a connection's packets on a path it has, the Initials of a dial
    /// raced on every address known), and the addresses, paths and paths being opened through one are given up on
    /// every connection to it (where one is a connection's last path, a path through each relay not disabled is opened
    /// and it is closed once another is established: its sends are dropped meanwhile). Its IP and custom addresses
    /// and paths are kept. A dial after it takes no path through them, whatever addresses it is given or address lookup
    /// finds. What was handed to a relay transport before is not called back.
    ///
    /// They are kept until set again (an actor for `remote` started anew goes by them): the caller bounds how many
    /// remotes have some.
    pub async fn set_disabled_relays(&self, remote: EndpointId, disabled: BTreeSet<RelayUrl>) {
        if self.is_closed() {
            return;
        }
        self.inner.set_disabled_relays(remote, disabled).await
    }

    /// ember: what was handed to a relay transport for `remote` through `relay`, and what was dropped instead, the
    /// relay disabled for it (`set_disabled_relays`).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn relay_datagrams(&self, relay: &RelayUrl, remote: &EndpointId) -> crate::RelayDatagrams {
        self.inner.relay_datagrams(relay, remote)
    }

    // # Methods for less common state updates.

    /// Notifies the system of potential network changes.
    ///
    /// On many systems iroh is able to detect network changes by itself, however
    /// some systems like android do not expose this functionality to native code.
    /// Android does however provide this functionality to Java code.  This
    /// function allows for notifying iroh of any potential network changes like
    /// this.
    ///
    /// Even when the network did not change, or iroh was already able to detect
    /// the network change itself, there is no harm in calling this function.
    ///
    /// If the endpoint is closed, this method will log a warning and ignore the request.
    pub async fn network_change(&self) {
        if self.is_closed() {
            debug!("Attempting to notify a closed endpoint about a network change. Ignoring.");
            return;
        }
        self.inner.network_change().await;
    }

    /// ember: wakes the endpoint after process suspension or an OS foreground transition, even
    /// when local network interfaces appear unchanged.
    ///
    /// Unlike [`Self::network_change`], this bypasses `netwatch`'s debounce and interface-diff
    /// suppression so IP sockets rebind, DNS resets, QUIC paths are probed immediately, and active
    /// relay links recover without waiting for periodic keepalives.
    ///
    /// When `reconnect_relays` is `true`, active relay links drop their previous sockets and dial
    /// fresh connections immediately (0 ms ping timeout wait; also wakes actors out of backoff,
    /// stalled dials, or blocked sends). When `false`, connected relay links run an immediate
    /// bounded-timeout health check and reconnect as soon as it fails or the socket's local IP is
    /// no longer valid, while dialing or backing-off actors wake immediately.
    ///
    /// If the endpoint is closed, this method logs a debug message and ignores the request.
    pub async fn wake(&self, reconnect_relays: bool) {
        if self.is_closed() {
            debug!("Attempting to wake a closed endpoint. Ignoring.");
            return;
        }
        self.note_wake();
        self.inner
            .wake(if reconnect_relays {
                WakeKind::Reconnect
            } else {
                WakeKind::Check
            })
            .await;
    }

    /// ember: notes that the process woke, without checking or reconnecting anything.
    ///
    /// For a caller that first asks its own connections whether they still answer:
    /// [`Self::reconnect_relays_from_before_wake`] tells relay connections of before the wake from those after it by
    /// this. [`Self::wake`] notes it too.
    pub fn note_wake(&self) {
        self.inner.wakes.note();
    }

    /// ember: as `wake(true)`, for when a connection of before the last wake did not answer, but leaves alone each relay
    /// whose connection, or the dial for it now on its way, was begun since that wake ([`Self::wake`] or
    /// [`Self::note_wake`]).
    ///
    /// A relay connection that died in the background is often noticed and dialed again within the time the old
    /// connection is given to answer. Dropping that new one would send whatever waits for it back to the start. Where
    /// the network changed, a person retries or the process slept long, use `wake(true)`, which spares none.
    ///
    /// Without any wake noted, this reconnects every relay. If the endpoint is closed, this method logs a debug message
    /// and ignores the request.
    pub async fn reconnect_relays_from_before_wake(&self) {
        if self.is_closed() {
            debug!("Attempting to wake a closed endpoint. Ignoring.");
            return;
        }
        self.inner.wake(WakeKind::Unanswered).await;
    }

    // # Methods to update internal state.

    /// Sets the initial user-defined data to be published in Address Lookups for this endpoint.
    ///
    /// If the user-defined data passed to this function is different to the previous one,
    /// the endpoint will republish its endpoint info to the configured Address Lookups.
    ///
    /// See also [`Builder::user_data_for_address_lookup`] for setting an initial value when
    /// building the endpoint.
    ///
    /// If the endpoint is closed, this method will log a warning and ignore the
    /// request.
    pub fn set_user_data_for_address_lookup(&self, user_data: Option<UserData>) {
        if self.is_closed() {
            warn!("Attempting to set user data for a closed endpoint. Ignoring.");
            return;
        }
        self.inner.set_user_data_for_address_lookup(user_data);
    }

    // # Methods for terminating the endpoint.

    /// Closes the QUIC endpoint and the socket.
    ///
    /// This will close any remaining open [`Connection`]s with an error code
    /// of `0` and an empty reason.  Though it is best practice to close those
    /// explicitly before with a custom error code and reason.
    ///
    /// It will then make a best effort to wait for all close notifications to be
    /// acknowledged by the peers, re-transmitting them if needed. This ensures the
    /// peers are aware of the closed connections instead of having to wait for a timeout
    /// on the connection. Once all connections are closed or timed out, the future
    /// finishes.
    ///
    /// The maximum time-out that this future will wait for depends on QUIC transport
    /// configurations of non-drained connections at the time of calling, and their current
    /// estimates of round trip time. With default parameters and a conservative estimate
    /// of round trip time, this call's future should take 3 seconds to resolve in cases of
    /// bad connectivity or failed connections. In the usual case, this call's future should
    /// return much more quickly.
    ///
    /// It is highly recommended you *do* wait for this close call to finish, if possible.
    /// Not doing so will make connections that were still open while closing the endpoint
    /// time out on the remote end. Thus remote ends will assume connections to have failed
    /// even if all application data was transmitted successfully.
    ///
    /// Note: Someone used to closing TCP sockets might wonder why it is necessary to wait
    /// for timeouts when closing QUIC endpoints, while they don't have to do this for TCP
    /// sockets. This is due to QUIC and its acknowledgments being implemented in user-land,
    /// while TCP sockets usually get closed and drained by the operating system in the
    /// kernel during the "Time-Wait" period of the TCP socket.
    ///
    /// Be aware however that the underlying UDP sockets are only closed once all clones of
    /// the respective [`Endpoint`] are dropped.
    pub async fn close(&self) {
        self.inner.close().await;
    }

    /// Check if this endpoint is still alive, or already closed.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Returns a future that resolves once the endpoint closes.
    ///
    /// The returned future does not contain a clone or reference to the [`Endpoint`],
    /// so keeping the returned future alive does not prevent the endpoint from being dropped.
    ///
    /// To run a task and stop it once the endpoint closes, you can use
    /// [`EndpointClosed::run_until`]:
    /// ```no_run
    /// # #[cfg(with_crypto_provider)]
    /// # {
    /// # use iroh::endpoint::{Endpoint, presets};
    /// # async fn wrapper() -> n0_error::Result<()> {
    /// let endpoint = Endpoint::bind(presets::N0).await?;
    /// tokio::spawn(endpoint.closed().run_until(async move {
    ///     // the future will be aborted once the endpoint closes.
    /// }));
    /// # Ok(())
    /// # }
    /// # }
    /// ```
    pub fn closed(&self) -> EndpointClosed {
        EndpointClosed {
            inner: self.inner.closed(),
        }
    }

    /// Create a [`ServerConfigBuilder`] for this endpoint that includes the given alpns.
    ///
    /// Use the [`ServerConfigBuilder`] to customize the [`ServerConfig`] connection configuration
    /// for a connection accepted using the [`Incoming::accept_with`] method.
    pub fn create_server_config_builder(&self, alpns: Vec<Vec<u8>>) -> ServerConfigBuilder {
        let inner = self.inner.static_config.create_server_config(alpns);
        ServerConfigBuilder::new(inner, self.inner.static_config.transport_config.clone())
    }

    // # Remaining private methods

    /// Translates a raw [`SocketAddr`] (which may be a synthetic mapped address) into
    /// a transport address.
    pub(crate) fn to_transport_addr(&self, addr: SocketAddr) -> crate::socket::transports::Addr {
        self.inner.to_transport_addr(addr)
    }

    #[cfg(all(test, with_crypto_provider))]
    pub(crate) fn inner(&self) -> Result<Arc<EndpointInner>, EndpointError> {
        if self.is_closed() {
            return Err(e!(EndpointError::Closed));
        }
        Ok(self.inner.clone())
    }
}

/// Options for the [`Endpoint::connect_with_opts`] function.
#[derive(Default, Debug, Clone)]
pub struct ConnectOptions {
    transport_config: Option<QuicTransportConfig>,
    additional_alpns: Vec<Vec<u8>>,
    disabled_relays: Option<BTreeSet<RelayUrl>>,
}

impl ConnectOptions {
    /// Initializes new connection options.
    ///
    /// By default, the connection will use the same options
    /// as [`Endpoint::connect`], e.g. a default [`QuicTransportConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the QUIC transport config options for this connection.
    pub fn with_transport_config(mut self, transport_config: QuicTransportConfig) -> Self {
        self.transport_config = Some(transport_config);
        self
    }

    /// Sets [ALPN] identifiers that should be signaled as supported on connection, *in
    /// addition* to the main [ALPN] identifier used in [`Endpoint::connect_with_opts`].
    ///
    /// This allows connecting to servers that may only support older versions of your
    /// protocol. In this case, you would add the older [ALPN] identifiers with this
    /// function.
    ///
    /// You'll know the final negotiated [ALPN] identifier once your connection was
    /// established using [`Connection::alpn`], or even slightly earlier in the
    /// handshake by using [`Connecting::alpn`].
    /// The negotiated [ALPN] identifier may be any of the [ALPN] identifiers in this
    /// list or the main [ALPN] used in [`Endpoint::connect_with_opts`].
    ///
    /// The [ALPN] identifier order on the connect side doesn't matter, since it's the
    /// accept side that determines the protocol.
    ///
    /// For setting the supported [ALPN] identifiers on the accept side, see the endpoint
    /// builder's [`Builder::alpns`] function.
    ///
    /// [ALPN]: https://en.wikipedia.org/wiki/Application-Layer_Protocol_Negotiation
    pub fn with_additional_alpns(mut self, alpns: Vec<Vec<u8>>) -> Self {
        self.additional_alpns = alpns;
        self
    }

    /// ember: relays the remote is not to be reached through, whoever names them (the address given, Address
    /// Lookup): no path to it goes through one. They stay the remote's until a connect says others (an empty set
    /// lets none be); a connect that says none leaves them as they are.
    pub fn with_disabled_relays(mut self, relays: impl IntoIterator<Item = RelayUrl>) -> Self {
        self.disabled_relays = Some(relays.into_iter().collect());
        self
    }
}

/// Future returned from [`Endpoint::closed`].
#[derive(derive_more::Debug)]
#[pin_project]
#[debug("EndpointClosed")]
pub struct EndpointClosed {
    #[pin]
    inner: WaitForCancellationFutureOwned,
}

impl Future for EndpointClosed {
    type Output = ();

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.project();
        this.inner.poll(cx)
    }
}

impl EndpointClosed {
    /// Runs a future to completion, or until the [`Endpoint`] is closed.
    ///
    /// Returns the output of `fut` if it completes before the endpoint closes,
    /// or `None` otherwise.
    pub async fn run_until<F: Future>(self, fut: F) -> Option<F::Output> {
        n0_future::future::or(async { Some(fut.await) }, async {
            self.await;
            None
        })
        .await
    }
}

/// Read a proxy url from the environment, in this order
///
/// - `HTTP_PROXY`
/// - `http_proxy`
/// - `HTTPS_PROXY`
/// - `https_proxy`
fn proxy_url_from_env() -> Option<Url> {
    if let Some(url) = std::env::var("HTTP_PROXY")
        .ok()
        .and_then(|s| s.parse::<Url>().ok())
    {
        if is_cgi() {
            warn!("HTTP_PROXY environment variable ignored in CGI");
        } else {
            return Some(url);
        }
    }
    if let Some(url) = std::env::var("http_proxy")
        .ok()
        .and_then(|s| s.parse::<Url>().ok())
    {
        return Some(url);
    }
    if let Some(url) = std::env::var("HTTPS_PROXY")
        .ok()
        .and_then(|s| s.parse::<Url>().ok())
    {
        return Some(url);
    }
    if let Some(url) = std::env::var("https_proxy")
        .ok()
        .and_then(|s| s.parse::<Url>().ok())
    {
        return Some(url);
    }

    None
}

/// Connection status of a single home relay.
///
/// Observed via [`Endpoint::home_relay_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayStatus {
    url: RelayUrl,
    state: RelayConnectionState,
    access: RelayUrl,
    /// ember: the relay said another client with this endpoint's id (its secret key) connected after this one, which
    /// it now holds inactive (`Status::SameEndpointIdConnected`); until it says `Healthy` or this connection is made
    /// anew.
    same_endpoint_id_connected: bool,
}

impl RelayStatus {
    pub(crate) fn new(url: RelayUrl, state: RelayConnectionState) -> Self {
        Self {
            access: url.clone(),
            url,
            state,
            same_endpoint_id_connected: false,
        }
    }

    /// Returns the URL of the home relay.
    pub fn url(&self) -> &RelayUrl {
        &self.url
    }

    /// The address currently used to reach this relay, which may be a forwarding entry.
    pub fn access_url(&self) -> &RelayUrl {
        &self.access
    }

    pub(crate) fn with_access(mut self, access: RelayUrl) -> Self {
        self.access = access;
        self
    }

    /// Whether the relay holds this connection inactive because another endpoint with the same id (the same secret
    /// key) connected after it: two processes, or two machines, run one endpoint, and the relay sends each peer's
    /// packets to the other one only. Cleared when the relay says this connection is healthy again (the other one
    /// left) or this connection is made anew.
    pub fn same_endpoint_id_connected(&self) -> bool {
        self.same_endpoint_id_connected
    }

    pub(crate) fn with_same_endpoint_id_connected(mut self, same: bool) -> Self {
        self.same_endpoint_id_connected = same;
        self
    }

    /// Returns `true` if the endpoint is connected to the relay.
    pub fn is_connected(&self) -> bool {
        self.state.is_connected()
    }

    /// Returns the most recent connection error, if the relay is currently
    /// disconnected.
    ///
    /// Returns `None` when the relay is connected, or when the endpoint has
    /// not yet observed a failed connection attempt.
    pub fn last_error(&self) -> Option<&AnyError> {
        self.state.last_error().map(Arc::as_ref)
    }
}

/// Configuration of the relay servers for an [`Endpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMode {
    /// Disable relay servers completely.
    /// This means that neither listening nor dialing relays will be available.
    Disabled,
    /// Use the default relay map, with production relay servers from n0.
    ///
    /// See [`crate::defaults::prod`] for the severs used.
    Default,
    /// Use the staging relay servers from n0.
    Staging,
    /// Use a custom relay map.
    Custom(RelayMap),
}

impl RelayMode {
    /// Returns the relay map for this mode.
    pub fn relay_map(&self) -> RelayMap {
        match self {
            RelayMode::Disabled => RelayMap::empty(),
            RelayMode::Default => crate::defaults::prod::default_relay_map(),
            RelayMode::Staging => crate::defaults::staging::default_relay_map(),
            RelayMode::Custom(relay_map) => relay_map.clone(),
        }
    }

    /// Create a custom relay mode from a list of [`RelayUrl`]s.
    ///
    /// # Example
    ///
    /// ```
    /// # fn main() -> n0_error::Result<()> {
    /// # use iroh::RelayMode;
    /// RelayMode::custom([
    ///     "https://use1-1.relay.n0.iroh.link.".parse()?,
    ///     "https://euw-1.relay.n0.iroh.link.".parse()?,
    /// ]);
    /// # Ok(()) }
    /// ```
    pub fn custom(map: impl IntoIterator<Item = RelayUrl>) -> Self {
        let m = RelayMap::from_iter(map);
        Self::Custom(m)
    }
}

/// Environment variable to force the use of staging relays.
pub const ENV_FORCE_STAGING_RELAYS: &str = "IROH_FORCE_STAGING_RELAYS";

/// Returns `true` if the use of staging relays is forced.
pub fn force_staging_infra() -> bool {
    matches!(std::env::var(ENV_FORCE_STAGING_RELAYS), Ok(value) if !value.is_empty())
}

/// Returns the default relay mode.
///
/// If the `IROH_FORCE_STAGING_RELAYS` environment variable is non empty, it will return `RelayMode::Staging`.
/// Otherwise, it will return `RelayMode::Default`.
pub fn default_relay_mode() -> RelayMode {
    // Use staging in testing
    match force_staging_infra() {
        true => RelayMode::Staging,
        false => RelayMode::Default,
    }
}

/// Check if we are being executed in a CGI context.
///
/// If so, a malicious client can send the `Proxy:` header, and it will
/// be in the `HTTP_PROXY` env var. So we don't use it :)
fn is_cgi() -> bool {
    std::env::var_os("REQUEST_METHOD").is_some()
}

#[cfg(all(test, with_crypto_provider))]
mod tests {
    use std::{
        collections::BTreeMap,
        io,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
        str::FromStr,
        sync::Arc,
        time::{Duration, Instant},
    };

    use assert_matches::assert_matches;
    use iroh_base::{EndpointAddr, EndpointId, RelayUrl, SecretKey, TransportAddr};
    use iroh_dns::endpoint_info::UserData;
    use iroh_relay::{RelayConfig, RelayQuicConfig, server::Access, tls::CaTlsConfig};
    use n0_error::{AnyError as Error, Result, StdResultExt};
    use n0_future::{BufferedStreamExt, StreamExt, future::now_or_never, stream, time};
    use n0_tracing_test::traced_test;
    use n0_watcher::Watcher;
    use noq::PathStats;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;
    use tokio::sync::oneshot;
    use tracing::{Instrument, debug_span, error_span, info, info_span, instrument};

    use super::Endpoint;
    use crate::{
        RelayMap, RelayMode,
        address_lookup::memory::MemoryLookup,
        endpoint::{
            ApplicationClose, BindError, BindOpts, ConnectError, ConnectOptions,
            ConnectWithOptsError, Connection, ConnectionError, PathEvent, PathEventStream, presets,
        },
        protocol::{AcceptError, ProtocolHandler, Router},
        test_utils::{
            QlogFileGroup, run_relay_server, run_relay_server_with, run_relay_server_with_access,
        },
    };

    const TEST_ALPN: &[u8] = b"n0/iroh/test";

    #[tokio::test]
    #[traced_test]
    async fn test_connect_self() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let my_addr = ep.addr();
        let res = ep.connect(my_addr.clone(), TEST_ALPN).await;
        assert!(res.is_err());
        let err = res.err().unwrap();
        assert!(err.to_string().starts_with("Connecting to ourself"));

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_connect_empty_alpn() -> Result {
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let server_addr = server.addr();

        let client = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let res = client.connect(server_addr, b"").await;
        assert!(res.is_err());
        let err = res.err().unwrap();
        assert_matches!(
            err,
            ConnectError::Connect {
                source: ConnectWithOptsError::InvalidAlpn { .. },
                ..
            }
        );

        Ok(())
    }

    /// ember: two endpoints of one secret key on one relay (a second process, or another machine, with a copy of the
    /// key): the relay holds the first inactive and says so, which its home relay status says until the second leaves
    /// and the relay says it is healthy again.
    #[tokio::test]
    #[traced_test]
    async fn same_endpoint_id_connected_is_in_the_home_relay_status_until_healthy() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7u64);
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let key = SecretKey::from_bytes(&rng.random());
        let bind = |key: SecretKey| {
            Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Custom(relay_map.clone()))
                .secret_key(key)
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .clear_ip_transports()
                .bind()
        };
        let first = bind(key.clone()).await?;
        first.online().await;
        let mut status = first.home_relay_status();
        assert!(status.get().iter().all(|s| !s.same_endpoint_id_connected()));
        let second = bind(key).await?;
        second.online().await;
        time::timeout(Duration::from_secs(20), async {
            while !status.get().iter().any(|s| s.same_endpoint_id_connected()) {
                status.updated().await.expect("watch remains open");
            }
        })
        .await
        .anyerr()?;
        assert!(
            second
                .home_relay_status()
                .get()
                .iter()
                .all(|s| !s.same_endpoint_id_connected()),
            "the one connected last is the active one"
        );
        second.close().await;
        time::timeout(Duration::from_secs(20), async {
            while status.get().iter().any(|s| s.same_endpoint_id_connected()) {
                status.updated().await.expect("watch remains open");
            }
        })
        .await
        .anyerr()?;
        first.close().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_connect_close() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let (relay_map, relay_url, _guard) = run_relay_server().await?;
        let server_secret_key = SecretKey::from_bytes(&rng.random());
        let server_peer_id = server_secret_key.public();

        let qlog = QlogFileGroup::from_env("endpoint_connect_close");

        // Wait for the endpoint to be started to make sure it's up before clients try to connect
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .secret_key(server_secret_key)
            .transport_config(qlog.create("server")?)
            .alpns(vec![TEST_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        // Wait for the endpoint to be reachable via relay
        ep.online().await;

        let server = tokio::spawn(
            async move {
                info!("accepting connection");
                let incoming = ep.accept().await.anyerr()?;
                let conn = incoming.await.anyerr()?;
                let mut stream = conn.accept_uni().await.anyerr()?;
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).await.anyerr()?;
                info!("Accepted 1 stream, received {buf:?}.  Closing now.");
                // close the connection
                conn.close(7u8.into(), b"bye");

                let res = conn.accept_uni().await;
                assert_eq!(res.unwrap_err(), ConnectionError::LocallyClosed);

                let res = stream.read_to_end(10).await;
                assert_eq!(
                    res.unwrap_err(),
                    noq::ReadToEndError::Read(noq::ReadError::ConnectionLost(
                        ConnectionError::LocallyClosed
                    ))
                );
                info!("Closing the endpoint");
                ep.close().await;
                info!("server test completed");
                Ok::<_, Error>(())
            }
            .instrument(info_span!("test-server")),
        );

        let client = tokio::spawn(
            async move {
                let ep = Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Custom(relay_map))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .transport_config(qlog.create("client")?)
                    .bind()
                    .await?;
                info!("client connecting");
                let endpoint_addr = EndpointAddr::new(server_peer_id).with_relay_url(relay_url);
                let conn = ep.connect(endpoint_addr, TEST_ALPN).await?;
                let mut stream = conn.open_uni().await.anyerr()?;

                // First write is accepted by server.  We need this bit of synchronisation
                // because if the server closes after simply accepting the connection we can
                // not be sure our .open_uni() call would succeed as it may already receive
                // the error.
                stream.write_all(b"hello").await.anyerr()?;

                info!("waiting for closed");
                // Remote now closes the connection, we should see an error sometime soon.
                let err = conn.closed().await;
                let expected_err = ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code: 7u8.into(),
                    reason: b"bye".to_vec().into(),
                });
                assert_eq!(err, expected_err);

                info!("opening new - expect it to fail");
                let res = conn.open_uni().await;
                assert_eq!(res.unwrap_err(), expected_err);
                info!("Closing the client");
                ep.close().await;
                info!("client test completed");
                Ok::<_, Error>(())
            }
            .instrument(info_span!("test-client")),
        );

        let (server, client) = tokio::time::timeout(
            Duration::from_secs(30),
            n0_future::future::zip(server, client),
        )
        .await
        .anyerr()?;
        server.anyerr()??;
        client.anyerr()??;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_relay_connect_loop() -> Result {
        let test_start = Instant::now();
        let n_clients = 5;
        let n_chunks_per_client = 2;
        let chunk_size = 100;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42);
        let (relay_map, relay_url, _relay_guard) = run_relay_server().await.unwrap();
        let server_secret_key = SecretKey::from_bytes(&rng.random());
        let server_endpoint_id = server_secret_key.public();

        // Make sure the server is bound before having clients connect to it:
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .secret_key(server_secret_key)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;
        // Also make sure the server has a working relay connection
        ep.online().await;

        info!(time = ?test_start.elapsed(), "test setup done");

        // The server accepts the connections of the clients sequentially.
        let server = tokio::spawn(
            async move {
                let eps = ep.bound_sockets();

                info!(me = %ep.id().fmt_short(), eps = ?eps, "server listening on");
                for i in 0..n_clients {
                    let res = tokio::time::timeout(Duration::from_secs(5), async {
                        let round_start = Instant::now();
                        info!("[server] round {i}");
                        let incoming = ep.accept().await.anyerr()?;
                        let conn = incoming.await.anyerr()?;
                        let endpoint_id = conn.remote_id();
                        info!(%i, peer = %endpoint_id.fmt_short(), "accepted connection");
                        let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
                        let mut buf = vec![0u8; chunk_size];
                        for _i in 0..n_chunks_per_client {
                            recv.read_exact(&mut buf).await.anyerr()?;
                            send.write_all(&buf).await.anyerr()?;
                        }
                        info!(%i, peer = %endpoint_id.fmt_short(), "finishing");
                        send.finish().anyerr()?;
                        conn.closed().await; // we're the last to send data, so we wait for the other side to close
                        info!(%i, peer = %endpoint_id.fmt_short(), "finished");
                        info!("[server] round {i} done in {:?}", round_start.elapsed());
                        Ok::<_, Error>(())
                    })
                    .await
                    .std_context("timeout");
                    match res {
                        Err(err) | Ok(Err(err)) => {
                            // ensure we close the endpoint before returning early
                            // on error
                            ep.close().await;
                            return Err(err);
                        }
                        _ => {
                            // if this round went `Ok` don't close the endpoint yet
                        }
                    }
                }
                // close the endpoint before dropping the server task
                ep.close().await;
                Ok::<_, Error>(())
            }
            .instrument(debug_span!("server")),
        );

        let client = tokio::spawn(async move {
            for i in 0..n_clients {
                let round_start = Instant::now();
                info!("[client] round {i}");
                let client_secret_key = SecretKey::from_bytes(&rng.random());
                let ep = Endpoint::builder(presets::Minimal)
                    .relay_mode(RelayMode::Custom(relay_map.clone()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .secret_key(client_secret_key)
                    .bind()
                    .await?;
                let ep_1 = ep.clone();
                let res = tokio::time::timeout(
                    Duration::from_secs(5),
                    async {
                        info!("client binding");
                        let eps = ep.bound_sockets();

                        info!(me = %ep.id().fmt_short(), eps=?eps, "client bound");
                        let endpoint_addr =
                            EndpointAddr::new(server_endpoint_id).with_relay_url(relay_url.clone());
                        info!(to = ?endpoint_addr, "client connecting");
                        let conn = ep.connect(endpoint_addr, TEST_ALPN).await.anyerr()?;
                        info!("client connected");
                        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;

                        for i in 0..n_chunks_per_client {
                            let mut buf = vec![i; chunk_size];
                            send.write_all(&buf).await.anyerr()?;
                            recv.read_exact(&mut buf).await.anyerr()?;
                            assert_eq!(buf, vec![i; chunk_size]);
                        }
                        // we're the last to receive data, so we close
                        conn.close(0u32.into(), b"bye!");
                        info!("client finished");
                        Ok::<_, Error>(())
                    }
                    .instrument(debug_span!("client", %i)),
                )
                .await
                .std_context("timeout");
                ep_1.close().await;
                info!("client endpoint closed");
                res??;
                info!("[client] round {i} done in {:?}", round_start.elapsed());
            }
            Ok::<_, Error>(())
        });

        server.await.anyerr()??;
        client.await.anyerr()??;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_send_relay() -> Result {
        let (relay_map, _relay_url, _guard) = run_relay_server().await?;
        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        let server = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;

        let task = tokio::spawn({
            let server = server.clone();
            async move {
                let Some(conn) = server.accept().await else {
                    n0_error::bail_any!("Expected an incoming connection");
                };
                let conn = conn.await.anyerr()?;
                let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
                let data = recv.read_to_end(1000).await.anyerr()?;
                send.write_all(&data).await.anyerr()?;
                send.finish().anyerr()?;
                conn.closed().await;

                Ok::<_, Error>(())
            }
        });

        let addr = server.addr();
        let conn = client.connect(addr, TEST_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(b"Hello, world!").await.anyerr()?;
        send.finish().anyerr()?;
        let data = recv.read_to_end(1000).await.anyerr()?;
        conn.close(0u32.into(), b"bye!");

        task.await.anyerr()??;

        client.close().await;
        server.close().await;

        assert_eq!(&data, b"Hello, world!");

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_two_direct_only() -> Result {
        // Connect two endpoints on the same network, without a relay server, without
        // Address Lookup.
        let ep1 = {
            let span = info_span!("server");
            let _guard = span.enter();
            Endpoint::builder(presets::N0)
                .alpns(vec![TEST_ALPN.to_vec()])
                .relay_mode(RelayMode::Disabled)
                .bind()
                .await?
        };
        let ep2 = {
            let span = info_span!("client");
            let _guard = span.enter();
            Endpoint::builder(presets::N0)
                .alpns(vec![TEST_ALPN.to_vec()])
                .relay_mode(RelayMode::Disabled)
                .relay_allowlist([])
                .bind()
                .await?
        };
        let ep1_nodeaddr = ep1.addr();

        #[instrument(name = "client", skip_all)]
        async fn connect(ep: Endpoint, dst: EndpointAddr) -> Result<ConnectionError> {
            info!(me = %ep.id().fmt_short(), "client starting");
            let conn = ep.connect(dst, TEST_ALPN).await?;
            let mut send = conn.open_uni().await.anyerr()?;
            send.write_all(b"hello").await.anyerr()?;
            send.finish().anyerr()?;
            Ok(conn.closed().await)
        }

        #[instrument(name = "server", skip_all)]
        async fn accept(ep: Endpoint, src: EndpointId) -> Result {
            info!(me = %ep.id().fmt_short(), "server starting");
            let conn = ep.accept().await.anyerr()?.await.anyerr()?;
            let node_id = conn.remote_id();
            assert_eq!(node_id, src);
            let mut recv = conn.accept_uni().await.anyerr()?;
            let msg = recv.read_to_end(100).await.anyerr()?;
            assert_eq!(msg, b"hello");
            // Dropping the connection closes it just fine.
            Ok(())
        }

        let ep1_accept = tokio::spawn(accept(ep1.clone(), ep2.id()));
        let ep2_connect = tokio::spawn(connect(ep2.clone(), ep1_nodeaddr));

        ep1_accept.await.anyerr()??;
        let conn_closed = dbg!(ep2_connect.await.anyerr()??);
        assert!(matches!(
            conn_closed,
            ConnectionError::ApplicationClosed(ApplicationClose { .. })
        ));

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_two_relay_only_becomes_direct() -> Result {
        // Connect two endpoints on the same network, via a relay server, without
        // Address Lookup.  Wait until there is a direct connection.
        let (relay_map, _relay_url, _relay_server_guard) = run_relay_server().await?;
        let (node_addr_tx, node_addr_rx) = oneshot::channel();
        let qlog = Arc::new(QlogFileGroup::from_env("two_relay_only_becomes_direct"));

        #[instrument(name = "client", skip_all)]
        async fn connect(
            relay_map: RelayMap,
            node_addr_rx: oneshot::Receiver<EndpointAddr>,
            qlog: Arc<QlogFileGroup>,
        ) -> Result<ConnectionError> {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
            let secret = SecretKey::from_bytes(&rng.random());
            let ep = Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relay_map))
                .transport_config(qlog.create("client")?)
                .bind()
                .await?;
            info!(me = %ep.id().fmt_short(), "client starting");
            let dst = node_addr_rx.await.anyerr()?;

            info!(me = %ep.id().fmt_short(), "client connecting");
            let conn = ep.connect(dst, TEST_ALPN).await?;
            let mut send = conn.open_uni().await.anyerr()?;
            send.write_all(b"hello").await.anyerr()?;
            let mut paths = conn.paths_stream();
            info!("Waiting for direct connection");
            while let Some(infos) = paths.next().await {
                info!(?infos, "new PathInfos");
                if infos.iter().any(|info| info.is_ip()) {
                    break;
                }
            }
            info!("Have direct connection");
            #[cfg(feature = "metrics")]
            {
                // Validate holepunch metrics.
                assert_eq!(ep.metrics().socket.num_conns_opened.get(), 1);
                assert_eq!(ep.metrics().socket.num_conns_direct.get(), 1);
            }

            send.write_all(b"close please").await.anyerr()?;
            send.finish().anyerr()?;

            let res = conn.closed().await;
            ep.close().await;
            Ok(res)
        }

        #[instrument(name = "server", skip_all)]
        async fn accept(
            relay_map: RelayMap,
            node_addr_tx: oneshot::Sender<EndpointAddr>,
            qlog: Arc<QlogFileGroup>,
        ) -> Result {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1u64);
            let secret = SecretKey::from_bytes(&rng.random());
            let ep = Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .transport_config(qlog.create("server")?)
                .relay_mode(RelayMode::Custom(relay_map))
                .bind()
                .await?;
            ep.online().await;
            let mut node_addr = ep.addr();
            node_addr.addrs.retain(|addr| addr.is_relay());
            node_addr_tx.send(node_addr).unwrap();

            info!(me = %ep.id().fmt_short(), "server starting");
            let conn = ep.accept().await.anyerr()?.await.anyerr()?;
            // let node_id = conn.remote_node_id()?;
            // assert_eq!(node_id, src);
            let mut recv = conn.accept_uni().await.anyerr()?;
            let mut msg = [0u8; 5];
            recv.read_exact(&mut msg).await.anyerr()?;
            assert_eq!(&msg, b"hello");
            info!("received hello");
            let msg = recv.read_to_end(100).await.anyerr()?;
            assert_eq!(msg, b"close please");
            info!("received 'close please'");
            // Closing the endpoint closes all connections.
            ep.close().await;
            Ok(())
        }

        let server_task = tokio::spawn(accept(relay_map.clone(), node_addr_tx, qlog.clone()));
        let client_task = tokio::spawn(connect(relay_map, node_addr_rx, qlog));

        server_task.await.anyerr()??;
        let conn_closed = dbg!(client_task.await.anyerr()??);
        assert!(matches!(
            conn_closed,
            ConnectionError::ApplicationClosed(ApplicationClose { .. })
        ));

        Ok(())
    }

    /// An entrance is added after a stream is open, disappears, then is removed. Both addresses terminate on the
    /// same real relay. The stream and its connection must survive each change, including the loss of an entrance.
    #[tokio::test]
    #[traced_test]
    async fn endpoint_relay_entry_changes_keep_stream() -> Result {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::{
            net::{TcpListener, TcpStream},
            sync::mpsc,
            task::JoinSet,
        };

        async fn proxy(
            target: String,
            allow: Arc<AtomicBool>,
        ) -> Result<(RelayUrl, tokio::task::JoinHandle<()>, mpsc::Sender<()>)> {
            let listener = TcpListener::bind("127.0.0.1:0").await.anyerr()?;
            let url = format!("https://{}", listener.local_addr().anyerr()?)
                .parse()
                .anyerr()?;
            let (drop_tx, mut drop_rx) = mpsc::channel(1);
            let task = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let Ok((mut incoming, _)) = accepted else { break };
                            if allow.load(Ordering::Relaxed) {
                                let target = target.clone();
                                connections.spawn(async move {
                                    if let Ok(mut upstream) = TcpStream::connect(target).await {
                                        let _ = tokio::io::copy_bidirectional(&mut incoming, &mut upstream)
                                            .await;
                                    }
                                });
                            }
                        }
                        Some(()) = drop_rx.recv() => connections.abort_all(),
                        else => break,
                    }
                }
            });
            Ok((url, task, drop_tx))
        }

        let (server_map, relay, _relay_guard) = run_relay_server().await?;
        let target = format!(
            "{}:{}",
            relay.host_str().unwrap(),
            relay.port_or_known_default().unwrap()
        );
        let direct_allowed = Arc::new(AtomicBool::new(true));
        let (direct, direct_task, drop_direct) =
            proxy(target.clone(), direct_allowed.clone()).await?;
        let (entry, entry_task, _drop_entry) =
            proxy(target.clone(), Arc::new(AtomicBool::new(true))).await?;
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![TEST_ALPN.to_vec()])
            .relay_mode(RelayMode::Custom(server_map))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .clear_ip_transports()
            .bind()
            .await?;
        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(RelayMap::from_iter([RelayConfig::from(
                direct.clone(),
            )])))
            .home_on_every_relay()
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .clear_ip_transports()
            .bind()
            .await?;
        server.online().await;
        client.online().await;
        let echo = tokio::spawn({
            let server = server.clone();
            async move {
                let conn = server.accept().await.anyerr()?.await.anyerr()?;
                let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
                let mut buf = [0u8; 8];
                while recv.read_exact(&mut buf).await.is_ok() {
                    send.write_all(&buf).await.anyerr()?;
                }
                Ok::<_, Error>(())
            }
        });
        let conn = client
            .connect(
                EndpointAddr::new(server.id()).with_relay_url(direct.clone()),
                TEST_ALPN,
            )
            .await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        let mut n = 0u64;
        let mut round = async |send: &mut crate::endpoint::SendStream,
                               recv: &mut crate::endpoint::RecvStream|
               -> Result {
            n += 1;
            send.write_all(&n.to_be_bytes()).await.anyerr()?;
            let mut buf = [0u8; 8];
            time::timeout(Duration::from_secs(20), recv.read_exact(&mut buf))
                .await
                .anyerr()?
                .anyerr()?;
            assert_eq!(u64::from_be_bytes(buf), n);
            Ok(())
        };
        round(&mut send, &mut recv).await?;
        let mut status = client.home_relay_status();
        // An entrance that has really gone is replaced by an alternate without losing the stream.
        direct_allowed.store(false, Ordering::Relaxed);
        client
            .set_relay_entries(vec![(direct.clone(), vec![entry.clone()])])
            .await;
        drop_direct.send(()).await.anyerr()?;
        time::timeout(Duration::from_secs(20), async {
            while !status
                .get()
                .iter()
                .any(|s| s.is_connected() && s.access_url() == &entry)
            {
                status.updated().await.expect("watch remains open");
            }
        })
        .await
        .anyerr()?;
        round(&mut send, &mut recv).await?;

        // Losing that entrance should reopen the direct route and preserve the same QUIC stream.
        direct_allowed.store(true, Ordering::Relaxed);
        entry_task.abort();
        time::timeout(Duration::from_secs(20), async {
            while !status
                .get()
                .iter()
                .any(|s| s.is_connected() && s.access_url() == &direct)
            {
                status.updated().await.expect("watch remains open");
            }
        })
        .await
        .anyerr()?;
        round(&mut send, &mut recv).await?;
        assert!(conn.close_reason().is_none());

        let (next_entry, next_entry_task, _drop_next_entry) =
            proxy(target, Arc::new(AtomicBool::new(true))).await?;
        direct_allowed.store(false, Ordering::Relaxed);
        client
            .set_relay_entries(vec![(direct.clone(), vec![next_entry.clone()])])
            .await;
        drop_direct.send(()).await.anyerr()?;
        time::timeout(Duration::from_secs(20), async {
            while !status
                .get()
                .iter()
                .any(|s| s.is_connected() && s.access_url() == &next_entry)
            {
                status.updated().await.expect("watch remains open");
            }
        })
        .await
        .anyerr()?;
        round(&mut send, &mut recv).await?;
        direct_allowed.store(true, Ordering::Relaxed);
        client.set_relay_entries(vec![]).await;
        time::timeout(Duration::from_secs(20), async {
            while !status
                .get()
                .iter()
                .any(|s| s.is_connected() && s.access_url() == &direct)
            {
                status.updated().await.expect("watch remains open");
            }
        })
        .await
        .anyerr()?;
        round(&mut send, &mut recv).await?;
        conn.close(0u32.into(), b"done");
        echo.abort();
        direct_task.abort();
        next_entry_task.abort();
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: the relays' UDP way switched on and off while connected (`Endpoint::set_relay_udp`): each relay link is
    /// dialed again, the connection and its stream going on, its datagrams then over UDP (the relay's UDP counters go
    /// up) and then not.
    #[tokio::test]
    #[traced_test]
    async fn endpoint_relay_udp_switched_while_connected() -> Result {
        let (map, _url, relay) = crate::test_utils::run_relay_server_with_udp().await?;
        let bind = |seed: u64| {
            let map = map.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::N0)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(map))
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };
        let server = bind(1).await?;
        let client = bind(0).await?;
        server.online().await;
        client.online().await;
        let addr = server.addr();
        let echo = tokio::spawn({
            let server = server.clone();
            async move {
                let conn = server.accept().await.anyerr()?.await.anyerr()?;
                let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
                let mut buf = [0u8; 8];
                while recv.read_exact(&mut buf).await.is_ok() {
                    send.write_all(&buf).await.anyerr()?;
                }
                Ok::<_, Error>(conn)
            }
        });
        let conn = client.connect(addr.clone(), TEST_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        let mut n = 0u64;
        let mut round = async |send: &mut crate::endpoint::SendStream,
                               recv: &mut crate::endpoint::RecvStream|
               -> Result {
            n += 1;
            send.write_all(&n.to_be_bytes()).await.anyerr()?;
            let mut buf = [0u8; 8];
            time::timeout(Duration::from_secs(10), recv.read_exact(&mut buf))
                .await
                .anyerr()?
                .anyerr()?;
            assert_eq!(u64::from_be_bytes(buf), n);
            Ok(())
        };
        let udp = || relay.metrics().server.udp_bytes_recv.get();
        round(&mut send, &mut recv).await?;
        assert_eq!(udp(), 0, "off: by the WebSocket");

        client.set_relay_udp(true).await;
        server.set_relay_udp(true).await;
        // Once both links are dialed again with it, what comes goes over UDP.
        time::timeout(Duration::from_secs(20), async {
            loop {
                let before = udp();
                round(&mut send, &mut recv).await?;
                if udp() > before {
                    return Ok::<_, Error>(());
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .anyerr()??;
        for _ in 0..5 {
            round(&mut send, &mut recv).await?;
        }

        client.set_relay_udp(false).await;
        server.set_relay_udp(false).await;
        time::timeout(Duration::from_secs(20), async {
            loop {
                let before = udp();
                round(&mut send, &mut recv).await?;
                if udp() == before {
                    return Ok::<_, Error>(());
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .anyerr()??;
        round(&mut send, &mut recv).await?;

        // A transport config set now is what connections made from now on take, the server's accepting ones too.
        let later = crate::endpoint::QuicTransportConfig::builder()
            .max_idle_timeout(Some(Duration::from_secs(7).try_into().anyerr()?))
            .build();
        server.set_transport_config(later.clone());
        assert!(
            server
                .inner
                .live
                .lock()
                .expect("poisoned")
                .transport_config
                .is_some()
        );
        conn.close(0u32.into(), b"done");
        echo.abort();
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: home on every relay (`Builder::home_on_every_relay`): a connection between two endpoints on two relays
    /// has a path through each, and the relay its packets go through going away moves them to the other, the
    /// connection and its stream going on.
    #[tokio::test]
    #[traced_test]
    async fn endpoint_home_on_every_relay_survives_a_relay_gone() -> Result {
        let (map_a, url_a, relay_a) = run_relay_server().await?;
        let (map_b, url_b, relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::N0)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    // A path given up once nothing came on it for 2 s, kept alive every 500 ms.
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(500))
                            .default_path_max_idle_timeout(Duration::from_secs(2))
                            .build(),
                    )
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };
        let server = bind(1).await?;
        let client = bind(0).await?;
        // Its address names both relays once it is home on each.
        let addr = time::timeout(Duration::from_secs(10), async {
            loop {
                let addr = server.addr();
                let urls: Vec<_> = addr.relay_urls().cloned().collect();
                if urls.contains(&url_a) && urls.contains(&url_b) {
                    return addr;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .anyerr()?;
        info!(?addr, "server on both relays");

        let echo = tokio::spawn(async move {
            let conn = server.accept().await.anyerr()?.await.anyerr()?;
            let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
            let mut buf = [0u8; 8];
            loop {
                if recv.read_exact(&mut buf).await.is_err() {
                    break;
                }
                send.write_all(&buf).await.anyerr()?;
            }
            server.close().await;
            Ok::<_, Error>(())
        });

        let conn = client.connect(addr, TEST_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        let mut n = 0u64;
        let mut round = async |send: &mut crate::endpoint::SendStream,
                               recv: &mut crate::endpoint::RecvStream|
               -> Result<Duration> {
            n += 1;
            let at = time::Instant::now();
            send.write_all(&n.to_be_bytes()).await.anyerr()?;
            let mut buf = [0u8; 8];
            recv.read_exact(&mut buf).await.anyerr()?;
            assert_eq!(u64::from_be_bytes(buf), n);
            Ok(at.elapsed())
        };
        round(&mut send, &mut recv).await?;
        // A path through each relay.
        time::timeout(Duration::from_secs(10), async {
            loop {
                let relayed: Vec<_> = conn
                    .paths()
                    .iter()
                    .filter(|p| p.is_relay())
                    .map(|p| p.remote_addr().clone())
                    .collect();
                info!(?relayed, "client's relay paths");
                if relayed.len() >= 2 {
                    return;
                }
                time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .anyerr()?;
        for _ in 0..5 {
            round(&mut send, &mut recv).await?;
        }
        // The relay the packets go through now, gone.
        let selected = conn
            .paths()
            .iter()
            .find(|p| p.is_selected())
            .map(|p| p.remote_addr().clone())
            .expect("a selected path");
        info!(?selected, "taking its relay away");
        let gone_a = selected == TransportAddr::Relay(url_a.clone());
        let (gone, kept) = if gone_a {
            (relay_a, relay_b)
        } else {
            (relay_b, relay_a)
        };
        gone.shutdown().await.anyerr()?;
        let started = time::Instant::now();
        let mut slowest = Duration::ZERO;
        for _ in 0..20 {
            let took = time::timeout(Duration::from_secs(30), round(&mut send, &mut recv))
                .await
                .anyerr()??;
            slowest = slowest.max(took);
            time::sleep(Duration::from_millis(100)).await;
        }
        info!(?slowest, total = ?started.elapsed(), "the stream went on through the other relay");
        println!("EMBER-RESULT slowest round after the relay went: {slowest:?}");
        assert!(slowest < Duration::from_secs(5), "{slowest:?}");
        let now = conn
            .paths()
            .iter()
            .find(|p| p.is_selected())
            .map(|p| p.remote_addr().clone());
        assert_ne!(now, Some(selected));
        send.finish().anyerr()?;
        drop(kept);
        conn.close(0u8.into(), b"");
        client.close().await;
        let _ = echo.await;
        Ok(())
    }

    /// ember: an endpoint on relays alone (no IP, no Address Lookup), home on every relay of `relays`.
    async fn bind_on_relays(relays: &RelayMap, seed: u64) -> Result<Endpoint> {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
        Ok(Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&rng.random()))
            .alpns(vec![TEST_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .relay_mode(RelayMode::Custom(relays.clone()))
            .home_on_every_relay()
            .clear_ip_transports()
            .bind()
            .await?)
    }

    /// ember: every connection to `server` taken and held until it ends.
    fn accepting(server: &Endpoint) -> tokio::task::JoinHandle<()> {
        let server = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        conn.closed().await;
                    }
                });
            }
        })
    }

    /// ember: whether a new endpoint reaches `server` through `relay` alone within `within` (its handshake done).
    async fn reached_through(
        relays: &RelayMap,
        seed: u64,
        server: EndpointId,
        relay: &RelayUrl,
        within: Duration,
    ) -> Result<bool> {
        let client = bind_on_relays(relays, seed).await?;
        let reached = time::timeout(
            within,
            client.connect(EndpointAddr::new(server).with_relay_url(relay.clone()), TEST_ALPN),
        )
        .await;
        let ok = matches!(reached, Ok(Ok(_)));
        if let Ok(Ok(conn)) = reached {
            conn.close(0u8.into(), b"");
        }
        client.close().await;
        Ok(ok)
    }

    /// ember: the relays `endpoint` is home on, and those its address names, once `done` holds of them.
    async fn relays_until(
        endpoint: &Endpoint,
        done: impl Fn(&[RelayUrl], &[RelayUrl]) -> bool,
    ) -> Result<(Vec<RelayUrl>, Vec<RelayUrl>)> {
        let mut last = (Vec::new(), Vec::new());
        let found = time::timeout(Duration::from_secs(10), async {
            loop {
                let homes: Vec<RelayUrl> = endpoint
                    .home_relay_status()
                    .get()
                    .iter()
                    .map(|s| s.url().clone())
                    .collect();
                let named: Vec<RelayUrl> = endpoint.addr().relay_urls().cloned().collect();
                if done(&homes, &named) {
                    return (homes, named);
                }
                last = (homes, named);
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        match found {
            Ok(found) => Ok(found),
            Err(_) => Ok(last),
        }
    }

    /// ember: a relay removed from an endpoint home on every relay (`Builder::home_on_every_relay`) is let go by the
    /// relay transport home on it, which upstream never told (it took the relay out of the endpoint's map alone, which
    /// that transport does not share): out of the home relays and of the endpoint's address, the endpoint no longer
    /// reached through it; inserted again, home and reached through it again.
    #[tokio::test]
    #[traced_test]
    async fn endpoint_home_on_every_relay_remove_relay_lets_it_go() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let server = bind_on_relays(&relays, 1).await?;
        let _accepting = accepting(&server);
        let both = |homes: &[RelayUrl], named: &[RelayUrl]| {
            [&url_a, &url_b].iter().all(|u| homes.contains(u) && named.contains(u))
        };
        let (homes, named) = relays_until(&server, both).await?;
        assert!(both(&homes, &named), "home on both relays at first: {homes:?} {named:?}");

        for (seed, removed) in [(10, url_b.clone()), (20, url_a.clone())] {
            let kept = if removed == url_a { &url_b } else { &url_a };
            assert!(
                reached_through(&relays, seed, server.id(), &removed, Duration::from_secs(10)).await?,
                "reached through {removed} before it is removed"
            );
            server.remove_relay(&removed).await;
            let gone = |homes: &[RelayUrl], named: &[RelayUrl]| !homes.contains(&removed) && !named.contains(&removed);
            let (homes, named) = relays_until(&server, gone).await?;
            assert!(gone(&homes, &named), "{removed} removed: still home on it or named: {homes:?} {named:?}");
            assert!(homes.contains(kept), "still home on {kept}: {homes:?}");
            assert!(
                !reached_through(&relays, seed + 1, server.id(), &removed, Duration::from_secs(5)).await?,
                "{removed} removed: the endpoint is still reached through it"
            );
            assert!(
                reached_through(&relays, seed + 2, server.id(), kept, Duration::from_secs(10)).await?,
                "reached through {kept}, which stays"
            );

            server
                .insert_relay(removed.clone(), Arc::new(RelayConfig::from(removed.clone())))
                .await;
            let back = |homes: &[RelayUrl], named: &[RelayUrl]| homes.contains(&removed) && named.contains(&removed);
            let (homes, named) = relays_until(&server, back).await?;
            assert!(back(&homes, &named), "{removed} inserted again: home on it and named: {homes:?} {named:?}");
            assert!(
                reached_through(&relays, seed + 3, server.id(), &removed, Duration::from_secs(10)).await?,
                "{removed} inserted again: reached through it again"
            );
        }
        server.close().await;
        Ok(())
    }

    /// ember: a relay the remote is not to be reached through (`ConnectOptions::with_disabled_relays`) is no path of
    /// the connection, though the address given names it (as Address Lookup does, the remote home on it too).
    #[tokio::test]
    #[traced_test]
    async fn endpoint_connect_disabled_relays_are_no_path() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let server = bind_on_relays(&relays, 1).await?;
        let _accepting = accepting(&server);
        let both = |homes: &[RelayUrl], named: &[RelayUrl]| {
            [&url_a, &url_b].iter().all(|u| homes.contains(u) && named.contains(u))
        };
        let (homes, named) = relays_until(&server, both).await?;
        assert!(both(&homes, &named), "home on both relays: {homes:?} {named:?}");
        // Both disabled one at a time, so that neither the first relay transport's nor another's is the only case.
        for (seed, disabled) in [(30, url_a.clone()), (40, url_b.clone())] {
            let allowed = if disabled == url_a { &url_b } else { &url_a };
            let client = bind_on_relays(&relays, seed).await?;
            let conn = time::timeout(
                Duration::from_secs(10),
                client.connect_with_opts(
                    server.addr(),
                    TEST_ALPN,
                    ConnectOptions::new().with_disabled_relays([disabled.clone()]),
                ),
            )
            .await
            .anyerr()??
            .await
            .anyerr()?;
            let relayed = || -> Vec<TransportAddr> {
                conn.paths().iter().filter(|p| p.is_relay()).map(|p| p.remote_addr().clone()).collect()
            };
            // Long enough for the relay paths missing to be opened (`RELAY_REOPEN`, a path a relay of the address).
            let until = time::Instant::now() + Duration::from_secs(4);
            let mut seen_allowed = false;
            while time::Instant::now() < until {
                let now = relayed();
                info!(?now, %disabled, "client's relay paths");
                assert!(!now.contains(&TransportAddr::Relay(disabled.clone())), "a path through {disabled}, disabled: {now:?}");
                seen_allowed |= now.contains(&TransportAddr::Relay(allowed.clone()));
                time::sleep(Duration::from_millis(50)).await;
            }
            assert!(seen_allowed, "a path through {allowed}");
            conn.close(0u8.into(), b"");
            client.close().await;
        }
        server.close().await;
        Ok(())
    }

    /// ember: a remote's relay disabled (`Endpoint::set_disabled_relays`) on a connection with the direct path chosen and
    /// a backup path through each of two relays: once it resolves nothing is handed to that relay for that remote
    /// (datagrams dropped for it are counted apart), the path through it is given up, and the connection goes on, its
    /// direct path kept. A dial after it, given both relays, takes the other alone. Enabled again, the relay is used again.
    #[tokio::test]
    #[traced_test]
    async fn remote_relays_narrowed_send_nothing_through_the_one_left_out() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    // ember: this test needs direct traffic with relay backups, independent of local RTTs.
                    .relay_last()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .build(),
                    )
                    .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
                    .expect("an address")
                    .bind()
                    .await
            }
        };
        let server = bind(11).await?;
        let client = bind(10).await?;
        let addr = time::timeout(Duration::from_secs(10), async {
            loop {
                let addr = server.addr();
                let urls: Vec<_> = addr.relay_urls().cloned().collect();
                if urls.contains(&url_a) && urls.contains(&url_b) && addr.ip_addrs().next().is_some() {
                    return addr;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .anyerr()?;
        let echo = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = echo.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let got = recv.read_to_end(64).await.unwrap_or_default();
                        send.write_all(&got).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        let echoes = async |conn: &Connection| -> Result {
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(b"still there").await.anyerr()?;
            send.finish().anyerr()?;
            assert_eq!(recv.read_to_end(64).await.anyerr()?, b"still there");
            Ok(())
        };
        let through = |conn: &Connection, url: &RelayUrl| conn.paths().iter().any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()));
        let until = async |what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
            time::timeout(Duration::from_secs(20), async {
                while !cond() {
                    time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .map_err(|_| n0_error::anyerr!("{what}: not in time"))
        };
        let remote = server.id();
        let conn = client.connect(addr.clone(), TEST_ALPN).await?;
        echoes(&conn).await?;
        // The direct path chosen, a path through each relay beside it (a backup).
        until("a path through each relay beside the direct one chosen", Box::new(|| {
            through(&conn, &url_a)
                && through(&conn, &url_b)
                && conn.paths().iter().any(|p| p.is_ip() && p.is_selected())
                && !conn.paths().iter().any(|p| p.is_relay() && p.is_selected())
        }))
        .await?;

        client.set_disabled_relays(remote, [url_a.clone()].into()).await;
        let a = client.relay_datagrams(&url_a, &remote);
        let b = client.relay_datagrams(&url_b, &remote);
        info!(?a, ?b, "narrowed to b");
        until("the path through a given up", Box::new(|| !through(&conn, &url_a))).await?;
        // Rounds of keeping the paths alive (every 200 ms), counted on b.
        until("b kept alive some rounds", Box::new(|| client.relay_datagrams(&url_b, &remote).sent >= b.sent + 10)).await?;
        echoes(&conn).await?;
        assert_eq!(client.relay_datagrams(&url_a, &remote).sent, a.sent, "handed to a after it was left out");
        // (kept: which way is chosen among those left is the selector's, by their round trips)
        assert!(conn.paths().iter().any(|p| p.is_ip()), "the direct path is kept");
        assert!(conn.close_reason().is_none(), "the connection goes on");

        // A dial given both relays is made by b alone.
        let b = client.relay_datagrams(&url_b, &remote);
        let again = client.connect(addr.clone(), TEST_ALPN).await?;
        echoes(&again).await?;
        until("the new connection's path through b, kept alive some rounds", Box::new(|| through(&again, &url_b) && client.relay_datagrams(&url_b, &remote).sent >= b.sent + 10)).await?;
        assert!(!through(&again, &url_a), "a path through a on a connection dialed after");
        assert_eq!(client.relay_datagrams(&url_a, &remote).sent, a.sent, "handed to a after it was left out");
        info!(after = ?client.relay_datagrams(&url_a, &remote), "a");

        // Taken away: a dial given both relays goes through a again.
        client.set_disabled_relays(remote, Default::default()).await;
        let third = client.connect(addr, TEST_ALPN).await?;
        echoes(&third).await?;
        until("a path through a again", Box::new(|| through(&third, &url_a))).await?;
        assert!(client.relay_datagrams(&url_a, &remote).sent > a.sent);
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: the relay a connection's packets go through disabled for its remote (relays alone, no IP): the
    /// connection moves to the other relay at once and goes on, nothing handed to the one disabled once it resolves.
    #[tokio::test]
    #[traced_test]
    async fn remote_relays_narrowed_off_the_chosen_relay_move_to_another() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .build(),
                    )
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };
        let server = bind(21).await?;
        let client = bind(20).await?;
        let addr = time::timeout(Duration::from_secs(10), async {
            loop {
                let addr = server.addr();
                let urls: Vec<_> = addr.relay_urls().cloned().collect();
                if urls.contains(&url_a) && urls.contains(&url_b) {
                    return addr;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .anyerr()?;
        let echo = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = echo.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let got = recv.read_to_end(64).await.unwrap_or_default();
                        send.write_all(&got).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        let echoes = async |conn: &Connection| -> Result {
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(b"still there").await.anyerr()?;
            send.finish().anyerr()?;
            assert_eq!(recv.read_to_end(64).await.anyerr()?, b"still there");
            Ok(())
        };
        let through = |conn: &Connection, url: &RelayUrl| conn.paths().iter().any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()));
        let until = async |what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
            time::timeout(Duration::from_secs(20), async {
                while !cond() {
                    time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .map_err(|_| n0_error::anyerr!("{what}: not in time"))
        };
        let remote = server.id();
        let conn = client.connect(addr, TEST_ALPN).await?;
        echoes(&conn).await?;
        until("a path through each relay, one chosen", Box::new(|| through(&conn, &url_a) && through(&conn, &url_b) && conn.paths().iter().any(|p| p.is_selected()))).await?;
        let chosen = conn.paths().iter().find(|p| p.is_selected()).map(|p| p.remote_addr().clone()).expect("chosen");
        let (out, kept) = if chosen == TransportAddr::Relay(url_a.clone()) { (url_a.clone(), url_b.clone()) } else { (url_b.clone(), url_a.clone()) };
        info!(%out, %kept, "leaving out the relay chosen");

        client.set_disabled_relays(remote, [out.clone()].into()).await;
        let left = client.relay_datagrams(&out, &remote);
        let other = client.relay_datagrams(&kept, &remote);
        until("moved to the relay kept", Box::new(|| !through(&conn, &out) && conn.paths().iter().any(|p| p.is_selected() && p.remote_addr() == &TransportAddr::Relay(kept.clone())))).await?;
        echoes(&conn).await?;
        until("the relay kept used some rounds", Box::new(|| client.relay_datagrams(&kept, &remote).sent >= other.sent + 10)).await?;
        echoes(&conn).await?;
        assert_eq!(client.relay_datagrams(&out, &remote).sent, left.sent, "handed to the relay left out after it was");
        assert!(conn.close_reason().is_none(), "the connection goes on");
        info!(left = ?client.relay_datagrams(&out, &remote), kept = ?client.relay_datagrams(&kept, &remote), "counts");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: a connection kept (the direct path chosen, a backup path through each of two relays) while its remote's
    /// relay `a` is disabled by a later dial (`with_disabled_relays`, as a dial made after a workspace turned it off
    /// says it): the kept connection's path through `a` is given up too, nothing more is handed to `a` for the remote,
    /// and relay `a` passes nothing on in a window after one that lets what was on its way pass (the server answers only
    /// on paths the client opened). Before `with_disabled_relays` held what a connection had, `a` passed 14 then 4 on.
    #[tokio::test]
    #[traced_test]
    async fn disabled_relays_hold_a_connection_kept() -> Result {
        let (map_a, url_a, relay_a) = run_relay_server().await?;
        let (map_b, url_b, relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    // ember: this test needs direct traffic with relay backups, independent of local RTTs.
                    .relay_last()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .build(),
                    )
                    .bind_addr((std::net::Ipv4Addr::LOCALHOST, 0))
                    .expect("an address")
                    .bind()
                    .await
            }
        };
        let server = bind(31).await?;
        let client = bind(30).await?;
        let _accepting = accepting(&server);
        let addr = time::timeout(Duration::from_secs(10), async {
            loop {
                let addr = server.addr();
                let urls: Vec<_> = addr.relay_urls().cloned().collect();
                if urls.contains(&url_a) && urls.contains(&url_b) && addr.ip_addrs().next().is_some() {
                    return addr;
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .anyerr()?;
        let remote = server.id();
        let through = |conn: &Connection, url: &RelayUrl| conn.paths().iter().any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()));
        let sent = |r: &iroh_relay::server::Server| r.metrics().server.send_packets_recv.get();
        let conn = client.connect(addr.clone(), TEST_ALPN).await?;
        time::timeout(Duration::from_secs(20), async {
            while !(through(&conn, &url_a)
                && through(&conn, &url_b)
                && conn.paths().iter().any(|p| p.is_ip() && p.is_selected())
                && !conn.paths().iter().any(|p| p.is_relay() && p.is_selected()))
            {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .anyerr()?;
        let again = client
            .connect_with_opts(addr, TEST_ALPN, ConnectOptions::new().with_disabled_relays([url_a.clone()]))
            .await?
            .await
            .anyerr()?;
        let handed = client.relay_datagrams(&url_a, &remote);
        let (a_from, b_from) = (sent(&relay_a), sent(&relay_b));
        assert!(!through(&conn, &url_a), "the kept connection's path through a given up as the dial took hold");
        let past = async |n: u64| {
            time::timeout(Duration::from_secs(30), async {
                while sent(&relay_b) < b_from + n {
                    time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .anyerr()
        };
        past(10).await?;
        let a_settled = sent(&relay_a);
        past(30).await?;
        let a_after = sent(&relay_a);
        info!(first_window = a_settled - a_from, second_window = a_after - a_settled, handed_after = ?client.relay_datagrams(&url_a, &remote), "relay a after it was disabled");
        assert_eq!(client.relay_datagrams(&url_a, &remote).sent, handed.sent, "handed to a for the remote after it was disabled");
        assert_eq!(a_after, a_settled, "relay a passed datagrams on in the second window, a disabled");
        assert!(!through(&again, &url_a), "the connection dialed with a disabled has a path through it");
        assert!(conn.paths().iter().any(|p| p.is_ip()) && conn.close_reason().is_none(), "the kept connection goes on, its direct path kept");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: clearing a remote's disabled relay (`Endpoint::set_disabled_relays`) restores the shelved relay address
    /// and reopens a path through it on existing client connections within 3 s without redialing or address lookup,
    /// across five disable/enable cycles without exhausting `relay_lost`.
    #[tokio::test]
    #[traced_test]
    async fn remote_relay_policy_cleared_reopens_path_repeatedly() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .default_path_max_idle_timeout(Duration::from_secs(3))
                            .build(),
                    )
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };
        let server = bind(41).await?;
        let client = bind(40).await?;
        let echo = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = echo.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let got = recv.read_to_end(64).await.unwrap_or_default();
                        send.write_all(&got).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        let addr = time::timeout(Duration::from_secs(10), async {
            loop {
                let addr = server.addr();
                let urls: Vec<_> = addr.relay_urls().cloned().collect();
                if urls.contains(&url_a) && urls.contains(&url_b) {
                    return addr;
                }
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .anyerr()?;
        let echoes = async |conn: &Connection| -> Result {
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(b"still there").await.anyerr()?;
            send.finish().anyerr()?;
            assert_eq!(recv.read_to_end(64).await.anyerr()?, b"still there");
            Ok(())
        };
        let through = |conn: &Connection, url: &RelayUrl| {
            conn.paths()
                .iter()
                .any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()))
        };
        let until = async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
            time::timeout(limit, async {
                while !cond() {
                    time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
        };

        let remote = server.id();
        let conn = client.connect(addr, TEST_ALPN).await?;
        echoes(&conn).await?;
        until(
            Duration::from_secs(10),
            "both relay paths initially established",
            Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;

        let mut reopen_times = Vec::new();
        for round in 1..=5 {
            client
                .set_disabled_relays(remote, [url_a.clone()].into())
                .await;
            let a_before = client.relay_datagrams(&url_a, &remote);
            let b_before = client.relay_datagrams(&url_b, &remote);
            until(
                Duration::from_secs(3),
                "path through a closed on disable",
                Box::new(|| !through(&conn, &url_a) && through(&conn, &url_b)),
            )
            .await?;
            until(
                Duration::from_secs(5),
                "b kept alive while a is disabled",
                Box::new(|| client.relay_datagrams(&url_b, &remote).sent >= b_before.sent + 5),
            )
            .await?;
            echoes(&conn).await?;
            assert_eq!(
                client.relay_datagrams(&url_a, &remote).sent,
                a_before.sent,
                "round {round}: datagrams handed to a while disabled"
            );
            assert!(conn.close_reason().is_none(), "round {round}: connection stayed open");

            let cleared_at = time::Instant::now();
            client.set_disabled_relays(remote, Default::default()).await;
            until(
                Duration::from_secs(3),
                "path through a reopened after clearing disabled relays",
                Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
            )
            .await?;
            let reopened_in = cleared_at.elapsed();
            reopen_times.push(reopened_in);
            info!(round, ?reopened_in, "reopened path through a");
            assert!(
                reopened_in <= Duration::from_secs(3),
                "round {round}: path reopen took {reopened_in:?} (> 3s)"
            );
            echoes(&conn).await?;
            until(
                Duration::from_secs(5),
                "a carries keep-alives again",
                Box::new(|| client.relay_datagrams(&url_a, &remote).sent > a_before.sent),
            )
            .await?;
            assert!(conn.close_reason().is_none(), "round {round}: connection stayed open after reopen");
        }
        println!("EMBER-RESULT policy-reopen rounds (5x): {reopen_times:?}");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: on an endpoint with `Builder::home_on_every_relay`, `remove_relay` closes paths through that relay
    /// without reconnecting to it or burning `relay_lost`, and `insert_relay` reopens the path once the relay
    /// reconnects (alone and combined with `set_disabled_relays` in either call order).
    #[tokio::test]
    #[traced_test]
    async fn endpoint_home_on_every_relay_remove_and_insert_relay_reopens_path() -> Result {
        let (map_a, url_a, relay_a) = run_relay_server().await?;
        let (map_b, url_b, relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .default_path_max_idle_timeout(Duration::from_secs(3))
                            .build(),
                    )
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };
        let server = bind(51).await?;
        let client = bind(50).await?;
        let echo = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = echo.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let got = recv.read_to_end(64).await.unwrap_or_default();
                        send.write_all(&got).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        let both = |homes: &[RelayUrl], named: &[RelayUrl]| {
            [&url_a, &url_b]
                .iter()
                .all(|u| homes.contains(u) && named.contains(u))
        };
        let _ = relays_until(&server, both).await?;
        let _ = relays_until(&client, both).await?;

        let echoes = async |conn: &Connection| -> Result {
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(b"still there").await.anyerr()?;
            send.finish().anyerr()?;
            assert_eq!(recv.read_to_end(64).await.anyerr()?, b"still there");
            Ok(())
        };
        let through = |conn: &Connection, url: &RelayUrl| {
            conn.paths()
                .iter()
                .any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()))
        };
        let sent = |r: &iroh_relay::server::Server| r.metrics().server.send_packets_recv.get();
        let until = async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
            time::timeout(limit, async {
                while !cond() {
                    time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
        };

        let remote = server.id();
        let conn = client.connect(server.addr(), TEST_ALPN).await?;
        echoes(&conn).await?;
        until(
            Duration::from_secs(10),
            "both relay paths established",
            Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;

        let mut insert_reopen_times = Vec::new();
        for removed in [url_a.clone(), url_b.clone(), url_a.clone()] {
            let (kept, removed_srv, kept_srv) = if removed == url_a {
                (&url_b, &relay_a, &relay_b)
            } else {
                (&url_a, &relay_b, &relay_a)
            };
            client.remove_relay(&removed).await;
            let (homes, _) = relays_until(&client, |homes, _| !homes.contains(&removed)).await?;
            assert!(!homes.contains(&removed), "still home on {removed}: {homes:?}");
            until(
                Duration::from_secs(3),
                "path through removed relay closed",
                Box::new(|| !through(&conn, &removed) && through(&conn, kept)),
            )
            .await?;
            // Let any in-flight packet settle, then confirm removed relay forwards nothing more while kept keeps alive.
            let k0 = sent(kept_srv);
            until(
                Duration::from_secs(5),
                "kept relay carries keep-alives",
                Box::new(|| sent(kept_srv) >= k0 + 4),
            )
            .await?;
            let r_settled = sent(removed_srv);
            let k1 = sent(kept_srv);
            until(
                Duration::from_secs(5),
                "second window on kept relay",
                Box::new(|| sent(kept_srv) >= k1 + 8),
            )
            .await?;
            assert_eq!(
                sent(removed_srv),
                r_settled,
                "removed relay {removed} still carried packets"
            );
            echoes(&conn).await?;
            assert!(conn.close_reason().is_none(), "connection stayed open after remove_relay");

            let inserted_at = time::Instant::now();
            client
                .insert_relay(removed.clone(), Arc::new(RelayConfig::from(removed.clone())))
                .await;
            until(
                Duration::from_secs(3),
                "path through reinserted relay reopened",
                Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
            )
            .await?;
            let took = inserted_at.elapsed();
            insert_reopen_times.push(took);
            info!(%removed, ?took, "reinserted relay path reopened");
            assert!(took <= Duration::from_secs(3), "reinsert reopen took {took:?} (> 3s)");
            echoes(&conn).await?;
            assert!(conn.close_reason().is_none(), "connection stayed open after insert_relay");
        }

        // Combined disable + remove followed by both wakeup orders (`clear -> insert` and `insert -> clear`).
        for clear_first in [true, false] {
            client
                .set_disabled_relays(remote, [url_a.clone()].into())
                .await;
            client.remove_relay(&url_a).await;
            until(
                Duration::from_secs(3),
                "combined narrow closed a",
                Box::new(|| !through(&conn, &url_a) && through(&conn, &url_b)),
            )
            .await?;
            let started = time::Instant::now();
            if clear_first {
                client.set_disabled_relays(remote, Default::default()).await;
                client
                    .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
                    .await;
            } else {
                client
                    .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
                    .await;
                client.set_disabled_relays(remote, Default::default()).await;
            }
            until(
                Duration::from_secs(3),
                "combined widen reopened a",
                Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
            )
            .await?;
            assert!(started.elapsed() <= Duration::from_secs(3));
            echoes(&conn).await?;
            assert!(conn.close_reason().is_none());
        }

        println!("EMBER-RESULT insert-relay reopen times: {insert_reopen_times:?}");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: while a relay is disabled for a remote (or outside `Builder::relay_allowlist`), offering its address
    /// again via address lookup, a new dial, or `insert_relay` opens no path and sends no datagram through it;
    /// clearing the remote's disabled set restores only relays inside `relay_allowlist`.
    #[tokio::test]
    #[traced_test]
    async fn disabled_and_unlisted_relays_stay_closed_across_lookup_and_reinsert() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let (map_c, url_c, _relay_c) = run_relay_server().await?;
        let server_relays = RelayMap::empty();
        server_relays.extend(&map_a);
        server_relays.extend(&map_b);
        server_relays.extend(&map_c);
        let client_relays = RelayMap::empty();
        client_relays.extend(&map_a);
        client_relays.extend(&map_b);

        let server = bind_on_relays(&server_relays, 61).await?;
        let _accepting = accepting(&server);
        let _ = relays_until(&server, |homes, _| {
            [&url_a, &url_b, &url_c].iter().all(|u| homes.contains(u))
        })
        .await?;

        let lookup = crate::address_lookup::MemoryLookup::new();
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(60);
        let client = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&rng.random()))
            .alpns(vec![TEST_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .relay_mode(RelayMode::Custom(client_relays))
            .relay_allowlist([url_a.clone(), url_b.clone()])
            .address_lookup(lookup.clone())
            .home_on_every_relay()
            .transport_config(
                crate::endpoint::QuicTransportConfig::builder()
                    .default_path_keep_alive_interval(Duration::from_millis(200))
                    .default_path_max_idle_timeout(Duration::from_secs(3))
                    .build(),
            )
            .clear_ip_transports()
            .bind()
            .await?;

        let through = |conn: &Connection, url: &RelayUrl| {
            conn.paths()
                .iter()
                .any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()))
        };
        let until = async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
            time::timeout(limit, async {
                while !cond() {
                    time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
        };

        let remote = server.id();
        let full_addr = server.addr();
        let conn = client.connect(full_addr.clone(), TEST_ALPN).await?;
        until(
            Duration::from_secs(10),
            "paths through allowed relays a and b established",
            Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;
        assert!(!through(&conn, &url_c), "unlisted relay c must never open");

        client
            .set_disabled_relays(remote, [url_a.clone()].into())
            .await;
        let a_disabled = client.relay_datagrams(&url_a, &remote);
        let b_disabled = client.relay_datagrams(&url_b, &remote);
        until(
            Duration::from_secs(3),
            "path through a closed",
            Box::new(|| !through(&conn, &url_a)),
        )
        .await?;

        // Offer a and c again via lookup, via a second dial, and via remove+insert of a while a stays disabled for remote.
        lookup.add_endpoint_info(full_addr.clone());
        let second = client.connect(full_addr, TEST_ALPN).await?;
        client.remove_relay(&url_a).await;
        client
            .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
            .await;
        assert!(
            client
                .insert_relay(url_c.clone(), Arc::new(RelayConfig::from(url_c.clone())))
                .await
                .is_none(),
            "allowlist must still reject c"
        );
        let _ = relays_until(&client, |homes, _| homes.contains(&url_a)).await?;

        until(
            Duration::from_secs(5),
            "b kept alive for several rounds while a is disabled",
            Box::new(|| client.relay_datagrams(&url_b, &remote).sent >= b_disabled.sent + 10),
        )
        .await?;
        assert!(!through(&conn, &url_a) && !through(&second, &url_a), "disabled relay a opened a path");
        assert!(!through(&conn, &url_c) && !through(&second, &url_c), "unlisted relay c opened a path");
        assert_eq!(
            client.relay_datagrams(&url_a, &remote).sent,
            a_disabled.sent,
            "datagrams handed to a while disabled despite lookup/dial/insert_relay"
        );
        assert_eq!(client.relay_datagrams(&url_c, &remote).sent, 0, "datagrams handed to unlisted relay c");

        // Clearing disabled restores a (inside allowlist) on both connections, while c (outside allowlist) stays closed.
        client.set_disabled_relays(remote, Default::default()).await;
        until(
            Duration::from_secs(3),
            "both connections reopen path through a",
            Box::new(|| through(&conn, &url_a) && through(&second, &url_a)),
        )
        .await?;
        assert!(!through(&conn, &url_c) && !through(&second, &url_c), "unlisted relay c must remain closed");
        assert_eq!(client.relay_datagrams(&url_c, &remote).sent, 0);

        conn.close(0u8.into(), b"");
        second.close(0u8.into(), b"");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: if `remove_relay(X)` is submitted while an earlier `insert_relay(X)` is mid-flight inside the socket
    /// actor, `X` ends absent from `relay_map` AND `relay_policies.is_removed(&X)` stays `true`: its path is closed,
    /// zero datagrams are handed on or forwarded through `X` (even on a subsequent dial naming `X`), and `X` never
    /// reopens until a new `insert_relay(X)` is called.
    #[tokio::test]
    #[traced_test]
    async fn concurrent_insert_and_remove_relay_keeps_removed_tombstone_consistent() -> Result {
        let (map_a, url_a, relay_a) = run_relay_server().await?;
        let (map_b, url_b, relay_b) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .default_path_max_idle_timeout(Duration::from_secs(3))
                            .build(),
                    )
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };
        let server = bind(71).await?;
        let client = bind(70).await?;
        let _accepting = accepting(&server);
        let both = |homes: &[RelayUrl], named: &[RelayUrl]| {
            [&url_a, &url_b]
                .iter()
                .all(|u| homes.contains(u) && named.contains(u))
        };
        let _ = relays_until(&server, both).await?;
        let _ = relays_until(&client, both).await?;

        let through = |conn: &Connection, url: &RelayUrl| {
            conn.paths()
                .iter()
                .any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()))
        };
        let until =
            async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
                time::timeout(limit, async {
                    while !cond() {
                        time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
            };
        let sent = |r: &iroh_relay::server::Server| r.metrics().server.send_packets_recv.get();

        let remote = server.id();
        let full_addr = server.addr();
        let conn = client.connect(full_addr.clone(), TEST_ALPN).await?;
        until(
            Duration::from_secs(10),
            "initial paths on a and b established",
            Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;

        // Start from `url_a` removed so `insert_relay(url_a)` transitions `removed -> present`.
        assert!(client.remove_relay(&url_a).await.is_some());
        until(
            Duration::from_secs(3),
            "a initially closed",
            Box::new(|| !through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;

        // Hold `RelayInserted(url_a)` mid-handler right after `transports_network_change.insert_relay`, enqueue
        // `remove_relay(&url_a)` behind it, then release.
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        client
            .inner
            .set_pause_next_relay_insert(entered.clone(), release.clone());

        let insert_task = tokio::spawn({
            let client = client.clone();
            let url_a = url_a.clone();
            async move {
                client
                    .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a)))
                    .await
            }
        });
        time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .anyerr()?;

        let remove_queued = Arc::new(tokio::sync::Notify::new());
        client
            .inner
            .set_notify_next_relay_remove_queued(remove_queued.clone());
        let remove_task = tokio::spawn({
            let client = client.clone();
            let url_a = url_a.clone();
            async move { client.remove_relay(&url_a).await }
        });
        time::timeout(Duration::from_secs(5), remove_queued.notified())
            .await
            .anyerr()?;
        release.notify_one();

        let insert_prev = time::timeout(Duration::from_secs(5), insert_task)
            .await
            .anyerr()?
            .anyerr()?;
        let remove_prev = time::timeout(Duration::from_secs(5), remove_task)
            .await
            .anyerr()?
            .anyerr()?;
        assert!(insert_prev.is_none(), "insert into absent slot returns None");
        assert!(
            remove_prev.is_some(),
            "subsequent remove observes inserted config"
        );

        assert!(
            client.inner.is_relay_removed(&url_a),
            "tombstone must remain true after insert -> remove"
        );
        assert!(
            !client.inner.contains_relay(&url_a),
            "relay_map must not contain removed relay"
        );
        let (homes, named) =
            relays_until(&client, |homes, named| !homes.contains(&url_a) && !named.contains(&url_a))
                .await?;
        assert!(!homes.contains(&url_a) && !named.contains(&url_a));
        assert!(!through(&conn, &url_a) && through(&conn, &url_b));

        // Let any in-flight packet settle, then dial again with `full_addr` (which still advertises `url_a` for server)
        // and verify `url_a` neither receives new datagrams nor reopens without a subsequent `insert_relay`.
        let b0 = sent(&relay_b);
        until(
            Duration::from_secs(5),
            "b advances keep-alives",
            Box::new(|| sent(&relay_b) >= b0 + 4),
        )
        .await?;
        let a_handed = client.relay_datagrams(&url_a, &remote);
        let a_srv = sent(&relay_a);
        let second = client.connect(full_addr, TEST_ALPN).await?;
        let b1 = sent(&relay_b);
        until(
            Duration::from_secs(5),
            "b advances further across second dial",
            Box::new(|| sent(&relay_b) >= b1 + 10),
        )
        .await?;
        assert!(!through(&conn, &url_a) && !through(&second, &url_a));
        assert_eq!(
            client.relay_datagrams(&url_a, &remote).sent,
            a_handed.sent,
            "removed relay handed datagrams after concurrent insert/remove"
        );
        assert_eq!(
            sent(&relay_a),
            a_srv,
            "removed relay server forwarded packets after concurrent insert/remove"
        );

        // A subsequent `insert_relay` cleanly clears the tombstone and reopens `url_a` on both connections.
        client
            .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
            .await;
        until(
            Duration::from_secs(3),
            "subsequent insert_relay reopens a on both connections",
            Box::new(|| through(&conn, &url_a) && through(&second, &url_a)),
        )
        .await?;

        conn.close(0u8.into(), b"");
        second.close(0u8.into(), b"");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: canceling an unestablished (still-opening) relay path via `set_disabled_relays` or `remove_relay`
    /// settles one unit of `relay_lost_total`, capping cumulative unestablished relay path allocations at
    /// `RELAY_CONN_LOST_MAX` (6) across 10 blackhole churn rounds so `MAX_MULTIPATH_PATHS` (8) retains room for a
    /// subsequent non-relay (`Custom`) path on the same connection.
    #[cfg(feature = "unstable-custom-transports")]
    #[tokio::test]
    #[traced_test]
    async fn canceling_opening_relay_paths_counts_toward_connection_lost_budget() -> Result {
        let (_map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let client_relays = RelayMap::from_iter([url_a.clone(), url_b.clone()]);

        let custom_net = crate::test_utils::test_transport::TestNetwork::new();
        let mut server_rng = rand_chacha::ChaCha8Rng::seed_from_u64(81);
        let server_key = SecretKey::from_bytes(&server_rng.random());
        let server_custom = custom_net.create_transport(server_key.public()).anyerr()?;
        let server_custom_addr = TransportAddr::Custom(
            crate::endpoint::transports::CustomEndpoint::watch_local_addrs(&*server_custom)
                .get()
                .into_iter()
                .next()
                .expect("server custom transport addr"),
        );
        let mut client_rng = rand_chacha::ChaCha8Rng::seed_from_u64(80);
        let client_key = SecretKey::from_bytes(&client_rng.random());
        let client_custom = custom_net.create_transport(client_key.public()).anyerr()?;

        // Server is home ONLY on `url_b` (not `url_a`), so any `PATH_CHALLENGE` sent via `url_a` is blackholed and
        // stays unestablished while opening. Both endpoints carry `TestTransport` without auto-lookup so the custom
        // path is opened only after the 10 blackhole rounds.
        let server = Endpoint::builder(presets::Minimal)
            .secret_key(server_key)
            .alpns(vec![TEST_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .relay_mode(RelayMode::Custom(map_b))
            .add_custom_transport(server_custom)
            .transport_config(
                crate::endpoint::QuicTransportConfig::builder()
                    .default_path_keep_alive_interval(Duration::from_millis(200))
                    .default_path_max_idle_timeout(Duration::from_secs(3))
                    .build(),
            )
            .clear_ip_transports()
            .bind()
            .await?;
        let echo = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = echo.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let got = recv.read_to_end(64).await.unwrap_or_default();
                        send.write_all(&got).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        let _ = relays_until(&server, |homes, _| homes.contains(&url_b)).await?;

        let client = Endpoint::builder(presets::Minimal)
            .secret_key(client_key)
            .alpns(vec![TEST_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .relay_mode(RelayMode::Custom(client_relays))
            .home_on_every_relay()
            .add_custom_transport(client_custom)
            .transport_config(
                crate::endpoint::QuicTransportConfig::builder()
                    .default_path_keep_alive_interval(Duration::from_millis(200))
                    .default_path_max_idle_timeout(Duration::from_secs(3))
                    .build(),
            )
            .clear_ip_transports()
            .bind()
            .await?;
        let _ = relays_until(&client, |homes, _| {
            homes.contains(&url_a) && homes.contains(&url_b)
        })
        .await?;

        let echoes = async |conn: &Connection| -> Result {
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(b"healthy on b").await.anyerr()?;
            send.finish().anyerr()?;
            assert_eq!(recv.read_to_end(64).await.anyerr()?, b"healthy on b");
            Ok(())
        };
        let until =
            async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
                time::timeout(limit, async {
                    while !cond() {
                        time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
            };

        let remote = server.id();
        let initial_addr = EndpointAddr::new(remote)
            .with_relay_url(url_b.clone())
            .with_relay_url(url_a.clone());
        let conn = client
            .connect_with_opts(
                initial_addr,
                TEST_ALPN,
                ConnectOptions::new().with_disabled_relays([url_a.clone()]),
            )
            .await?
            .await
            .anyerr()?;
        let stable_id = conn.stable_id();
        echoes(&conn).await?;
        assert_eq!(client.relay_datagrams(&url_a, &remote).sent, 0);

        // Each round re-enables `url_a` (`set_disabled_relays([])` or `insert_relay`), observes at most 6 opening
        // attempts (`RELAY_CONN_LOST_MAX = 6`: PathIds 1..=6), and cancels the unestablished opening path via
        // `set_disabled_relays([url_a])` or `remove_relay(&url_a)`.
        let mut a_sent_prev = 0u64;
        for round in 1..=10 {
            if matches!(round, 5 | 6 | 9 | 10) {
                client
                    .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
                    .await;
                let _ = relays_until(&client, |homes, _| homes.contains(&url_a)).await?;
            } else {
                client.set_disabled_relays(remote, Default::default()).await;
            }

            if round <= 6 {
                until(
                    Duration::from_secs(3),
                    &format!("round {round}: opening attempt on blackhole a transmits"),
                    Box::new(|| client.relay_datagrams(&url_a, &remote).sent > a_sent_prev),
                )
                .await?;
            } else {
                // Past `RELAY_CONN_LOST_MAX = 6`, zero further opening attempts may be made on `url_a`.
                time::sleep(Duration::from_millis(80)).await;
                assert_eq!(
                    client.relay_datagrams(&url_a, &remote).sent,
                    a_sent_prev,
                    "round {round}: exceeded RELAY_CONN_LOST_MAX = 6 on blackholed relay a"
                );
            }

            if matches!(round, 4 | 5 | 8 | 9) {
                client.remove_relay(&url_a).await;
            } else {
                client
                    .set_disabled_relays(remote, [url_a.clone()].into())
                    .await;
            }
            a_sent_prev = client.relay_datagrams(&url_a, &remote).sent;
            echoes(&conn).await?;
            assert!(
                conn.close_reason().is_none(),
                "round {round}: connection on b stayed open"
            );
        }

        // Prove `MAX_MULTIPATH_PATHS` (8: PathId 0 on `url_b`, PathIds 1..=6 burned on `url_a`, PathId 7 still free)
        // still has headroom for another transport kind on the exact same connection.
        let resolved = client
            .inner
            .resolve_remote(EndpointAddr::from_parts(remote, [server_custom_addr.clone()]))
            .await
            .anyerr()?;
        assert!(resolved.is_ok());
        until(
            Duration::from_secs(3),
            "custom path opens on remaining PathId(7) of the same connection",
            Box::new(|| {
                conn.paths()
                    .iter()
                    .any(|p| p.remote_addr() == &server_custom_addr)
            }),
        )
        .await?;
        assert_eq!(conn.stable_id(), stable_id);
        echoes(&conn).await?;
        assert!(conn.close_reason().is_none());

        conn.close(0u8.into(), b"");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: once per-relay `relay_lost` reaches `RELAY_PATH_LOST_MAX` (2), ordinary home-relay reconnects (without
    /// `insert_relay`) keep `relay_lost` capped as before, whereas `Endpoint::insert_relay` clears per-relay
    /// `relay_lost` and reopens the path both when the relay is already connected (no watch state diff) and across
    /// back-to-back `remove_relay` + `insert_relay`.
    #[tokio::test]
    #[traced_test]
    async fn insert_relay_recovers_after_per_relay_lost_cap_while_ordinary_reconnect_stays_capped(
    ) -> Result {
        let (_map_a, url_a, _relay_a) = run_relay_server().await?;
        let (_map_b, url_b, _relay_b) = run_relay_server().await?;

        let bind_with = |relays: RelayMap, seed: u64| async move {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::from_bytes(&rng.random()))
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relays))
                .home_on_every_relay()
                .transport_config(
                    crate::endpoint::QuicTransportConfig::builder()
                        .default_path_keep_alive_interval(Duration::from_millis(100))
                        .default_path_max_idle_timeout(Duration::from_millis(500))
                        .build(),
                )
                .clear_ip_transports()
                .bind()
                .await
        };

        let through = |conn: &Connection, url: &RelayUrl| {
            conn.paths()
                .iter()
                .any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()))
        };
        let until =
            async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
                time::timeout(limit, async {
                    while !cond() {
                        time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
            };

        // Bind `server` with 2 home slots (`[url_a, url_b]`), then remove `url_a` before `client` connects so
        // `client`'s initial + retry attempts on `url_a` time out twice (500ms idle + 2s `RELAY_REOPEN` + 500ms idle)
        // and hit `RELAY_PATH_LOST_MAX = 2`, while later `server.insert_relay(url_a)` restores `server`'s home on `url_a`.
        let both_relays = RelayMap::from_iter([url_a.clone(), url_b.clone()]);
        let server = bind_with(both_relays.clone(), 93).await?;
        let _accepting = accepting(&server);
        let _ = relays_until(&server, |homes, _| {
            homes.contains(&url_a) && homes.contains(&url_b)
        })
        .await?;
        server.remove_relay(&url_a).await;
        let _ = relays_until(&server, |homes, _| !homes.contains(&url_a)).await?;

        let client = bind_with(both_relays, 92).await?;
        let _ = relays_until(&client, |homes, _| {
            homes.contains(&url_a) && homes.contains(&url_b)
        })
        .await?;
        let remote = server.id();
        let conn = client
            .connect(
                EndpointAddr::new(remote)
                    .with_relay_url(url_b.clone())
                    .with_relay_url(url_a.clone()),
                TEST_ALPN,
            )
            .await?;

        // Wait for `url_a` to hit `RELAY_PATH_LOST_MAX = 2` (`relay_lost_total == 2 < 6`).
        time::sleep(Duration::from_millis(3600)).await;
        let capped_sent = client.relay_datagrams(&url_a, &remote).sent;
        time::sleep(Duration::from_millis(400)).await;
        assert_eq!(client.relay_datagrams(&url_a, &remote).sent, capped_sent);
        assert!(!through(&conn, &url_a) && through(&conn, &url_b));

        // Bring `server` back onto `url_a` so `url_a` is now end-to-end reachable.
        server
            .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
            .await;
        let _ = relays_until(&server, |homes, _| {
            homes.contains(&url_a) && homes.contains(&url_b)
        })
        .await?;

        // 1. Ordinary reconnect on `client` (`ReconnectRelays` via `set_relay_udp` toggle, cycling `Connecting -> Connected`
        // without `insert_relay`) must NOT clear `relay_lost` or reopen `url_a`.
        client.set_relay_udp(true).await;
        client.set_relay_udp(false).await;
        let _ = relays_until(&client, |homes, _| {
            homes.contains(&url_a) && homes.contains(&url_b)
        })
        .await?;
        time::sleep(Duration::from_millis(800)).await;
        assert!(
            !through(&conn, &url_a),
            "ordinary home-relay reconnect without insert_relay must not clear per-relay relay_lost"
        );
        assert_eq!(client.relay_datagrams(&url_a, &remote).sent, capped_sent);

        // 2. Calling `client.insert_relay(url_a)` while `url_a` is ALREADY `Connected` (zero watch state diff) clears
        // `relay_lost` and immediately reopens `url_a`; back-to-back `remove_relay` + `insert_relay` (coalesced watch
        // transition) also reopens cleanly.
        client
            .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
            .await;
        until(
            Duration::from_secs(3),
            "insert_relay on already-connected relay clears relay_lost and reopens a",
            Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;

        client.remove_relay(&url_a).await;
        client
            .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
            .await;
        until(
            Duration::from_secs(3),
            "back-to-back remove_relay + insert_relay reopens a despite watch coalescing",
            Box::new(|| through(&conn, &url_a) && through(&conn, &url_b)),
        )
        .await?;
        assert!(conn.close_reason().is_none());

        conn.close(0u8.into(), b"");
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: multiple active client connections continuously exchanging bidirectional streams complete concurrent
    /// `remove_relay`, `insert_relay`, and `set_disabled_relays` churn within bounded time with zero deadlocks and
    /// zero dropped connections.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[traced_test]
    async fn concurrent_streams_under_repeated_relay_remove_insert_and_policy_churn() -> Result {
        let (map_a, url_a, _relay_a) = run_relay_server().await?;
        let (map_b, url_b, _relay_b) = run_relay_server().await?;
        let (map_c, url_c, _relay_c) = run_relay_server().await?;
        let relays = RelayMap::empty();
        relays.extend(&map_a);
        relays.extend(&map_b);
        relays.extend(&map_c);

        let bind = |seed: u64| {
            let relays = relays.clone();
            async move {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&rng.random()))
                    .alpns(vec![TEST_ALPN.to_vec()])
                    .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                    .relay_mode(RelayMode::Custom(relays))
                    .home_on_every_relay()
                    .transport_config(
                        crate::endpoint::QuicTransportConfig::builder()
                            .default_path_keep_alive_interval(Duration::from_millis(200))
                            .default_path_max_idle_timeout(Duration::from_secs(3))
                            .build(),
                    )
                    .clear_ip_transports()
                    .bind()
                    .await
            }
        };

        let server = bind(101).await?;
        let client = bind(100).await?;
        let echo = server.clone();
        tokio::spawn(async move {
            while let Some(incoming) = echo.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let got = recv.read_to_end(128).await.unwrap_or_default();
                        send.write_all(&got).await.ok();
                        send.finish().ok();
                    }
                });
            }
        });
        let all_three = |homes: &[RelayUrl], named: &[RelayUrl]| {
            [&url_a, &url_b, &url_c]
                .iter()
                .all(|u| homes.contains(u) && named.contains(u))
        };
        let _ = relays_until(&server, all_three).await?;
        let _ = relays_until(&client, all_three).await?;

        let remote = server.id();
        let addr = server.addr();
        let mut conns = Vec::new();
        for _ in 0..3 {
            conns.push(client.connect(addr.clone(), TEST_ALPN).await?);
        }

        let stop = tokio_util::sync::CancellationToken::new();
        let mut stream_tasks = Vec::new();
        for (idx, conn) in conns.iter().cloned().enumerate() {
            let stop = stop.clone();
            stream_tasks.push(tokio::spawn(async move {
                let mut count = 0u64;
                while !stop.is_cancelled() {
                    let payload = format!("conn-{idx}-msg-{count}").into_bytes();
                    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
                    send.write_all(&payload).await.anyerr()?;
                    send.finish().anyerr()?;
                    let echoed = recv.read_to_end(128).await.anyerr()?;
                    assert_eq!(echoed, payload);
                    count += 1;
                    time::sleep(Duration::from_millis(15)).await;
                }
                Ok::<u64, n0_error::AnyError>(count)
            }));
        }

        // Concurrently churn `remove_relay` / `insert_relay` on `url_a` & `url_b` and `set_disabled_relays` on
        // `remote` while keeping `url_c` available so every connection always has at least one live relay.
        time::timeout(Duration::from_secs(15), async {
            let churn_ab = {
                let client = client.clone();
                let url_a = url_a.clone();
                let url_b = url_b.clone();
                async move {
                    for round in 0..12 {
                        let target = if round % 2 == 0 { &url_a } else { &url_b };
                        client.remove_relay(target).await;
                        client
                            .insert_relay(target.clone(), Arc::new(RelayConfig::from(target.clone())))
                            .await;
                    }
                }
            };
            let churn_policy = {
                let client = client.clone();
                let url_a = url_a.clone();
                let url_b = url_b.clone();
                async move {
                    for round in 0..16 {
                        let set: std::collections::BTreeSet<RelayUrl> = match round % 4 {
                            0 => [url_a.clone()].into(),
                            1 => [url_b.clone()].into(),
                            2 => [url_a.clone(), url_b.clone()].into(),
                            _ => Default::default(),
                        };
                        client.set_disabled_relays(remote, set).await;
                    }
                    client.set_disabled_relays(remote, Default::default()).await;
                }
            };
            tokio::join!(churn_ab, churn_policy);
        })
        .await
        .anyerr()?;

        stop.cancel();
        for task in stream_tasks {
            let completed = time::timeout(Duration::from_secs(5), task)
                .await
                .anyerr()?
                .anyerr()??;
            assert!(completed > 0, "each connection exchanged streams under churn");
        }
        for conn in &conns {
            assert!(conn.close_reason().is_none(), "no connection dropped under churn");
        }

        // Settle back with all three relays inserted and none disabled: existing connections stay live and complete
        // fresh stream roundtrips (connections whose tight-loop churn canceled 6 unestablished openings hit
        // `RELAY_CONN_LOST_MAX`), and a fresh connection establishes paths across all three relays.
        client
            .insert_relay(url_a.clone(), Arc::new(RelayConfig::from(url_a.clone())))
            .await;
        client
            .insert_relay(url_b.clone(), Arc::new(RelayConfig::from(url_b.clone())))
            .await;
        client.set_disabled_relays(remote, Default::default()).await;
        let _ = relays_until(&client, all_three).await?;
        for (idx, conn) in conns.iter().enumerate() {
            let payload = format!("post-churn-{idx}").into_bytes();
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            send.write_all(&payload).await.anyerr()?;
            send.finish().anyerr()?;
            assert_eq!(recv.read_to_end(128).await.anyerr()?, payload);
        }
        let fresh = client.connect(addr, TEST_ALPN).await?;
        time::timeout(Duration::from_secs(5), async {
            loop {
                let ok = [&url_a, &url_b, &url_c].iter().all(|u| {
                    fresh
                        .paths()
                        .iter()
                        .any(|p| p.remote_addr() == &TransportAddr::Relay((*u).clone()))
                });
                if ok {
                    break;
                }
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .anyerr()?;
        fresh.close(0u8.into(), b"");

        for conn in conns {
            conn.close(0u8.into(), b"");
        }
        client.close().await;
        server.close().await;
        Ok(())
    }

    /// ember: on `Builder::home_on_every_relay`, a relay URL in the peer's address that owns no single-relay transport
    /// here must never borrow another active relay's connection via `endpoints_present`: an unpopulated foreign relay
    /// opens no misnamed path, while a populated extra relay (e.g. a workspace or emergency public relay) dials and
    /// routes through its own relay server genuinely.
    #[tokio::test]
    #[traced_test]
    async fn home_on_every_relay_does_not_borrow_another_relay_for_unowned_urls() -> Result {
        let (_map_a, url_a, _relay_a) = run_relay_server().await?;
        let (_map_b, url_b, _relay_b) = run_relay_server().await?;
        let (_map_c, url_c, relay_c) = run_relay_server().await?;
        let (_map_d, url_d, relay_d) = run_relay_server().await?;

        let bind_with = |relays: RelayMap, seed: u64| async move {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::from_bytes(&rng.random()))
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relays))
                .home_on_every_relay()
                .transport_config(
                    crate::endpoint::QuicTransportConfig::builder()
                        .default_path_keep_alive_interval(Duration::from_millis(100))
                        .default_path_max_idle_timeout(Duration::from_millis(500))
                        .build(),
                )
                .clear_ip_transports()
                .bind()
                .await
        };
        let through = |conn: &Connection, url: &RelayUrl| {
            conn.paths()
                .iter()
                .any(|p| p.remote_addr() == &TransportAddr::Relay(url.clone()))
        };
        let until =
            async |limit: Duration, what: &str, mut cond: Box<dyn FnMut() -> bool + '_>| -> Result {
                time::timeout(limit, async {
                    while !cond() {
                        time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .map_err(|_| n0_error::anyerr!("{what}: not in {limit:?}"))
            };
        let sent = |r: &iroh_relay::server::Server| r.metrics().server.send_packets_recv.get();

        // `server` is home on `a`, `b`, and `d` (never `c`); `client` is home_on_every_relay on `a` and `b` alone.
        let server = bind_with(
            RelayMap::from_iter([url_a.clone(), url_b.clone(), url_d.clone()]),
            91,
        )
        .await?;
        let client = bind_with(RelayMap::from_iter([url_a.clone(), url_b.clone()]), 92).await?;
        for (ep, expected) in [(&server, 3usize), (&client, 2usize)] {
            until(
                Duration::from_secs(10),
                "homes connected",
                Box::new(|| {
                    let s = ep.home_relay_status().get();
                    s.len() == expected && s.iter().all(|r| r.is_connected())
                }),
            )
            .await?;
        }

        let accept_srv = server.clone();
        let accepted = Arc::new(std::sync::Mutex::new(Vec::<Connection>::new()));
        let accepted_task = {
            let accepted = accepted.clone();
            tokio::spawn(async move {
                while let Some(inc) = accept_srv.accept().await {
                    let conn = inc.await.anyerr()?;
                    let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
                    let mut buf = [0u8; 4];
                    if recv.read_exact(&mut buf).await.is_ok() {
                        let _ = send.write_all(&buf).await;
                        let _ = send.finish();
                    }
                    accepted.lock().expect("poisoned").push(conn);
                }
                Ok::<_, n0_error::AnyError>(())
            })
        };

        // First connection over `[url_a, url_b]`: populates `endpoints_present` for `server` on `client`'s `url_a`
        // (`relay[0]`) and `url_b` (`relay[1]`) while `client` has no active relay actor for `url_c` or `url_d`.
        let addr1 = EndpointAddr::new(server.id())
            .with_relay_url(url_a.clone())
            .with_relay_url(url_b.clone());
        let conn1 = client.connect(addr1, TEST_ALPN).await?;
        let (mut s1, mut r1) = conn1.open_bi().await.anyerr()?;
        s1.write_all(b"warm").await.anyerr()?;
        s1.finish().anyerr()?;
        assert_eq!(r1.read_to_end(16).await.anyerr()?, b"warm");
        until(
            Duration::from_secs(5),
            "conn1 paths on a and b",
            Box::new(|| through(&conn1, &url_a) && through(&conn1, &url_b)),
        )
        .await?;

        let d_before = sent(&relay_d);
        let c_before = sent(&relay_c);

        // Second connection whose `EndpointAddr` includes unowned `url_c` (server absent, as stale Pkarr/DNS) and
        // unowned `url_d` (server present, as workspace/public relay).
        let addr2 = EndpointAddr::new(server.id())
            .with_relay_url(url_a.clone())
            .with_relay_url(url_b.clone())
            .with_relay_url(url_c.clone())
            .with_relay_url(url_d.clone());
        let conn2 = client.connect(addr2, TEST_ALPN).await?;
        let (mut s2, mut r2) = conn2.open_bi().await.anyerr()?;
        s2.write_all(b"ping").await.anyerr()?;
        s2.finish().anyerr()?;
        assert_eq!(r2.read_to_end(16).await.anyerr()?, b"ping");

        until(
            Duration::from_secs(5),
            "conn2 opens genuine paths on a, b, and d",
            Box::new(|| {
                through(&conn2, &url_a) && through(&conn2, &url_b) && through(&conn2, &url_d)
            }),
        )
        .await?;
        assert!(
            sent(&relay_d) > d_before,
            "extra relay d must carry its own path's packets rather than borrowing relay a"
        );
        assert!(
            !through(&conn2, &url_c),
            "absent foreign relay c must not establish a misnamed path over relay a"
        );

        // Wait until `conn2` has settled `RELAY_PATH_LOST_MAX` (2) unestablished openings on absent `url_c`
        // (`opening == 0`, per-relay `relay_lost == 2`, `relay_lost_total == 2`).
        let remote_id = server.id();
        let conn2_id = conn2.stable_id();
        time::timeout(Duration::from_secs(15), async {
            while client
                .inner
                .relay_loss_stats(remote_id, conn2_id, &url_c)
                .await
                != Some((0, 2, 2))
            {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| n0_error::anyerr!("url_c did not settle at RELAY_PATH_LOST_MAX (2) within 15s"))?;
        let c_sent_at_cap = client.relay_datagrams(&url_c, &remote_id).sent;
        assert!(
            c_sent_at_cap > 0,
            "client must have handed probe datagrams to url_c before hitting RELAY_PATH_LOST_MAX"
        );
        assert!(
            sent(&relay_c) > c_before,
            "probes addressed to url_c must reach relay_c itself rather than another relay"
        );
        assert!(
            !through(&conn2, &url_c),
            "absent foreign relay c must never become established across reopen attempts"
        );

        // Across another > `RELAY_REOPEN` (2 s) window after reaching `RELAY_PATH_LOST_MAX`, no further path openings
        // or datagrams are attempted on `url_c`.
        time::sleep(Duration::from_millis(2_200)).await;
        assert_eq!(
            client
                .inner
                .relay_loss_stats(remote_id, conn2_id, &url_c)
                .await,
            Some((0, 2, 2)),
            "relay_lost must remain capped at RELAY_PATH_LOST_MAX without new openings"
        );
        assert_eq!(
            client.relay_datagrams(&url_c, &remote_id).sent,
            c_sent_at_cap,
            "no further datagrams may be sent to url_c once RELAY_PATH_LOST_MAX is exhausted"
        );
        assert!(
            !through(&conn2, &url_c),
            "absent foreign relay c must remain unestablished"
        );
        {
            let srv_conns = accepted.lock().expect("poisoned");
            assert_eq!(srv_conns.len(), 2);
            let srv_a_paths = srv_conns[1]
                .paths()
                .iter()
                .filter(|p| p.remote_addr() == &TransportAddr::Relay(url_a.clone()))
                .count();
            assert_eq!(
                srv_a_paths, 1,
                "server must see exactly one path via url_a, not a second aliased path"
            );
        }

        conn2.close(0u8.into(), b"");
        conn1.close(0u8.into(), b"");
        client.close().await;
        server.close().await;
        accepted_task.abort();
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_two_relay_only_no_ip() -> Result {
        // Connect two endpoints on the same network, via a relay server, without
        // Address Lookup.
        let (relay_map, _relay_url, _relay_server_guard) = run_relay_server().await?;
        let (node_addr_tx, node_addr_rx) = oneshot::channel();

        #[instrument(name = "client", skip_all)]
        async fn connect(
            relay_map: RelayMap,
            node_addr_rx: oneshot::Receiver<EndpointAddr>,
        ) -> Result<ConnectionError> {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
            let secret = SecretKey::from_bytes(&rng.random());
            let ep = Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relay_map))
                .clear_ip_transports() // disable direct
                .bind()
                .await?;
            info!(me = %ep.id().fmt_short(), "client starting");
            let dst = node_addr_rx.await.anyerr()?;

            info!(me = %ep.id().fmt_short(), "client connecting");
            let conn = ep.connect(dst, TEST_ALPN).await?;
            let mut send = conn.open_uni().await.anyerr()?;
            send.write_all(b"hello").await.anyerr()?;
            let mut paths = conn.paths_stream();
            info!("Waiting for connection");
            'outer: while let Some(infos) = paths.next().await {
                info!(?infos, "new PathInfos");
                for info in infos.iter() {
                    if info.is_ip() {
                        panic!("should not happen: {:?}", info);
                    }
                    if info.is_relay() {
                        break 'outer;
                    }
                }
            }
            info!("Have relay connection");

            send.write_all(b"close please").await.anyerr()?;
            send.finish().anyerr()?;
            let res = conn.closed().await;
            ep.close().await;
            Ok(res)
        }

        #[instrument(name = "server", skip_all)]
        async fn accept(
            relay_map: RelayMap,
            node_addr_tx: oneshot::Sender<EndpointAddr>,
        ) -> Result {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1u64);
            let secret = SecretKey::from_bytes(&rng.random());
            let ep = Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relay_map))
                .clear_ip_transports()
                .bind()
                .await?;
            ep.online().await;
            let node_addr = ep.addr();
            node_addr_tx.send(node_addr).unwrap();

            info!(me = %ep.id().fmt_short(), "server starting");
            let conn = ep.accept().await.anyerr()?.await.anyerr()?;
            // let node_id = conn.remote_node_id()?;
            // assert_eq!(node_id, src);
            let mut recv = conn.accept_uni().await.anyerr()?;
            let mut msg = [0u8; 5];
            recv.read_exact(&mut msg).await.anyerr()?;
            assert_eq!(&msg, b"hello");
            info!("received hello");
            let msg = recv.read_to_end(100).await.anyerr()?;
            assert_eq!(msg, b"close please");
            info!("received 'close please'");
            // Closing the endpoint closes all connections.
            ep.close().await;
            Ok(())
        }

        let server_task = tokio::spawn(accept(relay_map.clone(), node_addr_tx));
        let client_task = tokio::spawn(connect(relay_map, node_addr_rx));

        server_task.await.anyerr()??;
        let conn_closed = dbg!(client_task.await.anyerr()??);
        assert!(matches!(
            conn_closed,
            ConnectionError::ApplicationClosed(ApplicationClose { .. })
        ));

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_two_direct_add_relay() -> Result {
        // Connect two endpoints on the same network, without relay server and without
        // Address Lookup.  Add a relay connection later.
        let (relay_map, _relay_url, _relay_server_guard) = run_relay_server().await?;
        let (node_addr_tx, node_addr_rx) = oneshot::channel();

        #[instrument(name = "client", skip_all)]
        async fn connect(
            relay_map: RelayMap,
            node_addr_rx: oneshot::Receiver<EndpointAddr>,
        ) -> Result<()> {
            let secret = SecretKey::from([0u8; 32]);
            let ep = Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relay_map))
                .bind()
                .await?;
            info!(me = %ep.id().fmt_short(), "client starting");
            let dst = node_addr_rx.await.anyerr()?;

            info!(me = %ep.id().fmt_short(), "client connecting");
            let conn = ep.connect(dst, TEST_ALPN).await?;
            info!(me = %ep.id().fmt_short(), "client connected");

            // We should be connected via IP, because it is faster than the relay server.
            // TODO: Maybe not panic if this is not true?

            let path_info = conn.paths();
            assert_eq!(path_info.len(), 1);
            assert!(path_info.iter().next().unwrap().is_ip());

            let mut paths = conn.paths_stream();
            time::timeout(Duration::from_secs(5), async move {
                while let Some(infos) = paths.next().await {
                    info!(?infos, "new PathInfos");
                    if infos.iter().any(|info| info.is_relay()) {
                        info!("client has a relay path");
                        break;
                    }
                }
            })
            .await
            .anyerr()?;

            // wait for the server to signal it has the relay connection
            let mut stream = conn.accept_uni().await.anyerr()?;
            stream.read_to_end(100).await.anyerr()?;

            info!("client closing");
            conn.close(0u8.into(), b"");
            ep.close().await;
            Ok(())
        }

        #[instrument(name = "server", skip_all)]
        async fn accept(
            relay_map: RelayMap,
            node_addr_tx: oneshot::Sender<EndpointAddr>,
        ) -> Result<ConnectionError> {
            let secret = SecretKey::from([1u8; 32]);
            let ep = Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![TEST_ALPN.to_vec()])
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .relay_mode(RelayMode::Custom(relay_map))
                .bind()
                .await?;
            ep.online().await;
            let node_addr = ep.addr();
            node_addr_tx.send(node_addr).unwrap();

            info!(me = %ep.id().fmt_short(), "server starting");
            let conn = ep.accept().await.anyerr()?.await.anyerr()?;
            info!(me = %ep.id().fmt_short(), "server accepted connection");

            // Wait for a relay connection to be added.  Client does all the asserting here,
            // we just want to wait so we get to see all the mechanics of the connection
            // being added on this side too.
            let mut paths = conn.paths_stream();
            time::timeout(Duration::from_secs(5), async move {
                while let Some(infos) = paths.next().await {
                    info!(?infos, "new PathInfos");
                    if infos.iter().any(|path| path.is_relay()) {
                        info!("server has a relay path");
                        break;
                    }
                }
            })
            .await
            .anyerr()?;

            let mut stream = conn.open_uni().await.anyerr()?;
            stream.write_all(b"have relay").await.anyerr()?;
            stream.finish().anyerr()?;
            info!("waiting conn.closed()");

            Ok(conn.closed().await)
        }

        let server_task = tokio::spawn(accept(relay_map.clone(), node_addr_tx));
        let client_task = tokio::spawn(connect(relay_map, node_addr_rx));

        client_task.await.anyerr()??;
        let conn_closed = dbg!(server_task.await.anyerr()??);
        assert!(matches!(
            conn_closed,
            ConnectionError::ApplicationClosed(ApplicationClose { .. })
        ));

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_relay_map_change() -> Result {
        let (relay_map, relay_url, _guard1) = run_relay_server().await?;
        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        let server = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;

        let first_closed = std::sync::Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn({
            let first_closed = first_closed.clone();
            let server = server.clone();
            async move {
                for i in 0..2 {
                    println!("accept: round {i}");
                    let Some(conn) = server.accept().await else {
                        n0_error::bail_any!("Expected an incoming connection");
                    };
                    let conn = conn.await.anyerr()?;
                    let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
                    let data = recv.read_to_end(1000).await.anyerr()?;
                    send.write_all(&data).await.anyerr()?;
                    send.finish().anyerr()?;
                    conn.closed().await;
                    if i == 0 { first_closed.notify_one(); }
                }
                Ok::<_, Error>(())
            }
        });

        server.online().await;

        let mut addr = server.addr();
        println!("round1: {:?}", addr);

        // remove direct addrs to force relay usage
        addr.addrs
            .retain(|addr| !matches!(addr, TransportAddr::Ip(_)));

        let conn = client.connect(addr, TEST_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(b"Hello, world!").await.anyerr()?;
        send.finish().anyerr()?;
        let data = recv.read_to_end(1000).await.anyerr()?;
        conn.close(0u32.into(), b"bye!");

        assert_eq!(&data, b"Hello, world!");

        // Deliver the first close before removing the transport that carries it.
        // Otherwise the server waits for its idle timeout before accepting round two.
        first_closed.notified().await;

        // setup a second relay server
        let (new_relay_map, new_relay_url, _guard2) = run_relay_server().await?;
        let new_endpoint = new_relay_map
            .get(&new_relay_url)
            .expect("missing endpoint")
            .clone();
        dbg!(&new_relay_map);

        let addr_watcher = server.watch_addr();

        // add new new relay
        assert!(
            server
                .insert_relay(new_relay_url.clone(), new_endpoint.clone())
                .await
                .is_none()
        );
        // remove the old relay
        assert!(server.remove_relay(&relay_url).await.is_some());

        println!("------- changed ----- ");

        let mut addr = tokio::time::timeout(Duration::from_secs(10), async move {
            let mut stream = addr_watcher.stream();
            while let Some(addr) = stream.next().await {
                if addr.relay_urls().next() != Some(&relay_url) {
                    return addr;
                }
            }
            panic!("failed to change relay");
        })
        .await
        .anyerr()?;

        println!("round2: {:?}", addr);
        assert_eq!(addr.relay_urls().next(), Some(&new_relay_url));

        // remove direct addrs to force relay usage
        addr.addrs
            .retain(|addr| !matches!(addr, TransportAddr::Ip(_)));

        let conn = client.connect(addr, TEST_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(b"Hello, world!").await.anyerr()?;
        send.finish().anyerr()?;
        let data = recv.read_to_end(1000).await.anyerr()?;
        conn.close(0u32.into(), b"bye!");

        task.await.anyerr()??;

        client.close().await;
        server.close().await;

        assert_eq!(&data, b"Hello, world!");

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn endpoint_bidi_send_recv() -> Result {
        let disco = MemoryLookup::new();
        let ep1 = Endpoint::builder(presets::Minimal)
            .address_lookup(disco.clone())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;

        let ep2 = Endpoint::builder(presets::Minimal)
            .address_lookup(disco.clone())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;

        disco.add_endpoint_info(ep1.addr());
        disco.add_endpoint_info(ep2.addr());

        let ep1_endpointid = ep1.id();
        let ep2_endpointid = ep2.id();
        eprintln!("endpoint id 1 {ep1_endpointid}");
        eprintln!("endpoint id 2 {ep2_endpointid}");

        async fn connect_hello(ep: Endpoint, dst: EndpointId) -> Result {
            let conn = ep.connect(dst, TEST_ALPN).await?;
            let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
            info!("sending hello");
            send.write_all(b"hello").await.anyerr()?;
            send.finish().anyerr()?;
            info!("receiving world");
            let m = recv.read_to_end(100).await.anyerr()?;
            assert_eq!(m, b"world");
            conn.close(1u8.into(), b"done");
            Ok(())
        }

        async fn accept_world(ep: Endpoint, src: EndpointId) -> Result {
            let incoming = ep.accept().await.anyerr()?;
            let mut iconn = incoming.accept().anyerr()?;
            let alpn = iconn.alpn().await?;
            let conn = iconn.await.anyerr()?;
            let endpoint_id = conn.remote_id();
            assert_eq!(endpoint_id, src);
            assert_eq!(alpn, TEST_ALPN);
            let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
            info!("receiving hello");
            let m = recv.read_to_end(100).await.anyerr()?;
            assert_eq!(m, b"hello");
            info!("sending hello");
            send.write_all(b"world").await.anyerr()?;
            send.finish().anyerr()?;
            match conn.closed().await {
                ConnectionError::ApplicationClosed(closed) => {
                    assert_eq!(closed.error_code, 1u8.into());
                    Ok(())
                }
                _ => panic!("wrong close error"),
            }
        }

        let p1_accept = tokio::spawn(accept_world(ep1.clone(), ep2_endpointid).instrument(
            info_span!(
                "p1_accept",
                ep1 = %ep1.id().fmt_short(),
                dst = %ep2_endpointid.fmt_short(),
            ),
        ));
        let p2_accept = tokio::spawn(accept_world(ep2.clone(), ep1_endpointid).instrument(
            info_span!(
                "p2_accept",
                ep2 = %ep2.id().fmt_short(),
                dst = %ep1_endpointid.fmt_short(),
            ),
        ));
        let p1_connect = tokio::spawn(connect_hello(ep1.clone(), ep2_endpointid).instrument(
            info_span!(
                "p1_connect",
                ep1 = %ep1.id().fmt_short(),
                dst = %ep2_endpointid.fmt_short(),
            ),
        ));
        let p2_connect = tokio::spawn(connect_hello(ep2.clone(), ep1_endpointid).instrument(
            info_span!(
                "p2_connect",
                ep2 = %ep2.id().fmt_short(),
                dst = %ep1_endpointid.fmt_short(),
            ),
        ));

        p1_accept.await.anyerr()??;
        p2_accept.await.anyerr()??;
        p1_connect.await.anyerr()??;
        p2_connect.await.anyerr()??;

        Ok(())
    }

    /// Regression test: Don't fail connections with dead relays on Windows.
    ///
    /// A single client connecting to a single server over a usable direct path
    /// must succeed even when both are configured with an unreachable home relay
    /// (`https://127.0.0.1:1`, nothing listening). The dead relay should be irrelevant:
    /// the direct path works and the connection comes up in milliseconds.
    ///
    /// This was broken on Windows because QaD sends over the same socket to the dead
    /// relay, and the socket would return recv errors on the next recv to report ICMP
    /// errors for the previous send. We now skip over these errors, implemented in
    /// https://github.com/n0-computer/net-tools/pull/166, so this no longer fails.
    #[tokio::test]
    async fn endpoint_unreachable_relay_direct_connect_succeeds() -> Result {
        // The relay url and its QADv4 probe must both hit closed ports, so the relay is
        // unreachable and the probe draws the ICMP port-unreachable the Windows socket
        // reports on its next recv. Claim an ephemeral port, then close it: it's now free,
        // so nothing answers. There's nothing stopping the kernel from reusing a port
        // right away, but on most machines that's unlikely. The url is dialed over TCP
        // (HTTPS), the probe over UDP, so claim each with the matching socket type.
        let closed_tcp_port = {
            let sock = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            sock.local_addr().expect("local addr").port()
        };
        let closed_udp_port = {
            let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            sock.local_addr().expect("local addr").port()
        };
        let dead_relay: RelayUrl = format!("https://127.0.0.1:{closed_tcp_port}")
            .parse()
            .expect("valid relay url");
        let dead_relay_config = RelayConfig::new(
            dead_relay.clone(),
            Some(RelayQuicConfig::new(closed_udp_port)),
        );

        let bind_endpoint = async || {
            Endpoint::builder(presets::Minimal)
                // Use the broken relay to trigger the ICMP errors from the QaD sends.
                .relay_mode(RelayMode::Custom(RelayMap::from_iter([
                    dead_relay_config.clone()
                ])))
                .ca_tls_config(CaTlsConfig::insecure_skip_verify())
                .alpns(vec![TEST_ALPN.to_vec()])
                // Bind on IPv4 only to ensure a single socket to not have spurious polls.
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .expect("valid addr")
                .bind()
                .await
        };

        let server = bind_endpoint().await?;
        let server_addr = server.addr().with_relay_url(dead_relay.clone());
        let client = bind_endpoint().await?;

        // Server accepts the incoming connection and holds it open until the test ends.
        let accept = tokio::spawn(async move {
            let incoming = server.accept().await.anyerr()?;
            let conn = incoming.await.anyerr()?;
            conn.closed().await;
            server.close().await;
            n0_error::Ok(())
        });

        // The connect must complete over the direct loopback path despite the dead relay.
        let _conn = tokio::time::timeout(
            Duration::from_secs(10),
            client.connect(server_addr, TEST_ALPN),
        )
        .await
        .expect("connection should succeed")?;
        client.close().await;
        accept.await.anyerr()??;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_direct_addresses_no_qad_relay() -> Result {
        let (relay_map, _, _guard) = run_relay_server_with(false).await.unwrap();

        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map))
            .alpns(vec![TEST_ALPN.to_vec()])
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;

        assert!(ep.addr().ip_addrs().count() > 0);

        Ok(())
    }

    /// Test that configured external addresses are included in the endpoint's
    /// direct addresses, both when set via builder and at runtime.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[traced_test]
    async fn test_external_addr() -> Result {
        let configured_addr = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 12345));

        // Test builder-configured external address
        let ep = Endpoint::builder(presets::Minimal)
            .external_addr(configured_addr)
            .bind()
            .await?;

        let addr = ep.addr();
        assert!(
            addr.ip_addrs().any(|a| *a == configured_addr),
            "builder-configured external addr {configured_addr} not found in endpoint addr: {addr:?}"
        );

        // Test runtime add
        let runtime_addr = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::new(5, 6, 7, 8), 54321));
        ep.add_external_addr(runtime_addr).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let addr = ep.addr();
        assert!(
            addr.ip_addrs().any(|a| *a == runtime_addr),
            "runtime-added external addr {runtime_addr} not found in endpoint addr: {addr:?}"
        );

        // Test runtime remove
        let removed = ep.remove_external_addr(&runtime_addr).await;
        assert!(removed);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let addr = ep.addr();
        assert!(
            !addr.ip_addrs().any(|a| *a == runtime_addr),
            "removed external addr {runtime_addr} still found in endpoint addr: {addr:?}"
        );
        assert!(
            addr.ip_addrs().any(|a| *a == configured_addr),
            "builder-configured external addr should still be present: {addr:?}"
        );

        ep.close().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn graceful_close() -> Result {
        let client = Endpoint::bind(presets::Minimal).await?;
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;
        let server_addr = server.addr();
        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.anyerr()?;
            let conn = incoming.await.anyerr()?;
            let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
            let msg = recv.read_to_end(1_000).await.anyerr()?;
            send.write_all(&msg).await.anyerr()?;
            send.finish().anyerr()?;
            let close_reason = conn.closed().await;
            Ok::<_, Error>(close_reason)
        });

        let conn = client.connect(server_addr, TEST_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(b"Hello, world!").await.anyerr()?;
        send.finish().anyerr()?;
        recv.read_to_end(1_000).await.anyerr()?;
        conn.close(42u32.into(), b"thanks, bye!");
        client.close().await;

        let close_err = server_task.await.anyerr()??;
        let ConnectionError::ApplicationClosed(app_close) = close_err else {
            panic!("Unexpected close reason: {close_err:?}");
        };

        assert_eq!(app_close.error_code, 42u32.into());
        assert_eq!(app_close.reason.as_ref(), b"thanks, bye!");

        Ok(())
    }

    #[cfg(feature = "metrics")]
    #[tokio::test]
    #[traced_test]
    async fn metrics_smoke() -> Result {
        use iroh_metrics::Registry;

        let secret_key = SecretKey::from_bytes(&[0u8; 32]);
        let client = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .bind()
            .await?;
        let secret_key = SecretKey::from_bytes(&[1u8; 32]);
        let server = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;
        let server_addr = server.addr();
        let server_task = tokio::task::spawn(async move {
            let conn = server.accept().await.anyerr()?.await.anyerr()?;
            let mut uni = conn.accept_uni().await.anyerr()?;
            uni.read_to_end(10).await.anyerr()?;
            drop(conn);
            Ok::<_, Error>(server)
        });
        let conn = client.connect(server_addr, TEST_ALPN).await?;
        let mut uni = conn.open_uni().await.anyerr()?;
        uni.write_all(b"helloworld").await.anyerr()?;
        uni.finish().anyerr()?;
        conn.closed().await;
        drop(conn);
        let server = server_task.await.anyerr()??;

        let m = client.metrics();
        // assert_eq!(m.socket.num_direct_conns_added.get(), 1);
        // assert_eq!(m.socket.connection_became_direct.get(), 1);
        // assert_eq!(m.socket.connection_handshake_success.get(), 1);
        // assert_eq!(m.socket.endpoints_contacted_directly.get(), 1);
        assert!(m.socket.recv_datagrams.get() > 0);

        let m = server.metrics();
        // assert_eq!(m.socket.num_direct_conns_added.get(), 1);
        // assert_eq!(m.socket.connection_became_direct.get(), 1);
        // assert_eq!(m.socket.endpoints_contacted_directly.get(), 1);
        // assert_eq!(m.socket.connection_handshake_success.get(), 1);
        assert!(m.socket.recv_datagrams.get() > 0);

        // test openmetrics encoding with labeled subregistries per endpoint
        fn register_endpoint(registry: &mut Registry, endpoint: &Endpoint) {
            let id = endpoint.id().fmt_short();
            let sub_registry = registry.sub_registry_with_label("id", id.to_string());
            sub_registry.register_all(endpoint.metrics());
        }
        let mut registry = Registry::default();
        register_endpoint(&mut registry, &client);
        register_endpoint(&mut registry, &server);
        // let s = registry.encode_openmetrics_to_string().anyerr()?;
        // assert!(s.contains(r#"socket_endpoints_contacted_directly_total{id="3b6a27bcce"} 1"#));
        // assert!(s.contains(r#"socket_endpoints_contacted_directly_total{id="8a88e3dd74"} 1"#));
        Ok(())
    }

    /// Configures the accept side to take `accept_alpns` ALPNs, then connects to it with `primary_connect_alpn`
    /// with `secondary_connect_alpns` set, and finally returns the negotiated ALPN.
    async fn alpn_connection_test(
        accept_alpns: Vec<Vec<u8>>,
        primary_connect_alpn: &[u8],
        secondary_connect_alpns: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let client = Endpoint::bind(presets::Minimal).await?;
        let server = Endpoint::builder(presets::Minimal)
            .alpns(accept_alpns)
            .bind()
            .await?;
        let server_addr = server.addr();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move {
                let incoming = server.accept().await.anyerr()?;
                let conn = incoming.await.anyerr()?;
                conn.close(0u32.into(), b"bye!");
                n0_error::Ok(conn.alpn().to_vec())
            }
        });

        let conn = client
            .connect_with_opts(
                server_addr,
                primary_connect_alpn,
                ConnectOptions::new().with_additional_alpns(secondary_connect_alpns),
            )
            .await?;
        let conn = conn.await.anyerr()?;
        let client_alpn = conn.alpn();
        conn.closed().await;
        client.close().await;
        server.close().await;

        let server_alpn = server_task.await.anyerr()??;

        assert_eq!(client_alpn, server_alpn);

        Ok(server_alpn.to_vec())
    }

    #[tokio::test]
    #[traced_test]
    async fn connect_multiple_alpn_negotiated() -> Result {
        const ALPN_ONE: &[u8] = b"alpn/1";
        const ALPN_TWO: &[u8] = b"alpn/2";

        assert_eq!(
            alpn_connection_test(
                // Prefer version 2 over version 1 on the accept side
                vec![ALPN_TWO.to_vec(), ALPN_ONE.to_vec()],
                ALPN_TWO,
                vec![ALPN_ONE.to_vec()],
            )
            .await?,
            ALPN_TWO.to_vec(),
            "accept side prefers version 2 over 1"
        );

        assert_eq!(
            alpn_connection_test(
                // Only support the old version
                vec![ALPN_ONE.to_vec()],
                ALPN_TWO,
                vec![ALPN_ONE.to_vec()],
            )
            .await?,
            ALPN_ONE.to_vec(),
            "accept side only supports the old version"
        );

        assert_eq!(
            alpn_connection_test(
                vec![ALPN_TWO.to_vec(), ALPN_ONE.to_vec()],
                ALPN_ONE,
                vec![ALPN_TWO.to_vec()],
            )
            .await?,
            ALPN_TWO.to_vec(),
            "connect side ALPN order doesn't matter"
        );

        assert_eq!(
            alpn_connection_test(vec![ALPN_TWO.to_vec(), ALPN_ONE.to_vec()], ALPN_ONE, vec![],)
                .await?,
            ALPN_ONE.to_vec(),
            "connect side only supports the old version"
        );

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    #[cfg(feature = "unstable-net-report")]
    async fn watch_net_report() -> Result {
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Staging)
            .bind()
            .await?;

        // can get a first report
        endpoint.net_report().updated().await.anyerr()?;

        Ok(())
    }

    /// Tests that initial connection establishment isn't extremely slow compared
    /// to subsequent connections.
    ///
    /// This is a time based test, but uses a very large ratio to reduce flakiness.
    /// It also does a number of connections to average out any anomalies.
    #[tokio::test]
    #[traced_test]
    async fn connect_multi_time() -> Result {
        let n = 32;

        const NOOP_ALPN: &[u8] = b"noop";

        #[derive(Debug, Clone)]
        struct Noop;

        impl ProtocolHandler for Noop {
            async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
                connection.closed().await;
                Ok(())
            }
        }

        async fn noop_server() -> Result<(Router, EndpointAddr)> {
            let endpoint = Endpoint::bind(presets::Minimal).await.anyerr()?;
            let addr = endpoint.addr();
            let router = Router::builder(endpoint).accept(NOOP_ALPN, Noop).spawn();
            Ok((router, addr))
        }

        let routers = stream::iter(0..n)
            .map(|_| noop_server())
            .buffered_unordered(32)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .anyerr()?;

        let addrs = routers
            .iter()
            .map(|(_, addr)| addr.clone())
            .collect::<Vec<_>>();
        let ids = addrs.iter().map(|addr| addr.id).collect::<Vec<_>>();
        let address_lookup = MemoryLookup::from_endpoint_info(addrs);
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(address_lookup)
            .bind()
            .await
            .anyerr()?;
        // wait for the endpoint to be initialized. This should not be needed,
        // but we don't want to measure endpoint init time but connection time
        // from a fully initialized endpoint.
        endpoint.addr();
        let t0 = Instant::now();
        for id in &ids {
            let conn = endpoint.connect(*id, NOOP_ALPN).await?;
            conn.close(0u32.into(), b"done");
        }
        let dt0 = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        for id in &ids {
            let conn = endpoint.connect(*id, NOOP_ALPN).await?;
            conn.close(0u32.into(), b"done");
        }
        let dt1 = t1.elapsed().as_secs_f64();

        assert!(dt0 / dt1 < 20.0, "First round: {dt0}s, second round {dt1}s");
        Ok(())
    }

    #[tokio::test]
    async fn test_custom_relay() -> Result {
        let _ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::custom([RelayUrl::from_str(
                "https://use1-1.relay.n0.iroh.link.",
            )?]))
            .bind()
            .await?;

        let relays = RelayMap::try_from_iter([
            "https://use1-1.relay.n0.iroh.link/",
            "https://euc1-1.relay.n0.iroh.link/",
        ])?;
        let _ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relays))
            .bind()
            .await?;

        Ok(())
    }

    /// Testing bind_addr: Clear IP transports and add single IPv4 bind
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_clear() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        assert_eq!(bound_sockets.len(), 1);
        assert_eq!(bound_sockets[0].ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        ep.close().await;
        Ok(())
    }

    /// Testing bind_addr: Do not clear IP transports and add single non-default IPv4 bind
    ///
    /// This will bind two sockets: default wildcard bind for IPv6, and our
    /// manually-added IPv4 bind.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_no_clear() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .bind_addr((Ipv4Addr::LOCALHOST, 0))?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        assert_eq!(bound_sockets.len(), 2);
        assert_eq!(bound_sockets.iter().filter(|x| x.is_ipv4()).count(), 1);
        assert_eq!(bound_sockets.iter().filter(|x| x.is_ipv6()).count(), 1);
        // Test that our manually added socket is there
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        ep.close().await;
        Ok(())
    }

    // Testing bind_addr: Do not clear IP transports and add single default IPv4 bind.
    //
    // This replaces the default IPv4 bind added by the builder,
    // but keeps the default wildcard IPv6 bind.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_default() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .bind_addr_with_opts(
                (Ipv4Addr::LOCALHOST, 0),
                BindOpts::default().set_is_default_route(true),
            )?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        assert_eq!(bound_sockets.len(), 2);
        assert_eq!(bound_sockets.iter().filter(|x| x.is_ipv4()).count(), 1);
        assert_eq!(bound_sockets.iter().filter(|x| x.is_ipv6()).count(), 1);
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        ep.close().await;
        drop(ep);

        Ok(())
    }

    /// Testing bind_addr: Do not clear IP transports and add single IPv4 bind with a non-zero prefix len
    ///
    /// This will bind three sockets: default wildcard bind for IPv4 and IPv6, and our
    /// manually-added IPv4 bind.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_nonzero_prefix() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .bind_addr_with_opts(
                (Ipv4Addr::LOCALHOST, 0),
                BindOpts::default().set_prefix_len(32),
            )?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        assert_eq!(bound_sockets.len(), 3);
        assert_eq!(bound_sockets.iter().filter(|x| x.is_ipv4()).count(), 2);
        assert_eq!(bound_sockets.iter().filter(|x| x.is_ipv6()).count(), 1);
        // Test that the default wildcard socket is there
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        // Test that our manually added socket is there
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        ep.close().await;
        Ok(())
    }

    /// Bind on an unusable port with the default opts.
    ///
    /// Binding the endpoint fails with an AddrInUse error.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_badport() -> Result {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();

        let res = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, port))?
            .bind()
            .await;

        assert!(matches!(
            res,
            Err(BindError::Sockets {
                source: io_error,
                ..
            })
            if io_error.kind() == io::ErrorKind::AddrInUse
        ));
        Ok(())
    }

    /// Bind a non-default route on an unusable port, but set is_required = false.
    ///
    /// Binding the endpoint succeeds.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_badport_notrequired() -> Result {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();

        let ep = Endpoint::builder(presets::Minimal)
            .bind_addr_with_opts(
                (Ipv4Addr::LOCALHOST, port),
                BindOpts::default()
                    .set_prefix_len(32)
                    .set_is_required(false),
            )?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        // just the default wildcard binds
        assert_eq!(bound_sockets.len(), 2);
        // our requested bind addr is not included because it failed to bind
        assert!(
            !bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        Ok(())
    }

    /// Bind on a default route on an unusable port, but set is_required = false.
    ///
    /// Binding the endpoint succeeds.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_badport_default_notrequired() -> Result {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();

        let ep = Endpoint::builder(presets::Minimal)
            .bind_addr_with_opts(
                (Ipv4Addr::LOCALHOST, port),
                BindOpts::default().set_is_required(false),
            )?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        // just the IPv6 default, but no IPv4 bind at all because we replaced the default
        // with a bind with an unusable port and set it to not be required.
        assert_eq!(bound_sockets.len(), 1);
        assert!(bound_sockets[0].is_ipv6());
        Ok(())
    }

    /// Bind on an unusable port, with is_required = false, and no other transports.
    ///
    /// Binding the endpoint fails with "no valid address available".
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_badport_notrequired_no_other_transports() -> Result {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();

        let res = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .bind_addr_with_opts(
                (Ipv4Addr::LOCALHOST, port),
                BindOpts::default().set_is_required(false),
            )?
            .bind()
            .await;

        assert!(matches!(
            res,
            Err(BindError::CreateQuicEndpoint {
                source: io_error,
                ..
            })
            if io_error.kind() == io::ErrorKind::Other && io_error.to_string() == "no valid address available"
        ));
        Ok(())
    }

    /// Bind with prefix len 0 but set the route as non-default.
    #[tokio::test]
    #[traced_test]
    async fn test_bind_addr_prefix_len_0_not_default() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .bind_addr_with_opts(
                (Ipv4Addr::LOCALHOST, 0),
                BindOpts::default().set_is_default_route(false),
            )?
            .bind()
            .await?;
        let bound_sockets = ep.bound_sockets();
        // The two default wildcard binds plus our additional route (which does not replace the default route
        // because we set is_default_route to false explicitly).
        assert_eq!(bound_sockets.len(), 3);
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert!(
            bound_sockets
                .iter()
                .any(|x| x.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        Ok(())
    }

    #[ignore = "flaky"]
    #[tokio::test]
    #[traced_test]
    async fn connect_via_relay_becomes_direct_and_sends_direct() -> Result {
        let (relay_map, relay_url, _relay_server_guard) = run_relay_server().await?;
        let qlog = Arc::new(QlogFileGroup::from_env(
            "connect_via_relay_becomes_direct_and_sends_direct",
        ));
        let transfer_size = 1_000_000;

        async fn collect_stats(mut events: PathEventStream) -> BTreeMap<TransportAddr, PathStats> {
            let mut stats = BTreeMap::new();
            while let Some(event) = events.next().await {
                if let PathEvent::Closed {
                    remote_addr,
                    last_stats,
                    ..
                } = event
                {
                    stats.insert(remote_addr, *last_stats);
                }
            }
            stats
        }

        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .transport_config(qlog.create("client")?)
            .bind()
            .await?;
        let server = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .transport_config(qlog.create("server")?)
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await?;
        let server_addr = EndpointAddr::new(server.id()).with_relay_url(relay_url);
        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.anyerr()?;
            let conn = incoming.await.anyerr()?;
            let stats_task = tokio::spawn(collect_stats(conn.path_events()));
            let (mut send, mut recv) = conn.accept_bi().await.anyerr()?;
            let msg = recv.read_to_end(transfer_size).await.anyerr()?;
            send.write_all(&msg).await.anyerr()?;
            send.finish().anyerr()?;
            conn.closed().await;
            let stats = stats_task.await.expect("stats task panicked");
            Ok::<_, Error>(stats)
        });

        let conn = client.connect(server_addr, TEST_ALPN).await?;
        let client_stats_task = tokio::spawn(collect_stats(conn.path_events()));
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(&vec![42u8; transfer_size]).await.anyerr()?;
        send.finish().anyerr()?;
        recv.read_to_end(transfer_size).await.anyerr()?;
        conn.close(0u32.into(), b"thanks, bye!");
        client.close().await;
        let client_stats = client_stats_task.await.expect("stats task panicked");
        let server_stats = server_task.await.anyerr()??;

        info!("client stats: {client_stats:#?}");
        info!("server stats: {server_stats:#?}");

        let client_total_relay_tx = client_stats
            .iter()
            .filter(|(remote, _stats)| remote.is_relay())
            .map(|(_, stats)| stats.udp_tx.bytes)
            .sum::<u64>();
        let client_total_relay_rx = client_stats
            .iter()
            .filter(|(remote, _stats)| remote.is_relay())
            .map(|(_, stats)| stats.udp_rx.bytes)
            .sum::<u64>();
        let server_total_relay_tx = server_stats
            .iter()
            .filter(|(remote, _stats)| remote.is_relay())
            .map(|(_, stats)| stats.udp_tx.bytes)
            .sum::<u64>();
        let server_total_relay_rx = server_stats
            .iter()
            .filter(|(remote, _stats)| remote.is_relay())
            .map(|(_, stats)| stats.udp_rx.bytes)
            .sum::<u64>();

        info!(?client_total_relay_tx, "total");
        info!(?client_total_relay_rx, "total");
        info!(?server_total_relay_tx, "total");
        info!(?server_total_relay_rx, "total");

        // We should send/receive only the minorty of traffic via the relay.
        assert!(client_total_relay_tx < transfer_size as u64 / 2);
        assert!(client_total_relay_rx < transfer_size as u64 / 2);
        assert!(server_total_relay_tx < transfer_size as u64 / 2);
        assert!(server_total_relay_rx < transfer_size as u64 / 2);

        Ok(())
    }

    /// Tests that correct logs are emitted when connecting two endpoints with same secret keys to a relay.
    #[tokio::test]
    #[traced_test]
    async fn same_endpoint_id_relay() -> Result {
        let (relay_map, relay_url, _relay_server_guard) = run_relay_server().await?;
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(1u64);
        let secret_key = SecretKey::from_bytes(&rng.random());

        let client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .instrument(error_span!("ep-client"))
            .await?;

        info!("client {}", client.id());

        // bind ep1 and wait until connected to relay.
        let ep1 = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map.clone()))
            .secret_key(secret_key.clone())
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .instrument(error_span!("ep1"))
            .await?;
        info!("ep1 bound {:?}", ep1.id());
        ep1.online().await;
        info!("ep1 online");

        let addr = EndpointAddr::new(secret_key.public()).with_relay_url(relay_url.clone());

        tokio::try_join!(
            async {
                let conn = client.connect(addr.clone(), TEST_ALPN).await?;
                let reason = conn.closed().await;
                assert!(is_application_closed(&reason, 1));
                n0_error::Ok(())
            },
            async {
                let conn = ep1.accept().await.unwrap().await?;
                conn.close(1u32.into(), b"bye");
                n0_error::Ok(())
            }
        )?;
        info!("client connected to ep1");

        // now start second endpoint with same secret key
        let ep2 = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(relay_map))
            .secret_key(secret_key.clone())
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .instrument(error_span!("ep2"))
            .await?;
        info!("ep2 bound {:?}", ep2.id());
        ep2.online().await;
        println!("ep2 online");

        // `online` does not mean that the connection to the home relay was *established*,
        // only that the home relay was *chosen* based on the net report probes.
        // We need to wait for the connection to be established though, to be sure that new packets
        // will be routed to the new endpoint and not to the old endpoint anymore.
        // We don't expose being connected to the home relay on the endpoint currently,
        // so we resort to log assertions.
        // TODO(Frando): Replace once we add a proper API for this.
        let expected_log_line = format!(
            "ep2:endpoint{{id={}}}:relay-actor:active-relay{{url={relay_url}}}:connected: iroh::_events::relay::connected",
            ep2.id().fmt_short()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !logs_contain(&expected_log_line) {
                tokio::time::sleep(Duration::from_millis(10)).await
            }
        })
        .await
        .std_context("relay connection did not establish in time")?;

        tokio::try_join!(
            async {
                let conn = client.connect(addr.clone(), TEST_ALPN).await?;
                let reason = conn.closed().await;
                assert!(is_application_closed(&reason, 1));
                n0_error::Ok(())
            },
            async {
                let conn = ep2.accept().await.unwrap().await?;
                conn.close(1u32.into(), b"bye");
                n0_error::Ok(())
            }
        )?;
        println!("client connected to ep2");

        // assert that ep1 did not receive a connection
        assert!(now_or_never(ep1.accept()).is_none());

        // We assert that we get the warn log once for endpoint 1, and not at all for endpoint 2.
        logs_assert(|logs| {
            let expected_line = |line: &str| {
                line.contains("WARN") && line.contains("Another endpoint connected with the same endpoint id. No more messages will be received")
            };
            let count_line_ep1 = logs
                .iter()
                .filter(|line| line.contains(":ep1:") && expected_line(line))
                .count();
            let count_line_ep2 = logs
                .iter()
                .filter(|line| line.contains(":ep2:") && expected_line(line))
                .count();
            if count_line_ep1 == 1 && count_line_ep2 == 0 {
                Ok(())
            } else {
                Err("Logs don't match expectations".to_string())
            }
        });
        tokio::join!(ep1.close(), ep2.close(), client.close());
        Ok(())
    }

    fn is_application_closed(close_reason: &ConnectionError, code: u32) -> bool {
        matches!(
            close_reason,
            ConnectionError::ApplicationClosed(f) if f.error_code ==code.into()
        )
    }

    #[tokio::test]
    #[traced_test]
    async fn test_closed_endpoint_behaviour() -> Result {
        // create endpoint
        // call endpoint.close
        // ensure methods behave in the expected way
        info!("Creating endpoint");
        let ep = Endpoint::builder(presets::N0).bind().await?;
        let closed = ep.closed();
        info!("Closing endpoint");
        let now = Instant::now();
        ep.close().await;
        info!("Endpoint closed in {:?}", now.elapsed());

        // Assert that the `closed` cancellation token is now cancelled
        assert_eq!(now_or_never(closed), Some(()));

        info!("Set ALPNS fails silently");
        ep.set_alpns(vec![b"test".into()]);

        info!("Insert Relay returns None");
        let relay_config = crate::defaults::staging::default_na_east_relay();
        assert!(
            ep.insert_relay("localhost:300".parse()?, Arc::new(relay_config))
                .await
                .is_none()
        );

        info!("Remove Relay returns None");
        assert!(ep.remove_relay(&"localhost:300".parse()?).await.is_none());

        info!("Connecting");
        let mut rng = ChaCha8Rng::seed_from_u64(41);
        let ep_id = SecretKey::from_bytes(&rng.random()).public();

        // should likely be an error that states that the
        // endpoint is closed instead:
        if let ConnectError::Connect { source, .. } = ep.connect(ep_id, b"test").await.unwrap_err()
        {
            assert!(matches!(
                source,
                ConnectWithOptsError::EndpointClosed { .. }
            ));
        } else {
            panic!("unexpected error for connect");
        }

        info!("Accepting!");
        assert!(ep.accept().await.is_none());

        // this should work
        info!("Addr: {:?}", ep.addr());

        // create watchers to verify they terminate after the endpoint is dropped.
        let mut addrs = ep.watch_addr().stream();

        #[cfg(feature = "unstable-net-report")]
        let mut net_reports = {
            let net_reports = ep.net_report().stream();

            // returns None
            let net_report = ep.net_report().get();
            info!("last Net report {net_report:?}");
            net_reports
        };

        // this should work
        let sockets = ep.bound_sockets();
        info!("Sockets: {sockets:?}");

        // these should return errors
        assert!(ep.dns_resolver().is_err());
        assert!(ep.address_lookup().is_err());

        #[cfg(feature = "metrics")]
        {
            // this should work
            let metrics = ep.metrics();
            info!("Metrics: {metrics:?}");
        }

        // this should return none
        assert!(ep.remote_info(ep_id).await.is_none());

        // this should fail silently
        ep.network_change().await;

        // this should fail silently
        ep.set_user_data_for_address_lookup(Some(
            UserData::try_from("TEST".to_string()).expect("valid string"),
        ));
        drop(ep);
        // now that the endpoint is dropped, all watchers should terminate.
        tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(addr) = addrs.next().await {
                info!("Addrs stream: {addr:?}");
            }

            #[cfg(feature = "unstable-net-report")]
            while let Some(net_report) = net_reports.next().await {
                info!("Net report stream: {net_report:?}");
            }
        })
        .await
        .expect("watchers not closed");

        info!("Done!");
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_closed_endpoint_unpolled_accept_fut() -> Result {
        info!("Creating endpoint");
        let ep = Endpoint::builder(presets::N0).bind().await?;

        info!("Get accept future");
        let accept_fut = ep.accept();

        info!("Closing endpoint");
        let now = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), ep.close())
            .await
            .expect("Endpoint closes in a reasonable time");
        info!("Endpoint closed in {:?}", now.elapsed());

        info!("Accept future returns None after the endpoint has closed");
        let incoming = accept_fut.await;
        assert!(incoming.is_none());
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_closed_endpoint_polled_accept_fut() -> Result {
        info!("Creating endpoint");
        let ep = Endpoint::builder(presets::N0).bind().await?;

        info!("Run an accept task");
        let ep2 = ep.clone();
        let accept_task = tokio::spawn(async move {
            info!("Waiting on Accept");
            let res = ep2.accept().await;
            info!("Accept await has returned");
            res
        });

        // Try to ensure the accept future is polled at least once.
        tokio::time::sleep(Duration::from_millis(10)).await;

        info!("Closing the endpoint");
        tokio::time::timeout(Duration::from_secs(5), ep.close())
            .await
            .expect("Endpoint closes in a reasonable time");
        info!("Endpoint closed");

        info!("Await the accept task");
        let incoming = accept_task.await.expect("accept task panicked");
        assert!(incoming.is_none());

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_endpoint_online_add_relay() -> Result {
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(RelayMap::empty()))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        // should not come online without relays.
        let res = tokio::time::timeout(Duration::from_millis(500), ep.online()).await;
        assert!(res.is_err());

        // should come online after a relay is added.
        let (relay_map, relay_url, _relay_server_guard) = run_relay_server().await?;
        ep.insert_relay(relay_url.clone(), relay_map.get(&relay_url).unwrap())
            .await;
        let res = tokio::time::timeout(Duration::from_millis(1000), ep.online()).await;
        assert!(res.is_ok());

        // online should still return after endpoint close, if the endpoint was last online
        let ep_clone = ep.clone();
        let task = tokio::task::spawn(async move {
            tokio::time::timeout(Duration::from_millis(500), ep_clone.online()).await
        });
        ep.close().await;
        let res = task.await.unwrap();
        assert!(res.is_ok());
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_endpoint_online_close() -> Result {
        let ep = Endpoint::bind(presets::Minimal).await?;
        // should not come online without relays.
        let res = tokio::time::timeout(Duration::from_millis(500), ep.online()).await;
        assert!(res.is_err());

        // online should remain pending after the endpoint is closed.
        let ep_clone = ep.clone();
        let task = tokio::task::spawn(async move {
            tokio::time::timeout(Duration::from_millis(500), ep_clone.online()).await
        });
        ep.close().await;
        let res = task.await.unwrap();
        assert!(res.is_err());
        Ok(())
    }

    /// Verifies that an endpoint configured with [`RelayConfig::with_auth_token`]
    /// is admitted to a relay whose access control checks the token only when
    /// the token matches.
    #[tokio::test]
    #[traced_test]
    async fn test_endpoint_relay_auth_token() -> Result {
        const TOKEN: &str = "valid-token";

        /// Admits a connection only if it carries the expected auth token.
        #[derive(Debug)]
        struct TokenAccess(&'static str);

        impl iroh_relay::server::AccessControl for TokenAccess {
            async fn on_connect(&self, request: &iroh_relay::server::ClientRequest) -> Access {
                if request.auth_token().as_deref() == Some(self.0) {
                    Access::Allow
                } else {
                    Access::Deny { reason: None }
                }
            }
        }

        let access = Arc::new(TokenAccess(TOKEN));
        let (_relay_map, relay_url, _guard) = run_relay_server_with_access(false, access).await?;

        // Wrong token: the connection attempt fails and last_error reports
        // the relay-side denial.
        let bad_map: RelayMap = RelayConfig::new(relay_url.clone(), None)
            .with_auth_token("wrong-token")
            .into();
        let bad_ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(bad_map))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        let mut stream = bad_ep.home_relay_status().stream();
        let auth_err: String = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(status) = stream.next().await {
                if let Some(err) = status.iter().filter_map(|s| s.last_error()).next() {
                    return format!("{err:#}");
                }
            }
            panic!("home relay stream ended");
        })
        .await
        .std_context("waiting for auth error")?;
        assert!(
            auth_err.contains("not authorized"),
            "expected 'not authorized' in error, got: {auth_err}"
        );

        // Correct token: the endpoint reaches the connected state.
        let good_map: RelayMap = RelayConfig::new(relay_url, None)
            .with_auth_token(TOKEN)
            .into();
        let good_ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(good_map))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        tokio::time::timeout(Duration::from_secs(5), good_ep.online())
            .await
            .std_context("waiting for endpoint to come online")?;

        Ok(())
    }

    /// stillfail: a token given again for a relay already dialed (its config inserted again, as a renewed token is)
    /// is the one its next dial presents: an endpoint refused for its old token comes online with the new one.
    #[tokio::test]
    #[traced_test]
    async fn test_endpoint_relay_auth_token_renewed() -> Result {
        const TOKEN: &str = "renewed-token";

        #[derive(Debug)]
        struct TokenAccess(&'static str);

        impl iroh_relay::server::AccessControl for TokenAccess {
            async fn on_connect(&self, request: &iroh_relay::server::ClientRequest) -> Access {
                if request.auth_token().as_deref() == Some(self.0) {
                    Access::Allow
                } else {
                    Access::Deny { reason: None }
                }
            }
        }

        let (_relay_map, relay_url, _guard) =
            run_relay_server_with_access(false, Arc::new(TokenAccess(TOKEN))).await?;
        let stale: RelayMap = RelayConfig::new(relay_url.clone(), None)
            .with_auth_token("stale-token")
            .into();
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Custom(stale))
            .ca_tls_config(CaTlsConfig::insecure_skip_verify())
            .bind()
            .await?;
        let mut stream = ep.home_relay_status().stream();
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(status) = stream.next().await {
                if status.iter().any(|s| s.last_error().is_some()) {
                    return;
                }
            }
            panic!("home relay stream ended");
        })
        .await
        .std_context("waiting for the stale token to be refused")?;

        ep.insert_relay(
            relay_url.clone(),
            Arc::new(RelayConfig::new(relay_url, None).with_auth_token(TOKEN)),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(20), ep.online())
            .await
            .std_context("waiting for the renewed token to be taken")?;
        Ok(())
    }
}

