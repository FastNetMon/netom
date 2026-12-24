use atomic_enum::atomic_enum;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use log::{debug, error, info, warn};
//use roto::types::{builtin::{explode_announcements, explode_withdrawals, BytesRecord, FreshRouteContext, NlriStatus, PeerId, PeerRibType, Provenance, RouteContext}, lazyrecord_types::BgpUpdateMessage};

/// RFC 7854 BMP processing.
///
/// This module includes a BMP state machine and handling of cases defined in
/// RFC 7854 such as issuing withdrawals on receipt of a Peer Down
/// Notification message, and also extracts routes from Route Monitoring
/// messages.
///
/// # Known Issues
///
/// Unfortunately at present these are mixed together. Callers who want to
/// extract different properties of a Route Monitoring message or store it in
/// a different form cannot currently re-use this code.
///
/// The route extraction, storage and issuance of withdrawals should be
/// extracted from the state machine itself to higher level code that uses the
/// state machine.
///
/// Also, while some common logic has been extracted from the different state
/// handling enum variant code, some duplicate or almost duplicate code remains
/// such as the implementation of `fn get_peer_config()`. Duplicate code could
/// lead to fixes in one place and not in another which should be avoided be
/// factoring the common code out.
use inetnum::addr::Prefix;
use inetnum::asn::Asn;
use rotonda_store::prefix_record::RouteStatus;
use routecore::bgp::fsm::session;
use routecore::bmp::message::InformationTlvIter;
use routecore::{
    bgp::nlri::afisafi::IsPrefix,
    bgp::nlri::afisafi::Nlri,
    bgp::nlri::common::PathId,
    bgp::{
        message::{
            open::{Capabilities, CapabilityType},
            SessionConfig, UpdateMessage,
        },
        types::AfiSafiType,
        workshop::route::RouteWorkshop,
    },
    bmp::message::{
        InformationTlvType, InitiationMessage, Message as BmpMsg,
        PeerDownNotification, PeerUpNotification, PerPeerHeader, RibType,
        RouteMonitoring, StatisticsReport,
    },
};
//use roto::types::builtin::ingress::IngressId;

use smallvec::SmallVec;

use std::{
    collections::{
        hash_map::{DefaultHasher, Keys},
        BTreeSet, HashMap, HashSet,
    },
    hash::{Hash, Hasher},
    io::Read,
    net::IpAddr,
    ops::ControlFlow,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::ingress::IngressId;
use crate::units::bmp_tcp_out::{
    extended_next_hop_tuples, ENH_IPV4_UNICAST_IPV6,
};
use crate::{
    common::{
        routecore_extra::{
            encode_addpath_families_for_bmp_rib, generate_alternate_config,
            session_config_for_bmp_rib,
        },
        status_reporter::AnyStatusReporter,
    },
    ingress,
    payload::{Payload, RouterId, Update},
    roto_runtime::types::{
        explode_announcements, explode_withdrawals, PeerId, PeerRibType,
    },
};

use super::{
    metrics::BmpStateMachineMetrics,
    processing::{MessageType, ProcessingResult},
    states::{
        dumping::Dumping, initiating::Initiating, terminated::Terminated,
        updating::Updating,
    },
    status_reporter::{BmpStateMachineStatusReporter, UpdateReportMessage},
};

//use octseq::Octets;
use routecore::Octets;

/// Fields shared by policy views of a peer. Callers check the address
/// separately so a misaddressed notification can be recognised.
fn same_peer_scope(
    a: &PerPeerHeader<Bytes>,
    b: &PerPeerHeader<Bytes>,
) -> bool {
    a.peer_type() == b.peer_type()
        && a.distinguisher() == b.distinguisher()
        && a.asn() == b.asn()
        && a.bgp_id() == b.bgp_id()
}

/// Extract the 8-byte route distinguisher from a parsed BMP per-peer header.
///
/// `PerPeerHeader::distinguisher()` returns a slice that, per RFC 7854 and
/// the routecore parser, is always exactly 8 bytes. We defend against a
/// future routecore change or an unforeseen parser path by logging and
/// returning a zero distinguisher rather than panicking — the caller never
/// holds enough context to recover from a parser invariant break, and a DoS
/// via panic on a single malformed peer is worse than a misindexed peer.
fn pph_distinguisher_bytes<T: AsRef<[u8]>>(
    pph: &PerPeerHeader<T>,
) -> [u8; 8] {
    <[u8; 8]>::try_from(pph.distinguisher()).unwrap_or_else(|_| {
        warn!(
            "BMP per-peer header distinguisher is {} bytes, expected 8; \
             falling back to zero distinguisher",
            pph.distinguisher().len()
        );
        [0u8; 8]
    })
}

/// Apply `f` to the value bytes of the first capability of type `typ` found
/// in a wire-format BGP capability blob (the concatenation produced by
/// `BgpOpen::capabilities_as_vec`). Returns `None` if the capability is
/// absent — every caller is best-effort.
fn with_capability_value<R>(
    caps: &[u8],
    typ: CapabilityType,
    f: impl FnOnce(&[u8]) -> Option<R>,
) -> Option<R> {
    let caps = Capabilities(caps);
    let cap = caps.iter().find(|c| c.typ() == typ)?;
    f(cap.value())
}

/// Read the leading 1-octet-length-prefixed UTF-8 string from a capability
/// value. Shared by the FQDN capability (73,
/// draft-walton-bgp-hostname-capability — `hostname_len | hostname |
/// domain_len | domain`, we take just the hostname) and the Software
/// Version capability (75, draft-abraitis — `version_len | version`).
fn first_len_prefixed_string(value: &[u8]) -> Option<String> {
    let len = *value.first()? as usize;
    let s = value.get(1..1 + len)?;
    if s.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(s).into_owned())
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct EoRProperties {
    pub afi_safi: AfiSafiType,
    pub post_policy: bool, // post-policy if 1, or pre-policy if 0
    pub adj_rib_out: bool, // rfc8671: adj-rib-out if 1, adj-rib-in if 0
}

impl EoRProperties {
    pub fn new<T: AsRef<[u8]>>(
        pph: &PerPeerHeader<T>,
        afi_safi: AfiSafiType,
    ) -> Self {
        EoRProperties {
            afi_safi,
            post_policy: pph.is_post_policy(),
            adj_rib_out: pph.adj_rib_type() == RibType::AdjRibOut,
        }
    }
}

// TODO Remove
#[allow(dead_code)]
#[derive(Clone)]
pub struct PeerDetails {
    peer_bgp_id: [u8; 4],
    peer_distinguisher: [u8; 8],
    peer_rib_type: RibType,
    peer_id: PeerId,
}

#[derive(Clone)]
pub struct PeerState {
    /// The settings needed to correctly parse BMP UPDATE messages sent
    /// for this peer.
    pub session_config: SessionConfig,

    /// Did the peer advertise the GracefulRestart capability in its BGP OPEN message?
    // Luuk: I don't think GR and EoR are related in this way here.
    pub eor_capable: bool,

    /// The set of End-of-RIB markers that we expect to see for this peer,
    /// based on received Peer Up Notifications.
    pub pending_eors: HashSet<EoRProperties>,

    pub peer_details: PeerDetails,

    pub ingress_id: ingress::IngressId,

    /// True if this entry was synthesized by the rib_type/policy-flag
    /// workaround in `route_monitoring()` (no exact-PPH PeerUp was
    /// observed). Such entries must be cleaned up on PeerDown for the
    /// original peer, otherwise their ingress and any routes stored
    /// under it leak.
    pub synthesized: bool,

    /// ADD-PATH (RFC 7911) path-children of this peer: one child
    /// `IngressId` per distinct path id seen announced on this session,
    /// lazily minted (`IngressType::BgpPath`, `parent_ingress` = this
    /// peer's `ingress_id`). The RIB stores each path's route under the
    /// child mui, keeping (prefix, mui) unique per path. Teardown must
    /// disconnect and withdraw these together with the peer itself.
    pub path_children: HashMap<PathId, ingress::IngressId>,
    /// Mints since this peer came up, to amortise the `path_children` prune.
    pub path_children_minted: usize,
}

impl std::fmt::Debug for PeerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerState")
            .field("session_config", &self.session_config)
            .field("pending_eors", &self.pending_eors)
            .finish()
    }
}

/// RFC 7854 BMP state machine.
///
/// Allowed transitions:
///
/// ```text
/// Initiating -> Dumping -> Updating -> Terminated
///                │                        ▲
///                └────────────────────────┘
/// ```
///
/// See: <https://datatracker.ietf.org/doc/html/rfc7854#section-3.3>
#[derive(Debug)]
pub enum BmpState {
    Initiating(BmpStateDetails<Initiating>),
    Dumping(BmpStateDetails<Dumping>),
    Updating(BmpStateDetails<Updating>),
    Terminated(BmpStateDetails<Terminated>),
    _Aborted(ingress::IngressId, Arc<RouterId>),
}

// Rust enums with fields cannot have custom discriminant values assigned to them so we have to use separate
// constants or another enum instead, or use something like https://crates.io/crates/discrim. See also:
//   - https://internals.rust-lang.org/t/pre-rfc-enum-from-integer/6348/23
//   - https://github.com/rust-lang/rust/issues/60553
#[atomic_enum]
#[derive(Default, PartialEq, Eq, Hash)]
pub enum BmpStateIdx {
    #[default]
    Initiating = 0,
    Dumping = 1,
    Updating = 2,
    Terminated = 3,
    Aborted = 4,
}

impl Default for AtomicBmpStateIdx {
    fn default() -> Self {
        Self::new(Default::default())
    }
}

impl std::fmt::Display for BmpStateIdx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BmpStateIdx::Initiating => write!(f, "Initiating"),
            BmpStateIdx::Dumping => write!(f, "Dumping"),
            BmpStateIdx::Updating => write!(f, "Updating"),
            BmpStateIdx::Terminated => write!(f, "Terminated"),
            BmpStateIdx::Aborted => write!(f, "Aborted"),
        }
    }
}

#[derive(Debug)]
pub struct BmpStateDetails<T>
where
    BmpState: From<BmpStateDetails<T>>,
{
    pub ingress_id: ingress::IngressId,
    pub router_id: Arc<String>,
    pub status_reporter: Arc<BmpStateMachineStatusReporter>,
    pub ingress_register: Arc<ingress::Register>,
    pub details: T,
}

impl BmpState {
    fn peer_states(&self) -> Option<&PeerStates> {
        match self {
            Self::Dumping(s) => Some(&s.details.peer_states),
            Self::Updating(s) => Some(&s.details.peer_states),
            _ => None,
        }
    }

    pub(in crate::units::bmp_tcp_in) fn peer_state_count(&self) -> usize {
        self.peer_states().map_or(0, |p| p.0.len())
    }

    /// Evidence to refresh the speaker's snapshot, never authority to
    /// delete a guessed peer. Policy siblings share a logical identity.
    pub(in crate::units::bmp_tcp_in) fn reconciliation_reason(
        &self,
        msg: &BmpMsg<Bytes>,
        detect_replacements: bool,
    ) -> Option<super::super::reconciliation::Reason> {
        use super::super::reconciliation::Reason;
        let (pph, reason) = match msg {
            BmpMsg::PeerDownNotification(m) => {
                let pph = m.per_peer_header();
                // Some exporters report :: when the link-local address
                // disappears. A repeated Down for a policy view is normal.
                if pph.address()
                    != IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                {
                    return None;
                }
                (pph, Reason::MisaddressedPeerDown)
            }
            BmpMsg::PeerUpNotification(m) if detect_replacements => {
                let pph = m.per_peer_header();
                if !matches!(pph.address(), IpAddr::V6(a) if a.is_unicast_link_local())
                {
                    return None;
                }
                (pph, Reason::PossibleReplacement)
            }
            _ => return None,
        };

        // A matching address in any policy view takes precedence, even
        // when another parallel peer also shares the same scope.
        let address = pph.address();
        let mut candidate = false;
        for peer in self.peer_states()?.0.keys() {
            if !same_peer_scope(peer, &pph) {
                continue;
            }
            let live = peer.address();
            if live == address {
                return None;
            }
            candidate |=
                matches!(live, IpAddr::V6(a) if a.is_unicast_link_local());
        }
        candidate.then_some(reason)
    }

    pub fn ingress_id(&self) -> ingress::IngressId {
        match self {
            BmpState::Initiating(v) => v.ingress_id,
            BmpState::Dumping(v) => v.ingress_id,
            BmpState::Updating(v) => v.ingress_id,
            BmpState::Terminated(v) => v.ingress_id,
            BmpState::_Aborted(ingress_id, _) => *ingress_id,
        }
    }

    pub fn router_id(&self) -> Arc<String> {
        match self {
            BmpState::Initiating(v) => v.router_id.clone(),
            BmpState::Dumping(v) => v.router_id.clone(),
            BmpState::Updating(v) => v.router_id.clone(),
            BmpState::Terminated(v) => v.router_id.clone(),
            BmpState::_Aborted(_, router_id) => router_id.clone(),
        }
    }

    pub fn state_idx(&self) -> BmpStateIdx {
        match self {
            BmpState::Initiating(_) => BmpStateIdx::Initiating,
            BmpState::Dumping(_) => BmpStateIdx::Dumping,
            BmpState::Updating(_) => BmpStateIdx::Updating,
            BmpState::Terminated(_) => BmpStateIdx::Terminated,
            BmpState::_Aborted(_, _) => BmpStateIdx::Aborted,
        }
    }

    pub fn status_reporter(
        &self,
    ) -> Option<Arc<BmpStateMachineStatusReporter>> {
        match self {
            BmpState::Initiating(v) => Some(v.status_reporter.clone()),
            BmpState::Dumping(v) => Some(v.status_reporter.clone()),
            BmpState::Updating(v) => Some(v.status_reporter.clone()),
            BmpState::Terminated(v) => Some(v.status_reporter.clone()),
            BmpState::_Aborted(_, _) => None,
        }
    }

    /// Run `PeerStates::disconnect_into_register` for the current state.
    /// Returns empty for states that hold no peers (Initiating, Terminated,
    /// _Aborted). Terminated is intentionally empty: the terminate() handlers
    /// in Dumping/Updating already ran this cleanup before transitioning, so
    /// calling it again from the TCP-drop path in router_handler would be a
    /// no-op on an empty map.
    pub fn disconnect_into_register(
        &self,
        register: &ingress::Register,
    ) -> Vec<(ingress::IngressId, Option<ingress::IngressInfo>)> {
        match self {
            BmpState::Dumping(v) => {
                v.details.peer_states.disconnect_into_register(register)
            }
            BmpState::Updating(v) => {
                v.details.peer_states.disconnect_into_register(register)
            }
            BmpState::Initiating(_)
            | BmpState::Terminated(_)
            | BmpState::_Aborted(_, _) => Vec::new(),
        }
    }
}

impl<T> std::hash::Hash for BmpStateDetails<T>
where
    BmpState: From<BmpStateDetails<T>>,
{
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.ingress_id.hash(state);
    }
}

impl<T> BmpStateDetails<T>
where
    BmpState: From<BmpStateDetails<T>>,
{
    pub fn mk_invalid_message_result<U: Into<String>>(
        self,
        err: U,
        known_peer: Option<bool>,
        msg_bytes: Option<Bytes>,
    ) -> ProcessingResult {
        ProcessingResult::new(
            MessageType::InvalidMessage {
                err: err.into(),
                known_peer,
                msg_bytes,
            },
            self.into(),
        )
    }

    pub fn mk_other_result(self) -> ProcessingResult {
        ProcessingResult::new(MessageType::Other, self.into())
    }

    pub fn mk_routing_update_result(
        self,
        update: Update,
    ) -> ProcessingResult {
        ProcessingResult::new(
            MessageType::RoutingUpdate { update, raw: None },
            self.into(),
        )
    }

    /// As [`mk_routing_update_result`], additionally carrying the verbatim
    /// message bytes for the bmp-out fastpath.
    pub fn mk_routing_update_result_with_raw(
        self,
        update: Update,
        raw: Option<Update>,
    ) -> ProcessingResult {
        ProcessingResult::new(
            MessageType::RoutingUpdate { update, raw },
            self.into(),
        )
    }

    pub fn mk_final_routing_update_result(
        next_state: BmpState,
        update: Update,
    ) -> ProcessingResult {
        ProcessingResult::new(
            MessageType::RoutingUpdate { update, raw: None },
            next_state,
        )
    }

    pub fn mk_state_transition_result(
        prev_state: BmpStateIdx,
        next_state: BmpState,
    ) -> ProcessingResult {
        if let Some(status_reporter) = next_state.status_reporter() {
            status_reporter.change_state(
                next_state.router_id(),
                prev_state,
                next_state.state_idx(),
            );
        }

        ProcessingResult::new(MessageType::StateTransition, next_state)
    }
}

pub trait Initiable {
    /// Set the initiating's sys name.
    fn set_information_tlvs(
        &mut self,
        sys_name: String,
        sys_desc: String,
        sys_extra: Vec<String>,
    );
}

impl<T> BmpStateDetails<T>
where
    T: Initiable,
    BmpState: From<BmpStateDetails<T>>,
{
    pub fn initiate<Octs: Octets>(
        mut self,
        msg: InitiationMessage<Octs>,
    ) -> ProcessingResult {
        // https://datatracker.ietf.org/doc/html/rfc7854#section-4.3
        //    "The initiation message consists of the common
        //     BMP header followed by two or more Information
        //     TLVs (Section 4.4) containing information about
        //     the monitored router.  The sysDescr and sysName
        //     Information TLVs MUST be sent, any others are
        //     optional."
        let sys_name = msg
            .information_tlvs()
            .filter(|tlv| tlv.typ() == InformationTlvType::SysName)
            .map(|tlv| String::from_utf8_lossy(tlv.value()).into_owned())
            .collect::<Vec<_>>()
            .join("|");

        if sys_name.is_empty() {
            warn!(
                "Invalid BMP InitiationMessage: \
                Missing or empty sysName Information TLV"
            );
        }
        let sys_desc = msg
            .information_tlvs()
            .filter(|tlv| tlv.typ() == InformationTlvType::SysDesc)
            .map(|tlv| String::from_utf8_lossy(tlv.value()).into_owned())
            .collect::<Vec<_>>()
            .join("|");

        let extra = msg
            .information_tlvs()
            .filter(|tlv| tlv.typ() == InformationTlvType::String)
            .map(|tlv| String::from_utf8_lossy(tlv.value()).into_owned())
            .collect::<Vec<_>>();

        self.details.set_information_tlvs(sys_name, sys_desc, extra);
        self.mk_other_result()
    }
}

pub trait PeerAware {
    /// Remember this peer and the configuration we will need to use later to
    /// correctly parse and interpret subsequent messages for this peer. EOR
    /// is an abbreviation of End-of-RIB [1].
    ///
    /// Returns a tuple of
    ///   * a boolean which if true signals the configuration was recorded, false if configuration
    ///     for the peer already exists.
    ///   * optionally an `IngressId`, if a peer was found in the Ingress registry (i.e. this is a
    ///     reconnecting peer).
    ///
    /// [1]: https://datatracker.ietf.org/doc/html/rfc4724#section-2
    #[allow(clippy::too_many_arguments)] // XXX this will go with the refactor anyway
    fn add_peer_config(
        &mut self,
        pph: PerPeerHeader<Bytes>,
        config: SessionConfig,
        eor_capable: bool,
        local_capabilities: Vec<u8>,
        remote_capabilities: Vec<u8>,
        local_addr: IpAddr,
        local_asn: Option<Asn>,
        ingress_register: Arc<ingress::Register>,
        bmp_ingress_id: ingress::IngressId,
        tlv_iter: InformationTlvIter,
    ) -> (bool, Option<IngressId>);

    #[allow(dead_code)]
    fn get_peers(&self) -> Keys<'_, PerPeerHeader<Bytes>, PeerState>;

    /// Remove every remaining PeerState whose peer identity matches
    /// `pph` (same peer_type/distinguisher/address/asn/bgp_id, only the
    /// peer flags differ). Used by `peer_down` to reap every view of a
    /// logical peer, including synthesized clones produced by the
    /// rib_type/policy-flag workaround in `route_monitoring()`.
    fn remove_peer_identity_siblings(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Vec<PeerState>;

    fn update_peer_config(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        config: SessionConfig,
    ) -> bool;

    /// Get a reference to a previously inserted configuration.
    fn get_peer_config(
        &self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Option<&SessionConfig>;

    /// Find any previously-seen PPH that matches the given one in peer identity
    /// (peer_type, distinguisher, address, asn, bgp_id) but may differ in
    /// L/A/O policy bits. Used to synthesize a missing PeerState when the
    /// router sends RouteMonitoring with policy bits the original PeerUp
    /// didn't have — works in both directions (PeerUp pre→RouteMon post and
    /// PeerUp post→RouteMon pre).
    fn find_sibling_pph(
        &self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Option<PerPeerHeader<Bytes>>;

    /// Copy over all we know from one (existing) entry to a new one, for a given ingress_id.
    ///
    /// This is used when get_peer_config returns no known config for a RouteMon message and we
    /// retry with the Peer Flags field set to all zeroes.
    fn add_cloned_peer_config(
        &mut self,
        source_pph: &PerPeerHeader<Bytes>,
        dst_pph: &PerPeerHeader<Bytes>,
        ingress_id: IngressId,
    ) -> bool;

    fn get_peer_ingress_id(
        &self,
        _pph: &PerPeerHeader<Bytes>,
    ) -> Option<ingress::IngressId>;

    /// Resolve — lazily minting if needed — the ADD-PATH path-child ingress
    /// for `(peer, path_id)`. Returns the child id and whether a fresh
    /// register entry was minted (`false` on a map hit or a reclaimed
    /// Disconnected child). `None` when the peer itself is unknown.
    fn get_or_create_path_child(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        path_id: PathId,
        register: &Arc<ingress::Register>,
    ) -> Option<(ingress::IngressId, bool)>;

    /// Look up the existing path-child for `(peer, path_id)`. Never mints:
    /// a withdrawal for a never-announced path id has nothing to withdraw.
    fn get_path_child(
        &self,
        pph: &PerPeerHeader<Bytes>,
        path_id: PathId,
    ) -> Option<ingress::IngressId>;

    fn is_peer_eor_capable(&self, pph: &PerPeerHeader<Bytes>)
        -> Option<bool>;

    fn add_pending_eor(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        afi_safi: AfiSafiType,
    ) -> usize;

    /// Remove previously recorded pending End-of-RIB note for a peer.
    ///
    /// Returns true if the configuration removed was the last one, i.e. this
    /// is the end of the initial table dump, false otherwise.
    fn remove_pending_eor(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        afi_safi: AfiSafiType,
    ) -> bool;

    fn num_pending_eors(&self) -> usize;

    /// Throttle bookkeeping for RouteMonitoring messages whose peer has no
    /// observed PeerUp. See [`PeerStates::note_unknown_peer`].
    fn note_unknown_peer(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        now: Instant,
        summary_interval: Duration,
    ) -> UnknownPeerLog;
}

impl<T> BmpStateDetails<T>
where
    T: PeerAware,
    BmpState: From<BmpStateDetails<T>>,
{
    pub fn peer_up(
        mut self,
        msg: PeerUpNotification<Bytes>,
    ) -> ProcessingResult {
        let pph = msg.per_peer_header();
        let config = msg.session_config();

        // Will this peer send End-of-RIB?
        // LH: as mentioned elsewhere, I do not think the GR capability
        // for this _peer_ relates to whether or not the _BMP process on the
        // router_ will send an EoR after dumping.
        let eor_capable = msg
            .bgp_open_rcvd()
            .capabilities()
            .any(|cap| cap.typ() == CapabilityType::GracefulRestart);

        let (local_capabilities, remote_capabilities) = {
            let (sent, rcvd) = msg.bgp_open_sent_rcvd();
            (sent.capabilities_as_vec(), rcvd.capabilities_as_vec())
        };

        // Local end of the BGP session (the monitored router's own address
        // for this peering). The peer/remote end lives in the PPH.
        let local_addr = msg.local_address();

        // The monitored router's own ASN, from the OPEN it sent. The
        // per-peer header carries only the remote ASN, so this is the only
        // place the local end of a monitored session is observable — and
        // without it the RIB cannot tell an IBGP route from an EBGP one for
        // best-path step d (RFC 4271 9.1.2.2).
        let local_asn = Some(msg.bgp_open_sent().my_asn());

        let tlv_iter = msg.information_tlvs();

        let (peer_added, existing_peer_ingress_id) =
            self.details.add_peer_config(
                pph,
                config,
                eor_capable,
                local_capabilities,
                remote_capabilities,
                local_addr,
                local_asn,
                self.ingress_register.clone(),
                self.ingress_id,
                tlv_iter,
            );
        if !peer_added {
            // This is unexpected. How can we already have an entry in
            // the map for a peer which is currently up (i.e. we have
            // already seen a PeerUpNotification for the peer but have
            // not seen a PeerDownNotification for the same peer)?
            debug!("peer is already up! returning from peer_up() in BMP fsm");
            return self.mk_invalid_message_result(
                format!(
                    "PeerUpNotification received for peer that is already 'up': {}",
                    msg.per_peer_header()
                ),
                Some(true),
                Some(Bytes::copy_from_slice(msg.as_ref())),
            );
        }

        // TODO: pass the peer up message to the status reporter so that it can log/count/capture anything of interest
        // and not just what we pass it here, e.g. what information TLVs were sent with the peer up, which capabilities
        // did the peer announce support for, etc?
        self.status_reporter
            .peer_up(self.router_id.clone(), eor_capable);

        if let Some(existing_peer_ingress_id) = existing_peer_ingress_id {
            self.mk_routing_update_result(Update::IngressReappeared(
                existing_peer_ingress_id,
            ))
        } else {
            self.mk_other_result()
        }
    }

    pub fn peer_down(
        mut self,
        msg: PeerDownNotification<Bytes>,
    ) -> ProcessingResult {
        // Compatibility Note: RFC-7854 doesn't seem to indicate that a Peer
        // Down Notification has a Per Peer Header, but if it doesn't how can
        // we know which peer of the remote has gone down? Also, we see the
        // Per Peer Header attached to Peer Down Notification BMP messages in
        // packet captures so it seems that it is indeed sent.
        let pph = msg.per_peer_header();

        // We have to grab these before we remove the peer.
        //let withdrawals = self.mk_withdrawals_for_peers_routes(&pph);
        //let withdrawals = vec![];

        let removed_peers = self.details.remove_peer_identity_siblings(&pph);
        if !removed_peers.is_empty() {
            // Why the router's BGP session went down, recorded on each view
            // of the peer so /bgp/neighbors and /ingresses can report it.
            let last_down =
                super::peer_down::peer_down_info(&msg, Utc::now());
            self.status_reporter.peer_down_notification(
                self.router_id.clone(),
                last_down.reason,
            );

            // Reap every PeerState that shares this peer's identity. The
            // rib_type/policy-flag workaround in route_monitoring() can
            // create entries keyed on a synthesized post-policy PPH alongside
            // the original pre-policy PPH (or vice versa). Whichever flavor
            // of PPH the PeerDown carries, every view of this logical peer
            // must come down - otherwise FSM map entries leak, ingress_ids
            // leak in the global register, and routes stored under those
            // ingresses are never withdrawn.

            self.status_reporter.routing_update(UpdateReportMessage {
                router_id: self.router_id.clone(),
                n_new_prefixes: 0,        // no new prefixes
                n_valid_announcements: 0, // no new announcements
                n_valid_withdrawals: 0,   // no new withdrawals
                n_stored_prefixes: 0, // zero because we just removed all stored prefixes for this peer
                n_invalid_announcements: 0,
                n_invalid_withdrawals: 0,
                last_invalid_announcement: None,
                last_invalid_withdrawal: None,
            });

            for peer in removed_peers.iter().filter(|peer| !peer.synthesized)
            {
                self.status_reporter.peer_down(
                    self.router_id.clone(),
                    Some(peer.eor_capable),
                );
            }

            // Build the WithdrawBulk and clean up the global ingress
            // register. Synthesized ingresses are dropped so they
            // don't accumulate across peer flaps; the original
            // (non-synthesized) ingress is preserved so the next
            // Both synthesized and non-synthesized peers are preserved in the
            // register as Disconnected (Layer D), so the next session can
            // rebind the same IngressId via find_existing_peer — synthesized
            // peers through the RouteMonitoring fallback, non-synthesized ones
            // through PeerUp. Their RIB records are kept (mark-withdrawn) and
            // reclaimed later by the rib unit's periodic GC sweep if the peer
            // never reconnects. The `None` snapshot is fine for downstream
            // (bmp-out) because the register entry still exists for lookup.
            // Flipping to Disconnected also makes filters (e.g. the bmp-out
            // dump) skip peers that currently have no active routes.
            // A peer comes down together with all its ADD-PATH
            // path-children: each child holds RIB records under its own
            // mui, so every child must be flipped Disconnected and appear
            // in the withdraw set or its routes stay visible forever.
            let entries: Vec<(
                ingress::IngressId,
                Option<ingress::IngressInfo>,
            )> = removed_peers
                .iter()
                .flat_map(|peer| {
                    // The peer's own ingress (one per RIB view) carries the
                    // reason; its ADD-PATH path-children are only flipped.
                    std::iter::once((peer.ingress_id, Some(&last_down)))
                        .chain(
                            peer.path_children
                                .values()
                                .map(|&child| (child, None)),
                        )
                })
                .filter_map(|(ingress_id, last_down)| {
                    self.ingress_register
                        .mark_disconnected_with(
                            ingress_id,
                            last_down.cloned(),
                        )
                        .then_some((ingress_id, None))
                })
                .collect();

            if removed_peers.len() == 1
                && !removed_peers[0].synthesized
                && removed_peers[0].path_children.is_empty()
            {
                self.mk_routing_update_result(Update::Withdraw(
                    removed_peers[0].ingress_id,
                    None,
                ))
            } else {
                let entries = entries.into_iter().collect::<SmallVec<
                    [(ingress::IngressId, Option<ingress::IngressInfo>); 8],
                >>();
                self.mk_routing_update_result(Update::WithdrawBulk(Box::new(
                    entries,
                )))
            }

            /*
            ProcessingResult::new(
                MessageType::RoutingUpdate{
                    update: Update::Withdraw(removed_peer.ingress_id, None),
                },
                self.into()
            )
                */
            //}
        } else {
            //if !self.details.remove_peer(&pph) {
            // This is unexpected, we should have had configuration
            // stored for this peer but apparently don't. Did we
            // receive a Peer Down Notification without a
            // corresponding prior Peer Up Notification for the same
            // peer?
            self.mk_invalid_message_result(
                "PeerDownNotification received for peer that was not 'up'",
                Some(false),
                // TODO: Silly to_copy the bytes, but PDN won't give us the octets back..
                Some(Bytes::copy_from_slice(msg.as_ref())),
            )
        }
    }

    /// Forward an upstream BMP Statistics Report (RFC 7854 §4.8) as a
    /// downstream `Update::PeerStats`. The stats body (4-byte count +
    /// stat TLVs) is sliced out of the message verbatim. The downstream
    /// re-streamer rebuilds the common + per-peer header so the report
    /// is attributed to the correct re-streamed peer.
    ///
    /// If the per-peer header doesn't map to a known peer (no PeerUp
    /// processed yet, or peer was already torn down), the report is
    /// dropped via `mk_other_result`.
    pub fn statistics_report(
        self,
        msg: StatisticsReport<Bytes>,
    ) -> ProcessingResult {
        let pph = msg.per_peer_header();
        let Some(ingress_id) = self.details.get_peer_ingress_id(&pph) else {
            return self.mk_other_result();
        };

        // BMP layout: common header (6) + per-peer header (42) + body.
        // Stats reports are infrequent and short, so a copy here is fine.
        let raw: &[u8] = msg.as_ref();
        const BODY_OFFSET: usize = 6 + 42;
        if raw.len() < BODY_OFFSET {
            return self.mk_other_result();
        }
        let body = Bytes::copy_from_slice(&raw[BODY_OFFSET..]);

        self.mk_routing_update_result(Update::PeerStats { ingress_id, body })
    }

    /*
    pub fn mk_withdrawals_for_peers_routes(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
    ) -> SmallVec<[Payload; 8]> {
        todo!()

        //LH: guess we need to get the correct ingress_ids for the withdrawals
        //here, or in the caller of this function.


        /*
        // From https://datatracker.ietf.org/doc/html/rfc7854#section-4.9
        //
        //   "4.9.  Peer Down Notification
        //
        //    ...
        //
        //    A Peer Down message implicitly withdraws all routes that
        //    were associated with the peer in question.  A BMP
        //    implementation MAY omit sending explicit withdraws for such
        //    routes."
        //
        // So, we must act as if we had received route withdrawals for
        // all of the routes previously received for this peer.

        // Loop over announced prefixes constructing BGP UPDATE messages with
        // as many prefixes as can fit in one message at a time until
        // withdrawals have been generated for all announced prefixes.

        self.details
            .get_announced_prefixes(pph)
            .and_then(|nlri| {
                    match nlri {
                        Nlri::Ipv4Unicast(nlri) => {
                            mk_withdrawals_for_peers_announced_prefixes(
                                nlri,
                                provenance,
                                session_config
                                // self.router_id.clone(),
                                // pph.address(),
                                // pph.asn(),
                                // self.source_id.clone()
                            ).ok()
                        }
                    }
            }
            ).unwrap_or_default()

            //     mk_withdrawals_for_peers_announced_prefixes(
            //             nlri,
            //             provenance,
            //             session_config
            //             // self.router_id.clone(),
            //             // pph.address(),
            //             // pph.asn(),
            //             // self.source_id.clone()
            //         ).ok())
            // .unwrap_or_default()
        */
    }
    */

    /// `filter` should return `None` if the BGP message should be ignored,
    /// i.e. be filtered out, otherwise `Some(msg)` where `msg` is either the
    /// original unmodified `msg` or a modified or completely new message.
    pub fn route_monitoring<CB>(
        mut self,
        received: std::time::Instant,
        msg: RouteMonitoring<Bytes>,
        //route_status: NlriStatus,
        trace_id: Option<u8>,
        do_state_specific_pre_processing: CB,
    ) -> ProcessingResult
    where
        CB: Fn(
            BmpStateDetails<T>,
            &PerPeerHeader<Bytes>,
            &UpdateMessage<Bytes>,
        ) -> ControlFlow<ProcessingResult, Self>,
    {
        let mut tried_peer_configs = SmallVec::<[SessionConfig; 4]>::new();

        let pph = msg.per_peer_header();

        let peer_config = match self.details.get_peer_config(&pph) {
            Some(peer_config) => peer_config,
            None => {
                // No config found means we did not observe a PeerUp with the exact same PPH as
                // this RouteMonitoring message. There might have been a PeerUp with no flags set,
                // so we zero out the flags byte and try again.
                let mut raw = pph.as_ref().to_owned();
                //raw[1] = 0;
                //instead of zeroing everything, only zero the rib type and policy flags
                raw[1] &= 0b1010_1111;
                let pph_nulled_flags =
                    PerPeerHeader::for_slice(Bytes::from(raw));

                if let Some(_nulled_peer_config) =
                    self.details.get_peer_config(&pph_nulled_flags)
                {
                    // So there was a PeerUp for a similar PPH as this RouteMon message, though
                    // without any flags set. We take the info we have for that one, register a new
                    // ingress in the ingress::Register, and copy all the IngressInfo. Because the
                    // initial PPH had no flags set, we have to explicitly set the RibType based on
                    // the flags in the PPH of this RouteMon message.

                    warn!("RouteMonitoring message received for which no PeerUp has been observed, \
                            but there was a matching PeerUp with all peer flags 0 (Adj-RIB-In Pre-policy)");
                    let existing_ingress_id = self
                        .details
                        .get_peer_ingress_id(&pph_nulled_flags)
                        .unwrap();
                    let mut adapted_ingress_info = self
                        .ingress_register
                        .get(existing_ingress_id)
                        .unwrap();
                    adapted_ingress_info.rib_type = Some(pph.rib_type());
                    adapted_ingress_info.peer_rib_type =
                        Some((pph.is_post_policy(), pph.rib_type()).into());
                    adapted_ingress_info.addpath_families =
                        Some(encode_addpath_families_for_bmp_rib(
                            self.details
                                .get_peer_config(&pph_nulled_flags)
                                .expect("source peer config must exist"),
                            pph.rib_type(),
                        ));
                    adapted_ingress_info.state =
                        Some(ingress::register::IngressState::Connected);
                    // The source peer's last Peer Down is its own; don't
                    // copy it onto this view.
                    adapted_ingress_info.last_down = None;
                    // Layer D reuse: if this synthesized (peer, policy) was
                    // seen in a prior session and kept as Disconnected, rebind
                    // its IngressId instead of minting a fresh one each session.
                    // The Connected-guard in find_existing_peer ensures we
                    // never adopt one a live session is using; re-announced
                    // routes reactivate the mui via the rib insert path.
                    let new_ingress_id = self
                        .ingress_register
                        .find_existing_peer_and_claim(&adapted_ingress_info)
                        .map(|(id, _)| id)
                        .unwrap_or_else(|| self.ingress_register.register());
                    warn!("Synthesized ingress_id {} based on PeerUp with ingress_id {}, info {:?}",
                        new_ingress_id, existing_ingress_id, adapted_ingress_info
                    );
                    self.ingress_register
                        .update_info(new_ingress_id, adapted_ingress_info);

                    // We also update the PeerState in the BMP FSM, which is a clone of what we
                    // have seen before except for the (just generated) ingress_id.
                    if !self.details.add_cloned_peer_config(
                        &pph_nulled_flags,
                        &pph,
                        new_ingress_id,
                    ) {
                        // something went wrong, abort after all

                        return self.mk_invalid_message_result(
                            format!(
                                "Could not synthesize PPH/PeerState for RouteMonitoring message lacking PeerUpNotification: {}",
                                msg.per_peer_header()
                            ),
                            Some(false),
                            Some(Bytes::copy_from_slice(msg.as_ref())),
                        );
                    }
                    // We just successfully added this, so the unwrap is safe
                    self.details.get_peer_config(&pph).unwrap()
                } else if let Some(sibling_pph) =
                    self.details.find_sibling_pph(&pph)
                {
                    // Bidirectional fallback (RFC 7854 §5 + RFC 8671): the
                    // upstream router sent a RouteMonitoring with L/A/O bits
                    // that don't match any PeerUp we received, but we DO know
                    // about a sibling PeerUp with the same peer identity
                    // (peer_type, distinguisher, address, asn, bgp_id) and
                    // different policy bits. Synthesize a new PeerState for
                    // this RouteMon's PPH, cloning the sibling. Without this,
                    // pre-policy RouteMons paired with post-policy PeerUps —
                    // common in real BMP exporter configurations — get dropped.
                    warn!(
                        "RouteMonitoring with no matching PeerUp; synthesizing \
                         from sibling PeerUp (peer={}, asn={}, rib_type={:?})",
                        pph.address(), pph.asn(), pph.rib_type()
                    );
                    let existing_ingress_id = self
                        .details
                        .get_peer_ingress_id(&sibling_pph)
                        .unwrap();
                    let mut adapted_ingress_info = self
                        .ingress_register
                        .get(existing_ingress_id)
                        .unwrap();
                    adapted_ingress_info.rib_type = Some(pph.rib_type());
                    adapted_ingress_info.peer_rib_type =
                        Some((pph.is_post_policy(), pph.rib_type()).into());
                    adapted_ingress_info.addpath_families =
                        Some(encode_addpath_families_for_bmp_rib(
                            self.details
                                .get_peer_config(&sibling_pph)
                                .expect("sibling peer config must exist"),
                            pph.rib_type(),
                        ));
                    adapted_ingress_info.state =
                        Some(ingress::register::IngressState::Connected);
                    // The source peer's last Peer Down is its own; don't
                    // copy it onto this view.
                    adapted_ingress_info.last_down = None;
                    // Layer D reuse (see the nulled-flags arm above).
                    let new_ingress_id = self
                        .ingress_register
                        .find_existing_peer_and_claim(&adapted_ingress_info)
                        .map(|(id, _)| id)
                        .unwrap_or_else(|| self.ingress_register.register());
                    self.ingress_register
                        .update_info(new_ingress_id, adapted_ingress_info);
                    if !self.details.add_cloned_peer_config(
                        &sibling_pph,
                        &pph,
                        new_ingress_id,
                    ) {
                        return self.mk_invalid_message_result(
                            format!(
                                "Could not synthesize PPH/PeerState from sibling \
                                 for RouteMonitoring: {}",
                                msg.per_peer_header()
                            ),
                            Some(false),
                            Some(Bytes::copy_from_slice(msg.as_ref())),
                        );
                    }
                    self.details.get_peer_config(&pph).unwrap()
                } else {
                    // No PeerUp for any policy variant of this peer. Each such
                    // RouteMonitoring is dropped; an unknown peer replaying its
                    // RIB would otherwise emit one warning per prefix, so warn
                    // once per distinct peer and fold the rest into a periodic
                    // summary (see PeerStates::note_unknown_peer).
                    match self.details.note_unknown_peer(
                        &pph,
                        received,
                        UNKNOWN_PEER_SUMMARY_INTERVAL,
                    ) {
                        UnknownPeerLog::First => {
                            warn!(
                                "RouteMonitoring for unknown peer: no PeerUp \
                                 observed (any policy variant). router={} \
                                 peer={} asn={} rib_type={:?}. Further messages \
                                 for this peer are summarized, not logged \
                                 per-message.",
                                self.router_id,
                                pph.address(),
                                pph.asn(),
                                pph.rib_type(),
                            );
                        }
                        UnknownPeerLog::Summary {
                            suppressed,
                            distinct,
                        } => {
                            warn!(
                                "Suppressed {} further RouteMonitoring \
                                 message(s) for {} unknown peer(s) on router={} \
                                 (no PeerUp observed) in the last {}s.",
                                suppressed,
                                distinct,
                                self.router_id,
                                UNKNOWN_PEER_SUMMARY_INTERVAL.as_secs(),
                            );
                        }
                        UnknownPeerLog::Suppressed => {}
                    }
                    self.status_reporter.peer_unknown(self.router_id.clone());

                    return self.mk_invalid_message_result(
                        format!(
                            "RouteMonitoring message received for peer that is not 'up': {}",
                            msg.per_peer_header()
                        ),
                        Some(false),
                        Some(Bytes::copy_from_slice(msg.as_ref())),
                    );
                }
            }
        };

        // PeerState keeps the negotiated configuration from the monitored
        // router's perspective. Route Monitoring Adj-RIB-Out carries UPDATEs
        // sent by that router, so invert ADD-PATH Send/Receive for parsing.
        let mut peer_config =
            session_config_for_bmp_rib(peer_config, pph.rib_type());

        let mut retry_due_to_err: Option<String> = None;
        loop {
            let res = match msg.bgp_update(&peer_config) {
                Ok(update) => {
                    if let Some(err_str) = retry_due_to_err {
                        self.status_reporter.bgp_update_parse_soft_fail(
                            self.router_id.clone(),
                            err_str,
                            Some(Bytes::copy_from_slice(msg.as_ref())),
                        );

                        // use this config from now on
                        // Store the corrected config back in the monitored
                        // router's perspective. The direction transform is an
                        // involution, which also keeps a future ADD-PATH-aware
                        // alternate-config retry coherent.
                        self.details.update_peer_config(
                            &pph,
                            session_config_for_bmp_rib(
                                &peer_config,
                                pph.rib_type(),
                            ),
                        );
                    }

                    let mut saved_self =
                        match do_state_specific_pre_processing(
                            self, &pph, &update,
                        ) {
                            ControlFlow::Break(res) => return res,
                            ControlFlow::Continue(saved_self) => saved_self,
                        };

                    if let Ok((payloads, update_report_msg)) = saved_self
                        .extract_route_monitoring_routes(
                            received,
                            pph.clone(),
                            &update,
                            //route_status,
                            trace_id,
                        )
                    {
                        match update.announcements_vec() {
                            // For now we are completely erroring out when a part
                            // of the announcement cannot be parsed by routecore.
                            // In the future we should handover more control
                            // around processing partial errors to the roto user.
                            Err(err) => {
                                return saved_self.mk_invalid_message_result(
                                    format!(
                                        "Invalid BMP RouteMonitoring BGP \
                                UPDATE message. One or more elements in the \
                                NLRI(s) cannot be parsed: ({:?}) {:?}",
                                        &peer_config,
                                        err.to_string()
                                    ),
                                    Some(true),
                                    Some(Bytes::copy_from_slice(
                                        msg.as_ref(),
                                    )),
                                );
                            }
                            Ok(announcements) => {
                                // `n_valid_announcements` is incremented inside
                                // extract_route_monitoring_routes from a separate
                                // pass over the UPDATE, so in principle it can
                                // disagree with `announcements_vec()` here on a
                                // crafted message. Guard the first() lookup
                                // rather than unwrapping.
                                if update_report_msg.n_valid_announcements > 0
                                    && saved_self
                                        .details
                                        .is_peer_eor_capable(&pph)
                                        == Some(true)
                                {
                                    if let Some(first) = announcements.first()
                                    {
                                        let afi_safi: AfiSafiType =
                                            first.afi_safi();

                                        let num_pending_eors = saved_self
                                            .details
                                            .add_pending_eor(&pph, afi_safi);

                                        saved_self
                                            .status_reporter
                                            .pending_eors_update(
                                                saved_self.router_id.clone(),
                                                num_pending_eors,
                                            );
                                    }
                                }
                            }
                        }

                        saved_self
                            .status_reporter
                            .routing_update(update_report_msg);

                        // bmp-out fastpath: attach the original message
                        // bytes (per-peer header + encapsulated BGP UPDATE,
                        // i.e. everything after the 6-byte common header) so
                        // a fastpath-enabled bmp-tcp-out can restream the
                        // UPDATE verbatim instead of rebuilding it from the
                        // parsed payloads.
                        //
                        // Coverage must be session-consistent: bmp-out
                        // marks a peer "raw-covered" on the first raw copy
                        // and from then on skips that peer's parsed
                        // payloads, so an eligible session must emit a raw
                        // copy for EVERY successfully parsed message —
                        // including EoR markers and messages whose NLRI we
                        // cannot store (they carry no parsed counterpart;
                        // forwarding them is a fidelity bonus). ADD-PATH
                        // sessions are eligible too: the synthesized Peer
                        // Up downstream advertises cap 69 for exactly the
                        // families this SessionConfig parses with path ids
                        // (`addpath_families`, attached at PeerUp), so a
                        // downstream consumer decodes the verbatim
                        // path-id-carrying NLRI correctly. The raw copy
                        // carries the SESSION ingress id while the parsed
                        // payloads of the same message carry path-child
                        // ids — bmp-out resolves children to their session
                        // before its raw-coverage duplicate check.
                        //
                        // The per-peer header's A-flag (legacy 2-byte
                        // AS_PATH encoding) is rewritten from the
                        // SessionConfig that actually parsed this message:
                        // after an alternate-config retry the router's own
                        // claim is known to be wrong, and downstream relies
                        // on this flag to decode the verbatim UPDATE.
                        let raw = saved_self
                            .details
                            .get_peer_ingress_id(&pph)
                            .map(|ingress_id| {
                                let mut body = msg.as_ref()
                                    [BMP_COMMON_HDR_LEN..]
                                    .to_vec();
                                if peer_config.four_octet_enabled() {
                                    body[1] &= !0x20;
                                } else {
                                    body[1] |= 0x20;
                                }
                                Update::RouteMonitoringRaw {
                                    ingress_id,
                                    body: Bytes::from(body),
                                }
                            });

                        saved_self.mk_routing_update_result_with_raw(
                            Update::Bulk(Box::new(payloads)),
                            raw,
                        )
                    } else {
                        return saved_self.mk_invalid_message_result(
                            "Invalid BMP RouteMonitoring BGP UPDATE message. The message cannot be parsed.",
                            Some(true),
                            Some(Bytes::copy_from_slice(msg.as_ref())),
                        );
                    }
                }

                Err(err) => {
                    tried_peer_configs.push(peer_config.clone());
                    if let Some(alt_config) =
                        generate_alternate_config(&peer_config)
                    {
                        if !tried_peer_configs.contains(&alt_config) {
                            peer_config = alt_config;
                            if retry_due_to_err.is_none() {
                                retry_due_to_err = Some(err.to_string());
                            }
                            continue;
                        }
                    }

                    self.mk_invalid_message_result(
                        format!(
                            "Invalid BMP RouteMonitoring BGP UPDATE message: ({:?}) {}",
                            &peer_config, err
                        ),
                        Some(true),
                        Some(Bytes::copy_from_slice(msg.as_ref())),
                    )
                }
            };

            break res;
        }
    }

    // This is the method that explodes the RoutingMonitoringMessage into
    // multiple routes.
    pub fn extract_route_monitoring_routes(
        &mut self,
        received: std::time::Instant,
        pph: PerPeerHeader<Bytes>,
        bgp_msg: &UpdateMessage<Bytes>,
        //route_status: NlriStatus,
        _trace_id: Option<u8>,
    ) -> Result<(SmallVec<[Payload; 8]>, UpdateReportMessage), session::Error>
    {
        let rr_reach = explode_announcements(bgp_msg)?;
        let rr_unreach = explode_withdrawals(bgp_msg)?;

        let session_ingress_id = if let Some(ingress_id) =
            self.details.get_peer_ingress_id(&pph)
        {
            ingress_id
        } else {
            error!("no ingress_id for {:?}", &pph);
            return Err(session::Error::for_str("missing ingress_id"));
        };

        let mut payloads: SmallVec<[Payload; 8]> = SmallVec::new();
        let mut update_report_msg =
            UpdateReportMessage::new(self.router_id.clone());

        if !rr_reach.is_empty() {
            update_report_msg.n_new_prefixes = rr_reach.len();
        }

        for (rr, path_id) in rr_reach {
            // Plain NLRI store under the session's mui; ADD-PATH NLRI under
            // the per-(session, path_id) child mui so several paths for one
            // prefix from one peer coexist in the RIB.
            let ingress_id = match path_id {
                None => session_ingress_id,
                Some(path_id) => match self.details.get_or_create_path_child(
                    &pph,
                    path_id,
                    &self.ingress_register,
                ) {
                    Some((child_id, minted)) => {
                        if minted {
                            self.status_reporter.addpath_path_child_minted(
                                self.router_id.clone(),
                            );
                        }
                        child_id
                    }
                    // Unreachable in practice: the session resolved above,
                    // and get_or_create only fails on an unknown peer.
                    None => session_ingress_id,
                },
            };
            update_report_msg.inc_valid_announcements();
            payloads.push(Payload::with_received(
                rr,
                None,
                received,
                ingress_id,
                RouteStatus::Active,
            ));
        }

        for (rr, path_id) in rr_unreach {
            let ingress_id = match path_id {
                None => session_ingress_id,
                Some(path_id) => {
                    match self.details.get_path_child(&pph, path_id) {
                        Some(child_id) => child_id,
                        None => {
                            // Withdrawal for a path id this session never
                            // announced: nothing is stored under any mui
                            // for it, and minting a child from a
                            // withdrawal would leak an empty ingress.
                            self.status_reporter
                                .addpath_unknown_path_id_withdrawal(
                                    self.router_id.clone(),
                                );
                            update_report_msg.inc_invalid_withdrawals();
                            continue;
                        }
                    }
                }
            };
            update_report_msg.inc_valid_withdrawals();
            payloads.push(Payload::with_received(
                rr,
                None,
                received,
                ingress_id,
                RouteStatus::Withdrawn,
            ));
        }

        Ok((payloads, update_report_msg))

        // we need to turn the encapsulated BGP UPDATE into netom Payloads
        //
        // - similar to bgp explode_announcements/withdrawals
        // - find and attach correct ingress_id
        // - construct provenance

        /*
        let mut payloads: SmallVec<[Payload; 8]> = SmallVec::new();
        let mut update_report_msg =
            UpdateReportMessage::new(self.router_id.clone());

        let target = bytes::BytesMut::new();

        let path_attributes = routecore::bgp::message::update_builder::UpdateBuilder::from_update_message(
                bgp_msg,
                &SessionConfig::modern(),
                target
            ).map_err(|_| session::Error::for_str("Cannot parse BGP message"))?;

        let mut router_id = DefaultHasher::new();
        self.router_id.hash(&mut router_id);
        // router_id.finish();

        // let mut source_id = DefaultHasher::new();
        // self.hash(&mut source_id);
        // self.source_id.hash(&mut source_id);

        let provenance = Provenance {
            timestamp: pph.timestamp(),
            // router_id: router_id.finish() as u32,
            peer_id: PeerId::new(pph.address(), pph.asn()),
            peer_bgp_id: pph.bgp_id().into(),
            peer_distuingisher: <[u8; 8]>::try_from(pph.distinguisher()).unwrap(),
            peer_rib_type: PeerRibType::from((pph.is_post_policy(), pph.rib_type())),
            connection_id: self.source_id.socket_addr(),
        };

        for a in bgp_msg.typed_announcements()?.unwrap() {
            a.unwrap().is_prefix();
            match a {
                Ok(a) => {
                    match a {
                        Nlri::Unicast(nlri) | Nlri::Multicast(nlri) => {
                            let prefix = nlri.prefix;
                            if self.details.add_announced_prefix(&pph, prefix)
                            {
                                update_report_msg.inc_new_prefixes();
                            }

                            // clone is cheap due to use of Bytes
                            let route = RouteWorkshop::<BasicNlri>::new(
                                BasicNlri::new(prefix)
                                // None,
                                // a.afi_safi(),
                                // path_attributes.attributes().clone(),
                                // route_status,
                            );

                            payloads.push(Payload::with_received(
                                // self.source_id.clone(),
                                route,
                                Some(provenance),
                                // Some(bgp_msg.clone()),
                                trace_id,
                                received,
                            ));
                            update_report_msg.inc_valid_announcements();
                        }
                        _ => {
                            // We'll count 'em, but we don't do anything with 'em.
                            update_report_msg.inc_valid_announcements();
                        }
                    }
                }
                Err(err) => {
                    update_report_msg.inc_invalid_announcements();
                    update_report_msg.set_invalid_announcement(err);
                }
            }
        }

        for nlri in bgp_msg.withdrawals()? {
            match nlri {
                Ok(nlri) => {
                    if let Nlri::Unicast(wd) = nlri {
                        let prefix = wd.prefix();

                        // RFC 4271 section "4.3 UPDATE Message Format" states:
                        //
                        // "An UPDATE message SHOULD NOT include the same address prefix in the
                        //  WITHDRAWN ROUTES and Network Layer Reachability Information fields.
                        //  However, a BGP speaker MUST be able to process UPDATE messages in
                        //  this form.  A BGP speaker SHOULD treat an UPDATE message of this form
                        //  as though the WITHDRAWN ROUTES do not contain the address prefix.

                        // RFC7606 though? What a can of worms this is.

                        if bgp_msg
                            .unicast_announcements_vec()
                            .unwrap()
                            .iter()
                            .all(|nlri| nlri.prefix != prefix)
                        {

                            let route = RouteWorkshop::<BasicNlri>::new(
                                    BasicNlri { prefix,
                                    path_id: wd.path_id(), }
                                    // nlri.afi_safi(),
                                    // path_attributes.attributes().clone(),
                                    // NlriStatus::Withdrawn,
                            );

                            payloads.push(Payload::with_received(
                                // self.source_id.clone(),
                                route,
                                Some(provenance),
                                // Some(bgp_msg.clone()),
                                trace_id,
                                received,
                            ));

                            self.details
                                .remove_announced_prefix(&pph, &prefix);
                            update_report_msg.inc_valid_withdrawals();
                        }
                    }
                }
                Err(err) => {
                    update_report_msg.inc_invalid_withdrawals();
                    update_report_msg.set_invalid_withdrawal(err);
                }
            }
        }

        Ok((payloads, update_report_msg))
            */
    }
}

impl BmpState {
    pub fn new<T: AnyStatusReporter>(
        source_id: ingress::IngressId,
        router_id: Arc<RouterId>,
        parent_status_reporter: Arc<T>,
        metrics: Arc<BmpStateMachineMetrics>,
        ingress_register: Arc<ingress::Register>,
    ) -> Self {
        let child_name = parent_status_reporter.link_names("bmp_state");
        let status_reporter =
            Arc::new(BmpStateMachineStatusReporter::new(child_name, metrics));

        BmpState::Initiating(BmpStateDetails::<Initiating>::new(
            source_id,
            router_id,
            status_reporter,
            ingress_register.clone(),
        ))
    }

    #[allow(dead_code)]
    pub fn process_msg(
        self,
        received: std::time::Instant,
        bmp_msg: BmpMsg<Bytes>,
        trace_id: Option<u8>,
    ) -> ProcessingResult {
        let res = match self {
            BmpState::Initiating(inner) => {
                inner.process_msg(bmp_msg, trace_id)
            }
            BmpState::Dumping(inner) => {
                inner.process_msg(received, bmp_msg, trace_id)
            }
            BmpState::Updating(inner) => {
                inner.process_msg(received, bmp_msg, trace_id)
            }
            BmpState::Terminated(inner) => {
                inner.process_msg(bmp_msg, trace_id)
            }
            BmpState::_Aborted(source_id, router_id) => {
                ProcessingResult::new(
                    MessageType::Aborted,
                    BmpState::_Aborted(source_id, router_id),
                )
            }
        };

        if let ProcessingResult {
            message_type:
                MessageType::InvalidMessage {
                    known_peer: _known_peer,
                    msg_bytes,
                    err,
                },
            next_state,
        } = res
        {
            if let Some(reporter) = next_state.status_reporter() {
                reporter.bgp_update_parse_hard_fail(
                    next_state.router_id(),
                    err.clone(),
                    msg_bytes,
                );
            }

            ProcessingResult::new(
                MessageType::InvalidMessage {
                    known_peer: None,
                    msg_bytes: None,
                    err,
                },
                next_state,
            )
        } else {
            res
        }
    }
}

impl From<BmpStateDetails<Initiating>> for BmpState {
    fn from(v: BmpStateDetails<Initiating>) -> Self {
        Self::Initiating(v)
    }
}

impl From<BmpStateDetails<Dumping>> for BmpState {
    fn from(v: BmpStateDetails<Dumping>) -> Self {
        Self::Dumping(v)
    }
}

impl From<BmpStateDetails<Updating>> for BmpState {
    fn from(v: BmpStateDetails<Updating>) -> Self {
        Self::Updating(v)
    }
}

impl From<BmpStateDetails<Terminated>> for BmpState {
    fn from(v: BmpStateDetails<Terminated>) -> Self {
        Self::Terminated(v)
    }
}

/// How often to emit a rolled-up summary line for suppressed unknown-peer
/// RouteMonitoring messages, instead of logging one warning per dropped route.
const UNKNOWN_PEER_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// Length of the BMP common header (RFC 7854 §4.1): version (1) +
/// message length (4) + message type (1). What follows in a Route
/// Monitoring message is the 42-byte per-peer header and the
/// encapsulated BGP UPDATE PDU.
const BMP_COMMON_HDR_LEN: usize = 6;

/// What the caller should log for a RouteMonitoring message whose peer has no
/// observed PeerUp. See [`PeerStates::note_unknown_peer`].
#[derive(Debug)]
pub enum UnknownPeerLog {
    /// First time this peer identity has been seen without a PeerUp; emit the
    /// detailed, per-peer warning.
    First,
    /// A previously-warned peer; nothing to log right now (counted toward the
    /// next summary).
    Suppressed,
    /// The summary interval elapsed; emit one rolled-up line covering
    /// `suppressed` dropped messages across `distinct` unknown peers.
    Summary { suppressed: u64, distinct: usize },
}

/// Throttle state for the "RouteMonitoring for unknown peer" warning. A single
/// unknown peer replaying its RIB would otherwise log one `warn!` per prefix
/// (hundreds of thousands of identical lines). We warn once per distinct peer
/// identity, then fold the rest into a periodic summary.
#[derive(Debug, Default)]
struct UnknownPeerThrottle {
    /// Peer identities (full PPH) already warned about individually.
    warned: HashSet<PerPeerHeader<Bytes>>,
    /// Unknown-peer messages suppressed since the last summary was emitted.
    suppressed_since_summary: u64,
    /// Receipt time of the last summary (or of the first unknown peer, to
    /// anchor the first interval).
    last_summary: Option<Instant>,
}

/// How often to emit a rolled-up summary for repeat sightings of BGP
/// capabilities netom received but does not forward to bmp-out.
const UNDECODED_CAP_SUMMARY_INTERVAL: Duration = Duration::from_secs(300);

/// Whether a capability contains a tuple bmp-out cannot reproduce. Code 5
/// is normalized to the one tuple bmp-out re-encodes
/// ([`ENH_IPV4_UNICAST_IPV6`]); other extended next-hop families, and a
/// malformed capability, still lose fidelity. Other capabilities are either
/// synthesized or passed through by `bmp_tcp_out::bmp_builder`.
fn capability_loses_fidelity(raw: &[u8]) -> bool {
    raw.first() == Some(&5)
        && extended_next_hop_tuples(raw).is_none_or(|mut tuples| {
            tuples.any(|tuple| tuple != ENH_IPV4_UNICAST_IPV6)
        })
}

/// What to log for a received-but-not-forwarded BGP capability. Mirrors
/// [`UnknownPeerLog`]: the first sighting of each distinct capability code is
/// logged in full, later ones are folded into a periodic summary.
#[derive(Debug)]
enum UndecodedCapLog {
    First,
    Suppressed,
    Summary { suppressed: u64, distinct: usize },
}

/// Throttle for the "received a capability we don't forward" log. The same
/// capability code appears on every peer's OPEN, so a fan-in of thousands of
/// peers would otherwise log identical lines en masse. We log once per
/// distinct code, then roll the rest into a periodic summary.
#[derive(Debug, Default)]
struct UndecodedCapThrottle {
    /// Capability codes already logged individually.
    seen: HashSet<u8>,
    /// Repeat sightings suppressed since the last summary.
    suppressed_since_summary: u64,
    /// Anchor for the current summary interval.
    last_summary: Option<Instant>,
}

impl UndecodedCapThrottle {
    fn note(
        &mut self,
        code: u8,
        now: Instant,
        summary_interval: Duration,
    ) -> UndecodedCapLog {
        if self.seen.insert(code) {
            self.last_summary.get_or_insert(now);
            return UndecodedCapLog::First;
        }
        self.suppressed_since_summary += 1;
        let anchor = *self.last_summary.get_or_insert(now);
        if now.saturating_duration_since(anchor) >= summary_interval {
            let suppressed =
                std::mem::take(&mut self.suppressed_since_summary);
            self.last_summary = Some(now);
            UndecodedCapLog::Summary {
                suppressed,
                distinct: self.seen.len(),
            }
        } else {
            UndecodedCapLog::Suppressed
        }
    }
}

#[derive(Debug, Default)]
pub struct PeerStates(
    HashMap<PerPeerHeader<Bytes>, PeerState>,
    UnknownPeerThrottle,
    UndecodedCapThrottle,
);

impl PeerStates {
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Tear down every peer tracked here in the global `register`, applying
    /// the same synthesized-vs-non-synthesized policy as `peer_down`:
    /// synthesized entries are removed (they exist only to bridge a missing
    /// PeerUp / RouteMonitoring fallback can rebind the same IngressId via
    /// `find_existing_peer` (Layer D reuse). All peers — synthesized and not —
    /// are flipped to Disconnected and kept in the register; their RIB records
    /// are kept (mark-withdrawn) and reclaimed later by the rib unit's periodic
    /// GC sweep if the peer never reconnects.
    ///
    /// Returns (ingress_id, snapshot) tuples in the shape used by
    /// `Update::WithdrawBulk`. The snapshot is always `None`: downstream
    /// consumers (e.g. bmp-out) look the PPH up in the register, which still
    /// holds the (now Disconnected) entry.
    pub fn disconnect_into_register(
        &self,
        register: &ingress::Register,
    ) -> Vec<(ingress::IngressId, Option<ingress::IngressInfo>)> {
        self.0
            .values()
            .flat_map(|peer| {
                // ADD-PATH path-children hold RIB records under their own
                // muis; they disconnect and withdraw together with the peer.
                std::iter::once(peer.ingress_id)
                    .chain(peer.path_children.values().copied())
            })
            .filter_map(|ingress_id| {
                register
                    .mark_disconnected(ingress_id)
                    .then_some((ingress_id, None))
            })
            .collect()
    }

    /// Record a RouteMonitoring message received for a peer with no observed
    /// PeerUp and decide how it should be logged. Returns [`UnknownPeerLog`]:
    /// the first sighting of a given peer identity is logged in full, every
    /// later one is suppressed and folded into a periodic rolled-up summary.
    fn note_unknown_peer(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        now: Instant,
        summary_interval: Duration,
    ) -> UnknownPeerLog {
        let throttle = &mut self.1;
        if throttle.warned.insert(pph.clone()) {
            // First time we see this peer identity without a PeerUp.
            throttle.last_summary.get_or_insert(now);
            return UnknownPeerLog::First;
        }

        // Already warned about this peer; count it and maybe summarize.
        throttle.suppressed_since_summary += 1;
        let anchor = *throttle.last_summary.get_or_insert(now);
        if now.saturating_duration_since(anchor) >= summary_interval {
            let suppressed =
                std::mem::take(&mut throttle.suppressed_since_summary);
            throttle.last_summary = Some(now);
            UnknownPeerLog::Summary {
                suppressed,
                distinct: throttle.warned.len(),
            }
        } else {
            UnknownPeerLog::Suppressed
        }
    }
}

impl PeerAware for PeerStates {
    fn add_peer_config(
        &mut self,
        pph: PerPeerHeader<Bytes>,
        session_config: SessionConfig,
        eor_capable: bool,
        local_capabilities: Vec<u8>,
        remote_capabilities: Vec<u8>,
        local_addr: IpAddr,
        local_asn: Option<Asn>,
        ingress_register: Arc<ingress::Register>,
        bmp_ingress_id: ingress::IngressId,
        mut tlv_iter: InformationTlvIter,
    ) -> (bool, Option<IngressId>) {
        // Duplicate PeerUp for a peer that is already up (no intervening
        // PeerDown - common exporter misbehavior). Short-circuit BEFORE
        // touching the register: otherwise find_existing_peer_and_claim may
        // miss the live entry and mint a fresh ingress_id, update_info marks it
        // Connected, but the entry(pph).or_insert_with below won't store it
        // (the PPH key already exists) - orphaning a Connected mui that GC
        // (which only reaps Disconnected) can never reclaim. The caller treats
        // `added == false` as the already-up duplicate and rejects the message;
        // the Option is only read on the `added == true` path, so None is fine.
        if self.0.contains_key(&pph) {
            return (false, None);
        }

        let mut added = false;

        // Best-effort optional metadata the peer may have advertised in its
        // received OPEN (FQDN hostname, software version, BGP role) and the
        // session-establishment time from the per-peer header. All are
        // surfaced only when present.
        let peer_hostname = with_capability_value(
            &remote_capabilities,
            CapabilityType::FQDN,
            first_len_prefixed_string,
        );
        let peer_software_version = with_capability_value(
            &remote_capabilities,
            CapabilityType::SoftwareVersion,
            first_len_prefixed_string,
        );
        let peer_role = with_capability_value(
            &remote_capabilities,
            CapabilityType::BgpRole,
            |v| v.first().copied(),
        );
        // PeerUp per-peer-header timestamp = when the BGP session came up.
        // Some exporters send 0; treat that as "unknown" rather than 1970.
        let session_up_time =
            Some(pph.timestamp()).filter(|ts| ts.timestamp() > 0);

        // Surface (rate-limited) capabilities a peer advertised that bmp-out
        // cannot fully reproduce. IPv4-unicast ExtendedNextHop is now
        // synthesized, but unsupported tuples in the same capability still
        // warrant the focused warning.
        let now = Instant::now();
        let caps = Capabilities(&remote_capabilities);
        for cap in caps.iter() {
            let code = match cap.as_ref().first() {
                Some(c) => *c,
                None => continue,
            };
            if !capability_loses_fidelity(cap.as_ref()) {
                continue;
            }
            match self.2.note(code, now, UNDECODED_CAP_SUMMARY_INTERVAL) {
                UndecodedCapLog::First => info!(
                    "bmp-in: peer {} ({}) advertised BGP capability {} \
                     (code {}) that netom re-encodes away; not reflected \
                     in the bmp-out feed (route fidelity may differ)",
                    pph.address(),
                    pph.asn(),
                    CapabilityType::from(code),
                    code,
                ),
                UndecodedCapLog::Summary {
                    suppressed,
                    distinct,
                } => info!(
                    "bmp-in: suppressed {} further sighting(s) of \
                     non-forwarded BGP capabilities across {} distinct \
                     code(s) in the last {}s",
                    suppressed,
                    distinct,
                    UNDECODED_CAP_SUMMARY_INTERVAL.as_secs(),
                ),
                UndecodedCapLog::Suppressed => {}
            }
        }

        let mut query_ingress = ingress::IngressInfo::new()
            .with_ingress_type(ingress::IngressType::BgpViaBmp)
            .with_parent_ingress(bmp_ingress_id)
            .with_state(ingress::register::IngressState::Connected)
            .with_remote_addr(pph.address())
            .with_remote_asn(pph.asn())
            .with_bgp_id(pph.bgp_id())
            .with_local_addr(local_addr)
            .with_rib_type(pph.rib_type())
            .with_peer_rib_type((pph.is_post_policy(), pph.rib_type()))
            .with_peer_type(pph.peer_type())
            .with_local_capabilities(local_capabilities)
            .with_remote_capabilities(remote_capabilities)
            // The negotiated ADD-PATH families (cap-69 value bytes), from
            // the SessionConfig that will actually parse this peer's
            // UPDATEs — not from one side's OPEN. Always set, so a rebind
            // of a formerly-ADD-PATH session that renegotiated without it
            // overwrites the stale families with an empty list.
            .with_addpath_families(encode_addpath_families_for_bmp_rib(
                &session_config,
                pph.rib_type(),
            ));
        // The monitored router's own ASN for this peering, from the OPEN it
        // sent in the Peer Up. Only set when the Peer Up carried a parseable
        // sent-OPEN; a monitored session with no local ASN is classified as
        // EBGP-or-unknown by the best-path decision process.
        if let Some(local_asn) = local_asn {
            query_ingress = query_ingress.with_local_asn(local_asn);
        }
        use routecore::bmp::message::PeerType;
        match pph.peer_type() {
            PeerType::GlobalInstance => { /* no Peer Distinguisher to set */ }
            PeerType::RdInstance
            | PeerType::LocalInstance
            | PeerType::LocalRibInstance => {
                query_ingress = query_ingress
                    .with_distinguisher(pph_distinguisher_bytes(&pph));
            }
            PeerType::Reserved
            | PeerType::Unassigned(_)
            | PeerType::Experimental(_)
            | PeerType::Unimplemented(_) => {
                warn!("Reserved/Unassigned Peer Type");
            }
        }

        if let Some(vrf_name) =
            tlv_iter.find(|t| t.typ() == InformationTlvType::VrfTableName)
        {
            query_ingress = query_ingress
                .with_vrf_name(String::from_utf8_lossy(vrf_name.value()));
        }

        if let Some(hostname) = peer_hostname {
            query_ingress = query_ingress.with_peer_hostname(hostname);
        }
        if let Some(version) = peer_software_version {
            query_ingress = query_ingress.with_peer_software_version(version);
        }
        if let Some(role) = peer_role {
            query_ingress = query_ingress.with_peer_role(role);
        }
        if let Some(ts) = session_up_time {
            query_ingress = query_ingress.with_session_up_time(ts);
        }

        let peer_ingress_id;
        let existing_peer_ingress_id;
        if let Some((ingress_id, _ingress_info)) =
            ingress_register.find_existing_peer_and_claim(&query_ingress)
        {
            //debug!("got existing ingress_id for BGP in BMP peer {}", ingress_id);
            peer_ingress_id = ingress_id;
            existing_peer_ingress_id = Some(ingress_id);
        } else {
            //debug!("no existing ingress_id for BGP in BMP");
            peer_ingress_id = ingress_register.register();
            existing_peer_ingress_id = None;
        }
        // Always re-apply the PeerUp's IngressInfo. On rebind this flips
        // the preserved entry's state back to Connected and refreshes
        // capabilities/vrf etc. update_info merges Some-fields only, so
        // unrelated stored data on the existing entry is left intact.
        ingress_register.update_info(peer_ingress_id, query_ingress);

        let _ = self.0.entry(pph.clone()).or_insert_with(|| {
            added = true;
            PeerState {
                session_config,
                eor_capable,
                pending_eors: HashSet::with_capacity(0),
                peer_details: PeerDetails {
                    peer_bgp_id: pph.bgp_id(),
                    peer_distinguisher: pph_distinguisher_bytes(&pph),
                    peer_rib_type: pph.rib_type(),
                    peer_id: PeerId::new(pph.address(), pph.asn()),
                },
                ingress_id: peer_ingress_id,
                synthesized: false,
                path_children: HashMap::new(),
                path_children_minted: 0,
            }
        });
        (added, existing_peer_ingress_id)
    }

    fn get_peers(&self) -> Keys<'_, PerPeerHeader<Bytes>, PeerState> {
        self.0.keys()
    }

    fn get_peer_ingress_id(
        &self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Option<ingress::IngressId> {
        self.0.get(pph).map(|e| e.ingress_id)
    }

    fn get_or_create_path_child(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        path_id: PathId,
        register: &Arc<ingress::Register>,
    ) -> Option<(ingress::IngressId, bool)> {
        let peer_state = self.0.get_mut(pph)?;
        if let Some(&id) = peer_state.path_children.get(&path_id) {
            if register.refresh_path_child(
                id,
                peer_state.ingress_id,
                path_id.0,
            ) {
                return Some((id, false));
            }
            peer_state.path_children.remove(&path_id);
        }

        let session_id = peer_state.ingress_id;
        // Prefer rebinding the Disconnected child a previous flap of this
        // session left behind: its RIB records are re-activated on the
        // next Active insert instead of duplicated under a fresh mui.
        let (child_id, minted) = match register
            .find_existing_path_child_and_claim(session_id, path_id.0)
        {
            Some(id) => (id, false),
            None => (register.register(), true),
        };
        // Always (re-)apply the child info: creates the entry on a fresh
        // mint, refreshes the display fields on a claim (update_info
        // merges Some-fields only).
        register.update_info(
            child_id,
            ingress::IngressInfo::new()
                .with_ingress_type(ingress::IngressType::BgpPath)
                .with_parent_ingress(session_id)
                .with_path_id(path_id.0)
                .with_state(ingress::register::IngressState::Connected)
                .with_remote_addr(pph.address())
                .with_remote_asn(pph.asn())
                .with_bgp_id(pph.bgp_id()),
        );
        peer_state.path_children.insert(path_id, child_id);

        // Drop cache entries for children the reap has retired. Path ids are
        // not necessarily reused, so a stale entry may never be looked up -- it would
        // just grow the map for the life of the session, which on a peer
        // that mints six figures of path ids is the same leak in miniature.
        // Amortised: one pass per PRUNE_EVERY mints, one register read lock.
        const PRUNE_EVERY: usize = 4096;
        peer_state.path_children_minted += 1;
        if peer_state.path_children_minted % PRUNE_EVERY == 0 {
            let before = peer_state.path_children.len();
            register.prune_missing(&mut peer_state.path_children);
            let dropped = before - peer_state.path_children.len();
            if dropped > 0 {
                debug!(
                    "bmp-in: pruned {dropped} retired path-child cache                      entries for peer {} ({} left)",
                    pph.address(),
                    peer_state.path_children.len()
                );
            }
        }

        Some((child_id, minted))
    }

    fn get_path_child(
        &self,
        pph: &PerPeerHeader<Bytes>,
        path_id: PathId,
    ) -> Option<ingress::IngressId> {
        self.0
            .get(pph)
            .and_then(|ps| ps.path_children.get(&path_id).copied())
    }

    fn update_peer_config(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        new_config: SessionConfig,
    ) -> bool {
        if let Some(peer_state) = self.0.get_mut(pph) {
            peer_state.session_config = new_config;
            peer_state.peer_details = PeerDetails {
                peer_bgp_id: pph.bgp_id(),
                peer_distinguisher: pph_distinguisher_bytes(pph),
                peer_rib_type: pph.rib_type(),
                peer_id: PeerId::new(pph.address(), pph.asn()),
            };
            true
        } else {
            false
        }
    }

    fn get_peer_config(
        &self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Option<&SessionConfig> {
        self.0.get(pph).map(|peer_state| &peer_state.session_config)
    }

    fn find_sibling_pph(
        &self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Option<PerPeerHeader<Bytes>> {
        self.0
            .keys()
            .find(|k| {
                k != &pph
                    && k.address() == pph.address()
                    && same_peer_scope(k, pph)
            })
            .cloned()
    }

    fn add_cloned_peer_config(
        &mut self,
        source_pph: &PerPeerHeader<Bytes>,
        dst_pph: &PerPeerHeader<Bytes>,
        ingress_id: IngressId,
    ) -> bool {
        let mut peer_state = self.0.get(source_pph).unwrap().clone();
        peer_state.ingress_id = ingress_id;
        peer_state.synthesized = true;
        // Path-children belong to the source peer's ingress (they carry
        // parent_ingress = source mui); the synthesized sibling mints its
        // own under its own mui on first sight.
        peer_state.path_children = HashMap::new();
        if let Some(_existing) = self.0.insert(dst_pph.clone(), peer_state) {
            warn!("Unexpected existing PeerState while trying to add_cloned_peer_config");
            false
        } else {
            true
        }
    }

    fn remove_peer_identity_siblings(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Vec<PeerState> {
        let keys: Vec<PerPeerHeader<Bytes>> = self
            .0
            .iter()
            .filter(|(k, _v)| {
                k.address() == pph.address() && same_peer_scope(k, pph)
            })
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter().filter_map(|k| self.0.remove(&k)).collect()
    }

    fn is_peer_eor_capable(
        &self,
        pph: &PerPeerHeader<Bytes>,
    ) -> Option<bool> {
        self.0.get(pph).map(|peer_state| peer_state.eor_capable)
    }

    fn add_pending_eor(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        afi_safi: AfiSafiType,
    ) -> usize {
        if let Some(peer_state) = self.0.get_mut(pph) {
            peer_state
                .pending_eors
                .insert(EoRProperties::new(pph, afi_safi));

            peer_state.pending_eors.len()
        } else {
            0
        }
    }

    fn remove_pending_eor(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        afi_safi: AfiSafiType,
    ) -> bool {
        if let Some(peer_state) = self.0.get_mut(pph) {
            peer_state
                .pending_eors
                .remove(&EoRProperties::new(pph, afi_safi));
        }

        // indicate if all pending EORs have been removed, i.e. this is
        // the end of the initial table dump
        self.0
            .values()
            .all(|peer_state| peer_state.pending_eors.is_empty())
    }

    fn num_pending_eors(&self) -> usize {
        self.0
            .values()
            .fold(0, |acc, peer_state| acc + peer_state.pending_eors.len())
    }

    fn note_unknown_peer(
        &mut self,
        pph: &PerPeerHeader<Bytes>,
        now: Instant,
        summary_interval: Duration,
    ) -> UnknownPeerLog {
        PeerStates::note_unknown_peer(self, pph, now, summary_interval)
    }
}

#[cfg(test)]
mod capability_extract_tests {
    use super::{
        capability_loses_fidelity, first_len_prefixed_string,
        with_capability_value, UndecodedCapLog, UndecodedCapThrottle,
    };
    use routecore::bgp::message::open::CapabilityType;
    use std::time::{Duration, Instant};

    /// Build a wire-format FQDN capability (code 73): `hostname_len |
    /// hostname | domain_len | domain`, prefixed with code and length.
    fn fqdn_cap(hostname: &[u8], domain: &[u8]) -> Vec<u8> {
        let value_len = 1 + hostname.len() + 1 + domain.len();
        let mut v = vec![73u8, value_len as u8, hostname.len() as u8];
        v.extend_from_slice(hostname);
        v.push(domain.len() as u8);
        v.extend_from_slice(domain);
        v
    }

    /// Software Version capability (code 75): `version_len | version`.
    fn software_version_cap(version: &[u8]) -> Vec<u8> {
        let mut v =
            vec![75u8, (1 + version.len()) as u8, version.len() as u8];
        v.extend_from_slice(version);
        v
    }

    /// BGP Role capability (code 9, RFC 9234): single role octet.
    fn role_cap(role: u8) -> Vec<u8> {
        vec![9u8, 1, role]
    }

    // A 4-octet-ASN capability (code 65), to verify we skip unrelated caps.
    const ASN_CAP: &[u8] = &[65, 4, 0, 0, 0xfd, 0xe8];

    fn hostname(caps: &[u8]) -> Option<String> {
        with_capability_value(
            caps,
            CapabilityType::FQDN,
            first_len_prefixed_string,
        )
    }
    fn version(caps: &[u8]) -> Option<String> {
        with_capability_value(
            caps,
            CapabilityType::SoftwareVersion,
            first_len_prefixed_string,
        )
    }
    fn role(caps: &[u8]) -> Option<u8> {
        with_capability_value(caps, CapabilityType::BgpRole, |v| {
            v.first().copied()
        })
    }

    #[test]
    fn extracts_each_capability_when_present() {
        let mut caps = ASN_CAP.to_vec();
        caps.extend_from_slice(&fqdn_cap(b"edge1", b"example.net"));
        caps.extend_from_slice(&software_version_cap(b"FRRouting 9.1"));
        caps.extend_from_slice(&role_cap(3)); // Customer

        assert_eq!(hostname(&caps).as_deref(), Some("edge1"));
        assert_eq!(version(&caps).as_deref(), Some("FRRouting 9.1"));
        assert_eq!(role(&caps), Some(3));
    }

    #[test]
    fn none_when_absent_or_empty() {
        // Only an unrelated capability present.
        assert_eq!(hostname(ASN_CAP), None);
        assert_eq!(version(ASN_CAP), None);
        assert_eq!(role(ASN_CAP), None);
        // Empty capability blob.
        assert_eq!(hostname(&[]), None);
        // Zero-length string is treated as absent.
        assert_eq!(hostname(&fqdn_cap(b"", b"")), None);
        assert_eq!(version(&software_version_cap(b"")), None);
    }

    #[test]
    fn extended_next_hop_warning_only_covers_unsupported_tuples() {
        assert!(!capability_loses_fidelity(&[5, 6, 0, 1, 0, 1, 0, 2]));
        assert!(!capability_loses_fidelity(&[5, 0]));
        assert!(!capability_loses_fidelity(&[65, 4, 0, 0, 0xfb, 0xf4]));
        assert!(capability_loses_fidelity(&[5, 6, 0, 1, 0, 128, 0, 2]));
        assert!(capability_loses_fidelity(&[
            5, 12, 0, 1, 0, 1, 0, 2, 0, 1, 0, 128, 0, 2,
        ]));
        assert!(capability_loses_fidelity(&[5, 6, 0, 1, 0, 1, 0]));
    }

    #[test]
    fn undecoded_cap_throttle_logs_first_then_summarizes() {
        let mut t = UndecodedCapThrottle::default();
        let t0 = Instant::now();
        let interval = Duration::from_secs(300);

        // First sighting of each distinct code is logged in full.
        assert!(matches!(t.note(69, t0, interval), UndecodedCapLog::First));
        assert!(matches!(t.note(2, t0, interval), UndecodedCapLog::First));

        // Repeats within the interval are suppressed.
        let t1 = t0 + Duration::from_secs(1);
        assert!(matches!(
            t.note(69, t1, interval),
            UndecodedCapLog::Suppressed
        ));
        assert!(matches!(
            t.note(2, t1, interval),
            UndecodedCapLog::Suppressed
        ));

        // Once the interval elapses, a repeat yields a rolled-up summary
        // covering all suppressed sightings and the distinct code count.
        let t2 = t0 + interval + Duration::from_secs(1);
        match t.note(69, t2, interval) {
            UndecodedCapLog::Summary {
                suppressed,
                distinct,
            } => {
                assert_eq!(suppressed, 3);
                assert_eq!(distinct, 2);
            }
            other => panic!("expected Summary, got {other:?}"),
        }
    }
}
