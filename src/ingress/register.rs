use chrono::{DateTime, Utc};
use core::sync::atomic::AtomicU32;
use std::net::IpAddr;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::atomic::Ordering,
};

use inetnum::asn::Asn;
use paste::paste;
use routecore::bgp::message::open::Capabilities;
use routecore::bmp::message::{PeerType, RibType};
use std::fmt;
use std::sync::RwLock;

use crate::genoutput_json;
use crate::ingress::http_ng::QueryFilter;
use crate::representation::{Cli, GenOutput, Json, OutputError};
use crate::roto_runtime::types::PeerRibType;

/// Register of ingress/sources, tracked in a serial way.
///
/// Sources are BGP sessions (so multiple per BGP connector Unit), or BMP
/// sessions (a single one per BMP connector unit), or something else.
///
/// The ingress/connector units need to register their connections with the
/// Register, providing additional information such as `SocketAddr`s or
/// string-like names. Any unit/target can query the Register.
#[derive(Debug, Default)]
pub struct Register {
    serial: AtomicU32,
    info: RwLock<HashMap<IngressId, IngressInfo>>,
}

pub type IngressId = u32;

/// Breakdown of the ingress register by entry state, for memory reporting.
/// Produced by [`Register::memory_summary`].
#[derive(Debug, Default, Clone, Copy)]
pub struct RegisterMemSummary {
    pub total: usize,
    pub connected: usize,
    pub disconnected: usize,
    pub non_network: usize,
    pub state_unset: usize,
    pub bgp_via_bmp: usize,
    /// ADD-PATH path-child entries (`IngressType::BgpPath`).
    pub bgp_path: usize,
}

#[derive(serde::Serialize)]
pub struct IdAndInfo<'a> {
    #[serde(rename = "id")]
    pub ingress_id: IngressId,
    #[serde(flatten)]
    pub ingress_info: &'a IngressInfo,
}

#[derive(serde::Serialize)]
pub struct OwnedIdAndInfo {
    #[serde(rename = "id")]
    pub ingress_id: IngressId,
    #[serde(flatten)]
    pub ingress_info: IngressInfo,
}

impl<'a> From<(IngressId, &'a IngressInfo)> for IdAndInfo<'a> {
    fn from(value: (IngressId, &'a IngressInfo)) -> Self {
        IdAndInfo {
            ingress_id: value.0,
            ingress_info: value.1,
        }
    }
}

impl From<(IngressId, IngressInfo)> for OwnedIdAndInfo {
    fn from(value: (IngressId, IngressInfo)) -> Self {
        OwnedIdAndInfo {
            ingress_id: value.0,
            ingress_info: value.1,
        }
    }
}

pub struct BmpIdAndInfo<'a>(pub IdAndInfo<'a>);
pub struct BgpIdAndInfo<'a>(pub IdAndInfo<'a>);

impl<W: std::io::Write> GenOutput<Cli<W>> for BgpIdAndInfo<'_> {
    fn write(&self, target: &mut Cli<W>) -> Result<(), OutputError> {
        let _ = writeln!(
            &mut target.0,
            "{:>}\t{:>10}\t{:>40}",
            self.0.ingress_id,
            self.0
                .ingress_info
                .remote_asn
                .map(|asn| asn.to_string())
                .unwrap_or("no-asn???".into()),
            self.0
                .ingress_info
                .remote_addr
                .map(|ip| ip.to_string())
                .unwrap_or("no-ip".into()),
        );
        let _ = target.0.flush();
        Ok(())
    }
}

impl<W: std::io::Write> GenOutput<Cli<W>> for BmpIdAndInfo<'_> {
    fn write(&self, target: &mut Cli<W>) -> Result<(), OutputError> {
        let _ = writeln!(
            &mut target.0,
            "{:>}\t{:>40}\t{}",
            self.0.ingress_id,
            self.0
                .ingress_info
                .remote_addr
                .map(|ip| ip.to_string())
                .unwrap_or("no-ip".into()),
            self.0
                .ingress_info
                .name
                .as_ref()
                .unwrap_or(&"no-name".into())
        );
        let _ = target.0.flush();
        Ok(())
    }
}

genoutput_json!(IdAndInfo<'_>);
genoutput_json!(BmpIdAndInfo<'_>, 0);
genoutput_json!(BgpIdAndInfo<'_>, 0);

pub struct TestMe {
    field: Asn,
}
genoutput_json!(TestMe, field);

// Used to merge IngressInfo structs, called via info_for_field! in update_info
macro_rules! update_field {
    ($old:ident, $new:ident, $field:ident) => {
        if $new.$field.is_some() {
            $old.$field = $new.$field;
        }
    };
}

// Used to create the builder pattern methods, called in info_for_field!
macro_rules! with_field {
    ($name:ident, $type:ty) => {
        paste! {
            pub fn [<with_$name>](self, $name: impl Into<$type>) -> Self {
                Self {
                    $name: Some($name.into()), ..self }
            }
        }
    };
}

// Creates the IngressInfo (== $name) struct and adds fn Register::update_info
macro_rules! info_for_field{
    ($name:ident { $( $(#[$m:meta])? $field:ident : $type:ty),* } ) => {

        /// Information pertaining to an [`IngressId`]
        ///
        /// The `IngressInfo` struct is quite broad and generic in nature, featuring
        /// fields that might not make sense in all use cases. Therefore, everything
        /// is wrapped as an `Option`, giving the user (mostly connector/ingress
        /// components within Netom) the flexibilty to fill in what makes sense in
        /// their specific case.
        #[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
        #[serde_with::skip_serializing_none]
        #[derive(serde::Serialize)]
        pub struct $name {
            $(
                $(#[$m])?
                pub $field: Option<$type>,
            )*

            // Internal generation for path-child activity; not exposed in APIs.
            #[serde(skip)]
            pub(crate) path_activity: u64,
            // Stable across exporter cache eviction; changes when an ingress
            // is claimed for a new connection. Scoped to this process.
            #[serde(skip)]
            pub(crate) history_generation: u64,
            #[serde(skip)]
            pub(crate) history_revision: u64,
        }

        impl $name {
            $(
                with_field!($field, $type);
            )*

        }

        impl Register {
            /// Change the info related to an [`IngressId`]
            pub fn update_info(
                &self,
                id: IngressId,
                new_info: $name,
            ) -> Option<$name> {
                let mut lock = self.info.write().unwrap();

                //log::debug!("update_info for {id} with {new_info:?}");

                if let Some(mut old) = lock.remove(&id) {

                    if new_info.state == Some(IngressState::Connected)
                        && old.state != Some(IngressState::Connected) {
                        old.history_generation = old.history_generation.saturating_add(1);
                    }
                    old.history_revision = old.history_revision.saturating_add(1);

                    $(
                        update_field!(old, new_info, $field);
                    )*
                    lock.insert(id, old) // returns the replaced info
                } else {
                    lock.insert(id, new_info) // returns the replaced info
                }
            }

        }
    }
}

// Creates a boolean expression from mandatory and optional fields in [`IngressInfo`]
//
// Usage:
//
//   find_existing_for!(info, query, {mandatory_fields*}, {optional_fields*}?)
//
// Note that the set of optional_fields is optional itself.
// For all fields in mandatory_fields, we check whether the field is not None
// in the `info` we have stored, then compare it to that field in the `query`.
// For fields in the optional_fields, the check for not None is skipped, the
// the field on `info` is compared to the one on `query` regardless.
macro_rules! find_existing_for {
    (
        $info:ident, $query:ident,
        { $($mandatory_field:ident),*} $(,)?
        $({ $($optional_field:ident),*})?
    ) => {
        $(
            $info.$mandatory_field.is_some() &&
            $info.$mandatory_field == $query.$mandatory_field &&
        )*
        $(
            $(
                $info.$optional_field == $query.$optional_field &&
            )*
        )?
    true // just to fill up the last '&& _' from the repetition
    }

}

impl Register {
    /// Create a new register
    pub(crate) fn new() -> Self {
        Self {
            serial: 1.into(),
            info: RwLock::new(HashMap::new()),
        }
    }

    pub(crate) fn session_identity(
        &self,
        id: IngressId,
    ) -> Option<(IngressId, u64)> {
        let entries = self.info.read().unwrap();
        let source = entries.get(&id)?;
        let emit = if source.ingress_type == Some(IngressType::BgpPath) {
            source.parent_ingress?
        } else {
            id
        };
        Some((emit, entries.get(&emit)?.history_generation))
    }

    /// Copy a bounded wire-identity lineage under one lock: child -> peer ->
    /// router. A router's parent is an opaque unit ID, not encoding metadata.
    /// Missing required ancestors or cycles cannot be silently encoded as
    /// default peers.
    pub(crate) fn snapshot_lineage(
        &self,
        id: IngressId,
        inline: Option<&IngressInfo>,
    ) -> Option<Vec<(IngressId, IngressInfo)>> {
        let entries = self.info.read().unwrap();
        let first = inline.cloned().or_else(|| entries.get(&id).cloned())?;
        let mut snapshot = vec![(id, first)];
        while let Some(parent) = snapshot.last()?.1.parent_ingress {
            if snapshot.last()?.1.ingress_type == Some(IngressType::Bmp) {
                break;
            }
            if snapshot.len() >= 8
                || snapshot.iter().any(|(id, _)| *id == parent)
            {
                return None;
            }
            snapshot.push((parent, entries.get(&parent)?.clone()));
        }
        Some(snapshot)
    }

    pub(crate) fn snapshot_matches(
        &self,
        snapshot: &[(IngressId, IngressInfo)],
    ) -> bool {
        let entries = self.info.read().unwrap();
        snapshot.iter().all(|(id, old)| {
            entries.get(id).is_some_and(|new| {
                new.history_generation == old.history_generation
                    && new.history_revision == old.history_revision
            })
        })
    }

    pub fn current_serial(&self) -> u32 {
        self.serial.load(Ordering::Relaxed)
    }

    pub fn overview(&self) -> String {
        let lock = self.info.read().unwrap();
        let mut res = String::new();
        for (id, info) in lock.iter() {
            res.push_str(&format!(
                "{id:02} {}\t\t{}\n",
                info.remote_asn
                    .map(|a| a.to_string())
                    .unwrap_or("".to_string()),
                info.remote_addr
                    .map(|a| a.to_string())
                    .unwrap_or("".to_string()),
            ));
        }
        res
    }

    pub fn cloned_info(&self) -> HashMap<IngressId, IngressInfo> {
        self.info.read().unwrap().clone()
    }

    /// Drop entries of a caller's `… -> IngressId` map whose id no longer
    /// exists in the register, taking the read lock once.
    ///
    /// The BMP state machine and the BGP router handler each cache
    /// `path_id -> child ingress` per peer. Once the reap retires a child
    /// (see `Rib::reap_idle_path_children`) that cache entry is stale, and
    /// if its path id is never reused it would never be looked up again --
    /// it would simply sit there, growing the map for the life of the
    /// session. Callers prune periodically rather than per update.
    pub fn prune_missing<K>(&self, map: &mut HashMap<K, IngressId>) {
        let lock = self.info.read().unwrap();
        map.retain(|_, id| lock.contains_key(id));
    }

    /// Snapshot the info for just these ingresses, plus the parent each one
    /// resolves through.
    ///
    /// A route query needs the register only for the muis its own result
    /// holds, which on a collector is a few hundred entries out of a register
    /// that can hold millions -- one ADD-PATH child per `(session, path_id)`,
    /// and routers that allocate a path id per path mint one per route. A
    /// production collector was measured at 1.35M entries, where
    /// [`cloned_info`](Self::cloned_info) costs 631MB of transient allocation
    /// and 350ms *per query*, including a single-prefix lookup returning four
    /// records.
    ///
    /// Parents come along because a `BgpPath` child is attributed to its
    /// session -- see [`RouteSource::resolve`](
    /// crate::units::rib_unit::rib::RouteSource::resolve) and the
    /// `filter[ingressType]` matcher. One level is enough: children never
    /// parent other children.
    pub fn cloned_info_for(
        &self,
        ids: &HashSet<IngressId>,
    ) -> HashMap<IngressId, IngressInfo> {
        let lock = self.info.read().unwrap();
        let mut res = HashMap::with_capacity(ids.len());
        for id in ids {
            let Some(info) = lock.get(id) else { continue };
            if let Some(parent) = info.parent_ingress {
                if !ids.contains(&parent) {
                    if let Some(parent_info) = lock.get(&parent) {
                        res.insert(parent, parent_info.clone());
                    }
                }
            }
            res.insert(*id, info.clone());
        }
        res
    }

    /// Tally the register for memory reporting, locking once and counting in
    /// place (no clone of the map). Returns total entries, a breakdown by
    /// state, and the number of `BgpViaBmp` entries (the synthesized BMP peers
    /// that dominate the RIB and are the prime leak suspects).
    ///
    /// A `connected` count that keeps climbing past the number of peers that
    /// are really live is the fingerprint of the half-open-exporter leak:
    /// stuck-`Connected` entries are never GC-reclaimed.
    pub fn memory_summary(&self) -> RegisterMemSummary {
        let lock = self.info.read().unwrap();
        let mut s = RegisterMemSummary {
            total: lock.len(),
            ..Default::default()
        };
        for info in lock.values() {
            match info.state {
                Some(IngressState::Connected) => s.connected += 1,
                Some(IngressState::Disconnected) => s.disconnected += 1,
                Some(IngressState::NonNetwork) => s.non_network += 1,
                None => s.state_unset += 1,
            }
            if info.ingress_type == Some(IngressType::BgpViaBmp) {
                s.bgp_via_bmp += 1;
            }
            if info.ingress_type == Some(IngressType::BgpPath) {
                s.bgp_path += 1;
            }
        }
        s
    }

    pub fn bgp_neighbors<T>(&self, mut target: T) -> fmt::Result
    where
        for<'a> BgpIdAndInfo<'a>: GenOutput<T>,
    {
        for t in [IngressType::BgpViaBmp, IngressType::Bgp, IngressType::Mrt]
        {
            let res = self.search(QueryFilter {
                ingress_type: Some(t),
                ..Default::default()
            });
            for r in res {
                let _ = BgpIdAndInfo(IdAndInfo {
                    ingress_id: r.ingress_id,
                    ingress_info: &r.ingress_info,
                })
                .write(&mut target);
            }
        }
        Ok(())
    }

    pub fn real_bgp_peers<T>(&self, mut target: T) -> fmt::Result
    where
        for<'a> BgpIdAndInfo<'a>: GenOutput<T>,
    {
        let res = self.search(QueryFilter {
            ingress_type: Some(IngressType::Bgp),
            ingress_state: Some(IngressState::Connected),
            ..Default::default()
        });
        for r in res {
            let _ = BgpIdAndInfo(IdAndInfo {
                ingress_id: r.ingress_id,
                ingress_info: &r.ingress_info,
            })
            .write(&mut target);
        }
        Ok(())
    }

    pub fn bmp_routers<T>(&self, mut target: T) -> fmt::Result
    where
        for<'a> BmpIdAndInfo<'a>: GenOutput<T>,
    {
        let res = self.search(QueryFilter {
            ingress_type: Some(IngressType::Bmp),
            ingress_state: Some(IngressState::Connected),
            ..Default::default()
        });
        for r in res {
            let _ = BmpIdAndInfo(IdAndInfo {
                ingress_id: r.ingress_id,
                ingress_info: &r.ingress_info,
            })
            .write(&mut target);
        }
        Ok(())
    }

    /// Request a new, unique [`IngressId`]
    pub(crate) fn register(&self) -> IngressId {
        self.serial.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1)).expect("ingress ID space exhausted; refusing to reuse a live-process identity")
    }

    /// Retrieve the information for the given [`IngressId`]
    pub fn get(&self, id: IngressId) -> Option<IngressInfo> {
        self.info.read().unwrap().get(&id).cloned()
    }

    /// Borrow compact route/session identity under one register lock. The
    /// callback must not call back into the register. Avoids cloning a wide
    /// IngressInfo on every exported observation, including ADD-PATH children.
    pub(crate) fn with_history_info<R>(
        &self,
        id: IngressId,
        f: impl FnOnce(
            IngressId,
            Option<u32>,
            Option<&IngressInfo>,
            Option<&IngressInfo>,
        ) -> R,
    ) -> R {
        let lock = self.info.read().unwrap();
        let child = lock.get(&id);
        let is_path = child
            .is_some_and(|i| i.ingress_type == Some(IngressType::BgpPath));
        let session = if is_path {
            child.and_then(|i| i.parent_ingress).unwrap_or(id)
        } else {
            id
        };
        let info = lock.get(&session);
        let router = info
            .and_then(|i| i.parent_ingress)
            .and_then(|id| lock.get(&id));
        f(
            session,
            if is_path {
                child.and_then(|i| i.path_id)
            } else {
                None
            },
            info,
            router,
        )
    }

    /// Return the small identity subset used by route validation without
    /// cloning the complete ingress record (capabilities and strings).
    pub fn bgp_id_and_remote_asn(
        &self,
        id: IngressId,
    ) -> (Option<[u8; 4]>, Option<Asn>) {
        self.info
            .read()
            .unwrap()
            .get(&id)
            .map(|info| (info.bgp_id, info.remote_asn))
            .unwrap_or((None, None))
    }

    /// Resolve an ADD-PATH path-child mui (`IngressType::BgpPath`) to its
    /// parent session's ingress id; any other id is returned unchanged.
    ///
    /// All paths of one ADD-PATH session belong to the same peer, but the
    /// child entries carry only display fields — anything comparing peer
    /// identity across muis (RFC 8955 §6 flowspec validation) must resolve
    /// children to their session first or two paths of one peer look like
    /// two different peers.
    pub fn session_for(&self, id: IngressId) -> IngressId {
        self.info
            .read()
            .unwrap()
            .get(&id)
            .filter(|info| info.ingress_type == Some(IngressType::BgpPath))
            .and_then(|info| info.parent_ingress)
            .unwrap_or(id)
    }

    /// Retrieve the information for the given [`IngressId`]
    pub fn get_tuple(&self, id: IngressId) -> Option<OwnedIdAndInfo> {
        self.info
            .read()
            .unwrap()
            .get(&id)
            .map(|info| (id, info.clone()).into())
    }

    /// Filter all ingresses and emit one JSON object per line (JSONL/NDJSON).
    ///
    /// The returned buffer ends with a trailing newline after the last record,
    /// which is the conventional shape for `application/x-ndjson`.
    pub fn search_jsonl(&self, filter: QueryFilter) -> Vec<u8> {
        let mut out = Vec::new();
        let lock = self.info.read().unwrap();
        for (&ingress_id, ingress_info) in
            lock.iter().filter(|(_, info)| filter.filter(info))
        {
            let entry = IdAndInfo::from((ingress_id, ingress_info));
            if serde_json::to_writer(&mut out, &entry).is_ok() {
                out.push(b'\n');
            }
        }
        out
    }

    /// Filter all ingresses based on a passed filter and return them
    pub fn search(&self, filter: QueryFilter) -> Vec<OwnedIdAndInfo> {
        // ALternatively, simply clone the entire thing and release the read-lock asap.
        //let mut reg = self.info.read().unwrap().clone();

        self.info
            .read()
            .unwrap()
            .iter()
            .filter(|(_, info)| filter.filter(info))
            .map(|(&ingress_id, info)| OwnedIdAndInfo {
                ingress_id,
                ingress_info: info.clone(),
            })
            .collect::<Vec<_>>()
    }

    /// Filter all ingresses based on a passed filter and write it out
    pub fn search_and_output<T>(
        &self,
        filter: QueryFilter,
        mut target: T,
    ) -> Result<(), OutputError>
    where
        for<'a> IdAndInfo<'a>: GenOutput<T>,
    {
        IdAndInfo::write_seq_start(&mut target)?;
        let lock = self.info.read().unwrap();

        let mut iter = lock.iter().filter(|(_, info)| filter.filter(info));

        if let Some((&ingress_id, ingress_info)) = iter.next() {
            let _ = IdAndInfo::from((ingress_id, ingress_info))
                .write(&mut target);
        }

        for (&ingress_id, ingress_info) in iter {
            IdAndInfo::write_seq_sep(&mut target)?;
            IdAndInfo::from((ingress_id, ingress_info)).write(&mut target)?;
        }

        IdAndInfo::write_seq_end(&mut target)?;

        Ok(())
    }

    /// Remove an ingress entry from the register
    ///
    /// Returns the [`IngressInfo`] if the entry existed, `None` otherwise.
    pub fn remove(&self, id: IngressId) -> Option<IngressInfo> {
        self.info.write().unwrap().remove(&id)
    }

    /// Remove an ingress entry only if it is currently `Disconnected`.
    ///
    /// Returns the removed [`IngressInfo`] when the entry was present and in
    /// the `Disconnected` state, or `None` if it was absent or in any other
    /// state. The state check and the removal happen under a single write
    /// lock, so this is the safe reclaim step for a snapshot-then-remove GC
    /// sweep: a peer that reconnected and flipped its id back to `Connected`
    /// in the window since the snapshot is left untouched, rather than having
    /// its live registration deleted out from under it.
    pub fn remove_if_disconnected(
        &self,
        id: IngressId,
    ) -> Option<IngressInfo> {
        let mut lock = self.info.write().unwrap();
        match lock.get(&id) {
            Some(info) if info.state == Some(IngressState::Disconnected) => {
                lock.remove(&id)
            }
            _ => None,
        }
    }

    /// Search for an existing BGP session by remote address, ASN, and ingress type
    ///
    /// Unlike [`find_existing_peer`], this does not require `parent_ingress`
    /// (which BGP sessions don't have). It matches on `remote_addr`,
    /// `remote_asn`, and `ingress_type`. Claims the entry under the write
    /// lock so GC cannot reclaim it while the session is being negotiated.
    pub fn find_existing_bgp_session_and_claim(
        &self,
        query: &IngressInfo,
    ) -> Option<(IngressId, IngressInfo)> {
        let mut lock = self.info.write().unwrap();
        for (id, info) in lock.iter_mut() {
            if find_existing_for!(info, query,
                {remote_addr, remote_asn, ingress_type},
            ) {
                info.state = Some(IngressState::Connected);
                info.history_generation =
                    info.history_generation.saturating_add(1);
                info.history_revision =
                    info.history_revision.saturating_add(1);
                return Some((*id, info.clone()));
            }
        }
        None
    }

    /// Mark an existing ingress down without resurrecting a GC'd child
    /// that remains in an input handler's cache until its next prune.
    pub fn mark_disconnected(&self, id: IngressId) -> bool {
        self.mark_disconnected_with(id, None)
    }

    /// Like [`Register::mark_disconnected`], also recording why the session
    /// went down when it is known (a BMP Peer Down Notification).
    ///
    /// The record is set under the same lock as the state change, and bumps
    /// `history_revision` once, so exporters keyed on the revision pick up
    /// both together. It is deliberately left in place when the peer comes
    /// back up: `update_info` only merges fields that are set, and a PeerUp
    /// never sets `last_down`.
    pub fn mark_disconnected_with(
        &self,
        id: IngressId,
        last_down: Option<PeerDownInfo>,
    ) -> bool {
        let mut lock = self.info.write().unwrap();
        let Some(info) = lock.get_mut(&id) else {
            return false;
        };
        info.state = Some(IngressState::Disconnected);
        if last_down.is_some() {
            info.last_down = last_down;
        }
        info.history_revision = info.history_revision.saturating_add(1);
        true
    }

    /// Validate a cached path-child and reactivate it atomically with GC.
    /// Recording activity also invalidates any in-progress idle scan.
    pub fn refresh_path_child(
        &self,
        id: IngressId,
        parent: IngressId,
        path_id: u32,
    ) -> bool {
        let mut lock = self.info.write().unwrap();
        let Some(info) = lock.get_mut(&id) else {
            return false;
        };
        if info.ingress_type != Some(IngressType::BgpPath)
            || info.parent_ingress != Some(parent)
            || info.path_id != Some(path_id)
        {
            return false;
        }
        info.path_activity = info.path_activity.saturating_add(1);
        info.state = Some(IngressState::Connected);
        true
    }

    /// Retire only the exact idle generation observed by both sweeps.
    pub(crate) fn retire_path_child(
        &self,
        id: IngressId,
        activity: u64,
    ) -> bool {
        let mut lock = self.info.write().unwrap();
        let Some(info) = lock.get_mut(&id) else {
            return false;
        };
        if info.ingress_type != Some(IngressType::BgpPath)
            || info.state != Some(IngressState::Connected)
            || info.path_activity != activity
            || activity == u64::MAX
        {
            return false;
        }
        info.state = Some(IngressState::Disconnected);
        info.history_revision = info.history_revision.saturating_add(1);
        true
    }

    /// Find all [`IngressId`]s that are children of the given `parent`
    ///
    /// This is used in cases where for example a BMP session (the parent) is
    /// terminated, and all route information that was learned for that
    /// session (in one or multiple monitored BGP sessions, the children) need
    /// to be withdrawn.
    pub fn ids_for_parent(&self, parent: IngressId) -> Vec<IngressId> {
        let mut res = Vec::new();
        for (id, info) in self.info.read().unwrap().iter() {
            if info.parent_ingress == Some(parent) {
                res.push(*id);
            }
        }
        res
    }

    // find_existing methods:
    // cases to cover:
    //  * match MRT update messages (to ingresses from bdumps):
    //    * from bdump, we have:
    //      * filename, remote addr, remote_asn
    //
    //  * match reconnecting BMP session:
    //      * previous BMP session had ingress_id + remote_addr
    //      * child BGP sessions had their own ingress_id + parent_id + remote
    //      addr + remote asn
    //  * match BGP flap:
    //     * previous had ingress_id + fake name + remote addr + remote asn
    //
    //
    //  do we need to register the unit name (e.g. bmp-in, mrt-in) as well?

    /// Search existing [`IngressId`] on the peer level
    ///
    /// For the peer level, the comparison is based on the parent
    /// `ingress_id`, the remote address and ASN (all three must be set).
    /// Furthermore, the RIB type, Peer type, and the Peer Distinguisher are compared, though these
    /// might be unset, i.e. None.
    pub fn find_existing_peer(
        &self,
        query: &IngressInfo,
    ) -> Option<(IngressId, IngressInfo)> {
        let lock = self.info.read().unwrap();
        for (id, info) in lock.iter() {
            // Only rebind to a Disconnected peer: a Connected entry belongs to
            // a peer that is currently up (in this or a stale session), and
            // reusing its mui would let two live peers write the same RIB
            // records. Legitimate reuse (a flapped peer within a session, or a
            // peer of a reconnected session) always finds the prior entry in
            // the Disconnected state.
            if info.state == Some(IngressState::Connected) {
                continue;
            }
            // peer_rib_type discriminates pre-policy vs post-policy variants
            // of the same (peer_addr, peer_asn). Without it, a BMP exporter
            // sending both pre- and post-policy Adj-RIB-In for the same peer
            // would collapse into a single ingress_id and routes would
            // alternately overwrite each other in the RIB.
            if find_existing_for!(info, query,
                {parent_ingress, remote_addr, remote_asn},
                {rib_type, peer_rib_type, peer_type, distinguisher, vrf_name}
            ) {
                //log::debug!("found existing peer, id {id}");
                return Some((*id, info.clone()));
            }
        }
        None
    }

    /// Like [`find_existing_peer`](Self::find_existing_peer), but atomically
    /// *claims* the matched entry by flipping it to `Connected` under a single
    /// write lock before returning it.
    ///
    /// This closes the find-then-`update_info` TOCTOU window: two concurrent
    /// reconnects of the same peer (independent per-connection tasks sharing
    /// one register) can otherwise both observe the same `Disconnected` entry
    /// — the read-time `Connected` guard cannot prevent the double-claim —
    /// and bind to one mui, so their routes overwrite each other in the RIB.
    /// With the claim, the first caller flips the entry to `Connected`; the
    /// second sees it `Connected`, skips it, and registers a fresh id. The
    /// caller is still expected to follow up with `update_info` to merge the
    /// richer PeerUp details onto the (now reserved) entry.
    pub fn find_existing_peer_and_claim(
        &self,
        query: &IngressInfo,
    ) -> Option<(IngressId, IngressInfo)> {
        let mut lock = self.info.write().unwrap();
        for (id, info) in lock.iter_mut() {
            if info.state == Some(IngressState::Connected) {
                continue;
            }
            if find_existing_for!(info, query,
                {parent_ingress, remote_addr, remote_asn},
                {rib_type, peer_rib_type, peer_type, distinguisher, vrf_name}
            ) {
                info.state = Some(IngressState::Connected);
                info.history_generation =
                    info.history_generation.saturating_add(1);
                info.history_revision =
                    info.history_revision.saturating_add(1);
                return Some((*id, info.clone()));
            }
        }
        None
    }

    /// Find an existing ADD-PATH path-child of `parent` for `path_id` and
    /// atomically *claim* it by flipping it to `Connected` under a single
    /// write lock (same TOCTOU reasoning as
    /// [`find_existing_peer_and_claim`](Self::find_existing_peer_and_claim)).
    ///
    /// Children are matched on `{ingress_type == BgpPath, parent_ingress,
    /// path_id}` — the identity that must stay stable across session flaps so
    /// a re-announced path rebinds to its previous mui and re-activates its
    /// withdrawn RIB records instead of minting a new id per flap.
    pub fn find_existing_path_child_and_claim(
        &self,
        parent: IngressId,
        path_id: u32,
    ) -> Option<IngressId> {
        let mut lock = self.info.write().unwrap();
        for (id, info) in lock.iter_mut() {
            if info.state == Some(IngressState::Connected) {
                continue;
            }
            if info.ingress_type == Some(IngressType::BgpPath)
                && info.parent_ingress == Some(parent)
                && info.path_id == Some(path_id)
            {
                info.state = Some(IngressState::Connected);
                info.history_generation =
                    info.history_generation.saturating_add(1);
                info.history_revision =
                    info.history_revision.saturating_add(1);
                info.path_activity = info.path_activity.saturating_add(1);
                return Some(*id);
            }
        }
        None
    }

    /// Search existing [`IngressId`] on the BMP router leven
    ///
    /// For the BMP router level, the comparison is based on the parent
    /// `ingress_id` and the remote address (both must be set).
    ///
    /// The `name` (sysName) is included so that multiple BMP exporters
    /// connecting from the same remote IP address (e.g. behind a NAT) are kept
    /// distinct. The query's `name` is only known once the Initiation message
    /// has been parsed, so this is called from the `Initiating` state handler
    /// (not at TCP-accept). Exporters that send no sysName share the
    /// "no-sysname" sentinel, falling back to remote-address matching.
    ///
    /// Atomically *claims* the matched entry by flipping it to `Connected`
    /// under a single write lock before returning it, closing the
    /// find-then-`update_info` TOCTOU window (see
    /// [`find_existing_peer_and_claim`](Self::find_existing_peer_and_claim)):
    /// two simultaneous reconnects of the same router would otherwise both
    /// adopt one id, and the first to tear down would withdraw the live
    /// session's routes and unmap the shared id.
    pub fn find_existing_bmp_router_and_claim(
        &self,
        query: &IngressInfo,
    ) -> Option<(IngressId, IngressInfo)> {
        let mut lock = self.info.write().unwrap();
        log::debug!("query: {query:?}");
        for (id, info) in lock.iter_mut() {
            // Never adopt an id that is still Connected: another (possibly
            // stale half-open) session is using it. Reusing it would put two
            // live sessions on one id, and the stale session's teardown would
            // later withdraw the live one's routes and unmap it. A stale
            // session must drop to Disconnected before its id can be reused.
            if info.state == Some(IngressState::Connected) {
                continue;
            }
            if find_existing_for!(info, query,
                {parent_ingress, remote_addr, ingress_type},
                {name}
            ) {
                log::debug!("found matching bmp router, id {id}");
                info.state = Some(IngressState::Connected);
                info.history_generation =
                    info.history_generation.saturating_add(1);
                info.history_revision =
                    info.history_revision.saturating_add(1);
                return Some((*id, info.clone()));
            }
        }
        log::debug!("no match in find_existing_bmp_router");
        None
    }
}

impl IngressInfo {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum IngressType {
    Bmp,
    BgpViaBmp,
    Bgp,
    Mrt,
    Rtr,
    /// Per-path child of a BGP peer with ADD-PATH (RFC 7911) enabled.
    ///
    /// Each distinct `(peer, path_id)` pair gets its own ingress id so
    /// the RIB (keyed on `(prefix, mui)`) can hold multiple paths for one
    /// prefix from one peer. `parent_ingress` is the peer's ingress id — a
    /// `BgpViaBmp`, `Bgp`, or `Mrt` entry whose own type disambiguates origin —
    /// and `path_id` holds the RFC 7911 path identifier. Children are never
    /// downstream peers themselves: bmp-out resolves them back to the parent
    /// session for the per-peer header and re-attaches the path id when
    /// encoding NLRI.
    BgpPath,
}

#[derive(
    Clone,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum IngressState {
    Connected,
    Disconnected,
    NonNetwork,
}

// TODO this probably needs a 'state' (connected, disconnected, ..) ?
// and with that, a last_active timestamp/Instant
// This constructs the [`IngressInfo`] struct, used as values in the Register.
info_for_field!(IngressInfo{
   unit_name: String,
   ingress_type: IngressType,
   parent_ingress: IngressId,
   state: IngressState,
   remote_addr: IpAddr,
   remote_asn: Asn,
   bgp_id: [u8; 4],    // peer's BGP Identifier / router-id (often a loopback)
   local_addr: IpAddr, // local end of the BGP session (monitored router side)
   peer_hostname: String, // peer's hostname from BGP FQDN capability (73), if advertised
   peer_software_version: String, // peer's BGP Software Version capability (75), if advertised
   peer_role: u8,         // peer's BGP Role capability (9, RFC 9234): 0=Provider 1=RS 2=RS-Client 3=Customer 4=Peer
   session_up_time: DateTime<Utc>, // PeerUp per-peer-header timestamp (BGP session establishment time)
   rib_type: RibType,
   peer_rib_type: PeerRibType, // RibType + pre/post policy
   filename: PathBuf,
   name: String,
   desc: String,
   local_asn: Asn,
   peer_type: PeerType,
   distinguisher: [u8; 8],
   vrf_name: String,
   #[serde(serialize_with = "serialize_capability_names")]
   local_capabilities: Vec<u8>,
   #[serde(serialize_with = "serialize_capability_names")]
   remote_capabilities: Vec<u8>,
   path_id: u32, // RFC 7911 path identifier; set on IngressType::BgpPath children only
   // ADD-PATH capability (69) *value* bytes for the families the session
   // actually parses with path ids: per family AFI(u16 BE) + SAFI(u8) +
   // direction(u8). Set on *session* ingresses, derived from the session's
   // SessionConfig::enabled_addpaths() (the negotiated set), not from
   // remote_capabilities (which is one side's OPEN, not the intersection).
   #[serde(serialize_with = "serialize_addpath_families")]
   addpath_families: Vec<u8>,
   // Why this BGP session last went down, from the monitored router's BMP
   // Peer Down Notification. Kept across reconnects; see PeerDownInfo.
   last_down: PeerDownInfo
});

/// Why a monitored router's BGP session went down, as reported by the
/// router in a BMP Peer Down Notification (RFC 7854 §4.9).
///
/// This is about the BGP session between the monitored router and its peer,
/// not the BMP session to netom. Only sessions that reached Established are
/// ever reported: a router sends Peer Down only for a peer it sent Peer Up
/// for, so a session that fails to come up (e.g. an OPEN rejected for a bad
/// peer AS) never shows up here.
#[serde_with::skip_serializing_none]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize)]
pub struct PeerDownInfo {
    /// When the session went down: the Peer Down per-peer header timestamp,
    /// or the time netom received the message if the router sent 0.
    pub time: DateTime<Utc>,
    pub reason: PeerDownReason,
    /// The raw Peer Down reason code, also for codes netom has no name for.
    pub reason_code: u8,
    /// Error code and subcode of the BGP NOTIFICATION the router sent
    /// (reason 1) or received (reason 3).
    pub notification_code: Option<u8>,
    pub notification_subcode: Option<u8>,
    /// The RFC 8203/9003 shutdown communication carried by a Cease
    /// Administrative Shutdown or Administrative Reset NOTIFICATION.
    pub shutdown_communication: Option<String>,
    /// The BGP FSM event code that closed the session (reason 2).
    pub fsm_event: Option<u16>,
    /// A one-line human-readable summary, e.g.
    /// `remote NOTIFICATION: Cease(AdministrativeShutdown)`.
    pub description: String,
}

/// The reason code of a BMP Peer Down Notification (RFC 7854 §4.9, code 6
/// from RFC 9069).
#[derive(
    Clone, Copy, Debug, Eq, Hash, PartialEq, Ord, PartialOrd, serde::Serialize,
)]
#[serde(rename_all = "camelCase")]
pub enum PeerDownReason {
    /// 0: reserved.
    Reserved,
    /// 1: the router closed the session and sent a NOTIFICATION.
    LocalNotification,
    /// 2: the router closed the session without a NOTIFICATION; an FSM
    /// event code follows.
    LocalFsm,
    /// 3: the peer closed the session and sent a NOTIFICATION.
    RemoteNotification,
    /// 4: the peer closed the session without a NOTIFICATION.
    RemoteNoData,
    /// 5: the peer was de-configured; information for it stops.
    PeerDeconfigured,
    /// 6: the router closed the session, with TLV data (RFC 9069, Loc-RIB).
    LocalTlv,
    /// Any other code.
    Unknown,
}

impl PeerDownReason {
    /// All variants, in reason code order.
    pub const ALL: [PeerDownReason; 8] = [
        Self::Reserved,
        Self::LocalNotification,
        Self::LocalFsm,
        Self::RemoteNotification,
        Self::RemoteNoData,
        Self::PeerDeconfigured,
        Self::LocalTlv,
        Self::Unknown,
    ];

    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Reserved,
            1 => Self::LocalNotification,
            2 => Self::LocalFsm,
            3 => Self::RemoteNotification,
            4 => Self::RemoteNoData,
            5 => Self::PeerDeconfigured,
            6 => Self::LocalTlv,
            _ => Self::Unknown,
        }
    }

    /// Position in [`PeerDownReason::ALL`], for per-reason counters.
    pub fn index(self) -> usize {
        self as usize
    }

    /// The name used in JSON output and metric labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::LocalNotification => "localNotification",
            Self::LocalFsm => "localFsm",
            Self::RemoteNotification => "remoteNotification",
            Self::RemoteNoData => "remoteNoData",
            Self::PeerDeconfigured => "peerDeconfigured",
            Self::LocalTlv => "localTlv",
            Self::Unknown => "unknown",
        }
    }
}

/// Serialize a raw BGP capability blob (`capabilities_as_vec` wire format) as
/// a human-readable list of capability names, e.g.
/// `["MultiProtocol","FourOctetAsn","AddPath"]`, for the `/ingresses` dump.
/// Storing the compact bytes keeps per-peer memory small; the names are
/// derived only on serialization.
fn serialize_capability_names<S>(
    caps: &Option<Vec<u8>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeSeq;
    let blob = caps.as_deref().unwrap_or(&[]);
    let names: Vec<String> = Capabilities(blob)
        .iter()
        .map(|c| c.typ().to_string())
        .collect();
    let mut seq = serializer.serialize_seq(Some(names.len()))?;
    for name in &names {
        seq.serialize_element(name)?;
    }
    seq.end()
}

impl crate::metrics::Source for Register {
    /// Register-population gauges, one per lifecycle/type bucket that
    /// matters operationally: total entries, connected/disconnected split
    /// (a runaway disconnected count means GC is not keeping up), and the
    /// ADD-PATH path-child population (each holds RIB records under its
    /// own mui, so this scales route memory).
    fn append(&self, unit_name: &str, target: &mut crate::metrics::Target) {
        use crate::metrics::{Metric, MetricType, MetricUnit};

        const TOTAL: Metric = Metric::new(
            "ingress_register_entries",
            "the number of entries in the global ingress register",
            MetricType::Gauge,
            MetricUnit::Total,
        );
        const CONNECTED: Metric = Metric::new(
            "ingress_register_connected",
            "ingress register entries in the Connected state",
            MetricType::Gauge,
            MetricUnit::Total,
        );
        const DISCONNECTED: Metric = Metric::new(
            "ingress_register_disconnected",
            "ingress register entries in the Disconnected state (kept for mui reuse until GC reclaims them)",
            MetricType::Gauge,
            MetricUnit::Total,
        );
        const BGP_PATH: Metric = Metric::new(
            "ingress_register_addpath_path_children",
            "ADD-PATH (RFC 7911) path-child ingresses currently in the register",
            MetricType::Gauge,
            MetricUnit::Total,
        );

        let s = self.memory_summary();
        target.append_simple(&TOTAL, Some(unit_name), s.total);
        target.append_simple(&CONNECTED, Some(unit_name), s.connected);
        target.append_simple(&DISCONNECTED, Some(unit_name), s.disconnected);
        target.append_simple(&BGP_PATH, Some(unit_name), s.bgp_path);
    }
}

/// Serialize ADD-PATH capability value bytes (per family: AFI u16 BE, SAFI
/// u8, direction u8) as a human-readable list for the `/ingresses` dump,
/// e.g. `["Ipv4Unicast/SendReceive"]`. Malformed trailing bytes render as
/// `"invalid"` rather than failing serialization.
fn serialize_addpath_families<S>(
    caps: &Option<Vec<u8>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeSeq;
    let blob = caps.as_deref().unwrap_or(&[]);
    let mut names = Vec::new();
    for quad in blob.chunks(4) {
        if let [afi_hi, afi_lo, safi, dir] = *quad {
            let fam = routecore::bgp::types::AfiSafiType::from((
                u16::from_be_bytes([afi_hi, afi_lo]),
                safi,
            ));
            let dir = match dir {
                1 => "Receive",
                2 => "Send",
                3 => "SendReceive",
                _ => "invalid",
            };
            names.push(format!("{fam}/{dir}"));
        } else {
            names.push("invalid".into());
        }
    }
    let mut seq = serializer.serialize_seq(Some(names.len()))?;
    for name in &names {
        seq.serialize_element(name)?;
    }
    seq.end()
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn builder_and_update() {
        let res = Register::new();
        let id = res.register();
        let info = IngressInfo::new().with_local_asn(Asn::from_u32(65536));
        assert_eq!(info.local_asn, Some(Asn::from_u32(65536)));

        res.update_info(id, info.clone());
        assert_eq!(res.get(id), Some(info));

        let mut newinfo =
            IngressInfo::new().with_local_asn(Asn::from_u32(65537));
        res.update_info(id, newinfo.clone());
        newinfo.history_revision = 1;
        assert_eq!(res.get(id), Some(newinfo));

        let newinfo_2 = IngressInfo::new().with_rib_type(RibType::LocRib);
        res.update_info(id, newinfo_2.clone());

        // We still expect the ASN, untouched:
        assert_eq!(
            res.get(id).unwrap().local_asn,
            Some(Asn::from_u32(65537))
        );

        // And the newly set RibType
        assert_eq!(res.get(id).unwrap().rib_type, Some(RibType::LocRib));
    }

    #[test]
    fn mark_disconnected_with_records_and_keeps_the_peer_down() {
        let register = Register::new();
        let id = register.register();
        register.update_info(
            id,
            IngressInfo::new().with_state(IngressState::Connected),
        );

        let down = PeerDownInfo {
            time: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            reason: PeerDownReason::RemoteNotification,
            reason_code: 3,
            notification_code: Some(6),
            notification_subcode: Some(2),
            shutdown_communication: Some("maintenance".into()),
            fsm_event: None,
            description: "remote NOTIFICATION: \
                          Cease(AdministrativeShutdown) \"maintenance\""
                .into(),
        };
        assert!(register.mark_disconnected_with(id, Some(down.clone())));
        let info = register.get(id).unwrap();
        assert_eq!(info.state, Some(IngressState::Disconnected));
        assert_eq!(info.last_down.as_ref(), Some(&down));

        // A later disconnect without a reason (e.g. the whole BMP session
        // closing) leaves the last known reason alone.
        assert!(register.mark_disconnected(id));
        assert_eq!(register.get(id).unwrap().last_down, Some(down));

        // /api/v1/ingresses: snake_case keys like the rest of IngressInfo,
        // absent fields omitted.
        let json =
            serde_json::to_value(IdAndInfo::from((id, &info))).unwrap();
        assert_eq!(
            json["last_down"],
            serde_json::json!({
                "time": "2023-11-14T22:13:20Z",
                "reason": "remoteNotification",
                "reason_code": 3,
                "notification_code": 6,
                "notification_subcode": 2,
                "shutdown_communication": "maintenance",
                "description": "remote NOTIFICATION: \
                    Cease(AdministrativeShutdown) \"maintenance\"",
            })
        );
    }

    #[test]
    fn peer_down_reason_names_match_their_codes() {
        for (code, reason) in PeerDownReason::ALL.iter().enumerate() {
            assert_eq!(reason.index(), code);
            if code <= 6 {
                assert_eq!(PeerDownReason::from_code(code as u8), *reason);
            }
            assert_eq!(
                serde_json::to_value(reason).unwrap(),
                serde_json::json!(reason.as_str())
            );
        }
        assert_eq!(PeerDownReason::from_code(200), PeerDownReason::Unknown);
    }

    #[test]
    fn cloned_info_for_takes_the_ids_and_their_parents() {
        let register = Register::new();

        let session = register.register();
        register.update_info(
            session,
            IngressInfo::new().with_ingress_type(IngressType::Bgp),
        );
        let child = register.register();
        register.update_info(
            child,
            IngressInfo::new()
                .with_ingress_type(IngressType::BgpPath)
                .with_parent_ingress(session)
                .with_path_id(1u32),
        );
        let bystander = register.register();
        register.update_info(
            bystander,
            IngressInfo::new().with_ingress_type(IngressType::Bgp),
        );

        // A child drags its session in, so the record can still be
        // attributed to the peer that sent it.
        let res = register.cloned_info_for(&HashSet::from([child]));
        let mut ids: Vec<_> = res.keys().copied().collect();
        ids.sort();
        assert_eq!(ids, vec![session, child]);
        assert_eq!(res[&child].path_id, Some(1));

        // Nothing else comes along for the ride.
        assert!(!res.contains_key(&bystander));

        // An id the register does not know is skipped, not an error: a
        // record can outlive its ingress entry.
        let res =
            register.cloned_info_for(&HashSet::from([session, u32::MAX]));
        assert_eq!(res.keys().copied().collect::<Vec<_>>(), vec![session]);

        assert!(register.cloned_info_for(&HashSet::new()).is_empty());
    }

    #[test]
    fn non_mandatory_unset() {
        let res = Register::new();
        let parent_id1 = res.register();
        let session_id1_a = res.register();

        let info1_a = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000));

        res.update_info(session_id1_a, info1_a.clone());

        let query1 = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000));
        assert_eq!(
            res.find_existing_peer(&query1),
            Some((session_id1_a, info1_a))
        );
    }

    #[test]
    fn non_mandatory_set() {
        let res = Register::new();
        let parent_id1 = res.register();
        let session_id1_a = res.register();

        let info1_a = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_peer_type(PeerType::GlobalInstance)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000));

        res.update_info(session_id1_a, info1_a.clone());

        let query1 = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_peer_type(PeerType::GlobalInstance)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000));
        assert_eq!(
            res.find_existing_peer(&query1),
            Some((session_id1_a, info1_a))
        );
    }

    #[test]
    fn non_mandatory_query_missing_optional() {
        let res = Register::new();
        let parent_id1 = res.register();
        let session_id1_a = res.register();

        let info1_a = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_peer_type(PeerType::GlobalInstance)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000));

        res.update_info(session_id1_a, info1_a.clone());

        let query1 = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000));
        assert_eq!(res.find_existing_peer(&query1), None,);
    }

    #[test]
    fn remove_existing() {
        let res = Register::new();
        let id = res.register();
        let info = IngressInfo::new().with_local_asn(Asn::from_u32(65536));
        res.update_info(id, info.clone());
        assert!(res.get(id).is_some());

        let removed = res.remove(id);
        assert_eq!(removed, Some(info));
        assert!(res.get(id).is_none());
    }

    #[test]
    fn remove_nonexistent() {
        let res = Register::new();
        assert_eq!(res.remove(999), None);
    }

    #[test]
    fn find_existing_bgp_session_match() {
        let res = Register::new();
        let id = res.register();
        let info = IngressInfo::new()
            .with_remote_addr("10.0.0.1".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_ingress_type(IngressType::Bgp);
        res.update_info(id, info.clone());

        let query = IngressInfo::new()
            .with_remote_addr("10.0.0.1".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_ingress_type(IngressType::Bgp);

        let found = res.find_existing_bgp_session_and_claim(&query);
        let mut connected = info.with_state(IngressState::Connected);
        connected.history_generation = 1;
        connected.history_revision = 1;
        assert_eq!(found, Some((id, connected.clone())));
        assert_eq!(res.get(id), Some(connected));
        assert!(res.remove_if_disconnected(id).is_none());
    }

    #[test]
    fn find_existing_bgp_session_no_match_different_asn() {
        let res = Register::new();
        let id = res.register();
        let info = IngressInfo::new()
            .with_remote_addr("10.0.0.1".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_ingress_type(IngressType::Bgp);
        res.update_info(id, info);

        let query = IngressInfo::new()
            .with_remote_addr("10.0.0.1".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65001))
            .with_ingress_type(IngressType::Bgp);

        assert_eq!(res.find_existing_bgp_session_and_claim(&query), None);
    }

    #[test]
    fn find_existing_bgp_session_no_match_different_type() {
        let res = Register::new();
        let id = res.register();
        let info = IngressInfo::new()
            .with_remote_addr("10.0.0.1".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_ingress_type(IngressType::Bmp);
        res.update_info(id, info);

        let query = IngressInfo::new()
            .with_remote_addr("10.0.0.1".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_ingress_type(IngressType::Bgp);

        assert_eq!(res.find_existing_bgp_session_and_claim(&query), None);
    }

    /// Mint a `BgpPath` child under `parent` in the given state.
    fn mk_path_child(
        res: &Register,
        parent: IngressId,
        path_id: u32,
        state: IngressState,
    ) -> IngressId {
        let id = res.register();
        res.update_info(
            id,
            IngressInfo::new()
                .with_ingress_type(IngressType::BgpPath)
                .with_parent_ingress(parent)
                .with_path_id(path_id)
                .with_state(state),
        );
        id
    }

    #[test]
    fn path_child_claim_reuses_disconnected() {
        let res = Register::new();
        let session = res.register();
        let child =
            mk_path_child(&res, session, 7, IngressState::Disconnected);

        let claimed = res.find_existing_path_child_and_claim(session, 7);
        assert_eq!(claimed, Some(child));
        // The claim itself must flip the entry to Connected...
        assert_eq!(
            res.get(child).unwrap().state,
            Some(IngressState::Connected)
        );
        // ...so a second claim for the same identity finds nothing.
        assert_eq!(res.find_existing_path_child_and_claim(session, 7), None);
    }

    #[test]
    fn path_child_claim_ignores_connected_and_other_identities() {
        let res = Register::new();
        let session = res.register();
        let other_session = res.register();
        mk_path_child(&res, session, 7, IngressState::Connected);
        mk_path_child(&res, session, 8, IngressState::Disconnected);
        mk_path_child(&res, other_session, 7, IngressState::Connected);

        // Connected child of the right identity: not claimable.
        assert_eq!(res.find_existing_path_child_and_claim(session, 7), None);
        // Wrong parent: not claimable either.
        assert_eq!(
            res.find_existing_path_child_and_claim(other_session, 8),
            None
        );
    }

    #[test]
    fn session_for_resolves_path_children_only() {
        let res = Register::new();
        let session = res.register();
        let child = mk_path_child(&res, session, 7, IngressState::Connected);

        // A BgpPath child resolves to its parent session.
        assert_eq!(res.session_for(child), session);
        // A session resolves to itself.
        assert_eq!(res.session_for(session), session);
        // An unknown id resolves to itself.
        assert_eq!(res.session_for(9999), 9999);
    }

    #[test]
    fn ids_for_parent_returns_path_children() {
        let res = Register::new();
        let session = res.register();
        let c1 = mk_path_child(&res, session, 1, IngressState::Connected);
        let c2 = mk_path_child(&res, session, 2, IngressState::Connected);
        // A child of some other parent must not appear.
        let other = res.register();
        mk_path_child(&res, other, 1, IngressState::Connected);

        let mut children = res.ids_for_parent(session);
        children.sort_unstable();
        let mut expected = vec![c1, c2];
        expected.sort_unstable();
        assert_eq!(children, expected);
    }

    #[test]
    fn non_mandatory_set_but_different() {
        let res = Register::new();
        let parent_id1 = res.register();
        let session_id1_a = res.register();

        let info1_a = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_distinguisher([1, 2, 3, 4, 9, 9, 9, 9]);

        res.update_info(session_id1_a, info1_a.clone());

        let query1 = IngressInfo::new()
            .with_parent_ingress(parent_id1)
            .with_remote_addr("1.2.3.4".parse::<IpAddr>().unwrap())
            .with_remote_asn(Asn::from_u32(65000))
            .with_distinguisher([9, 9, 9, 9, 8, 8, 8, 8]);
        assert_eq!(res.find_existing_peer(&query1), None,);
    }
}
