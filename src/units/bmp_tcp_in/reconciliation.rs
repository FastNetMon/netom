//! Automatic snapshot renewal for BMP state that can no longer be trusted.
//! RFC 7854 sections 3.2, 3.3 and 5: dropping TCP restarts monitoring; the
//! exporter replays established peers and their current Adj-RIBs-In.

use serde::Deserialize;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, try_from = "ConfigValues")]
pub struct Config {
    pub interval_secs: u64,
    pub min_session_secs: u64,
    pub detect_replacements: bool,
    pub replay_grace_secs: u64,
    pub max_peer_states: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            // Zero disables periodic renewal; anomaly/capacity recovery stays active.
            interval_secs: 0,
            min_session_secs: 60,
            detect_replacements: false,
            replay_grace_secs: 5 * 60,
            max_peer_states: 65_536,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigValues {
    interval_secs: u64,
    min_session_secs: u64,
    detect_replacements: bool,
    replay_grace_secs: u64,
    max_peer_states: usize,
}

impl Default for ConfigValues {
    fn default() -> Self {
        let c = Config::default();
        Self {
            interval_secs: c.interval_secs,
            min_session_secs: c.min_session_secs,
            detect_replacements: c.detect_replacements,
            replay_grace_secs: c.replay_grace_secs,
            max_peer_states: c.max_peer_states,
        }
    }
}

impl TryFrom<ConfigValues> for Config {
    type Error = &'static str;
    fn try_from(c: ConfigValues) -> Result<Self, Self::Error> {
        const WEEK: u64 = 7 * 24 * 60 * 60;
        if c.min_session_secs == 0 || c.min_session_secs > c.replay_grace_secs
        {
            return Err("BMP reconciliation requires 0 < min_session_secs <= replay_grace_secs");
        }
        if c.replay_grace_secs >= WEEK {
            return Err(
                "BMP reconciliation requires replay_grace_secs < 604800",
            );
        }
        if c.interval_secs != 0
            && (c.replay_grace_secs >= c.interval_secs
                || c.interval_secs > WEEK)
        {
            return Err("BMP reconciliation requires interval_secs = 0 or \
                        replay_grace_secs < interval_secs <= 604800");
        }
        if c.max_peer_states == 0 {
            return Err("BMP reconciliation requires max_peer_states > 0");
        }
        Ok(Self {
            interval_secs: c.interval_secs,
            min_session_secs: c.min_session_secs,
            detect_replacements: c.detect_replacements,
            replay_grace_secs: c.replay_grace_secs,
            max_peer_states: c.max_peer_states,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Periodic,
    MisaddressedPeerDown,
    PossibleReplacement,
    PeerStateLimit,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Periodic => "periodic snapshot renewal",
            Self::MisaddressedPeerDown => {
                "unmatched Peer Down for :: with a live link-local peer"
            }
            Self::PossibleReplacement => {
                "possible unnumbered peer replacement"
            }
            Self::PeerStateLimit => "peer-state limit reached",
        })
    }
}

pub struct Reconciliation {
    config: Config,
    started: Instant,
    deadline: Option<Instant>,
    reason: Reason,
}

impl Reconciliation {
    pub fn new(config: Config, now: Instant, jitter_seed: u64) -> Self {
        // Spread periodic refreshes over an additional 0..10% interval.
        let jitter = jitter_seed % (config.interval_secs / 10 + 1);
        Self {
            config,
            started: now,
            deadline: (config.interval_secs != 0).then(|| {
                now + Duration::from_secs(config.interval_secs + jitter)
            }),
            reason: Reason::Periodic,
        }
    }

    /// BMP has no end marker for the whole snapshot. Even after startup a
    /// new address can be a parallel session, so this heuristic is opt-in.
    pub fn detect_replacements(&self, now: Instant) -> bool {
        self.config.detect_replacements
            && now
                >= self.started
                    + Duration::from_secs(self.config.replay_grace_secs)
    }

    pub fn observe(
        &mut self,
        now: Instant,
        reason: Option<Reason>,
        peer_states: usize,
    ) {
        if peer_states >= self.config.max_peer_states {
            // Capacity takes precedence over the minimum session lifetime.
            self.deadline = Some(now);
            self.reason = Reason::PeerStateLimit;
            return;
        }
        let Some(reason) = reason else { return };
        let deadline = now.max(
            self.started + Duration::from_secs(self.config.min_session_secs),
        );
        if self.deadline.is_none_or(|pending| deadline < pending) {
            self.deadline = Some(deadline);
            self.reason = reason;
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub fn reason(&self) -> Reason {
        self.reason
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            interval_secs: 100,
            min_session_secs: 5,
            detect_replacements: true,
            replay_grace_secs: 10,
            max_peer_states: 8,
        }
    }

    #[test]
    fn default_has_no_timer_but_anomalies_and_capacity_still_recover() {
        let now = Instant::now();
        let mut p = Reconciliation::new(Config::default(), now, u64::MAX);
        p.observe(now + Duration::from_secs(30 * 86400), None, 1);
        assert_eq!(p.deadline(), None);

        assert!(!p.detect_replacements(now + Duration::from_secs(30 * 86400)));

        let mut p = Reconciliation::new(Config::default(), now, 0);
        p.observe(now, Some(Reason::MisaddressedPeerDown), 1);
        assert_eq!(p.deadline(), Some(now + Duration::from_secs(60)));
        p.observe(
            now + Duration::from_secs(1),
            Some(Reason::MisaddressedPeerDown),
            1,
        );
        assert_eq!(p.deadline(), Some(now + Duration::from_secs(60)));
        p.observe(now, None, 65_536);
        assert_eq!(p.deadline(), Some(now), "capacity overrides cooldown");
        assert_eq!(p.reason(), Reason::PeerStateLimit);
    }

    #[test]
    fn startup_parallel_peers_do_not_cause_a_reconnect_loop() {
        let now = Instant::now();
        let p = Reconciliation::new(config(), now, 0);
        assert!(!p.detect_replacements(now));
        assert!(!p.detect_replacements(now + Duration::from_secs(9)));
        assert!(p.detect_replacements(now + Duration::from_secs(10)));
    }

    #[test]
    fn anomalies_coalesce_without_postponing_recovery() {
        let now = Instant::now();
        let mut p = Reconciliation::new(config(), now, 0);
        p.observe(now, Some(Reason::MisaddressedPeerDown), 1);
        assert_eq!(p.deadline(), Some(now + Duration::from_secs(5)));
        for second in 1..5 {
            p.observe(
                now + Duration::from_secs(second),
                Some(Reason::MisaddressedPeerDown),
                1,
            );
            assert_eq!(p.deadline(), Some(now + Duration::from_secs(5)));
        }
        assert_eq!(p.reason(), Reason::MisaddressedPeerDown);
    }

    #[test]
    fn incremental_replacement_refreshes_without_guessing_a_victim() {
        let now = Instant::now();
        let mut p = Reconciliation::new(config(), now, 0);
        let after_replay = now + Duration::from_secs(10);
        p.observe(after_replay, Some(Reason::PossibleReplacement), 2);
        assert_eq!(p.deadline(), Some(after_replay));
        assert_eq!(p.reason(), Reason::PossibleReplacement);
    }

    #[test]
    fn capacity_overrides_cooldown_and_periodic_jitter_is_bounded() {
        let now = Instant::now();
        for seed in [0, 1, 9, 10, 11, u64::MAX] {
            let mut p = Reconciliation::new(config(), now, seed);
            assert!(p.deadline().unwrap() >= now + Duration::from_secs(100));
            assert!(p.deadline().unwrap() <= now + Duration::from_secs(110));
            p.observe(now, None, 8);
            assert_eq!(p.deadline(), Some(now));
            assert_eq!(p.reason(), Reason::PeerStateLimit);
        }
    }

    #[test]
    fn configuration_allows_optional_periodic_renewal() {
        #[derive(Deserialize)]
        struct Wrapper {
            reconciliation: Config,
        }
        let defaults: Wrapper = toml::from_str("[reconciliation]").unwrap();
        assert_eq!(defaults.reconciliation.interval_secs, 0);
        assert!(!defaults.reconciliation.detect_replacements);
        let opt_in: Wrapper =
            toml::from_str("[reconciliation]\ndetect_replacements = true")
                .unwrap();
        assert!(opt_in.reconciliation.detect_replacements);
        assert_eq!(opt_in.reconciliation.interval_secs, 0);
        for fields in [
            "interval_secs = 0",
            "interval_secs = 21600",
            "interval_secs = 604800",
        ] {
            assert!(toml::from_str::<Wrapper>(&format!(
                "[reconciliation]\n{fields}"
            ))
            .is_ok());
        }
        for fields in [
            "interval_secs = 604801",
            "min_session_secs = 0",
            "replay_grace_secs = 0",
            "max_peer_states = 0",
            "enabled = false",
            "detect_replacements = 1",
            "min_session_secs = 301",
            "replay_grace_secs = 604800",
            "interval_secs = 300",
        ] {
            assert!(
                toml::from_str::<Wrapper>(&format!(
                    "[reconciliation]\n{fields}"
                ))
                .is_err(),
                "{fields}"
            );
        }
    }
}
