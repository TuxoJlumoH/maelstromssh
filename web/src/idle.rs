//! Idle auto-exit and atomic draining for `--app` mode.
//!
//! Only used when `maelstromssh-web --app` is passed. Without `--app`, no
//! idle timer runs and the server stays up until `Ctrl-C` / `SIGTERM` / `SIGHUP`.

use std::time::{Duration, Instant};

/// How long an `--app` server stays alive with zero open WebSockets before
/// starting to drain and exit cleanly.
pub const APP_IDLE_GRACE: Duration = Duration::from_secs(60);

/// How often the `--app` background task checks [`IdleState::try_begin_drain`].
pub const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How often the server sends a WebSocket Ping on `/api/presence`.
pub const PRESENCE_PING_INTERVAL: Duration = Duration::from_secs(20);

/// Pure state machine deciding when an `--app` server should drain and shut down.
///
/// The connection counter and `draining` flag live together under one mutex so
/// admission and draining decisions cannot race.
#[derive(Debug, Clone)]
pub struct IdleState {
    active_ws: usize,
    last_activity: Instant,
    grace: Duration,
    draining: bool,
}

impl IdleState {
    /// Starts a fresh grace period from `now`.
    pub fn new(now: Instant, grace: Duration) -> Self {
        Self {
            active_ws: 0,
            last_activity: now,
            grace,
            draining: false,
        }
    }

    /// Admits a new WebSocket (terminal or presence) if not already draining.
    pub fn try_admit_ws(&mut self, now: Instant) -> bool {
        if self.draining {
            return false;
        }
        self.active_ws += 1;
        self.last_activity = now;
        true
    }

    /// Records a closed WebSocket and starts a fresh grace window.
    pub fn on_ws_close(&mut self, now: Instant) {
        self.active_ws = self.active_ws.saturating_sub(1);
        self.last_activity = now;
    }

    /// Admits a control-socket handoff if not already draining, refreshing the
    /// grace deadline so the newly opened browser tab has time to connect.
    pub fn try_admit_control(&mut self, now: Instant) -> bool {
        if self.draining {
            return false;
        }
        self.last_activity = now;
        true
    }

    /// Marks the server as draining if no WebSockets are open and the grace
    /// period has elapsed. Returns `true` once draining has started.
    pub fn try_begin_drain(&mut self, now: Instant) -> bool {
        if self.draining {
            return true;
        }
        if self.active_ws == 0 && now.saturating_duration_since(self.last_activity) >= self.grace {
            self.draining = true;
            return true;
        }
        false
    }

    /// Marks the server as draining immediately (e.g. on SIGTERM / Ctrl-C).
    pub fn begin_drain(&mut self) {
        self.draining = true;
    }

    /// Returns `true` once draining has started.
    pub fn is_draining(&self) -> bool {
        self.draining
    }

    /// Current number of open presence + terminal WebSockets.
    #[cfg(test)]
    pub fn active_ws(&self) -> usize {
        self.active_ws
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drains_only_after_grace_when_idle() {
        let start = Instant::now();
        let mut state = IdleState::new(start, APP_IDLE_GRACE);

        assert!(!state.try_begin_drain(start + Duration::from_secs(59)));
        assert!(!state.is_draining());

        assert!(state.try_begin_drain(start + Duration::from_secs(60)));
        assert!(state.is_draining());
    }

    #[test]
    fn stays_alive_while_websocket_is_open() {
        let start = Instant::now();
        let mut state = IdleState::new(start, APP_IDLE_GRACE);
        assert!(state.try_admit_ws(start + Duration::from_secs(10)));
        assert_eq!(state.active_ws(), 1);

        // Even well past grace, an open presence or terminal WebSocket prevents draining.
        assert!(!state.try_begin_drain(start + Duration::from_secs(300)));
        assert!(!state.is_draining());

        // Closing the last WebSocket starts a fresh 60s grace window.
        let closed_at = start + Duration::from_secs(300);
        state.on_ws_close(closed_at);
        assert_eq!(state.active_ws(), 0);
        assert!(!state.try_begin_drain(closed_at + Duration::from_secs(59)));
        assert!(state.try_begin_drain(closed_at + Duration::from_secs(60)));
    }

    #[test]
    fn after_draining_admission_is_refused() {
        let start = Instant::now();
        let mut state = IdleState::new(start, APP_IDLE_GRACE);
        assert!(state.try_begin_drain(start + Duration::from_secs(60)));
        assert!(state.is_draining());

        assert!(!state.try_admit_ws(start + Duration::from_secs(61)));
        assert!(!state.try_admit_control(start + Duration::from_secs(61)));
        assert_eq!(state.active_ws(), 0);
    }

    #[test]
    fn connection_admitted_just_before_deadline_prevents_draining() {
        let start = Instant::now();
        let mut state = IdleState::new(start, APP_IDLE_GRACE);

        assert!(state.try_admit_ws(start + Duration::from_millis(59_900)));
        assert!(!state.try_begin_drain(start + Duration::from_secs(60)));
        assert!(!state.is_draining());

        // Control-socket handoff just before deadline also refreshes the grace period.
        state.on_ws_close(start + Duration::from_secs(60));
        assert!(state.try_admit_control(start + Duration::from_secs(119)));
        assert!(!state.try_begin_drain(start + Duration::from_secs(120)));
        assert!(!state.is_draining());
        assert!(state.try_begin_drain(start + Duration::from_secs(179)));
    }
}
