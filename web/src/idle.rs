//! Idle auto-exit tracking for `--app` mode.
//!
//! Only used when `maelstromssh-web --app` is passed. Without `--app`, no
//! idle timer runs and the server stays up until `Ctrl-C` / `SIGTERM` / `SIGHUP`.

use std::time::{Duration, Instant};

/// How long an `--app` server stays alive with no open WebSocket tabs and no
/// browser heartbeats before exiting cleanly.
pub const APP_IDLE_GRACE: Duration = Duration::from_secs(60);

/// How often the `--app` background task checks [`IdleState::should_exit`].
pub const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Pure state machine deciding when an `--app` server should shut down.
#[derive(Debug, Clone)]
pub struct IdleState {
    active_ws: usize,
    last_activity: Instant,
    grace: Duration,
}

impl IdleState {
    /// Starts a fresh grace period from `now`.
    pub fn new(now: Instant, grace: Duration) -> Self {
        Self {
            active_ws: 0,
            last_activity: now,
            grace,
        }
    }

    /// Records a newly opened tab WebSocket.
    pub fn on_ws_open(&mut self, now: Instant) {
        self.active_ws += 1;
        self.last_activity = now;
    }

    /// Records a closed tab WebSocket and starts a fresh grace window.
    pub fn on_ws_close(&mut self, now: Instant) {
        self.active_ws = self.active_ws.saturating_sub(1);
        self.last_activity = now;
    }

    /// Records browser or launcher activity (heartbeat, ping, redirect handoff).
    pub fn on_activity(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// Returns `true` when no WebSockets are open and the grace period has elapsed.
    pub fn should_exit(&self, now: Instant) -> bool {
        self.active_ws == 0 && now.saturating_duration_since(self.last_activity) >= self.grace
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exits_after_grace_period_when_no_browser_connects() {
        let start = Instant::now();
        let state = IdleState::new(start, APP_IDLE_GRACE);

        assert!(!state.should_exit(start + Duration::from_secs(59)));
        assert!(state.should_exit(start + Duration::from_secs(60)));
    }

    #[test]
    fn stays_alive_while_websocket_is_open() {
        let start = Instant::now();
        let mut state = IdleState::new(start, APP_IDLE_GRACE);
        state.on_ws_open(start + Duration::from_secs(10));

        // Even long after grace with no heartbeats, an active WebSocket keeps it alive.
        assert!(!state.should_exit(start + Duration::from_secs(300)));

        // Closing the last WebSocket starts a fresh 60s grace window.
        let closed_at = start + Duration::from_secs(300);
        state.on_ws_close(closed_at);
        assert!(!state.should_exit(closed_at + Duration::from_secs(59)));
        assert!(state.should_exit(closed_at + Duration::from_secs(60)));
    }

    #[test]
    fn heartbeat_resets_idle_deadline() {
        let start = Instant::now();
        let mut state = IdleState::new(start, APP_IDLE_GRACE);

        state.on_activity(start + Duration::from_secs(50));
        assert!(!state.should_exit(start + Duration::from_secs(60)));
        assert!(!state.should_exit(start + Duration::from_secs(109)));
        assert!(state.should_exit(start + Duration::from_secs(110)));
    }
}
