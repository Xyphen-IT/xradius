//! Process-wide counters.

use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        #[derive(Debug, Default)]
        pub struct Stats { $(pub $name: AtomicU64,)* }

        /// Point-in-time copy of [`Stats`].
        #[derive(Debug, Default, Clone, PartialEq, Eq)]
        pub struct StatsSnapshot { $(pub $name: u64,)* }

        impl Stats {
            pub fn snapshot(&self) -> StatsSnapshot {
                StatsSnapshot { $($name: self.$name.load(Ordering::Relaxed),)* }
            }
        }

        impl StatsSnapshot {
            /// `(name, value)` for every counter.
            pub fn fields(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name),)*]
            }
        }
    };
}

counters!(
    received,
    dropped_malformed,
    dropped_unknown_client,
    dropped_wrong_code,
    dropped_rate_limited,
    dropped_queue_full,
    dropped_bad_authenticator,
    dropped_missing_message_authenticator,
    duplicates_dropped,
    duplicates_resent,
    status_server,
    accepted,
    rejected,
    challenged,
    accounting,
    policy_dropped,
    policy_timeouts,
    send_errors,
    reloads,
    reload_failures,
);

pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}
