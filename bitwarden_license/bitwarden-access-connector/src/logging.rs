//! The connector's log filter.

use tracing::{Level, Subscriber};
use tracing_subscriber::{
    EnvFilter,
    filter::{FilterExt as _, LevelFilter, filter_fn},
    layer::Filter,
    registry::LookupSpan,
};

/// The `RUST_LOG` filter, defaulting to INFO when unset or invalid.
///
/// The database clients and the TLS stack under them are held at WARN whatever `RUST_LOG` says.
/// `tokio_postgres` logs every statement it sends at DEBUG and every server notice at INFO,
/// which can echo a statement when the server logs statements to the client; `mysql_async`, when
/// built with its `tracing` feature, records the raw `ALTER USER` text at DEBUG; `rustls` names
/// the host it connects to at DEBUG and TRACE. The password statement carries the new password
/// in clear text.
pub fn env_filter<S>() -> impl Filter<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    cap_database_clients(
        EnvFilter::builder()
            .with_default_directive(LevelFilter::INFO.into())
            .from_env_lossy(),
    )
}

const CAPPED_TARGETS: [&str; 5] = [
    "tokio_postgres",
    "tokio_postgres_rustls",
    "mysql_async",
    "rustls",
    "tokio_rustls",
];

/// Whether `target` is the crate `name` or one of its modules.
fn in_crate(target: &str, name: &str) -> bool {
    target
        .strip_prefix(name)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}

fn cap_database_clients<S>(filter: EnvFilter) -> impl Filter<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    filter.and(filter_fn(|meta| {
        *meta.level() <= Level::WARN || !CAPPED_TARGETS.iter().any(|t| in_crate(meta.target(), t))
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::{fmt::MakeWriter, prelude::*};

    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Sink {
        type Writer = Sink;

        fn make_writer(&self) -> Sink {
            self.clone()
        }
    }

    fn logged_under(spec: &str) -> String {
        logged_under_with(spec, || {
            tracing::debug!(target: "tokio_postgres::simple_query", "statement with a secret");
            tracing::trace!(target: "tokio_postgres::connection", "poll_write");
            tracing::debug!(target: "bitwarden_access_connector", "own debug line");
        })
    }

    fn logged_under_with(spec: &str, emit: impl FnOnce()) -> String {
        let sink = Sink::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(sink.clone())
                .with_filter(cap_database_clients(EnvFilter::new(spec))),
        );
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn the_postgres_client_stays_capped_whatever_the_filter_says() {
        for spec in [
            "trace",
            "debug",
            "tokio_postgres=trace",
            "tokio_postgres::simple_query=debug",
        ] {
            let logged = logged_under(spec);
            assert!(!logged.contains("secret"), "{spec}: {logged}");
            assert!(!logged.contains("poll_write"), "{spec}: {logged}");
        }
    }

    fn bridged(target: &str, level: log::Level, message: &str) {
        tracing_log::format_trace(
            &log::Record::builder()
                .target(target)
                .level(level)
                .args(format_args!("{message}"))
                .build(),
        )
        .unwrap();
    }

    fn logged_bridged(spec: &str, emit: impl FnOnce()) -> String {
        let sink = Sink::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(sink.clone())
                .with_filter(cap_database_clients(EnvFilter::new(spec))),
        );
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn database_and_tls_crates_log_nothing_below_warn_through_the_log_bridge() {
        for spec in ["trace", "info", "debug"] {
            let logged = logged_bridged(spec, || {
                bridged(
                    "tokio_postgres::connection",
                    log::Level::Info,
                    "NOTICE: ALTER ROLE app PASSWORD secret-sentinel",
                );
                bridged(
                    "tokio_postgres::simple_query",
                    log::Level::Debug,
                    "statement secret-sentinel",
                );
                bridged(
                    "mysql_async::conn",
                    log::Level::Debug,
                    "ALTER USER secret-sentinel",
                );
                bridged(
                    "rustls::client::hs",
                    log::Level::Debug,
                    "No cached session for host-sentinel",
                );
                bridged("tokio_postgres_rustls", log::Level::Trace, "host-sentinel");
                bridged("bitwarden_access_connector", log::Level::Info, "own line");
            });
            assert!(!logged.contains("sentinel"), "{spec}: {logged}");
            assert!(logged.contains("own line"), "{spec}: {logged}");
        }
    }

    #[test]
    fn database_and_tls_crates_log_nothing_below_warn_as_tracing_events() {
        let logged = logged_under_with("trace", || {
            tracing::info!(target: "tokio_postgres::connection", "notice sentinel");
            tracing::debug!(target: "mysql_async::conn", "ALTER USER sentinel");
            tracing::trace!(target: "rustls::client::hs", "host sentinel");
            let span = tracing::debug_span!(target: "mysql_async::conn", "query", sql = "sentinel");
            let _entered = span.enter();
            tracing::warn!(target: "mysql_async::conn", "kept warning");
        });
        assert!(!logged.contains("sentinel"), "{logged}");
        assert!(logged.contains("kept warning"), "{logged}");
    }

    #[test]
    fn other_targets_keep_the_requested_level() {
        assert!(logged_under("debug").contains("own debug line"));
    }
}
