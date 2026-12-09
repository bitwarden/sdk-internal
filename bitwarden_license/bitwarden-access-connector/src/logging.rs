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
/// `tokio_postgres` is held at INFO whatever `RUST_LOG` says, because at DEBUG it logs every
/// statement it sends and the password statement carries the new password in clear text.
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

fn cap_database_clients<S>(filter: EnvFilter) -> impl Filter<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    filter.and(filter_fn(|meta| {
        !meta.target().starts_with("tokio_postgres") || *meta.level() <= Level::INFO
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
        let sink = Sink::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(sink.clone())
                .with_filter(cap_database_clients(EnvFilter::new(spec))),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "tokio_postgres::simple_query", "statement with a secret");
            tracing::trace!(target: "tokio_postgres::connection", "poll_write");
            tracing::debug!(target: "bitwarden_access_connector", "own debug line");
        });
        let bytes = sink.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn the_postgres_client_stays_at_info_whatever_the_filter_says() {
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

    #[test]
    fn other_targets_keep_the_requested_level() {
        assert!(logged_under("debug").contains("own debug line"));
    }
}
