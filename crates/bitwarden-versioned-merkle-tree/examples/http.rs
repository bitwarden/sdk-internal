//! This example demonstrates how to serve a tree as static files over HTTP, to a client that does
//! not trust the server.
//!
//! ```text
//!   Tree ----> temporary directory ----> HTTP server ----> Client
//!              0/root  0/a1              GET /0/a1         trusts an epoch hash
//!              1/root  1/a1
//! ```
//!
//! The server only sends files. The client reads tiles through [`HttpStorage`], creates the proof
//! itself, and verifies it.

#![allow(clippy::print_stdout)]

use std::{
    error::Error,
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use bitwarden_crypto_primitives::sha3_256;
use bitwarden_versioned_merkle_tree::{
    Epoch, EpochHash, EpochHeader, Position, Storage, ValueHash, VersionedMerkleTree, WriteError,
};
use reqwest::{StatusCode, redirect::Policy};
use tempfile::TempDir;
use thiserror::Error;
use tiny_http::{Request, Response, Server};

const UNFINISHED: &str = "unfinished";
/// A tile with 256 leaves.
const MAX_RECORD_LEN: usize = 16_457;
const TIMEOUT: Duration = Duration::from_secs(10);

fn hash(state: &str) -> ValueHash {
    sha3_256::digest(state.as_bytes()).into()
}

/// Stores each record as the file `[directory]/[epoch]/[position]`. For a single writer.
struct DirStorage {
    directory: PathBuf,
}

impl Storage for DirStorage {
    type Error = io::Error;

    async fn latest_epoch(&self) -> io::Result<Option<Epoch>> {
        let mut latest = None;

        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            if let Some(number) = name.to_str().and_then(|name| name.parse().ok()) {
                latest = latest.max(Some(Epoch::new(number)));
            }
        }

        Ok(latest)
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> io::Result<Option<Vec<u8>>> {
        let path = self
            .directory
            .join(epoch.to_string())
            .join(position.to_string());

        match fs::read(path) {
            Ok(record) => Ok(Some(record)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn write_epoch(
        &self,
        epoch: Epoch,
        records: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<io::Error>> {
        let path = self.directory.join(epoch.to_string());
        if path.exists() {
            return Err(WriteError::EpochExists);
        }

        write_directory(&self.directory.join(UNFINISHED), &path, &records)
            .map_err(WriteError::Storage)
    }
}

/// Writes the files under a temporary name, so that the server never sees half an epoch.
fn write_directory(
    unfinished: &Path,
    path: &Path,
    records: &[(Position, Vec<u8>)],
) -> io::Result<()> {
    if unfinished.exists() {
        fs::remove_dir_all(unfinished)?;
    }

    fs::create_dir(unfinished)?;
    for (position, record) in records {
        fs::write(unfinished.join(position.to_string()), record)?;
    }

    fs::rename(unfinished, path)
}

/// Serves the files of `directory` on a free local port, until the process ends.
///
/// For local use only: `tiny_http` reads request bodies without a size limit or timeout, so one
/// request can stop the server.
fn serve(directory: PathBuf) -> Result<SocketAddr, Box<dyn Error + Send + Sync>> {
    let server = Server::http("127.0.0.1:0")?;
    let address = server
        .server_addr()
        .to_ip()
        .ok_or("The server has no IP address")?;

    thread::spawn(move || {
        for request in server.incoming_requests() {
            // The client sees a failure to respond as an error of its own.
            let _ = respond(&directory, request);
        }
    });

    Ok(address)
}

fn respond(directory: &Path, request: Request) -> io::Result<()> {
    let record = record_path(request.url()).and_then(|path| fs::read(directory.join(path)).ok());

    match record {
        Some(record) => request.respond(Response::from_data(record)),
        None => request.respond(Response::empty(StatusCode::NOT_FOUND.as_u16())),
    }
}

/// Parses `/[epoch]/[position]`. Rejects anything else, such as `..`.
fn record_path(url: &str) -> Option<PathBuf> {
    let (epoch, position) = url.strip_prefix('/')?.split_once('/')?;
    let epoch: u64 = epoch.parse().ok()?;
    if !position.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }

    Some(Path::new(&epoch.to_string()).join(position))
}

/// Reads the records of a server.
struct HttpStorage {
    client: reqwest::Client,
    address: SocketAddr,
    /// The newest epoch that the client knows.
    latest: Epoch,
}

#[derive(Debug, Error)]
enum HttpError {
    #[error("The request failed")]
    Request(#[from] reqwest::Error),

    #[error("The record is too large")]
    TooLarge,

    #[error("A client cannot write")]
    ReadOnly,
}

impl Storage for HttpStorage {
    type Error = HttpError;

    async fn latest_epoch(&self) -> Result<Option<Epoch>, HttpError> {
        Ok(Some(self.latest))
    }

    async fn read(&self, epoch: Epoch, position: &Position) -> Result<Option<Vec<u8>>, HttpError> {
        let url = format!("http://{}/{epoch}/{position}", self.address);
        let response = self.client.get(url).send().await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        // The server is not trusted, so it must not decide how much memory the client uses.
        let mut response = response.error_for_status()?;
        let mut record = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            record.extend_from_slice(&chunk);
            if record.len() > MAX_RECORD_LEN {
                return Err(HttpError::TooLarge);
            }
        }

        println!("  GET /{epoch}/{position}: {} bytes", record.len());
        Ok(Some(record))
    }

    async fn write_epoch(
        &self,
        _: Epoch,
        _: Vec<(Position, Vec<u8>)>,
    ) -> Result<(), WriteError<HttpError>> {
        Err(WriteError::Storage(HttpError::ReadOnly))
    }
}

/// Knows the hash of an epoch from a trusted source, such as a signature of an auditor.
struct Client {
    tree: VersionedMerkleTree<HttpStorage>,
    epoch: Epoch,
    epoch_hash: EpochHash,
}

impl Client {
    fn new(
        address: SocketAddr,
        epoch: Epoch,
        epoch_hash: EpochHash,
    ) -> Result<Self, reqwest::Error> {
        let storage = HttpStorage {
            // A redirect would let the server send requests to other hosts through the client.
            client: reqwest::Client::builder()
                .timeout(TIMEOUT)
                .redirect(Policy::none())
                .build()?,
            address,
            latest: epoch,
        };

        Ok(Self {
            tree: VersionedMerkleTree::new(storage),
            epoch,
            epoch_hash,
        })
    }

    /// Returns the verified value hash of `key`, or `None` if it is absent.
    async fn get(&self, key: &[u8]) -> Result<Option<ValueHash>, Box<dyn Error>> {
        let header = self.tree.header(self.epoch).await?;
        if header.hash() != self.epoch_hash {
            return Err("The server has another epoch".into());
        }

        // `lookup` alone is not enough: the server can send another root tile for each request.
        // The proof is checked against the root hash that the epoch hash commits to.
        let proof = self.tree.prove(key, self.epoch).await?;
        Ok(proof.verify(&header.root_hash, key)?)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let directory = TempDir::new()?;
    let tree = VersionedMerkleTree::new(DirStorage {
        directory: directory.path().to_owned(),
    });

    // Enough keys for tiles below the root.
    let keys: Vec<_> = (0..1_000).map(|number| format!("user-{number}")).collect();
    let updates: Vec<_> = keys.iter().map(|key| (key.as_bytes(), hash(key))).collect();
    let pending = tree.prepare(EpochHeader::NO_PREVIOUS, &updates).await?;
    let root_hash = pending.root_hash();
    tree.commit(pending).await?;

    let pending = tree
        .prepare(root_hash, &[(b"user-7", hash("user-7 v2"))])
        .await?;
    let epoch_hash = pending.header().hash();
    let epoch = tree.commit(pending).await?;

    let address = serve(directory.path().to_owned()).map_err(|error| error.to_string())?;
    let client = Client::new(address, epoch, epoch_hash)?;

    // Tiles that did not change are read from the epoch that wrote them.
    println!("user-7, changed in epoch 1");
    assert_eq!(client.get(b"user-7").await?, Some(hash("user-7 v2")));

    println!("user-8, unchanged since epoch 0");
    assert_eq!(client.get(b"user-8").await?, Some(hash("user-8")));

    println!("nobody, absent");
    assert_eq!(client.get(b"nobody").await?, None);

    // The server replaces the epoch with a valid one, in which user-7 has another value.
    fs::remove_dir_all(directory.path().join(epoch.to_string()))?;
    let forged = tree
        .prepare(root_hash, &[(b"user-7", hash("forged"))])
        .await?;
    tree.commit(forged).await?;

    println!("user-7, after the server replaced epoch 1");
    let rejected = client.get(b"user-7").await;
    assert!(rejected.is_err());
    println!("  rejected: {rejected:?}");

    Ok(())
}
