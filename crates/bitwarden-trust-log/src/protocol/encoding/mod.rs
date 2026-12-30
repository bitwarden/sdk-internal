//! Every byte layout and hash input of the protocol.
//!
//! Decoding checks the format only. Whether the content is allowed is decided by the callers.

mod cbor;
mod domain;
mod epoch;
mod integers;
mod link;
mod message;
mod tree;

pub(crate) use cbor::DecodeError;
pub(crate) use epoch::{decode_epoch, encode_epoch, epoch_hash};
pub(crate) use link::{decode_outer_link, encode_outer_link, outer_link_hash};
pub(crate) use message::{
    decode_body, decode_inner_message, encode_body, encode_inner_message, inner_message_hash,
};
pub(crate) use tree::{decode_tree, empty_tree_hash, encode_tree, inner_node_hash, leaf_hash};
pub use tree::{entry_key, entry_value};
