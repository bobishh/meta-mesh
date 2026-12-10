//! Pre-order Bao outboards use 256 KiB blocks. Range proofs use Bao's
//! validated encoding and are checked against the descriptor's BLAKE3 root.
use std::io;

use bao_tree::{
    BaoTree, BlockSize, ChunkNum, ChunkRanges,
    io::{
        BaoContentItem,
        outboard::PreOrderMemOutboard,
        sync::{DecodeResponseIter, ReadAt, encode_ranges_validated},
    },
};

use super::{BLOB_CHUNK_BYTES, BlobDescriptor, chunk_plaintext_len};

const BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(8);
pub const PEER_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);

pub fn create_outboard(data: &[u8]) -> PreOrderMemOutboard {
    PreOrderMemOutboard::create(data, BLOCK_SIZE)
}

fn chunk_range(
    descriptor: &BlobDescriptor,
    index: u64,
) -> Result<(u64, usize, ChunkRanges), String> {
    let len = chunk_plaintext_len(descriptor.size, index).ok_or("Invalid Bao chunk index")?;
    let start = index * BLOB_CHUNK_BYTES as u64;
    let ranges =
        ChunkRanges::from(ChunkNum::full_chunks(start)..ChunkNum::chunks(start + len as u64));
    Ok((start, len, ranges))
}

pub fn encode_chunk(
    descriptor: &BlobDescriptor,
    data: &[u8],
    outboard: &PreOrderMemOutboard,
    index: u64,
) -> Result<Vec<u8>, String> {
    if outboard.root != descriptor.validate()? || outboard.tree.size() != descriptor.size {
        return Err("Bao outboard does not match the blob descriptor".into());
    }
    let (_, _, ranges) = chunk_range(descriptor, index)?;
    let mut encoded = Vec::new();
    encode_ranges_validated(data, outboard, &ranges, &mut encoded)
        .map_err(|error| error.to_string())?;
    Ok(encoded)
}

/// Verify one decrypted Rusty chunk using pre-order outboard bytes stored
/// without a length prefix. The descriptor supplies the trusted size and root.
pub fn verify_outboard_chunk(
    descriptor: &BlobDescriptor,
    index: u64,
    plaintext: &[u8],
    outboard_data: &[u8],
) -> Result<(), String> {
    let (start, len, ranges) = chunk_range(descriptor, index)?;
    let tree = BaoTree::new(descriptor.size, BLOCK_SIZE);
    if plaintext.len() != len || outboard_data.len() as u64 != tree.outboard_size() {
        return Err("Invalid Bao plaintext or outboard length".into());
    }
    let outboard = PreOrderMemOutboard {
        tree,
        root: descriptor.validate()?,
        data: outboard_data,
    };
    encode_ranges_validated(ChunkAt { start, plaintext }, outboard, &ranges, io::sink())
        .map_err(|error| error.to_string())
}

struct ChunkAt<'a> {
    start: u64,
    plaintext: &'a [u8],
}

impl ReadAt for ChunkAt<'_> {
    fn read_at(&self, position: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let local = position
            .checked_sub(self.start)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        self.plaintext.read_at(local, buffer)
    }
}

pub fn decode_chunk(
    descriptor: &BlobDescriptor,
    index: u64,
    encoded: &[u8],
) -> Result<Vec<u8>, String> {
    decode_chunk_with_block_size(descriptor, index, encoded, BLOCK_SIZE)
}

pub fn decode_peer_chunk(
    descriptor: &BlobDescriptor,
    index: u64,
    encoded: &[u8],
) -> Result<Vec<u8>, String> {
    decode_chunk_with_block_size(descriptor, index, encoded, PEER_BLOCK_SIZE)
}

pub fn encode_peer_chunk(
    descriptor: &BlobDescriptor,
    index: u64,
    plaintext: &[u8],
    outboard_data: &[u8],
) -> Result<Vec<u8>, String> {
    let (start, len, ranges) = chunk_range(descriptor, index)?;
    let tree = BaoTree::new(descriptor.size, PEER_BLOCK_SIZE);
    if plaintext.len() != len || outboard_data.len() as u64 != tree.outboard_size() {
        return Err("Invalid Bao plaintext or outboard length".into());
    }
    let outboard = PreOrderMemOutboard {
        tree,
        root: descriptor.validate()?,
        data: outboard_data,
    };
    let mut encoded = Vec::new();
    encode_ranges_validated(
        ChunkAt { start, plaintext },
        outboard,
        &ranges,
        &mut encoded,
    )
    .map_err(|error| error.to_string())?;
    Ok(encoded)
}

/// Verify a range encoded by a Bao store with its own configured block size.
pub fn decode_chunk_with_block_size(
    descriptor: &BlobDescriptor,
    index: u64,
    mut encoded: &[u8],
    block_size: BlockSize,
) -> Result<Vec<u8>, String> {
    let (start, len, ranges) = chunk_range(descriptor, index)?;
    let mut output = Vec::with_capacity(len);
    for item in DecodeResponseIter::new(
        descriptor.validate()?,
        BaoTree::new(descriptor.size, block_size),
        &mut encoded,
        &ranges,
    ) {
        if let BaoContentItem::Leaf(leaf) = item.map_err(|error| error.to_string())? {
            if leaf.offset != start + output.len() as u64 || leaf.data.len() > len - output.len() {
                return Err("Unexpected Bao leaf".into());
            }
            output.extend_from_slice(&leaf.data);
        }
    }
    if !encoded.is_empty() || output.len() != len {
        return Err("Invalid Bao response length".into());
    }
    Ok(output)
}
