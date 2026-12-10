//! Disk-backed BLAKE3 content storage using the node's iroh-blobs CAS.
use std::{io, path::Path};

use bao_tree::{ChunkNum, ChunkRanges};
use bytes::Bytes;
use futures_lite::{Stream, stream};
use iroh_blobs::{
    Hash,
    api::{Store, proto::BlobStatus},
    store::fs::FsStore,
};
use meta_mesh_core::blob::{BLOB_CHUNK_BYTES, BlobDescriptor, parse_blob_id};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

type BlobError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
pub struct DiskBlobStore {
    store: Store,
}

impl DiskBlobStore {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, BlobError> {
        Ok(Self::from_store(FsStore::load(path.as_ref()).await?.into()))
    }

    pub(crate) fn from_store(store: Store) -> Self {
        Self { store }
    }

    pub(crate) async fn contains(&self, descriptor: &BlobDescriptor) -> Result<bool, BlobError> {
        let hash = Hash::from(descriptor.validate()?);
        Ok(
            matches!(self.store.status(hash).await?, BlobStatus::Complete { size } if size == descriptor.size),
        )
    }

    /// Read verified bytes with at most one 256 KiB range collected at a time.
    pub async fn read_range(
        &self,
        blob_id: &str,
        offset: u64,
        length: u64,
    ) -> Result<impl Stream<Item = Result<Bytes, BlobError>> + use<>, BlobError> {
        let hash = Hash::from(parse_blob_id(blob_id)?);
        let BlobStatus::Complete { size } = self.store.status(hash).await? else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "Blob unavailable").into());
        };
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= size)
            .ok_or("Invalid blob range")?;
        Ok(stream::try_unfold(
            (self.store.clone(), offset),
            move |(store, offset)| async move {
                if offset == end {
                    return Ok(None);
                }
                let next = offset + (end - offset).min(BLOB_CHUNK_BYTES as u64);
                let first = ChunkNum::full_chunks(offset);
                let ranges = ChunkRanges::from(first..ChunkNum::chunks(next));
                let data = store.export_bao(hash, ranges).data_to_bytes().await?;
                let start = (offset - first.to_bytes()) as usize;
                let limit = start + (next - offset) as usize;
                if limit > data.len() {
                    return Err("Truncated Bao range".into());
                }
                Ok(Some((data.slice(start..limit), (store, next))))
            },
        ))
    }

    pub(crate) async fn export_bao_chunk(
        &self,
        descriptor: &BlobDescriptor,
        index: u64,
    ) -> Result<Vec<u8>, BlobError> {
        let hash = Hash::from(descriptor.validate()?);
        let length = meta_mesh_core::blob::chunk_plaintext_len(descriptor.size, index)
            .ok_or("Invalid Bao chunk index")?;
        let BlobStatus::Complete { size } = self.store.status(hash).await? else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "Blob unavailable").into());
        };
        if size != descriptor.size {
            return Err("Blob descriptor size mismatch".into());
        }
        let start = index * BLOB_CHUNK_BYTES as u64;
        let ranges = ChunkRanges::from(
            ChunkNum::full_chunks(start)..ChunkNum::chunks(start + length as u64),
        );
        let encoded = self.store.export_bao(hash, ranges).bao_to_vec().await?;
        if encoded.get(..8) != Some(size.to_le_bytes().as_slice()) {
            return Err("Invalid Bao response size header".into());
        }
        Ok(encoded[8..].to_vec())
    }

    /// Stage the stream on disk and verify its size and digest before importing
    /// into the CAS. A source error leaves no live tag or partial blob.
    pub async fn put_stream(
        &self,
        descriptor: &BlobDescriptor,
        mut source: impl AsyncRead + Unpin,
    ) -> Result<(), BlobError> {
        let expected = descriptor.validate()?;
        let (file, path) = tempfile::NamedTempFile::new()?.into_parts();
        let mut file = tokio::fs::File::from_std(file);
        let mut hash = blake3::Hasher::new();
        let mut buffer = vec![0; BLOB_CHUNK_BYTES];
        let mut remaining = descriptor.size;
        loop {
            let count = source.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(count as u64)
                .ok_or("Blob exceeds declared size")?;
            hash.update(&buffer[..count]);
            file.write_all(&buffer[..count]).await?;
        }
        if remaining != 0 || hash.finalize() != expected {
            return Err("Blob content does not match descriptor".into());
        }
        file.flush().await?;
        drop(file);
        let tag = self
            .store
            .add_path(path.as_ref() as &Path)
            .temp_tag()
            .await?;
        if tag.hash() != Hash::from(expected) {
            return Err("Blob changed during CAS import".into());
        }
        self.store
            .tags()
            .set(&descriptor.blob_id, (tag.hash(), tag.format()))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
