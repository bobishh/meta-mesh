use std::io::SeekFrom;

use super::*;
use futures_lite::{StreamExt, pin};
use tokio::io::AsyncSeekExt;

#[tokio::test]
async fn disk_cas_verifies_a_large_stream_and_seeks_to_fifty_mib() {
    let tmp = tempfile::tempdir().unwrap();
    let store = DiskBlobStore::open(tmp.path()).await.unwrap();
    let size = 64 * 1024 * 1024 + 19;
    let byte = |offset: usize| (offset % 251) as u8;
    let source = tmp.path().join("source");
    let mut file = tokio::fs::File::create(&source).await.unwrap();
    let mut digest = blake3::Hasher::new();
    for start in (0..size).step_by(BLOB_CHUNK_BYTES) {
        let chunk = (start..size.min(start + BLOB_CHUNK_BYTES))
            .map(byte)
            .collect::<Vec<_>>();
        digest.update(&chunk);
        file.write_all(&chunk).await.unwrap();
    }
    drop(file);
    let descriptor = BlobDescriptor {
        blob_id: format!("blake3:{}", digest.finalize().to_hex()),
        size: size as u64,
        name: "test".into(),
        media_type: "application/octet-stream".into(),
    };
    assert!(
        store
            .put_stream(&descriptor, &b"truncated"[..])
            .await
            .is_err()
    );
    assert!(store.read_range(&descriptor.blob_id, 0, 1).await.is_err());
    store
        .put_stream(&descriptor, tokio::fs::File::open(&source).await.unwrap())
        .await
        .unwrap();

    let offset = 50 * 1024 * 1024 + 311;
    let length = BLOB_CHUNK_BYTES + 761;
    let range = store
        .read_range(&descriptor.blob_id, offset as u64, length as u64)
        .await
        .unwrap();
    pin!(range);
    let mut received = 0;
    while let Some(part) = range.next().await {
        let part = part.unwrap();
        assert!(
            part.iter()
                .copied()
                .eq((offset + received..offset + received + part.len()).map(byte))
        );
        received += part.len();
    }
    assert_eq!(received, length);
    assert!(
        store
            .read_range(&descriptor.blob_id, size as u64 - 1, 2)
            .await
            .is_err()
    );
    let data_path = tmp
        .path()
        .join("data")
        .join(format!("{}.data", &descriptor.blob_id[7..]));
    let mut stored = tokio::fs::OpenOptions::new()
        .write(true)
        .open(data_path)
        .await
        .unwrap();
    stored.seek(SeekFrom::Start(offset as u64)).await.unwrap();
    stored.write_all(&[byte(offset) ^ 1]).await.unwrap();
    stored.flush().await.unwrap();
    let corrupted = store
        .read_range(&descriptor.blob_id, offset as u64, 1)
        .await
        .unwrap();
    pin!(corrupted);
    assert!(corrupted.next().await.unwrap().is_err());
    store.store.shutdown().await.unwrap();
}
