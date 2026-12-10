use super::*;

#[test]
fn rusty_chunk_matches_shared_vector_and_rejects_tamper_swap_and_truncation() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../packages/mesh-blob/src/blobVector.json"
    ))
    .unwrap();
    let mut bytes = vec![0; BLOB_CHUNK_BYTES];
    bytes.extend_from_slice(b"mesh!");
    let descriptor =
        BlobDescriptor::from_bytes(&bytes, "sample".into(), "text/plain".into()).unwrap();
    assert_eq!(descriptor.blob_id, vector["blobId"]);
    let key = [7; 32];
    let chunk = derive_rusty_blob_chunk(&key, &descriptor, 1).unwrap();
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|value| format!("{value:02x}"))
            .collect::<String>()
    };
    assert_eq!(chunk.object_id, vector["objectId"]);
    assert_eq!(hex(&chunk.chunk_key), vector["chunkKeyHex"]);
    assert_eq!(hex(&chunk.nonce), vector["nonceHex"]);
    assert_eq!(
        derive_bao_object_id(&key, &descriptor.blob_id).unwrap(),
        vector["baoId"]
    );
    let encrypted = encrypt_blob_chunk(&chunk, b"mesh!").unwrap();
    assert_eq!(hex(&encrypted), vector["ciphertextHex"]);
    assert_eq!(decrypt_blob_chunk(&chunk, &encrypted).unwrap(), b"mesh!");
    assert!(decrypt_blob_chunk(&chunk, &encrypted[..encrypted.len() - 1]).is_err());
    let mut changed = encrypted;
    changed[0] ^= 1;
    assert!(decrypt_blob_chunk(&chunk, &changed).is_err());
    let second = BlobDescriptor::from_bytes(
        &vec![8; BLOB_CHUNK_BYTES * 2],
        "swap".into(),
        "text/plain".into(),
    )
    .unwrap();
    let zero = derive_rusty_blob_chunk(&key, &second, 0).unwrap();
    let one = derive_rusty_blob_chunk(&key, &second, 1).unwrap();
    let encrypted = encrypt_blob_chunk(&zero, &vec![8; BLOB_CHUNK_BYTES]).unwrap();
    assert!(decrypt_blob_chunk(&one, &encrypted).is_err());
}

#[test]
fn bao_range_authenticates_the_requested_chunk_against_the_descriptor() {
    let mut bytes = vec![17; BLOB_CHUNK_BYTES * 2 + 19];
    bytes[BLOB_CHUNK_BYTES] = 88;
    let descriptor =
        BlobDescriptor::from_bytes(&bytes, "range".into(), "text/plain".into()).unwrap();
    let outboard = bao::create_outboard(&bytes);
    let mut proof = bao::encode_chunk(&descriptor, &bytes, &outboard, 1).unwrap();
    assert_eq!(
        bao::decode_chunk(&descriptor, 1, &proof).unwrap(),
        bytes[BLOB_CHUNK_BYTES..BLOB_CHUNK_BYTES * 2]
    );
    assert!(bao::decode_chunk(&descriptor, 0, &proof).is_err());
    assert!(bao::decode_chunk(&descriptor, 1, &proof[..proof.len() - 1]).is_err());
    proof[0] ^= 1;
    assert!(bao::decode_chunk(&descriptor, 1, &proof).is_err());
    let mut untrusted_outboard = outboard.data.clone();
    let plaintext = &bytes[BLOB_CHUNK_BYTES..BLOB_CHUNK_BYTES * 2];
    bao::verify_outboard_chunk(&descriptor, 1, plaintext, &untrusted_outboard).unwrap();
    untrusted_outboard[0] ^= 1;
    assert!(bao::verify_outboard_chunk(&descriptor, 1, plaintext, &untrusted_outboard).is_err());
    assert!(
        bao::verify_outboard_chunk(&descriptor, 1, &bytes[..BLOB_CHUNK_BYTES], &outboard.data)
            .is_err()
    );
    let final_proof = bao::encode_chunk(&descriptor, &bytes, &outboard, 2).unwrap();
    assert_eq!(
        bao::decode_chunk(&descriptor, 2, &final_proof).unwrap(),
        [17; 19]
    );
    assert_eq!(chunk_count(u64::MAX), (u64::MAX / CHUNK_BYTES) + 1);
    assert_eq!(
        chunk_plaintext_len(u64::MAX, chunk_index(u64::MAX)),
        Some(BLOB_CHUNK_BYTES - 1)
    );
    assert_eq!(offset_in_chunk(u64::MAX), BLOB_CHUNK_BYTES - 1);
}
