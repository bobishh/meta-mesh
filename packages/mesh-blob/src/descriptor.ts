export const BLOB_CHUNK_BYTES = 262_144

export type BlobDescriptor = {
  blobId: string
  size: number
  name: string
  mediaType: string
}

export function normalizeName(value: string): string {
  const name = value.trim().replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 180)
  if (!name) throw new Error("Blob name is required")
  return name
}

export function normalizeMediaType(value: string): string {
  const mediaType = value.trim().toLowerCase()
  if (!/^[\w.+-]+\/[\w.+-]+$/.test(mediaType)) return "application/octet-stream"
  return mediaType.slice(0, 120)
}

export function isValidBlobId(blobId: string): boolean {
  return typeof blobId === "string" && blobId.length === 71 && /^blake3:[0-9a-f]{64}$/.test(blobId)
}

export function validateBlobDescriptor(value: BlobDescriptor): BlobDescriptor {
  if (!value || Object.keys(value).length !== 4 || !isValidBlobId(value.blobId) ||
    !Number.isSafeInteger(value.size) || value.size < 1 ||
    typeof value.name !== "string" || !value.name ||
    typeof value.mediaType !== "string" || !value.mediaType) {
    throw new Error("Invalid blob descriptor")
  }
  return value
}

export function createBlobDescriptorFromId(blobId: string, size: number, name: string, mediaType: string): BlobDescriptor {
  return validateBlobDescriptor({ blobId, size, name: normalizeName(name), mediaType: normalizeMediaType(mediaType) })
}

/** A range must fit the file. Empty ranges are valid for local reads. */
export function validateBlobRange(size: number, offset: number, length: number): void {
  if (!Number.isSafeInteger(size) || size < 1 || !Number.isSafeInteger(offset) || offset < 0 ||
    !Number.isSafeInteger(length) || length < 0 || offset > size || length > size - offset) {
    throw new RangeError("Invalid blob range")
  }
}

export function chunkPlaintextLen(size: number, index: number): number {
  if (!Number.isSafeInteger(size) || size < 1 ||
    !Number.isSafeInteger(index) || index < 0 || index >= Math.ceil(size / BLOB_CHUNK_BYTES)) {
    throw new RangeError("Invalid blob chunk index")
  }
  return Math.min(BLOB_CHUNK_BYTES, size - index * BLOB_CHUNK_BYTES)
}

/** Compute the first and exclusive last chunk in constant time. */
export function computeBlobChunkPlan(size: number, offset: number, length: number) {
  validateBlobRange(size, offset, length)
  const firstChunk = Math.floor(offset / BLOB_CHUNK_BYTES)
  return {
    firstChunk,
    endChunk: length === 0 ? firstChunk : Math.ceil((offset + length) / BLOB_CHUNK_BYTES),
    offsetInChunk: offset % BLOB_CHUNK_BYTES,
    end: offset + length,
  }
}
