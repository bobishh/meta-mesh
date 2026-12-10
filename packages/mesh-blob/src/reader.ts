import type { BlobDescriptor } from "./descriptor"
import type { BlobByteSource } from "./stream"
import type { BlobStreamWriteOptions } from "./streamStore"

export interface BlobReader {
  readRange(descriptor: BlobDescriptor, offset: number, length: number): Promise<BlobByteSource | undefined>
}

export interface BlobStorage extends BlobReader {
  putStream(descriptor: BlobDescriptor, source: BlobByteSource, options?: BlobStreamWriteOptions): Promise<void>
}
