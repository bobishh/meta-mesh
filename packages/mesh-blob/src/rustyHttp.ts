import { getRustyBlobChunk, putRustyBlobChunk, type RustyFetch, type RustyReplicaAccess } from "@meta-uber/mesh-replication"
import type { RustyBlobObjects } from "./rustyReader"

export function rustyBlobChunkObjects(access: RustyReplicaAccess, fetcher?: RustyFetch): RustyBlobObjects {
  return {
    getObject: id => getRustyBlobChunk(access, id, fetcher),
    putObject: async (id, bytes) => { await putRustyBlobChunk(access, id, bytes, fetcher) },
  }
}
