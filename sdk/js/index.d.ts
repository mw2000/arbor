/** Keys the caller trusts. Never taken from the party being checked. */
export interface Trust {
  /** The log's Ed25519 signed-note verifier key, `name+id+base64`. */
  logVkey: string;
  /** Witness cosigner keys (Ed25519 0x04; ML-DSA-44 keys are listed but not checked). */
  witnessVkeys?: string[];
  /** Trusted cosignatures required. Default: 1 when witnesses are given, else 0. */
  quorum?: number;
}

export interface Check {
  name: string;
  status: "pass" | "fail" | "skip";
  detail: string;
}

export interface CheckpointReport {
  ok: boolean;
  error: string | null;
  origin: string;
  size: number;
  root_hex: string;
  root_b64: string;
  cosigned: number;
  quorum: number;
  signatures: { name: string; key_id: string; role: "log" | "witness" | "witness_unchecked" | "unknown"; verified: boolean; timestamp: number | null }[];
}

export interface LinkReport {
  label: string;
  ok: boolean;
  size_old: number;
  size_new: number;
  root_old_hex: string;
  root_new_hex: string;
  /** The statement checked, in Arbor's JSON, ready for verifyProof. */
  statement: object | null;
  checks: Check[];
  [field: string]: unknown;
}

export interface ChainReport {
  ok: boolean;
  error: string | null;
  links: LinkReport[];
}

export interface ReceiptReport {
  ok: boolean;
  error: string | null;
  checks: Check[];
  statement: object | null;
  tree_size: number;
  leaf_index: number;
  root_new_hex: string;
  entry_bytes: number;
  checkpoint: CheckpointReport | null;
  [field: string]: unknown;
}

export interface ProofResult {
  ok: boolean;
  error: string | null;
  /** SHA-256 of the verifier key, hex. */
  keyId: string | null;
  /** "build" when zk.wasm pins the key, "user" when `pin` does. */
  pinnedBy: string | null;
}

export type WasmSource = string | URL | Uint8Array | ArrayBuffer;

export interface Verifier {
  verifyCheckpoint(input: { note: string; trust: Trust; nowS?: number }): CheckpointReport;
  verifyChain(input: {
    links: ({ label: string; proofFile: string } | { label: string; statement: object })[];
    start?: "genesis" | "none";
    trust?: Trust;
    nowS?: number;
  }): ChainReport;
  verifyReceipt(
    input: { trust: Trust; checkpointNote: string; consistency?: string[]; nowS?: number } & (
      | { receiptFile: string }
      | { entryReceipt: object; entryHex: string }
    ),
  ): ReceiptReport;
  pinnedKeyIds(): Promise<string[]>;
  verifyProof(
    input: { verifierKey: Uint8Array | ArrayBuffer; pin?: string } & (
      | { proofFile: string }
      | { statement: object; proofBytes: Uint8Array }
    ),
  ): Promise<ProofResult>;
}

export function createVerifier(options?: { explorerWasm?: WasmSource; zkWasm?: WasmSource }): Promise<Verifier>;
