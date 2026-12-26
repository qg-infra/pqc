export type KemAlg = "ML-KEM-768" | "ML-KEM-1024" | "X-Wing";
export type SigAlg = "ML-DSA-65" | "ML-DSA-87";
type Bytes = Uint8Array | string;
export const MLKEM768: "ML-KEM-768", MLKEM1024: "ML-KEM-1024", XWING: "X-Wing", MLDSA65: "ML-DSA-65", MLDSA87: "ML-DSA-87";
export function generateKemKey(alg?: KemAlg): { publicKey: Uint8Array; privateKey: Uint8Array };
export function publicKeyFromPrivate(alg: KemAlg, privateKey: Bytes): Uint8Array;
export function encapsulate(alg: KemAlg, publicKey: Bytes): { sharedSecret: Uint8Array; ciphertext: Uint8Array };
export function decapsulate(alg: KemAlg, privateKey: Bytes, ciphertext: Bytes): Uint8Array;
export function kemForPublicKey(publicKey: Bytes): KemAlg;
export function seal(publicKey: Bytes, plaintext: Bytes, opts?: { aad?: Bytes; info?: Bytes }): Uint8Array;
export function open(alg: KemAlg, privateKey: Bytes, sealed: Bytes, opts?: { aad?: Bytes; info?: Bytes }): Uint8Array;
export function generateSigningKey(alg?: SigAlg): { publicKey: Uint8Array; privateKey: Uint8Array };
export function sign(alg: SigAlg, privateKey: Bytes, message: Bytes): Uint8Array;
export function verify(alg: SigAlg, publicKey: Bytes, message: Bytes, signature: Bytes): boolean;

// ---------- crypto-agility ----------
export type ServiceAlg = "xwing" | "mlkem768" | "mlkem1024" | "mldsa65" | "mldsa87";
export const ENVELOPE_HEADER: 20, ENVELOPE_SEALED: 1, ENVELOPE_SIGNATURE: 2;
export interface AliasVersion { version: number; keyId: string; alg: ServiceAlg; publicKey: string | Uint8Array; algorithm?: string }
export interface Envelope { type: 1 | 2; alg: ServiceAlg; algorithm: KemAlg | SigAlg; version: number; keyId: string; header: Uint8Array; payload: Uint8Array }
export function envelopeHeader(type: 1 | 2, alg: ServiceAlg, version: number, keyId: string): Uint8Array;
export function parseEnvelope(envelope: Bytes): Envelope;
export function sealEnvelope(current: AliasVersion, plaintext: Bytes, opts?: { aad?: Bytes; info?: Bytes }): Uint8Array;
export function openEnvelope(privateKey: Bytes, envelope: Bytes, opts?: { aad?: Bytes; info?: Bytes }): Uint8Array;
export function verifyEnvelope(publicKey: Bytes, message: Bytes, envelope: Bytes): boolean;
export interface AgileClient {
  alias: string;
  current(opts?: { refresh?: boolean }): Promise<AliasVersion & { algorithm: string; header: string; keyStatus: string }>;
  refresh(): Promise<AliasVersion>;
  seal(plaintext: Bytes, opts?: { aad?: Bytes; info?: Bytes }): Promise<Uint8Array>;
  open(envelope: Bytes, opts?: { aad?: Bytes; info?: Bytes }): Promise<Uint8Array>;
  sign(message: Bytes): Promise<Uint8Array>;
  verify(message: Bytes, envelope: Bytes): Promise<boolean>;
}
export function agile(opts: { baseUrl?: string; token: string; alias: string; ttlMs?: number; fetch?: typeof fetch }): AgileClient;
