/**
 * Cloudflare Worker environment bindings and zero-knowledge domain types for brave.new.
 */

export interface Env {
  ASSETS: Fetcher;
  VAULT_BLOBS: R2Bucket;
  VAULT_BLOB_DO: DurableObjectNamespace;
  VAULT_DROPBOX_DO: DurableObjectNamespace;
  VAULT_QUOTA_DO?: DurableObjectNamespace;
  VAULT_ACCOUNTS?: KVNamespace;
  MAX_BLOB_BYTES?: string;
}

export interface BlobRecord {
  id: string;
  r2Key: string;
  sizeBytes: number;
  ciphertextSha256?: string;
  burnAfterRead: boolean;
  downloads?: number;
  maxDownloads?: number;
  deleteTokenSha256?: string;
  createdAt: string;
  expiresAt: string;
  expiresAtMs: number;
  claimed: boolean;
}

export interface PubkeyRecord {
  id: string;
  r2Key: string;
  pubSha256: string;
  prekeyTokenSha256?: string;
  prekeySignerPubHex?: string;
  label: string;
  createdAt: string;
  expiresAt: string;
  expiresAtMs: number;
}

export interface OneTimePrekeyRecord {
  prekeyId: string;
  pubkeyB64: string;
  sigB64: string;
}

export interface QuotaCheckResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetSec: number;
  retryAfter?: number;
  reason?: string;
}

export interface P2pSignalRecord {
  id: string;
  tokenSha256: string;
  answerAuthSha256?: string;
  offerB64: string;
  answerB64: string | null;
  createdAt: string;
  expiresAt: string;
  expiresAtMs: number;
}
