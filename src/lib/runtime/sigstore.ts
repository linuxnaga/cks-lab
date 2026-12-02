/** Simulated Sigstore material: cosign keys, signatures and attestations stored next to images. */
import { decodePem, fromBase64, toBase64 } from "./crypto";
import { IMAGE_DB, imageRepoDigest, lookupImage } from "./images";

export interface CosignEntry {
  kind: "sig" | "att";
  /** Key-based signatures: the id of the signing key pair. */
  keyId?: string;
  /** Keyless signatures: the identity and OIDC issuer in the Fulcio certificate. */
  identity?: string;
  issuer?: string;
  predicateType?: string;
  /** The attested predicate (JSON text). */
  predicate?: string;
}

export const RELEASE_KEY_ID = "corp-release-2026";
export const BUILD_BOX_KEY_ID = "buildbox-7f3a";
export const K8S_RELEASE_IDENTITY = "krel-trust@k8s-releng-prod.iam.gserviceaccount.com";
export const GOOGLE_ISSUER = "https://accounts.google.com";
export const CORP_CI_ISSUER = "https://ci.corp.example.com";

const key = (keyId: string): CosignEntry => ({ kind: "sig", keyId });
const keyless = (identity: string, issuer: string): CosignEntry => ({ kind: "sig", identity, issuer });
const ci = (pipeline: string, ref: string) => keyless(`${CORP_CI_ISSUER}/pipelines/${pipeline}@${ref}`, CORP_CI_ISSUER);
const k8s = keyless(K8S_RELEASE_IDENTITY, GOOGLE_ISSUER);

/** Signatures already in the registries when a lab starts. */
const CATALOG: Record<string, CosignEntry[]> = {
  "registry.corp.example.com/shop/frontend:1.4.0": [key(RELEASE_KEY_ID), ci("shop-frontend", "refs/heads/main")],
  "registry.corp.example.com/shop/api:3.2.1": [ci("shop-api", "refs/heads/feature/fast-checkout")],
  "registry.corp.example.com/shop/worker:2.0.0": [key(BUILD_BOX_KEY_ID), ci("shop-worker", "refs/heads/hotfix")],
  "registry.corp.example.com/shop/worker:1.9.3": [key(RELEASE_KEY_ID), ci("shop-worker", "refs/heads/main")],
  "registry.corp.example.com/payments/ledger:2.4.1": [key(RELEASE_KEY_ID), ci("payments-ledger", "refs/heads/main")],
  "registry.corp.example.com/tools/report:1.0.0": [key(RELEASE_KEY_ID), ci("tools-report", "refs/heads/main")],
  "registry.k8s.io/kube-apiserver:v1.31.2": [k8s],
  "registry.k8s.io/kube-proxy:v1.31.2": [k8s],
  "registry.k8s.io/coredns/coredns:v1.11.3": [k8s],
  "registry.k8s.io/ingress-nginx/controller:v1.11.2": [k8s],
};

/** The IMAGE_DB key for a tag or digest reference. */
export function imageKey(ref: string): string | undefined {
  const info = lookupImage(ref);
  return info ? Object.keys(IMAGE_DB).find((k) => IMAGE_DB[k] === info) : undefined;
}

/** Every signature and attestation attached to the image a reference resolves to. */
export function cosignEntries(stored: Record<string, CosignEntry[]> | undefined, ref: string): CosignEntry[] {
  const k = imageKey(ref);
  const rd = imageRepoDigest(ref);
  return [...(k ? (CATALOG[k] ?? []) : []), ...(rd ? (stored?.[rd] ?? []) : [])];
}

const wrap = (label: string, body: string) => `-----BEGIN ${label}-----\n${(body.match(/.{1,64}/g) ?? []).join("\n")}\n-----END ${label}-----\n`;

export function cosignPublicKey(keyId: string): string {
  return wrap("PUBLIC KEY", toBase64(JSON.stringify({ kind: "cosign-pub", keyId })));
}

export function cosignPrivateKey(keyId: string, password: string, sha: (s: string) => string): string {
  return wrap("ENCRYPTED SIGSTORE PRIVATE KEY", toBase64(JSON.stringify({ kind: "cosign-key", keyId, kdf: "scrypt", cipher: "nacl/secretbox", password: sha(password + keyId) })));
}

export interface CosignKey {
  kind: "cosign-pub" | "cosign-key";
  keyId: string;
  password?: string;
}

export function readCosignKey(content: string): CosignKey | undefined {
  const meta = decodePem(content) as unknown as CosignKey | null;
  return meta && (meta.kind === "cosign-pub" || meta.kind === "cosign-key") && meta.keyId ? meta : undefined;
}

export interface BlobSignature {
  kind: "cosign-sig";
  digest: string;
  keyId: string;
}

export function blobSignature(digest: string, keyId: string): string {
  return toBase64(JSON.stringify({ kind: "cosign-sig", digest, keyId }));
}

export function readBlobSignature(content: string): BlobSignature | undefined {
  try {
    const s = JSON.parse(fromBase64(content.trim())) as BlobSignature;
    return s?.kind === "cosign-sig" ? s : undefined;
  } catch {
    return undefined;
  }
}

export const PREDICATE_TYPES: Record<string, string> = {
  custom: "https://cosign.sigstore.dev/attestation/v1",
  slsaprovenance: "https://slsa.dev/provenance/v0.2",
  slsaprovenance02: "https://slsa.dev/provenance/v0.2",
  slsaprovenance1: "https://slsa.dev/provenance/v1",
  link: "https://in-toto.io/Link/v1",
  spdx: "https://spdx.dev/Document",
  spdxjson: "https://spdx.dev/Document",
  cyclonedx: "https://cyclonedx.org/bom",
  vuln: "https://cosign.sigstore.dev/attestation/vuln/v1",
  openvex: "https://openvex.dev/ns",
};

export function predicateType(t: string): string {
  return PREDICATE_TYPES[t] ?? t;
}
