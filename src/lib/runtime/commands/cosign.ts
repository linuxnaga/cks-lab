/** cosign: key pairs, image signatures and attestations, and blob signatures. */
import type { Command, CmdCtx, CmdResult } from "../shell";
import { abs, fail, ok, parseArgs } from "./util";
import { imageRegistry, imageRepoDigest, imageRepository, lookupImage, normalizeImage } from "../images";
import { decodePem, fromBase64, sha256, toBase64, type CertMeta } from "../crypto";
import { blobSignature, cosignEntries, cosignPrivateKey, cosignPublicKey, predicateType, readBlobSignature, readCosignKey, type CosignEntry } from "../sigstore";

const VERSION = `  ______   ______        _______. __    _______ .__   __.
 /      | /  __  \\      /       ||  |  /  _____||  \\ |  |
|  ,----'|  |  |  |    |   (----\`|  | |  |  __  |   \\|  |
|  |     |  |  |  |     \\   \\    |  | |  | |_ | |  . \`  |
|  \`----.|  \`--'  | .----)   |   |  | |  |__| | |  |\\   |
 \\______| \\______/  |_______/    |__|  \\______| |__| \\__|
cosign: A tool for Container Signing, Verification and Storage in an OCI registry.

GitVersion:    v2.4.1
GitCommit:     9a4cfe1aae777984c07ce373d97a65428bbff734
GitTreeState:  clean
BuildDate:     2024-10-03T17:09:05Z
GoVersion:     go1.23.2
Compiler:      gc
Platform:      linux/amd64
`;

const HELP = `A tool for Container Signing, Verification and Storage in an OCI registry.

Usage:
  cosign [command]

Available Commands:
  attest             Attest the supplied container image.
  generate-key-pair  Generates a key-pair.
  public-key         Gets a public key from the key-pair.
  sign               Sign the supplied container image.
  sign-blob          Sign the supplied blob, outputting the base64-encoded signature to stdout.
  tree               Display supply chain security related artifacts for an image such as signatures, SBOMs and attestations
  verify             Verify a signature on the supplied container image
  verify-attestation Verify an attestation on the supplied container image
  verify-blob        Verify a signature on the supplied blob
  version            Prints the cosign version
`;

const err = (msg: string): CmdResult => fail(`Error: ${msg}\nmain.go:74: error during command execution: ${msg}`);

/** Resolves an image reference the way cosign does before talking to the registry. */
function resolve(ref: string): { repo: string; digest: string; repoDigest: string } | CmdResult {
  const info = lookupImage(ref);
  if (!info) {
    const n = normalizeImage(ref);
    const at = n.includes("@") ? n.split("@") : [n.replace(/:[^/:]+$/, ""), n.match(/:([^/:]+)$/)?.[1] ?? "latest"];
    const reg = imageRegistry(at[0]);
    const host = reg === "docker.io" ? "index.docker.io" : reg;
    const path = reg === "docker.io" ? (at[0].includes("/") ? at[0] : `library/${at[0]}`) : at[0].slice(reg.length + 1);
    return err(`GET https://${host}/v2/${path}/manifests/${at[1]}: MANIFEST_UNKNOWN: manifest unknown; unknown tag=${at[1]}`);
  }
  return { repo: imageRepository(ref).replace(/^docker\.io\//, "index.docker.io/"), digest: info.digest, repoDigest: imageRepoDigest(ref)! };
}

function readKeyFile(ctx: CmdCtx, file: string): ReturnType<typeof readCosignKey> | CmdResult {
  const k8s = file.match(/^k8s:\/\/([^/]+)\/([^/]+)$/);
  if (k8s) {
    if (!ctx.rt.componentHealth("kube-apiserver").running) return err(`loading public key: getting secret ${k8s[1]}/${k8s[2]}: Get "https://172.30.1.2:6443/api/v1/namespaces/${k8s[1]}/secrets/${k8s[2]}": dial tcp 172.30.1.2:6443: connect: connection refused`);
    const sec = ctx.rt.cluster.get("Secret", k8s[2], k8s[1]) as { data?: Record<string, string> } | undefined;
    if (!sec) return err(`loading public key: secrets "${k8s[2]}" not found`);
    const raw = sec.data?.["cosign.pub"];
    if (!raw) return err(`loading public key: secret "${k8s[1]}/${k8s[2]}" has no "cosign.pub" key`);
    const k = readCosignKey(fromBase64(raw));
    return k ?? err("loading public key: PEM decoding failed");
  }
  if (/^(gcpkms|awskms|azurekms|hashivault):\/\//.test(file)) return err(`loading public key: ${file.split(":")[0]} key references are not available on this node`);
  const p = abs(ctx, file);
  if (!ctx.rt.vfs.isFile(p)) return err(`loading public key: open ${file}: no such file or directory`);
  const k = readCosignKey(ctx.rt.vfs.read(p));
  if (!k) return err(`loading public key: PEM decoding failed`);
  return k;
}

const isResult = (x: unknown): x is CmdResult => !!x && typeof x === "object" && ("code" in x || "stderr" in x) && !("keyId" in x) && !("repo" in x);

function password(ctx: CmdCtx): string {
  return ctx.rt.state.env.COSIGN_PASSWORD ?? "";
}

const TAG_WARNING = (ref: string) =>
  `WARNING: Image reference ${ref} uses a tag, not a digest, to identify the image to sign.\n    This can lead you to sign a different image than the intended one. Please use a\n    digest (example.com/ubuntu@sha256:abc123...) rather than tag\n    (example.com/ubuntu:latest) for the input to cosign. The ability to refer to\n    images by tag will be removed in a future release.\n\n`;

const TLOG_NOTE = `\n\tThe sigstore service, hosted by sigstore a Series of LF Projects, LLC, is provided pursuant to the Hosted Project Tools Terms of Use, available at https://lfprojects.org/policies/hosted-project-tools-terms-of-use/.\n\tNote that if your submission includes personal data associated with this signed artifact, it will be part of an immutable record.\n\tThis may include the email address associated with the account with which you authenticate your contractual Agreement.\n\tThis information will be used for signing this artifact and will be stored in public transparency logs and cannot be removed later, and is subject to the Immutable Record notice at https://lfprojects.org/policies/hosted-project-tools-immutable-records-sigstore-notice/.\n\nBy typing 'y', you attest that (1) you are not submitting the personal data of any other person; and (2) you understand and agree to the statement and the Agreement terms at the URLs listed above.\n`;

/** Loads a signing key, checking COSIGN_PASSWORD against it. */
function signingKey(ctx: CmdCtx, file: string | undefined, action: string): { keyId: string } | CmdResult {
  if (!file) return err(`${action}: getting signer: getting key from Fulcio: getting key from Fulcio: retrieving cert: error obtaining token: no browser available to complete the OIDC flow; use --key or --identity-token`);
  const k8s = file.match(/^k8s:\/\/([^/]+)\/([^/]+)$/);
  if (k8s) {
    const sec = ctx.rt.cluster.get("Secret", k8s[2], k8s[1]) as { data?: Record<string, string> } | undefined;
    const raw = sec?.data?.["cosign.key"];
    if (!raw) return err(`${action}: getting signer: reading key: secret "${k8s[1]}/${k8s[2]}" has no "cosign.key" key`);
    const sk = readCosignKey(fromBase64(raw));
    const pw = sec?.data?.["cosign.password"] ? fromBase64(sec.data["cosign.password"]) : "";
    if (!sk || sk.password !== sha256(pw + sk.keyId)) return err(`${action}: getting signer: reading key: decrypt: encrypted: decryption failed`);
    return { keyId: sk.keyId };
  }
  const k = readKeyFile(ctx, file);
  if (isResult(k)) return k;
  if (k!.kind !== "cosign-key") return err(`${action}: getting signer: reading key: unsupported pem type: PUBLIC KEY`);
  if (k!.password !== sha256(password(ctx) + k!.keyId)) return err(`${action}: getting signer: reading key: decrypt: encrypted: decryption failed`);
  return { keyId: k!.keyId };
}

function store(ctx: CmdCtx, repoDigest: string, entry: CosignEntry): void {
  const all = (ctx.rt.state.signatures ??= {});
  const list = (all[repoDigest] ??= []);
  if (entry.kind === "att") {
    const i = list.findIndex((e) => e.kind === "att" && e.keyId === entry.keyId && e.predicateType === entry.predicateType);
    if (i >= 0) list.splice(i, 1);
  } else if (list.some((e) => e.kind === "sig" && e.keyId === entry.keyId)) return;
  list.push(entry);
}

function writable(ref: string, digest: string, repo: string, suffix: string): CmdResult | undefined {
  if (imageRegistry(normalizeImage(ref)) === "registry.corp.example.com") return undefined;
  const reg = imageRegistry(normalizeImage(ref));
  const host = reg === "docker.io" ? "index.docker.io" : reg;
  const path = repo.replace(/^index\.docker\.io\//, "").replace(`${reg}/`, "");
  return err(`signing [${ref}]: PUT https://${host}/v2/${path}/manifests/${digest.replace(":", "-")}.${suffix}: UNAUTHORIZED: authentication required; [map[Action:push Class: Name:${path} Type:repository]]`);
}

function matchIdentity(e: CosignEntry, f: Record<string, string | boolean>): boolean {
  const id = f["certificate-identity"] as string | undefined;
  const idRe = f["certificate-identity-regexp"] as string | undefined;
  const iss = f["certificate-oidc-issuer"] as string | undefined;
  const issRe = f["certificate-oidc-issuer-regexp"] as string | undefined;
  const re = (s: string, v: string) => {
    try {
      return new RegExp(s).test(v);
    } catch {
      return false;
    }
  };
  if (!e.identity || !e.issuer) return false;
  if (id !== undefined ? id !== e.identity : !re(idRe!, e.identity)) return false;
  if (iss !== undefined ? iss !== e.issuer : !re(issRe!, e.issuer)) return false;
  return true;
}

const keylessFlagsMissing = (f: Record<string, string | boolean>): string | undefined => {
  if (f["certificate-identity"] === undefined && f["certificate-identity-regexp"] === undefined) return "--certificate-identity or --certificate-identity-regexp is required for verification in keyless mode";
  if (f["certificate-oidc-issuer"] === undefined && f["certificate-oidc-issuer-regexp"] === undefined) return "--certificate-oidc-issuer or --certificate-oidc-issuer-regexp is required for verification in keyless mode";
  return undefined;
};

const CHECKS_KEY = "  - The cosign claims were validated\n  - Existence of the claims in the transparency log was verified offline\n  - The signatures were verified against the specified public key\n";
const CHECKS_KEYLESS = "  - The cosign claims were validated\n  - Existence of the claims in the transparency log was verified offline\n  - The code-signing certificate was verified using trusted certificate authority certificates\n";

const SPEC = {
  bool: ["y", "yes", "tlog-upload", "insecure-ignore-tlog", "recursive", "r", "allow-insecure-registry", "offline", "replace"],
  string: ["key", "a", "annotations", "output-key-prefix", "certificate-identity", "certificate-identity-regexp", "certificate-oidc-issuer", "certificate-oidc-issuer-regexp", "predicate", "type", "signature", "certificate", "output-signature", "output-certificate", "output", "o", "bundle"],
};

export const cosign: Command = (ctx) => {
  const [sub, ...rest] = ctx.argv.slice(1);
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") return ok(HELP);
  if (sub === "version") return ok(VERSION);
  const a = parseArgs(rest, SPEC);
  const f = a.flags;
  const keyFile = f.key as string | undefined;

  if (sub === "generate-key-pair") {
    const target = a.positional[0]?.match(/^k8s:\/\/([^/]+)\/([^/]+)$/);
    if (target) {
      const [, ns, name] = target;
      const keyId = sha256(`cosign-k8s:${ns}/${name}:${ctx.rt.clock()}`).slice(0, 16);
      try {
        ctx.rt.cluster.apply({ apiVersion: "v1", kind: "Secret", metadata: { name, namespace: ns }, type: "Opaque", data: { "cosign.key": toBase64(cosignPrivateKey(keyId, password(ctx), sha256)), "cosign.pub": toBase64(cosignPublicKey(keyId)), "cosign.password": toBase64(password(ctx)) } } as never, "create");
      } catch (e) {
        return err(`creating secret ${ns}/${name}: ${(e as Error).message}`);
      }
      ctx.rt.vfs.write(abs(ctx, "cosign.pub"), cosignPublicKey(keyId), { mode: "0644" });
      return { stdout: "", stderr: `Successfully created secret ${name} in namespace ${ns}
Public key written to cosign.pub
`, code: 0 };
    }
    const prefix = String(f["output-key-prefix"] ?? "cosign");
    const keyId = sha256(`cosign-key:${prefix}:${ctx.rt.state.cwd}:${ctx.rt.clock()}:${ctx.rt.state.history.length}`).slice(0, 16);
    ctx.rt.vfs.write(abs(ctx, `${prefix}.key`), cosignPrivateKey(keyId, password(ctx), sha256), { mode: "0600" });
    ctx.rt.vfs.write(abs(ctx, `${prefix}.pub`), cosignPublicKey(keyId), { mode: "0644" });
    return { stdout: "", stderr: `Private key written to ${prefix}.key\nPublic key written to ${prefix}.pub\n`, code: 0 };
  }

  if (sub === "public-key") {
    const k = signingKey(ctx, keyFile, "getting public key");
    if (isResult(k)) return k;
    return ok(cosignPublicKey(k.keyId));
  }

  if (sub === "sign" || sub === "attest") {
    const ref = a.positional[0];
    if (!ref) return fail(`Error: accepts at least 1 arg(s), received 0\nmain.go:74: error during command execution: accepts at least 1 arg(s), received 0`);
    const img = resolve(ref);
    if (isResult(img)) return img;
    const k = signingKey(ctx, keyFile, sub === "sign" ? `signing [${ref}]` : `signing ${ref}`);
    if (isResult(k)) return k;
    const warn = ref.includes("@") ? "" : TAG_WARNING(ref);
    const tlog = f["tlog-upload"] === false ? "" : `${TLOG_NOTE}${f.y || f.yes ? "" : "Are you sure you would like to continue? [y/N] "}`;
    if (tlog && !(f.y || f.yes)) return fail(`${warn}${tlog}\nError: signing [${ref}]: user declined the transparency log terms (pass -y to accept non-interactively)\nmain.go:74: error during command execution: user declined`);
    if (sub === "sign") {
      const denied = writable(ref, img.digest, img.repo, "sig");
      if (denied) return denied;
      store(ctx, img.repoDigest, { kind: "sig", keyId: k.keyId });
      return { stdout: "", stderr: `${warn}${tlog}tlog entry created with index: ${40_000_000 + (parseInt(sha256(img.repoDigest + k.keyId).slice(0, 6), 16) % 999_999)}\nPushing signature to: ${img.repo}\n`, code: 0 };
    }
    const predFile = f.predicate as string | undefined;
    if (!predFile) return err("predicate file is required: specify --predicate");
    const pp = abs(ctx, predFile);
    if (!ctx.rt.vfs.isFile(pp)) return err(`open ${predFile}: no such file or directory`);
    const predicate = ctx.rt.vfs.read(pp);
    try {
      JSON.parse(predicate);
    } catch {
      return err(`unmarshaling predicate: invalid character in ${predFile}`);
    }
    const denied = writable(ref, img.digest, img.repo, "att");
    if (denied) return denied;
    const type = predicateType(String(f.type ?? "custom"));
    store(ctx, img.repoDigest, { kind: "att", keyId: k.keyId, predicateType: type, predicate });
    return { stdout: "", stderr: `${warn}${tlog}Using payload from: ${predFile}\ntlog entry created with index: ${41_000_000 + (parseInt(sha256(img.repoDigest + type).slice(0, 6), 16) % 999_999)}\n`, code: 0 };
  }

  if (sub === "verify" || sub === "verify-attestation") {
    const ref = a.positional[0];
    if (!ref) return fail(`Error: accepts at least 1 arg(s), received 0\nmain.go:74: error during command execution: accepts at least 1 arg(s), received 0`);
    const img = resolve(ref);
    if (isResult(img)) return img;
    let pubId: string | undefined;
    if (keyFile) {
      const k = readKeyFile(ctx, keyFile);
      if (isResult(k)) return k;
      pubId = k!.keyId;
    } else {
      const missing = keylessFlagsMissing(f);
      if (missing) return err(missing);
    }
    const entries = cosignEntries(ctx.rt.state.signatures, ref).filter((e) => e.kind === (sub === "verify" ? "sig" : "att"));
    if (!entries.length) return err(sub === "verify" ? "no signatures found" : "no matching attestations: no attestations found");
    const matched = entries.filter((e) => (pubId ? e.keyId === pubId : matchIdentity(e, f)));
    if (!matched.length) {
      if (pubId) return err(`no matching ${sub === "verify" ? "signatures" : "attestations"}: invalid signature when validating ASN.1 encoded signature`);
      const ks = entries.filter((e) => e.identity);
      if (!ks.length) return err(`no matching ${sub === "verify" ? "signatures" : "attestations"}: certificate not found in the signature: signature was not created with a Fulcio certificate`);
      return err(`no matching ${sub === "verify" ? "signatures" : "attestations"}: none of the expected identities matched what was in the certificate, got subjects [${ks.map((e) => e.identity).join(", ")}] with issuer ${ks[0].issuer}`);
    }
    const header = `\nVerification for ${ref} --\nThe following checks were performed on each of these signatures:\n${pubId ? CHECKS_KEY : CHECKS_KEYLESS}`;
    if (sub === "verify") {
      const docs = matched.map((e) => ({
        critical: { identity: { "docker-reference": img.repo }, image: { "docker-manifest-digest": img.digest }, type: "cosign container image signature" },
        optional: e.identity ? { Issuer: e.issuer, Subject: e.identity } : null,
      }));
      return { stdout: JSON.stringify(docs) + "\n", stderr: header, code: 0 };
    }
    const want = f.type !== undefined ? predicateType(String(f.type)) : undefined;
    const typed = want ? matched.filter((e) => e.predicateType === want) : matched;
    if (!typed.length) return err(`none of the attestations matched the predicate type: ${want}, found: ${[...new Set(matched.map((e) => e.predicateType))].join(",")}`);
    const lines = typed.map((e) => {
      const statement = { _type: "https://in-toto.io/Statement/v0.1", predicateType: e.predicateType, subject: [{ name: img.repo, digest: { sha256: img.digest.replace(/^sha256:/, "") } }], predicate: JSON.parse(e.predicate ?? "{}") };
      return JSON.stringify({ payloadType: "application/vnd.in-toto+json", payload: toBase64(JSON.stringify(statement)), signatures: [{ keyid: "", sig: toBase64(sha256(`att:${e.keyId}:${e.predicateType}`)) }] });
    });
    return { stdout: lines.join("\n") + "\n", stderr: header, code: 0 };
  }

  if (sub === "sign-blob") {
    const file = a.positional[0];
    if (!file) return err("must provide a blob to sign");
    const p = abs(ctx, file);
    if (!ctx.rt.vfs.isFile(p)) return err(`signing ${file}: open ${file}: no such file or directory`);
    const k = signingKey(ctx, keyFile, `signing ${file}`);
    if (isResult(k)) return k;
    const sig = blobSignature(sha256(ctx.rt.vfs.read(p)), k.keyId);
    const out = (f["output-signature"] ?? f.output ?? f.o) as string | undefined;
    if (out) {
      ctx.rt.vfs.write(abs(ctx, out), sig);
      return { stdout: "", stderr: `Using payload from: ${file}\nWrote signature to file ${out}\n`, code: 0 };
    }
    return { stdout: sig + "\n", stderr: `Using payload from: ${file}\n`, code: 0 };
  }

  if (sub === "verify-blob") {
    const file = a.positional[0];
    if (!file) return err("must provide a blob to verify");
    const p = abs(ctx, file);
    if (!ctx.rt.vfs.isFile(p)) return err(`open ${file}: no such file or directory`);
    const sigFile = f.signature as string | undefined;
    if (!sigFile) return err("either --signature or --bundle must be provided");
    const sp = abs(ctx, sigFile);
    if (!ctx.rt.vfs.isFile(sp)) return err(`reading signature: open ${sigFile}: no such file or directory`);
    const sig = readBlobSignature(ctx.rt.vfs.read(sp));
    if (!sig) return err("base64 decoding signature: illegal base64 data at input byte 0");
    let keyId: string;
    if (keyFile) {
      const k = readKeyFile(ctx, keyFile);
      if (isResult(k)) return k;
      keyId = k!.keyId;
    } else {
      const certFile = f.certificate as string | undefined;
      if (!certFile) return err("verifying blob: either --key, --certificate or --bundle must be set");
      const missing = keylessFlagsMissing(f);
      if (missing) return err(missing);
      const cp = abs(ctx, certFile);
      if (!ctx.rt.vfs.isFile(cp)) return err(`loading certificate: open ${certFile}: no such file or directory`);
      const cert = decodePem(ctx.rt.vfs.read(cp)) as CertMeta | null;
      if (!cert || cert.kind !== "cert") return err("loading certificate: no certificates in PEM data");
      const identity = (cert.sans ?? []).map((s) => s.replace(/^(email|URI):/, ""))[0] ?? "";
      if (!matchIdentity({ kind: "sig", identity, issuer: cert.oidcIssuer ?? "" }, f)) return err(`none of the expected identities matched what was in the certificate, got subjects [${identity}] with issuer ${cert.oidcIssuer ?? ""}`);
      keyId = cert.keyId;
    }
    if (sig.keyId !== keyId || sig.digest !== sha256(ctx.rt.vfs.read(p))) return err("invalid signature when validating ASN.1 encoded signature");
    return { stdout: "", stderr: "Verified OK\n", code: 0 };
  }

  if (sub === "tree") {
    const ref = a.positional[0];
    if (!ref) return fail(`Error: accepts 1 arg(s), received 0`);
    const img = resolve(ref);
    if (isResult(img)) return img;
    const entries = cosignEntries(ctx.rt.state.signatures, ref);
    const sigs = entries.filter((e) => e.kind === "sig");
    const atts = entries.filter((e) => e.kind === "att");
    const tag = (s: string) => `${img.repo}:${img.digest.replace(":", "-")}.${s}`;
    let out = `📦 Supply Chain Security Related artifacts for an image: ${ref}\n`;
    if (!entries.length) return ok(out + `No Supply Chain Security Related Artifacts found for image ${ref},\n start creating one with simply running\n$ cosign sign <img>\n`);
    if (atts.length) out += `└── 💾 Attestations for an image tag: ${tag("att")}\n${atts.map((e, i) => `   ${i === atts.length - 1 ? "└" : "├"}── 🍒 sha256:${sha256(`att:${e.keyId}:${e.predicateType}`)}`).join("\n")}\n`;
    if (sigs.length) out += `└── 🔐 Signatures for an image tag: ${tag("sig")}\n${sigs.map((e, i) => `   ${i === sigs.length - 1 ? "└" : "├"}── 🍒 sha256:${sha256(`sig:${e.keyId ?? e.identity}`)}`).join("\n")}\n`;
    return ok(out);
  }

  return fail(`Error: unknown command "${sub}" for "cosign"\nRun 'cosign --help' for usage.`);
};
