/** Simulated container image vulnerability database used by `trivy` and `crictl images`. */

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export interface Vuln {
  id: string;
  pkg: string;
  installed: string;
  fixed: string;
  severity: Severity;
  title: string;
}

export interface ImageInfo {
  os: string;
  size: string;
  digest: string;
  user?: string;
  vulns: Vuln[];
  /** Files baked into the image that trivy's secret scanner flags. */
  secrets?: { path: string; content: string; layer: string }[];
}

const v = (id: string, pkg: string, installed: string, fixed: string, severity: Severity, title: string): Vuln => ({ id, pkg, installed, fixed, severity, title });

export const IMAGE_DB: Record<string, ImageInfo> = {
  "nginx:1.19": {
    os: "debian 10.8",
    size: "133MB",
    digest: "sha256:df13abe416e37eb3db4722840dd479b00ba193ac6606e7902331dcea50f4f1f2",
    vulns: [
      v("CVE-2021-23017", "nginx", "1.19.6-1~buster", "1.21.0-1~buster", "HIGH", "nginx: Off-by-one in ngx_resolver_copy() when labels are followed by a pointer to a root domain name"),
      v("CVE-2022-37434", "zlib1g", "1:1.2.11.dfsg-1", "1:1.2.11.dfsg-1+deb10u2", "CRITICAL", "zlib: heap-based buffer over-read and overflow in inflate() in inflate.c via a large gzip header extra field"),
      v("CVE-2021-3711", "libssl1.1", "1.1.1d-0+deb10u5", "1.1.1d-0+deb10u7", "CRITICAL", "openssl: SM2 Decryption Buffer Overflow"),
      v("CVE-2022-1292", "openssl", "1.1.1d-0+deb10u5", "1.1.1n-0+deb10u2", "CRITICAL", "openssl: c_rehash script allows command injection"),
      v("CVE-2021-33574", "libc6", "2.28-10", "", "CRITICAL", "glibc: mq_notify does not handle separately allocated thread attributes"),
      v("CVE-2020-29361", "libp11-kit0", "0.23.15-2", "0.23.15-2+deb10u1", "HIGH", "p11-kit: integer overflow when receiving attributes"),
      v("CVE-2021-3449", "libssl1.1", "1.1.1d-0+deb10u5", "1.1.1d-0+deb10u6", "MEDIUM", "openssl: NULL pointer dereference in signature_algorithms processing"),
      v("CVE-2019-25013", "libc-bin", "2.28-10", "", "MEDIUM", "glibc: buffer over-read in iconv when processing invalid multi-byte input sequences"),
      v("CVE-2011-3374", "apt", "1.8.2.2", "", "LOW", "It was found that apt-key in apt, all versions, do not correctly validate gpg keys"),
    ],
  },
  "nginx:1.27-alpine": {
    os: "alpine 3.20.3",
    size: "47.5MB",
    digest: "sha256:2140dad235c130ac861018a4e13a6bc8aea3a35f3a40e20c1b060d51a7efd250",
    vulns: [v("CVE-2024-45491", "libexpat", "2.6.2-r0", "2.6.3-r0", "MEDIUM", "libexpat: Integer Overflow or Wraparound")],
  },
  "nginx:1.27": {
    os: "debian 12.7",
    size: "188MB",
    digest: "sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3",
    vulns: [
      v("CVE-2023-45853", "zlib1g", "1:1.2.13.dfsg-1", "", "CRITICAL", "zlib: integer overflow and resultant heap-based buffer overflow in zipOpenNewFileInZip4_6"),
      v("CVE-2024-2961", "libc6", "2.36-9+deb12u7", "2.36-9+deb12u8", "HIGH", "glibc: Out of bounds write in iconv may lead to remote code execution"),
      v("CVE-2023-52425", "libexpat1", "2.5.0-1", "", "HIGH", "expat: parsing large tokens can trigger a denial of service"),
      v("CVE-2011-3374", "apt", "2.6.1", "", "LOW", "It was found that apt-key in apt, all versions, do not correctly validate gpg keys"),
    ],
  },
  "httpd:2.4.39": {
    os: "debian 9.9",
    size: "154MB",
    digest: "sha256:b4096b744d92d1825a36b3ace61ef4caa2ba57d0307b985cace4621139c285f7",
    vulns: [
      v("CVE-2021-44790", "apache2", "2.4.39", "2.4.52", "CRITICAL", "httpd: mod_lua: Possible buffer overflow when parsing multipart content"),
      v("CVE-2021-40438", "apache2", "2.4.39", "2.4.49", "CRITICAL", "httpd: mod_proxy: SSRF via a malicious request"),
      v("CVE-2019-10082", "apache2", "2.4.39", "2.4.41", "CRITICAL", "httpd: read-after-free in h2 connection shutdown"),
      v("CVE-2022-22720", "apache2", "2.4.39", "2.4.53", "CRITICAL", "httpd: HTTP request smuggling vulnerability"),
      v("CVE-2020-11984", "apache2", "2.4.39", "2.4.44", "HIGH", "httpd: mod_proxy_uwsgi buffer overflow"),
    ],
  },
  "httpd:2.4-alpine": {
    os: "alpine 3.20.3",
    size: "62MB",
    digest: "sha256:6ec5b9f1d0a71e07a3a1d4f5c6c8f0ee6a2c3c1b1c8d59c1c30d7bb6d43ad1c1",
    vulns: [],
  },
  "busybox:1.36": { os: "busybox", size: "4.26MB", digest: "sha256:9ae97d36d26566ff84e8893c64a6dc4fe8ca6d1144bf5b87b2b85a32def253c7", vulns: [] },
  "busybox:1.28": {
    os: "busybox",
    size: "1.15MB",
    digest: "sha256:141c253bc4c3fd0a201d32dc1f493bcf3fff003b6df416dea4f41046e0f37d47",
    vulns: [v("CVE-2018-1000517", "busybox", "1.28.0", "1.29.0", "CRITICAL", "busybox: wget heap-based buffer overflow")],
  },
  "alpine:3.20": { os: "alpine 3.20.3", size: "7.8MB", digest: "sha256:beefdbd8a1da6d2915566fde36db9db0b524eb737fc57cd1367effd16dc0d06d", vulns: [] },
  "alpine:3.12": {
    os: "alpine 3.12.0",
    size: "5.57MB",
    digest: "sha256:a15790640a6690aa1730c38cf0a440e2aa44aaca9b0e8931a9f2b0d7cc90fd65",
    vulns: [
      v("CVE-2021-36159", "apk-tools", "2.10.5-r1", "2.10.7-r0", "CRITICAL", "libfetch: out-of-bounds read in FTP and HTTP protocol handlers"),
      v("CVE-2021-3711", "libssl1.1", "1.1.1g-r0", "1.1.1l-r0", "CRITICAL", "openssl: SM2 Decryption Buffer Overflow"),
    ],
  },
  "redis:7.4-alpine": { os: "alpine 3.20.3", size: "41MB", digest: "sha256:de13e74e14b98eb96bdf886791ae47686c3c5d29f9d5f85ea55206843e3fce26", vulns: [] },
  "postgres:16-alpine": { os: "alpine 3.20.3", size: "245MB", digest: "sha256:d898b0b78a2627cb4ee63464a14efc9d296884f1b28c841b0ab7d7c42f1fffdf", vulns: [] },
  "kubernetesui/dashboard:v2.7.0": {
    os: "distroless",
    size: "249MB",
    digest: "sha256:2e500d29e9d5f4a086b908eb8dfe7ecac57d2ab09d65b24f588b1d449841ef93",
    vulns: [v("CVE-2023-39325", "golang.org/x/net", "v0.7.0", "0.17.0", "HIGH", "golang: net/http, x/net/http2: rapid stream resets can cause excessive work")],
  },
  "registry.k8s.io/ingress-nginx/controller:v1.11.2": { os: "alpine 3.20.2", size: "105MB", digest: "sha256:d5f8217feeac4887cb1ed21f27c2674e58be06bd8f5184cacea2a69abaf78dce", vulns: [] },
  "registry.k8s.io/coredns/coredns:v1.11.3": { os: "distroless", size: "61.8MB", digest: "sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e", vulns: [] },
  "registry.k8s.io/kube-proxy:v1.31.2": { os: "debian 12", size: "92MB", digest: "sha256:62128d752eb4a9162074697aba46adea4abb8aab2a53c992f20881365b61a4fe", vulns: [] },
  "curlimages/curl:8.10.1": { os: "alpine 3.20.3", size: "22MB", user: "100", digest: "sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b", vulns: [] },
  "nginxinc/nginx-unprivileged:1.27": { os: "debian 12.8", size: "193MB", user: "101", digest: "sha256:8b5ef9e4a3f2c1d1b0b4e5f8a2e46d6d0e2a3c8c9b6f8f4e8d1a0c7b4f3e2d10", vulns: [] },
  "nginxinc/nginx-unprivileged:1.27-alpine": { os: "alpine 3.20.3", size: "48MB", user: "101", digest: "sha256:4f5c2a9d1e7b3c8a6d0f2e4b9c1a7d3e5f8b0c2a4d6e8f1b3c5a7d9e0f2b4c61", vulns: [] },
  "gcr.io/distroless/static-debian12:nonroot": { os: "distroless", size: "2MB", user: "65532", digest: "sha256:6ec5aa99dc335666e79dc64e4a6c8b89c33a543a1967f20d360922a80dd21f02", vulns: [] },
  "registry.corp.example.com/payments/ledger:2.4.1": { os: "debian 12.8", size: "86MB", user: "10001", digest: "sha256:3f9a1c7e5b2d8f4a6c0e9b1d3f5a7c9e2b4d6f8a0c1e3b5d7f9a2c4e6b8d0f13", vulns: [] },
  "nginx:1.25": {
    os: "debian 12.5",
    size: "187MB",
    digest: "sha256:a484819eb60211f5299034ac80f6a681b06f89e65866ce91f356ed7c72af059c",
    vulns: [
      v("CVE-2024-2961", "libc6", "2.36-9+deb12u4", "2.36-9+deb12u7", "HIGH", "glibc: Out of bounds write in iconv may lead to remote code execution"),
      v("CVE-2024-33599", "libc6", "2.36-9+deb12u4", "2.36-9+deb12u7", "HIGH", "glibc: stack-based buffer overflow in netgroup cache"),
      v("CVE-2023-52425", "libexpat1", "2.5.0-1", "", "HIGH", "expat: parsing large tokens can trigger a denial of service"),
      v("CVE-2024-0727", "libssl3", "3.0.11-1~deb12u2", "3.0.13-1~deb12u1", "MEDIUM", "openssl: denial of service via null dereference"),
    ],
  },
  "python:3.9": {
    os: "debian 11.6",
    size: "915MB",
    digest: "sha256:7d1a3c56f1e8b5d2a9c4e7f0b3d6a9c2e5f8b1d4a7c0e3f6b9d2a5c8e1f4b7d0",
    vulns: [
      v("CVE-2023-24329", "python3.9", "3.9.2-1", "3.9.2-1+deb11u1", "HIGH", "python: urllib.parse url blocklisting bypass"),
      v("CVE-2022-37434", "zlib1g", "1:1.2.11.dfsg-2+deb11u1", "1:1.2.11.dfsg-2+deb11u2", "CRITICAL", "zlib: heap-based buffer over-read and overflow in inflate() in inflate.c via a large gzip header extra field"),
      v("CVE-2023-0286", "libssl1.1", "1.1.1n-0+deb11u3", "1.1.1n-0+deb11u4", "HIGH", "openssl: X.400 address type confusion in X.509 GeneralName"),
      v("CVE-2022-48303", "tar", "1.34+dfsg-1", "1.34+dfsg-1+deb11u1", "LOW", "tar: heap buffer overflow at from_header() in list.c via specially crafted checksum"),
    ],
  },
  "python:3.12-slim": { os: "debian 12.8", size: "125MB", digest: "sha256:2b0079146a74e23bf4ae8f6a28e1b484c6292f6fb904cbb51825b4a19812fcd8", vulns: [v("CVE-2011-3374", "apt", "2.6.1", "", "LOW", "It was found that apt-key in apt, all versions, do not correctly validate gpg keys")] },
  "node:16": {
    os: "debian 11.7",
    size: "909MB",
    digest: "sha256:f77a1aef2da8d83e45ec990f45df50f1a286c5fe8bbfb8c6e4246c6389705c0b",
    vulns: [
      v("CVE-2023-44487", "nodejs", "16.20.2", "", "HIGH", "nghttp2: HTTP/2 rapid reset can cause excessive work"),
      v("CVE-2023-38545", "curl", "7.74.0-1.3+deb11u7", "7.74.0-1.3+deb11u10", "CRITICAL", "curl: heap based buffer overflow in the SOCKS5 proxy handshake"),
      v("CVE-2023-4911", "libc6", "2.31-13+deb11u6", "2.31-13+deb11u7", "HIGH", "glibc: buffer overflow in ld.so leading to privilege escalation"),
    ],
  },
  "node:22-alpine": { os: "alpine 3.20.3", size: "155MB", digest: "sha256:c13b26e7e602ef2f1074aef304ce6e9b7dd284c419b35d89fcf3cc8e44a8def9", vulns: [] },
  "redis:6.0": {
    os: "debian 11.3",
    size: "112MB",
    digest: "sha256:4bed291aa5efb9f0d77b76ff7d4ab71eee410962965d052552db1fb80576431d",
    vulns: [
      v("CVE-2022-0543", "redis", "6.0.16", "6.0.17", "CRITICAL", "redis: Lua sandbox escape and remote code execution"),
      v("CVE-2022-1271", "gzip", "1.10-4", "1.10-4+deb11u1", "HIGH", "gzip: arbitrary-file-write vulnerability"),
    ],
  },
  "registry.corp.example.com/shop/frontend:1.4.0": { os: "alpine 3.20.3", size: "38MB", user: "101", digest: "sha256:5e8c1a3f7b9d2e4c6a8f0b2d4e6c8a0f2b4d6e8a1c3e5f7b9d0a2c4e6f8b1d35", vulns: [] },
  "registry.corp.example.com/shop/api:3.2.1": { os: "debian 12.8", size: "74MB", user: "10001", digest: "sha256:7a9c1e3b5d7f9a2c4e6b8d0f2a4c6e8b1d3f5a7c9e0b2d4f6a8c1e3b5d7f9a26", vulns: [] },
  "registry.corp.example.com/shop/worker:2.0.0": { os: "debian 12.8", size: "71MB", user: "10001", digest: "sha256:e50e06957c87062fd594d66f2000deaf37431ba4230b2c7894c441e9186cb349", vulns: [] },
  "registry.corp.example.com/shop/worker:1.9.3": { os: "debian 12.8", size: "70MB", user: "10001", digest: "sha256:220b0e90ec28a23718e5874527da7c21e7cdb852745ad37c7f62edac1bf95e87", vulns: [] },
  "registry.k8s.io/kube-apiserver:v1.31.2": { os: "distroless", size: "28.1MB", digest: "sha256:0302796be34933c25954db76bee1f3f0409fd2bd261de7c37ead12d478a92893", vulns: [] },
  "registry.corp.example.com/mirror/kube-apiserver:v1.31.2": { os: "distroless", size: "28.3MB", digest: "sha256:2dbb756b72e9a090af7023b291bd4b8c58b54502d22e6f353d4c69938fee6ff2", vulns: [] },
  "registry.corp.example.com/tools/report:1.0.0": { os: "distroless", size: "21MB", user: "65532", digest: "sha256:5d93f25a503f7852317f351a017acc83da8a3cc33133fe6659567475ad550600", vulns: [] },
  "registry.corp.example.com/tools/report:0.9.0": {
    os: "distroless",
    size: "24MB",
    user: "65532",
    digest: "sha256:51539b227b33317f4ad515483eac4e3fb686491e2e147127d89ef1cc32a176c0",
    vulns: [],
    secrets: [{ path: "/app/deploy_key", layer: "COPY deploy/ /app/ # buildkit", content: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n" }],
  },
  "registry.corp.example.com/shop/frontend:1.3.9": {
    os: "alpine 3.20.3",
    size: "38MB",
    user: "101",
    digest: "sha256:b89a63c1c48a68bf57d46de5d8f733da15caed2eb4eb8eece61d04cfa8dd90dc",
    vulns: [],
    secrets: [{ path: "/usr/share/nginx/html/.env", layer: "COPY dist/ /usr/share/nginx/html/ # buildkit", content: "API_URL=https://api.shop.example.com\nGITHUB_TOKEN=ghp_Q7wE2rT9yU4iO1pA6sD3fG8hJ5kL0zX2cV7b\n" }],
  },
  "bitnami/redis:7.4": { os: "debian 12.8", size: "112MB", user: "1001", digest: "sha256:1c3a5e7f9b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a4c6e8b0d2f41", vulns: [] },
};

/** The user an image runs as when the pod does not set runAsUser ("0" for root). */
export function imageUser(ref: string): string {
  const info = lookupImage(ref);
  if (info?.user) return info.user;
  const r = normalizeImage(ref);
  if (/nginx-unprivileged/.test(r)) return "101";
  if (/:nonroot$|distroless.*nonroot/.test(r)) return "65532";
  if (/^bitnami\//.test(r)) return "1001";
  if (/^curlimages\//.test(r)) return "100";
  return "0";
}

export function normalizeImage(ref: string): string {
  let r = ref.trim();
  if (r.startsWith("docker.io/library/")) r = r.slice("docker.io/library/".length);
  else if (r.startsWith("docker.io/")) r = r.slice("docker.io/".length);
  if (!r.includes(":") && !r.includes("@")) r += ":latest";
  return r;
}

export function lookupImage(ref: string): ImageInfo | undefined {
  const r = normalizeImage(ref);
  if (!r.includes("@")) return IMAGE_DB[r];
  const [name, digest] = r.split("@");
  const tag = name.match(/:([^/:]+)$/)?.[1];
  const repo = tag ? name.slice(0, -tag.length - 1) : name;
  return Object.entries(IMAGE_DB).find(([k, v]) => k.slice(0, k.lastIndexOf(":")) === repo && v.digest === digest && (!tag || k.endsWith(`:${tag}`)))?.[1];
}

/** Fully qualified repository name, as containerd reports it (docker.io/library/nginx). */
export function imageRepository(ref: string): string {
  const n = normalizeImage(ref).split("@")[0];
  const repo = n.replace(/:[^/:]+$/, "");
  if (imageRegistry(repo) !== "docker.io" || repo.startsWith("docker.io/")) return repo;
  return repo.includes("/") ? `docker.io/${repo}` : `docker.io/library/${repo}`;
}

/** `repo@sha256:...` for a known image, as in a pod's imageID or trivy's RepoDigests. */
export function imageRepoDigest(ref: string): string | undefined {
  const info = lookupImage(ref);
  return info ? `${imageRepository(ref)}@${info.digest}` : undefined;
}

/** Registries that refuse anonymous pulls, with the only credentials they accept. */
export const PRIVATE_REGISTRIES: Record<string, { username: string; password: string }> = {
  "registry.corp.example.com": { username: "robot-k8s-pull", password: "Zq8u4Kp2vW7tR1xe" },
};

export function imageRegistry(ref: string): string {
  const first = ref.split("/")[0];
  return ref.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost") ? first : "docker.io";
}

const BASE_PACKAGES: Record<string, [string, string][]> = {
  "debian 12": [["base-files", "12.4+deb12u8"], ["bash", "5.2.15-2+b7"], ["coreutils", "9.1-1"], ["libc6", "2.36-9+deb12u9"], ["libssl3", "3.0.15-1~deb12u1"], ["openssl", "3.0.15-1~deb12u1"], ["zlib1g", "1:1.2.13.dfsg-1"], ["libexpat1", "2.5.0-1+deb12u1"], ["apt", "2.6.1"], ["tzdata", "2024b-0+deb12u1"], ["ca-certificates", "20230311"]],
  "debian 11": [["base-files", "11.1+deb11u7"], ["bash", "5.1-2+deb11u1"], ["coreutils", "8.32-4+b1"], ["libc6", "2.31-13+deb11u6"], ["libssl1.1", "1.1.1n-0+deb11u5"], ["openssl", "1.1.1n-0+deb11u5"], ["zlib1g", "1:1.2.11.dfsg-2+deb11u2"], ["curl", "7.74.0-1.3+deb11u10"], ["apt", "2.2.4"], ["tar", "1.34+dfsg-1+deb11u1"], ["gzip", "1.10-4+deb11u1"]],
  "debian 10": [["base-files", "10.3+deb10u8"], ["bash", "5.0-4"], ["coreutils", "8.30-3"], ["libc6", "2.28-10"], ["libc-bin", "2.28-10"], ["libssl1.1", "1.1.1d-0+deb10u5"], ["openssl", "1.1.1d-0+deb10u5"], ["zlib1g", "1:1.2.11.dfsg-1"], ["libp11-kit0", "0.23.15-2"], ["apt", "1.8.2.2"]],
  "debian 9": [["base-files", "9.9+deb9u9"], ["bash", "4.4-5"], ["libc6", "2.24-11+deb9u4"], ["libssl1.1", "1.1.0j-1~deb9u1"], ["zlib1g", "1:1.2.8.dfsg-5"], ["apt", "1.4.9"]],
  "alpine 3.20": [["alpine-baselayout", "3.6.5-r0"], ["busybox", "1.36.1-r29"], ["musl", "1.2.5-r0"], ["libcrypto3", "3.3.2-r0"], ["libssl3", "3.3.2-r0"], ["zlib", "1.3.1-r1"], ["apk-tools", "2.14.4-r0"], ["ca-certificates-bundle", "20240705-r0"]],
  "alpine 3.12": [["alpine-baselayout", "3.2.0-r7"], ["busybox", "1.31.1-r19"], ["musl", "1.1.24-r9"], ["libcrypto1.1", "1.1.1g-r0"], ["libssl1.1", "1.1.1g-r0"], ["zlib", "1.2.11-r3"], ["apk-tools", "2.10.5-r1"]],
  distroless: [["base-files", "12.4+deb12u8"], ["netbase", "6.4"], ["tzdata", "2024b-0+deb12u1"]],
  busybox: [],
};

export interface ImagePackage {
  name: string;
  version: string;
  purl: string;
}

/** The packages an SBOM lists for an image: its OS packages, the vulnerable versions and the application itself. */
export function imagePackages(ref: string): ImagePackage[] {
  const info = lookupImage(ref);
  if (!info) return [];
  const [family, ver = ""] = info.os.split(" ");
  const key = family === "debian" ? `debian ${ver.split(".")[0]}` : family === "alpine" ? `alpine ${ver.split(".").slice(0, 2).join(".")}` : family;
  const pkgs = new Map<string, string>(BASE_PACKAGES[key] ?? []);
  for (const vuln of info.vulns) if (!vuln.pkg.includes("/")) pkgs.set(vuln.pkg, vuln.installed);
  const n = normalizeImage(ref).split("@")[0];
  const app = n.replace(/:[^/:]+$/, "").split("/").pop()!.replace(/^nginx-unprivileged$/, "nginx");
  const tag = n.match(/:([^/:]+)$/)?.[1] ?? "latest";
  if (family === "busybox") pkgs.set("busybox", tag);
  const type = family === "alpine" ? "apk" : family === "busybox" ? "generic" : "deb";
  const distro = family === "alpine" ? `alpine-${ver}` : `debian-${ver}`;
  const out = [...pkgs.entries()].map(([name, version]) => ({ name, version, purl: `pkg:${type}/${family === "alpine" ? "alpine" : "debian"}/${name}@${encodeURIComponent(version)}?${type === "generic" ? "" : `arch=amd64&distro=${distro}`}`.replace(/\?$/, "") }));
  for (const vuln of info.vulns.filter((x) => x.pkg.includes("/"))) out.push({ name: vuln.pkg, version: vuln.installed, purl: `pkg:golang/${vuln.pkg}@${vuln.installed}` });
  if (!pkgs.has(app) && /^\d/.test(tag) && !["alpine", "busybox", "static-debian12"].includes(app)) out.push({ name: app, version: tag.replace(/-.*$/, ""), purl: `pkg:generic/${app}@${tag.replace(/-.*$/, "")}` });
  return out.sort((a, b) => a.name.localeCompare(b.name));
}
