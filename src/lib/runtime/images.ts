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
  return IMAGE_DB[normalizeImage(ref)];
}

/** Registries that refuse anonymous pulls, with the only credentials they accept. */
export const PRIVATE_REGISTRIES: Record<string, { username: string; password: string }> = {
  "registry.corp.example.com": { username: "robot-k8s-pull", password: "Zq8u4Kp2vW7tR1xe" },
};

export function imageRegistry(ref: string): string {
  const first = ref.split("/")[0];
  return ref.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost") ? first : "docker.io";
}
