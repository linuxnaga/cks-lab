/** OpenSSH server configuration: parsing with Include and first-value-wins semantics, as `sshd -T` reports it. */

interface Files {
  isFile(path: string): boolean;
  isDir(path: string): boolean;
  list(path: string): string[];
  read(path: string): string;
}

/** Effective defaults of OpenSSH 8.9 (Ubuntu 22.04), in `sshd -T` order. */
export const SSHD_DEFAULTS: [string, string][] = [
  ["port", "22"],
  ["addressfamily", "any"],
  ["listenaddress", "[::]:22"],
  ["usepam", "no"],
  ["logingracetime", "120"],
  ["x11displayoffset", "10"],
  ["maxauthtries", "6"],
  ["maxsessions", "10"],
  ["clientaliveinterval", "0"],
  ["clientalivecountmax", "3"],
  ["permitrootlogin", "without-password"],
  ["ignorerhosts", "yes"],
  ["ignoreuserknownhosts", "no"],
  ["hostbasedauthentication", "no"],
  ["pubkeyauthentication", "yes"],
  ["kerberosauthentication", "no"],
  ["gssapiauthentication", "no"],
  ["passwordauthentication", "yes"],
  ["kbdinteractiveauthentication", "yes"],
  ["printmotd", "yes"],
  ["printlastlog", "yes"],
  ["x11forwarding", "no"],
  ["x11uselocalhost", "yes"],
  ["permittty", "yes"],
  ["permituserrc", "yes"],
  ["strictmodes", "yes"],
  ["tcpkeepalive", "yes"],
  ["permitemptypasswords", "no"],
  ["compression", "yes"],
  ["gatewayports", "no"],
  ["usedns", "no"],
  ["allowtcpforwarding", "yes"],
  ["allowagentforwarding", "yes"],
  ["disableforwarding", "no"],
  ["allowstreamlocalforwarding", "yes"],
  ["permituserenvironment", "no"],
  ["permittunnel", "no"],
  ["maxstartups", "10:30:100"],
  ["loglevel", "INFO"],
  ["syslogfacility", "AUTH"],
  ["banner", "none"],
  ["authorizedkeysfile", ".ssh/authorized_keys .ssh/authorized_keys2"],
  ["ciphers", "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"],
  ["macs", "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"],
];

const YES_NO = new Set(["usepam", "ignorerhosts", "ignoreuserknownhosts", "hostbasedauthentication", "pubkeyauthentication", "kerberosauthentication", "gssapiauthentication", "passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication", "printmotd", "printlastlog", "x11forwarding", "x11uselocalhost", "permittty", "permituserrc", "strictmodes", "tcpkeepalive", "permitemptypasswords", "usedns", "allowagentforwarding", "disableforwarding", "permituserenvironment"]);
const INTEGER = new Set(["port", "maxauthtries", "maxsessions", "clientaliveinterval", "clientalivecountmax", "logingracetime", "x11displayoffset"]);
const OTHER = new Set(["include", "match", "hostkey", "subsystem", "acceptenv", "allowusers", "denyusers", "allowgroups", "denygroups", "authorizedkeyscommand", "authorizedkeyscommanduser", "authorizedprincipalsfile", "trustedusercakeys", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pidfile", "versionaddendum", "chrootdirectory", "forcecommand", "setenv", "rekeylimit", "authenticationmethods", "ipqos", "permitopen", "permitlisten", "streamlocalbindunlink", "streamlocalbindmask", "fingerprinthash", "kbdinteractivedevices", "gssapicleanupcredentials", "gssapistrictacceptorcheck", "kerberosorlocalpasswd", "kerberosticketcleanup", "challengeresponseauthentication", "allowtcpforwarding", "allowstreamlocalforwarding", "gatewayports", "compression", "permittunnel", "maxstartups", "loglevel", "syslogfacility", "banner", "authorizedkeysfile", "ciphers", "macs", "addressfamily", "listenaddress", "permitrootlogin"]);
const ENUMS: Record<string, string[]> = {
  permitrootlogin: ["yes", "no", "prohibit-password", "without-password", "forced-commands-only"],
  allowtcpforwarding: ["yes", "no", "local", "remote", "all"],
  gatewayports: ["yes", "no", "clientspecified"],
  compression: ["yes", "no", "delayed"],
  permittunnel: ["yes", "no", "point-to-point", "ethernet"],
  loglevel: ["QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"],
  addressfamily: ["any", "inet", "inet6"],
};
const ALIASES: Record<string, string> = { challengeresponseauthentication: "kbdinteractiveauthentication" };

export interface SshdConfig {
  values: Record<string, string>;
  /** Multi-valued keywords (AllowUsers, AcceptEnv...) accumulated across lines. */
  lists: Record<string, string[]>;
  errors: string[];
}

function expandInclude(fs: Files, pattern: string): string[] {
  const p = pattern.startsWith("/") ? pattern : `/etc/ssh/${pattern}`;
  if (!/[*?]/.test(p)) return fs.isFile(p) ? [p] : [];
  const dir = p.slice(0, p.lastIndexOf("/")) || "/";
  const base = p.slice(p.lastIndexOf("/") + 1);
  const re = new RegExp("^" + base.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
  return fs.isDir(dir) ? fs.list(dir).filter((f) => re.test(f) && fs.isFile(`${dir}/${f}`)).map((f) => `${dir}/${f}`) : [];
}

/** Reads /etc/ssh/sshd_config the way sshd does: the first value obtained for a keyword wins. */
export function readSshdConfig(fs: Files, path = "/etc/ssh/sshd_config"): SshdConfig {
  const cfg: SshdConfig = { values: {}, lists: {}, errors: [] };
  if (!fs.isFile(path)) {
    cfg.errors.push(`${path}: No such file or directory`);
    return cfg;
  }
  let inMatch = false;
  const visit = (file: string, depth: number) => {
    if (depth > 16) return;
    fs.read(file).split("\n").forEach((raw, i) => {
      const line = raw.replace(/^\s+/, "");
      if (!line || line.startsWith("#")) return;
      const m = line.match(/^(\S+?)(?:\s*=\s*|\s+)(.*)$/);
      const keyword = (m?.[1] ?? line).trim();
      const value = (m?.[2] ?? "").replace(/\s+#.*$/, "").trim();
      const key = ALIASES[keyword.toLowerCase()] ?? keyword.toLowerCase();
      const known = YES_NO.has(key) || INTEGER.has(key) || OTHER.has(key);
      if (!known) {
        cfg.errors.push(`${file}: line ${i + 1}: Bad configuration option: ${keyword}`);
        return;
      }
      if (!value && key !== "match") {
        cfg.errors.push(`${file} line ${i + 1}: missing argument.`);
        return;
      }
      if (key === "match") {
        inMatch = !/^all$/i.test(value);
        return;
      }
      if (inMatch) return;
      if (key === "include") {
        for (const v of value.split(/\s+/)) for (const f of expandInclude(fs, v).sort()) visit(f, depth + 1);
        return;
      }
      if (YES_NO.has(key) && !["yes", "no"].includes(value.toLowerCase())) {
        cfg.errors.push(`${file} line ${i + 1}: unsupported option "${value}".`);
        return;
      }
      if (INTEGER.has(key) && !/^\d+$/.test(value) && !(key === "logingracetime" && /^\d+[smh]$/.test(value))) {
        cfg.errors.push(`${file} line ${i + 1}: Badly formatted ${key === "port" ? "port number" : "integer"}.`);
        return;
      }
      const allowed = ENUMS[key];
      if (allowed && !allowed.some((a) => a.toLowerCase() === value.toLowerCase())) {
        cfg.errors.push(`${file} line ${i + 1}: unsupported option "${value}".`);
        return;
      }
      if (["allowusers", "denyusers", "allowgroups", "denygroups", "acceptenv", "hostkey", "subsystem", "setenv"].includes(key)) {
        (cfg.lists[key] ??= []).push(...(key === "subsystem" ? [value.split(/\s+/).join(" ")] : value.split(/\s+/)));
        return;
      }
      if (key in cfg.values) return;
      let v = YES_NO.has(key) ? value.toLowerCase() : value;
      if (key === "permitrootlogin" && v === "prohibit-password") v = "without-password";
      if (key === "logingracetime") v = String(Number(v.replace(/[smh]$/, "")) * (v.endsWith("m") ? 60 : v.endsWith("h") ? 3600 : 1));
      if (key === "loglevel") v = v.toUpperCase();
      cfg.values[key] = v;
    });
  };
  visit(path, 0);
  return cfg;
}

/** Effective configuration (defaults overridden by the file). */
export function effectiveSshd(cfg: SshdConfig): Record<string, string> {
  const out: Record<string, string> = Object.fromEntries(SSHD_DEFAULTS);
  for (const [k, v] of Object.entries(cfg.values)) out[k] = v;
  if (cfg.values.port && !cfg.values.listenaddress) out.listenaddress = `[::]:${cfg.values.port} 0.0.0.0:${cfg.values.port}`;
  else if (!cfg.values.listenaddress) out.listenaddress = "[::]:22 0.0.0.0:22";
  for (const [k, list] of Object.entries(cfg.lists)) out[k] = list.join(" ");
  return out;
}

/** `sshd -T` output. */
export function renderSshdT(cfg: SshdConfig): string {
  const eff = effectiveSshd(cfg);
  const lines: string[] = [];
  for (const [k] of SSHD_DEFAULTS) {
    if (k === "listenaddress") for (const a of eff.listenaddress.split(" ")) lines.push(`listenaddress ${a}`);
    else lines.push(`${k} ${eff[k]}`);
  }
  for (const [k, list] of Object.entries(cfg.lists)) {
    if (k === "subsystem") for (const s of list) lines.push(`subsystem ${s}`);
    else if (k === "hostkey") for (const s of list) lines.push(`hostkey ${s}`);
    else lines.push(`${k} ${list.join(" ")}`);
  }
  return lines.join("\n") + "\n";
}
