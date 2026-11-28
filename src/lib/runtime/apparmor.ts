/** AppArmor profile parsing and file/network mediation for confined containers. */

export interface ParsedProfile {
  name: string;
  complain: boolean;
  /** Rule lines of the top-level profile body, without the trailing comma. */
  rules: string[];
}

export function parseApparmorProfile(content: string, path: string): { profiles: ParsedProfile[]; error?: string } {
  const lines = content.split("\n");
  const profiles: ParsedProfile[] = [];
  let depth = 0;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const l = raw.replace(/#(?!include).*$/, "").trim();
    if (!l || l.startsWith("#include") || l.startsWith("include ")) continue;
    const m = l.match(/^(?:profile\s+)?(\S+)(?:\s+(\/\S+))?(?:\s+flags=\(([^)]*)\))?\s*\{$/);
    if (m && (depth === 0 || l.startsWith("profile"))) {
      if (depth === 0) {
        const name = m[1];
        if (!l.startsWith("profile") && !name.startsWith("/")) return { profiles, error: `AppArmor parser error for ${path} in profile ${path} at line ${i + 1}: syntax error, unexpected TOK_ID, expecting TOK_OPEN` };
        profiles.push({ name, complain: /complain/.test(m[3] ?? ""), rules: [] });
      }
      depth++;
      continue;
    }
    if (l === "}") {
      depth--;
      if (depth < 0) return { profiles, error: `AppArmor parser error for ${path} in profile ${path} at line ${i + 1}: syntax error, unexpected TOK_CLOSE` };
      continue;
    }
    if (depth === 0) {
      if (/^@\{[^}]+\}\s*\+?=/.test(l) || /^abi\s/.test(l)) continue;
      return { profiles, error: `AppArmor parser error for ${path} in profile ${path} at line ${i + 1}: syntax error, unexpected TOK_ID, expecting $end` };
    }
    if (!l.endsWith(",") && !l.endsWith("{")) return { profiles, error: `AppArmor parser error for ${path} in profile ${path} at line ${i + 1}: syntax error, unexpected TOK_CLOSE, expecting TOK_END_OF_RULE` };
    if (depth === 1) {
      const rule = l.replace(/,$/, "").trim();
      const bad = fileRuleError(rule);
      if (bad) return { profiles, error: `AppArmor parser error for ${path} in profile ${profiles[profiles.length - 1].name} at line ${i + 1}: ${bad}` };
      profiles[profiles.length - 1].rules.push(rule);
    }
  }
  if (depth !== 0) return { profiles, error: `AppArmor parser error for ${path} in profile ${path} at line ${lines.length}: syntax error, unexpected $end, expecting TOK_CLOSE` };
  if (!profiles.length) return { profiles, error: `AppArmor parser error for ${path} in profile ${path} at line 1: syntax error, unexpected $end` };
  return { profiles };
}

interface FileRule {
  deny: boolean;
  glob: string;
  perms: string;
}

const PERM_RE = /^[rwaklmixpuxPUXC]+$/;

function stripQualifiers(rule: string): { deny: boolean; body: string } {
  let body = rule.trim();
  let deny = false;
  for (;;) {
    const m = body.match(/^(audit|deny|allow|owner|other)\s+/);
    if (!m) break;
    if (m[1] === "deny") deny = true;
    body = body.slice(m[0].length);
  }
  return { deny, body };
}

function parseFileRule(rule: string): FileRule | undefined {
  const { deny, body } = stripQualifiers(rule);
  const parts = body.replace(/^file\s+/, "").split(/\s+/);
  if (parts.length < 2) return undefined;
  const [a, b] = parts;
  if ((a.startsWith("/") || a.startsWith("@{") || a.startsWith('"')) && PERM_RE.test(b)) return { deny, glob: a.replace(/"/g, ""), perms: b };
  if (PERM_RE.test(a) && (b.startsWith("/") || b.startsWith("@{"))) return { deny, glob: b.replace(/"/g, ""), perms: a };
  return undefined;
}

function fileRuleError(rule: string): string | undefined {
  const { body } = stripQualifiers(rule);
  if (!body.startsWith("/") && !body.startsWith("@{")) return undefined;
  const parts = body.split(/\s+/);
  if (parts.length < 2) return "syntax error, unexpected TOK_END_OF_RULE, expecting TOK_MODE";
  if (!PERM_RE.test(parts[1]) && !parts[1].startsWith("->")) return `Invalid mode, in deny rules 'x' must not be preceded by exec qualifier 'i', 'p', or 'u'`;
  return undefined;
}

/** Translates an AppArmor path glob into a regular expression. */
export function apparmorGlob(glob: string): RegExp {
  let g = glob.replace(/@\{HOME\}/g, "{/root,/home/*}").replace(/@\{PROC\}/g, "/proc").replace(/@\{pid\}/g, "[0-9]*").replace(/@\{[^}]+\}/g, "*");
  let re = "";
  let inClass = false;
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (inClass) {
      re += c === "]" ? "]" : c;
      if (c === "]") inClass = false;
      continue;
    }
    if (c === "*" && g[i + 1] === "*") {
      re += ".*";
      i++;
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else if (c === "{") re += "(?:";
    else if (c === "}") re += ")";
    else if (c === "," ) re += "|";
    else if (c === "[") {
      re += "[";
      inClass = true;
      if (g[i + 1] === "^") {
        re += "^";
        i++;
      }
    } else re += c.replace(/[.+^$()|\\]/g, "\\$&");
  }
  g = re;
  return new RegExp("^" + g + "$");
}

export type Access = "r" | "w" | "a";

function permGrants(perms: string, access: Access): boolean {
  if (access === "r") return perms.includes("r");
  if (access === "a") return perms.includes("a") || perms.includes("w");
  return perms.includes("w");
}

/**
 * Whether a confined process may access `path`. Deny rules always win over allow rules,
 * and anything not explicitly allowed is denied.
 */
export function apparmorAllows(rules: string[], path: string, access: Access): boolean {
  let allowed = false;
  for (const rule of rules) {
    const { deny, body } = stripQualifiers(rule);
    if (body === "file" || body === "/** rwlkmix" || /^file\s*$/.test(body)) {
      if (!deny) allowed = true;
      continue;
    }
    const fr = parseFileRule(rule);
    if (!fr || !permGrants(fr.perms, access) || !apparmorGlob(fr.glob).test(path)) continue;
    if (fr.deny) return false;
    allowed = true;
  }
  return allowed;
}

/** Whether network sockets are permitted: an explicit `deny network` (optionally per family) blocks them. */
export function apparmorAllowsNetwork(rules: string[], family = "inet", type = "stream"): boolean {
  for (const rule of rules) {
    const { deny, body } = stripQualifiers(rule);
    const m = body.match(/^network(?:\s+(\S+))?(?:\s+(\S+))?$/);
    if (!m || !deny) continue;
    if ((!m[1] || m[1] === family) && (!m[2] || m[2] === type || (m[2] === "tcp" && type === "stream"))) return false;
  }
  return true;
}
