/**
 * CustomResourceDefinitions: validation of the CRD itself, the API kinds it registers, and
 * structural-schema validation and defaulting of custom resources (types, required, enum,
 * minimum/maximum, pattern, minLength/maxLength, minItems/maxItems), as the API server does.
 */
import type { K8sObject, KindInfo } from "./k8s";

type Spec = Record<string, unknown>;

export class CrdError extends Error {
  constructor(message: string, public code = 422) {
    super(message);
  }
}

export interface CrdVersion {
  name: string;
  served?: boolean;
  storage?: boolean;
  schema?: { openAPIV3Schema?: Schema };
  additionalPrinterColumns?: { name: string; type: string; jsonPath: string; description?: string; priority?: number }[];
  subresources?: Spec;
  deprecated?: boolean;
  deprecationWarning?: string;
}

export interface Schema {
  type?: string;
  properties?: Record<string, Schema>;
  required?: string[];
  items?: Schema;
  enum?: unknown[];
  minimum?: number;
  maximum?: number;
  pattern?: string;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  default?: unknown;
  format?: string;
  "x-kubernetes-preserve-unknown-fields"?: boolean;
  "x-kubernetes-int-or-string"?: boolean;
  additionalProperties?: Schema | boolean;
  description?: string;
}

/** Throws when a CRD manifest is invalid, with the API server's wording. */
export function validateCrd(o: K8sObject): void {
  const spec = (o.spec ?? {}) as Spec;
  const names = (spec.names ?? {}) as Spec;
  const bad = (field: string, msg: string) => new CrdError(`The CustomResourceDefinition "${o.metadata.name}" is invalid: ${field}: ${msg}`);
  if (!spec.group) throw bad("spec.group", "Required value");
  if (!names.plural) throw bad("spec.names.plural", "Required value");
  if (!names.kind) throw bad("spec.names.kind", "Required value");
  if (!["Namespaced", "Cluster"].includes(String(spec.scope ?? ""))) throw bad("spec.scope", `Unsupported value: "${spec.scope ?? ""}": supported values: "Cluster", "Namespaced"`);
  if (o.metadata.name !== `${names.plural}.${spec.group}`) throw bad("metadata.name", `Invalid value: "${o.metadata.name}": must be spec.names.plural+"."+spec.group`);
  if (String(names.plural) !== String(names.plural).toLowerCase()) throw bad("spec.names.plural", `Invalid value: "${names.plural}": a lowercase RFC 1123 label must consist of lower case alphanumeric characters or '-'`);
  if (!/^[A-Z]/.test(String(names.kind))) throw bad("spec.names.kind", `Invalid value: "${names.kind}": must start with an upper case letter`);
  const versions = (spec.versions as CrdVersion[] | undefined) ?? [];
  if (!versions.length) throw bad("spec.versions", "Invalid value: null: must have exactly one version marked as storage version");
  if (versions.filter((v) => v.storage).length !== 1) throw bad("spec.versions", `Invalid value: ${JSON.stringify(versions.map((v) => ({ name: v.name, served: v.served, storage: v.storage })))}: must have exactly one version marked as storage version`);
  versions.forEach((v, i) => {
    if (!v.schema?.openAPIV3Schema) throw bad(`spec.versions[${i}].schema.openAPIV3Schema`, "Required value: schemas are required");
    if (!v.schema.openAPIV3Schema.type) throw bad(`spec.versions[${i}].schema.openAPIV3Schema.type`, "Required value: must not be empty at the root");
  });
}

export function crdKindInfo(o: K8sObject): KindInfo | undefined {
  const spec = (o.spec ?? {}) as Spec;
  const names = (spec.names ?? {}) as Spec;
  const versions = ((spec.versions as CrdVersion[] | undefined) ?? []).filter((v) => v.served !== false);
  if (!names.kind || !versions.length) return undefined;
  const storage = versions.find((v) => v.storage) ?? versions[0];
  return {
    kind: String(names.kind),
    plural: String(names.plural),
    singular: String(names.singular ?? String(names.kind).toLowerCase()),
    short: ((names.shortNames as string[] | undefined) ?? []).map(String),
    namespaced: spec.scope !== "Cluster",
    apiVersion: `${spec.group}/${storage.name}`,
    altVersions: versions.filter((v) => v !== storage).map((v) => `${spec.group}/${v.name}`),
    group: String(spec.group),
  };
}

function typeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}

function show(v: unknown): string {
  return typeof v === "string" ? `"${v}"` : JSON.stringify(v);
}

/** Field errors of `value` against `schema`, as "path: message" strings. Applies defaults in place. */
export function schemaErrors(value: unknown, schema: Schema | undefined, path: string): string[] {
  if (!schema) return [];
  const errs: string[] = [];
  const t = typeOf(value);
  if (schema.type && !(schema.type === "number" && t === "integer") && !(schema["x-kubernetes-int-or-string"] && (t === "integer" || t === "string")) && t !== schema.type) {
    errs.push(`${path}: Invalid value: "${t}": ${path} in body must be of type ${schema.type}: "${t}"`);
    return errs;
  }
  if (schema.enum && !schema.enum.some((e) => e === value)) errs.push(`${path}: Unsupported value: ${show(value)}: supported values: ${schema.enum.map(show).join(", ")}`);
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) errs.push(`${path}: Invalid value: ${value}: ${path} in body should be greater than or equal to ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) errs.push(`${path}: Invalid value: ${value}: ${path} in body should be less than or equal to ${schema.maximum}`);
  }
  if (typeof value === "string") {
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errs.push(`${path}: Invalid value: "${value}": ${path} in body should match '${schema.pattern}'`);
    if (schema.minLength !== undefined && value.length < schema.minLength) errs.push(`${path}: Invalid value: "${value}": ${path} in body should be at least ${schema.minLength} chars long`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) errs.push(`${path}: Too long: may not be longer than ${schema.maxLength}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errs.push(`${path}: Invalid value: ${value.length}: ${path} in body should have at least ${schema.minItems} items`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) errs.push(`${path}: Too many: ${value.length}: must have at most ${schema.maxItems} items`);
    value.forEach((item, i) => errs.push(...schemaErrors(item, schema.items, `${path}[${i}]`)));
  }
  if (t === "object" && value) {
    const obj = value as Spec;
    for (const [k, sub] of Object.entries(schema.properties ?? {})) {
      if (obj[k] === undefined && sub.default !== undefined) obj[k] = JSON.parse(JSON.stringify(sub.default));
    }
    for (const r of schema.required ?? []) if (obj[r] === undefined) errs.push(`${path ? `${path}.` : ""}${r}: Required value`);
    for (const [k, v] of Object.entries(obj)) {
      const sub = schema.properties?.[k];
      if (sub) errs.push(...schemaErrors(v, sub, path ? `${path}.${k}` : k));
      else if (schema.additionalProperties && typeof schema.additionalProperties === "object") errs.push(...schemaErrors(v, schema.additionalProperties, path ? `${path}.${k}` : k));
    }
  }
  return errs;
}

/** Unknown fields that the API server prunes (and warns about) because the schema doesn't declare them. */
export function unknownFields(value: unknown, schema: Schema | undefined, path: string): string[] {
  if (!schema || schema["x-kubernetes-preserve-unknown-fields"] || typeOf(value) !== "object" || !value) {
    if (Array.isArray(value) && schema?.items) return value.flatMap((v, i) => unknownFields(v, schema.items, `${path}[${i}]`));
    return [];
  }
  const out: string[] = [];
  for (const [k, v] of Object.entries(value as Spec)) {
    const sub = schema.properties?.[k];
    if (!sub) {
      if (!schema.properties || schema.additionalProperties) continue;
      out.push(path ? `${path}.${k}` : k);
    } else out.push(...unknownFields(v, sub, path ? `${path}.${k}` : k));
  }
  return out;
}

/** Validates (and defaults) a custom resource against its CRD version schema; returns warnings for pruned fields. */
export function admitCustomResource(o: K8sObject, crd: K8sObject): string[] {
  const spec = crd.spec as Spec;
  const version = String(o.apiVersion).split("/")[1];
  const v = ((spec.versions as CrdVersion[] | undefined) ?? []).find((x) => x.name === version && x.served !== false);
  if (!v) throw new CrdError(`error: resource mapping not found for name: "${o.metadata.name}" namespace: "${o.metadata.namespace ?? ""}" from "STDIN": no matches for kind "${o.kind}" in version "${o.apiVersion}"\nensure CRDs are installed first`, 404);
  const schema = v.schema?.openAPIV3Schema;
  const body: Spec = { ...o };
  delete body.apiVersion;
  delete body.kind;
  delete body.metadata;
  const rootSchema: Schema = { ...(schema ?? {}), properties: { ...(schema?.properties ?? {}) } };
  delete rootSchema.properties!.apiVersion;
  delete rootSchema.properties!.kind;
  delete rootSchema.properties!.metadata;
  rootSchema.required = (schema?.required ?? []).filter((r) => !["apiVersion", "kind", "metadata"].includes(r));
  const pruned = unknownFields(body, rootSchema, "");
  for (const p of pruned) {
    const parts = p.split(".");
    let cur: unknown = o;
    for (const k of parts.slice(0, -1)) cur = (cur as Spec | undefined)?.[k.replace(/\[\d+\]$/, "")];
    if (cur && typeof cur === "object") delete (cur as Spec)[parts[parts.length - 1]];
  }
  const errs = schemaErrors(o, rootSchema, "");
  if (errs.length) throw new CrdError(`The ${o.kind} "${o.metadata.name}" is invalid: ${errs.length > 1 ? `[${errs.join(", ")}]` : errs[0]}`);
  const warnings = pruned.map((p) => `Warning: unknown field "${p}"`);
  if (v.deprecated) warnings.push(`Warning: ${v.deprecationWarning ?? `${o.apiVersion} ${o.kind} is deprecated`}`);
  return warnings;
}

export function printerColumns(crd: K8sObject, apiVersion?: string): { name: string; type: string; jsonPath: string; priority?: number }[] {
  const spec = crd.spec as Spec;
  const versions = (spec.versions as CrdVersion[] | undefined) ?? [];
  const v = (apiVersion && versions.find((x) => `${spec.group}/${x.name}` === apiVersion)) || versions.find((x) => x.storage) || versions[0];
  return v?.additionalPrinterColumns ?? [];
}
