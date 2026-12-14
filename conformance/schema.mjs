// Minimal JSON Schema (2020-12 subset) validator. Supports only the keywords used by
// crates/core/schemas/v1: type, const, enum, pattern, required, properties,
// additionalProperties, items, oneOf, allOf, if/then, not, local $ref. Unknown keywords that
// constrain values make validate() throw, so a schema change cannot be silently ignored.
const IGNORED = new Set(["$schema", "$id", "title", "description", "$defs"]);
const KNOWN = new Set(["type", "const", "enum", "pattern", "required", "properties", "additionalProperties", "items", "oneOf", "allOf", "if", "then", "not", "$ref"]);

function typeOf(v) {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return Number.isInteger(v) ? "integer" : typeof v;
}
const typeOk = (t, v) => (t === "number" ? typeof v === "number" : typeOf(v) === t || (t === "number" && typeOf(v) === "integer"));
const deepEq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function resolve(ref, root) {
  if (!ref.startsWith("#/")) throw new Error(`unsupported $ref ${ref}`);
  return ref.slice(2).split("/").reduce((n, p) => n[p], root);
}

/** Returns a list of error strings; empty means valid. */
export function validate(schema, value, root = schema, path = "$") {
  for (const k of Object.keys(schema)) {
    if (!IGNORED.has(k) && !KNOWN.has(k)) throw new Error(`unsupported schema keyword: ${k}`);
  }
  const errs = [];
  if (schema.$ref) errs.push(...validate(resolve(schema.$ref, root), value, root, path));
  if ("const" in schema && !deepEq(schema.const, value)) errs.push(`${path}: must equal ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.some((e) => deepEq(e, value))) errs.push(`${path}: not in enum`);
  if (schema.type && !typeOk(schema.type, value)) errs.push(`${path}: expected ${schema.type}`);
  if (schema.pattern && typeof value === "string" && !new RegExp(schema.pattern).test(value)) errs.push(`${path}: does not match pattern`);
  if (typeOf(value) === "object") {
    for (const r of schema.required ?? []) if (!(r in value)) errs.push(`${path}: missing ${r}`);
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(value)) {
      if (k in props) errs.push(...validate(props[k], v, root, `${path}.${k}`));
      else if (schema.additionalProperties === false) errs.push(`${path}: unexpected property ${k}`);
      else if (typeof schema.additionalProperties === "object") errs.push(...validate(schema.additionalProperties, v, root, `${path}.${k}`));
    }
  }
  if (Array.isArray(value) && schema.items) value.forEach((v, i) => errs.push(...validate(schema.items, v, root, `${path}[${i}]`)));
  if (schema.oneOf) {
    const n = schema.oneOf.filter((s) => validate(s, value, root, path).length === 0).length;
    if (n !== 1) errs.push(`${path}: matches ${n} oneOf branches, expected 1`);
  }
  for (const s of schema.allOf ?? []) errs.push(...validate(s, value, root, path));
  if (schema.if && validate(schema.if, value, root, path).length === 0 && schema.then) errs.push(...validate(schema.then, value, root, path));
  if (schema.not && validate(schema.not, value, root, path).length === 0) errs.push(`${path}: matches a forbidden schema`);
  return errs;
}
