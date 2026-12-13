/**
 * Strangler glue (issue #7): generate a Rust crate that exposes one C
 * module's original symbols through `extern "C"`, so the module can be
 * switched from the legacy C objects to Rust at link time while the rest
 * of the program, its header and its tests stay as they are.
 *
 * The header parser accepts a deliberately small subset of C. Anything
 * outside it is rejected with an error naming the declaration; the
 * generator never guesses at semantics it cannot read from the prototype.
 *
 * Subset (see docs/quickstart.md, "Strangler glue"):
 *  - Preprocessor: `#include`, `#pragma once`, an include guard
 *    (`#ifndef X` + `#define X`), object-like `#define NAME value`
 *    (ignored, not exported), and `#ifdef __cplusplus` ... `#endif` blocks
 *    (skipped). Any other conditional or a function-like macro is rejected.
 *  - Opaque structs: `struct tag;` and `typedef struct tag name;`.
 *  - Parameter types:
 *      integer scalars (int, unsigned, short, long, long long and their
 *        unsigned forms, char, signed/unsigned char, int8_t..uint64_t,
 *        size_t, ssize_t);
 *      `const char *s` (not followed by size_t): a NUL-terminated string;
 *      `[const] T *p, size_t n` (T an integer type): a (ptr, len) buffer
 *        (non-const is write-only: the safe API gets `&mut [MaybeUninit<_>]`, so
 *        possibly-uninitialised C output buffers are never read as initialised);
 *      `T *p` (non-const integer T, no length): an out-parameter, written
 *        only on success and never read;
 *      `const T *p` (integer T, no length): one input value, read once;
 *      `[const] struct tag *h` / `[const] name *h`: an opaque handle.
 *  - Return types:
 *      `int`: a status, 0 on success or a negated errno from the
 *        documented set (values travel through out-parameters);
 *        `--value <fn>` marks an `int` function as returning a plain value;
 *      other integer types: a plain value (scalar parameters only, since
 *        there is no error channel for a bad pointer);
 *      `void`: scalar parameters only, or a destructor named with
 *        `--free <fn>` (one handle parameter; NULL is a no-op);
 *      `struct tag *` / `name *`: a constructor returning NULL on error.
 */
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

/** A declaration outside the supported subset, or a malformed header. */
export class ShimError extends Error {}

interface IntInfo {
  /** The Rust type used in the extern signature (core::ffi alias or fixed width). */
  rust: string;
  /** True when the type's alignment is 1 (no alignment check needed). */
  align1: boolean;
}

/** Integer types in the subset, by normalised C spelling. */
const INT_TYPES: Record<string, IntInfo> = {
  char: { rust: "c_char", align1: true },
  "signed char": { rust: "c_schar", align1: true },
  "unsigned char": { rust: "c_uchar", align1: true },
  short: { rust: "c_short", align1: false },
  "short int": { rust: "c_short", align1: false },
  "signed short": { rust: "c_short", align1: false },
  "unsigned short": { rust: "c_ushort", align1: false },
  "unsigned short int": { rust: "c_ushort", align1: false },
  int: { rust: "c_int", align1: false },
  signed: { rust: "c_int", align1: false },
  "signed int": { rust: "c_int", align1: false },
  unsigned: { rust: "c_uint", align1: false },
  "unsigned int": { rust: "c_uint", align1: false },
  long: { rust: "c_long", align1: false },
  "long int": { rust: "c_long", align1: false },
  "signed long": { rust: "c_long", align1: false },
  "unsigned long": { rust: "c_ulong", align1: false },
  "unsigned long int": { rust: "c_ulong", align1: false },
  "long long": { rust: "c_longlong", align1: false },
  "long long int": { rust: "c_longlong", align1: false },
  "signed long long": { rust: "c_longlong", align1: false },
  "unsigned long long": { rust: "c_ulonglong", align1: false },
  "unsigned long long int": { rust: "c_ulonglong", align1: false },
  int8_t: { rust: "i8", align1: true },
  uint8_t: { rust: "u8", align1: true },
  int16_t: { rust: "i16", align1: false },
  uint16_t: { rust: "u16", align1: false },
  int32_t: { rust: "i32", align1: false },
  uint32_t: { rust: "u32", align1: false },
  int64_t: { rust: "i64", align1: false },
  uint64_t: { rust: "u64", align1: false },
  size_t: { rust: "usize", align1: false },
  ssize_t: { rust: "isize", align1: false },
};

const CHAR_TYPES = new Set(["char", "signed char", "unsigned char"]);

/** The documented error-code set: Linux errno values, negated on return. */
export const ERRNO_SET: { variant: string; name: string; value: number; doc: string }[] = [
  { variant: "NoEnt", name: "ENOENT", value: 2, doc: "no such entry" },
  { variant: "Io", name: "EIO", value: 5, doc: "input/output error" },
  { variant: "NoMem", name: "ENOMEM", value: 12, doc: "out of memory" },
  { variant: "Inval", name: "EINVAL", value: 22, doc: "invalid argument; every failed argument check in the shim returns this" },
  { variant: "Range", name: "ERANGE", value: 34, doc: "result out of range (for example, an output buffer too small)" },
  { variant: "NoData", name: "ENODATA", value: 61, doc: "no data available (for example, end of input)" },
  { variant: "Overflow", name: "EOVERFLOW", value: 75, doc: "value too large for the output type" },
  { variant: "IlSeq", name: "EILSEQ", value: 84, doc: "illegal byte sequence" },
];

const RUST_KEYWORDS = new Set(
  (
    "as break const continue crate else enum extern false fn for if impl in let loop match mod move mut pub ref " +
    "return self Self static struct super trait true type unsafe use where while async await dyn abstract become " +
    "box do final macro override priv typeof unsized virtual yield try gen"
  ).split(" "),
);
const UNRAWABLE = new Set(["self", "Self", "super", "crate", "_"]);
const RESERVED_NAMES = new Set(["Errno", "DOCUMENTED_CODES", "safe", "fva_kani_harnesses"]);

/** An opaque struct declared in the header. */
export interface Opaque {
  tag: string;
  /** typedef names that alias `struct tag`. */
  typedefs: string[];
}

export type CType =
  | { kind: "void" }
  | { kind: "int"; c: string; info: IntInfo }
  | { kind: "opaque"; tag: string; spelled: string };

export interface CTypeRef {
  base: CType;
  isConst: boolean;
  pointers: number;
}

export interface CParam {
  name: string;
  type: CTypeRef;
}

export interface CFunction {
  name: string;
  ret: CTypeRef;
  params: CParam[];
  /** The declaration as written (whitespace normalised), for messages and doc comments. */
  decl: string;
}

export interface ParsedHeader {
  file: string;
  opaques: Opaque[];
  functions: CFunction[];
}

function fail(file: string, decl: string, why: string): never {
  const d = decl.replace(/\s+/g, " ").trim();
  throw new ShimError(`${file}: cannot shim \`${d}\`: ${why}`);
}

/** Remove comments, keeping newlines so preprocessor lines stay intact. */
function stripComments(src: string): string {
  let out = "";
  let i = 0;
  while (i < src.length) {
    if (src.startsWith("/*", i)) {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) throw new ShimError("unterminated /* comment");
      out += src.slice(i, end + 2).replace(/[^\n]/g, " ");
      i = end + 2;
    } else if (src.startsWith("//", i)) {
      const end = src.indexOf("\n", i);
      i = end < 0 ? src.length : end;
    } else if (src[i] === '"') {
      const m = /^"(?:[^"\\\n]|\\.)*"/.exec(src.slice(i));
      const lit = m ? m[0] : '"';
      out += lit;
      i += lit.length;
    } else {
      out += src[i];
      i++;
    }
  }
  return out;
}

/** Apply the preprocessor subset; returns the remaining declaration text. */
function preprocess(file: string, src: string): string {
  const lines = stripComments(src).replace(/\\\n/g, " ").split("\n");
  const out: string[] = [];
  // Stack of open conditionals: "guard" (kept) or "cplusplus" (skipped).
  // `wrapper` marks the outermost skipped __cplusplus conditional: an
  // #else/#elif at that depth makes the C branch active for C, so dropping
  // it would silently omit declarations C can see. Nested conditionals
  // inside the skipped region stay skipped wholesale.
  const stack: { kind: "guard" | "cplusplus"; wrapper: boolean }[] = [];
  // Only a VERIFIED outer include guard may be treated as active: it must be
  // the first conditional in the file, before any declaration or #define
  // (comments, #include and #pragma once may precede it), and its macro must
  // not already be defined. An `#ifndef X`/`#define X` pair appearing later
  // (or for an already-defined X) is a feature test in C, not a guard:
  // treating its body as unconditional would export declarations C excludes.
  let seenContent = false;
  let seenConditional = false;
  const definedMacros = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const skipping = stack.some((s) => s.kind === "cplusplus");
    if (!line.startsWith("#")) {
      if (line && !skipping) seenContent = true;
      if (!skipping) out.push(lines[i]);
      continue;
    }
    const d = line.slice(1).trim();
    const word = d.split(/\s+/)[0];
    if (word === "endif") {
      if (!stack.length) fail(file, line, "#endif without a matching conditional");
      stack.pop();
    } else if (word === "ifdef" && /^ifdef\s+__cplusplus$/.test(d)) {
      seenConditional = true;
      stack.push({ kind: "cplusplus", wrapper: !skipping });
    } else if (/^if\s+defined\s*\(\s*__cplusplus\s*\)$/.test(d)) {
      seenConditional = true;
      stack.push({ kind: "cplusplus", wrapper: !skipping });
    } else if (skipping) {
      // Inside a C++-only block everything is skipped, nested conditionals included.
      if ((word === "else" || word === "elif") && stack[stack.length - 1].wrapper) {
        fail(
          file,
          line,
          `#${word} at the #ifdef __cplusplus wrapper: the alternate branch is the active C branch and must not be silently dropped; ` +
            "restructure the header so C declarations are unconditional",
        );
      }
      if (word === "if" || word === "ifdef" || word === "ifndef") {
        seenConditional = true;
        stack.push({ kind: "cplusplus", wrapper: false });
      }
    } else if (word === "ifndef") {
      const name = d.match(/^ifndef\s+([A-Za-z_]\w*)\s*$/)?.[1];
      const next = (lines[i + 1] ?? "").trim();
      const defined = next.match(/^#\s*define\s+([A-Za-z_]\w*)\s*$/)?.[1];
      if (!name || defined !== name || seenContent || seenConditional || definedMacros.has(name)) {
        fail(
          file,
          line,
          "only include guards (#ifndef X followed by #define X) are supported; this #ifndef is not a verified outer " +
            "include guard (it must be the first conditional, before any declaration or #define, with X not already defined); conditional compilation is not evaluated",
        );
      }
      stack.push({ kind: "guard", wrapper: false });
      seenConditional = true;
      seenContent = true;
      definedMacros.add(name);
      i++;
    } else if (word === "include" || (word === "pragma" && /^pragma\s+once$/.test(d))) {
      // Includes are not followed: types must be in the subset by name. These
      // may precede the outer guard without disqualifying it.
    } else if (word === "define") {
      if (/^define\s+[A-Za-z_]\w*\(/.test(d)) {
        fail(file, line, "function-like macros are outside the subset (the shim exports functions only)");
      }
      // Object-like macros are constants; the shim does not export them.
      const macro = d.match(/^define\s+([A-Za-z_]\w*)/)?.[1];
      if (macro) definedMacros.add(macro);
      seenContent = true;
    } else {
      fail(file, line, "preprocessor directive outside the subset (conditional compilation is not evaluated)");
    }
  }
  if (stack.length) throw new ShimError(`${file}: unterminated #if block`);
  return out.join("\n");
}

const TYPE_WORDS = new Set(["int", "long", "short", "char", "unsigned", "signed", "const", "struct", "void", "volatile"]);

/** Parse a type (tokens with no declarator name). */
function parseType(file: string, decl: string, tokens: string[], opaques: Map<string, Opaque>, typedefs: Map<string, string>): CTypeRef {
  let isConst = false;
  let pointers = 0;
  const baseToks: string[] = [];
  for (const t of tokens) {
    if (t === "*") {
      pointers++;
    } else if (t === "const") {
      if (pointers > 0) fail(file, decl, "a const-qualified pointer (`* const`) is outside the subset");
      isConst = true;
    } else if (t === "restrict" || t === "__restrict" || t === "__restrict__") {
      if (pointers === 0) fail(file, decl, "`restrict` applies to pointers only");
    } else if (t === "volatile") {
      fail(file, decl, "`volatile` is outside the subset");
    } else if (pointers > 0) {
      fail(file, decl, `unexpected \`${t}\` after \`*\``);
    } else {
      baseToks.push(t);
    }
  }
  if (pointers > 1) fail(file, decl, "pointers to pointers are outside the subset");
  if (!baseToks.length) fail(file, decl, "missing type");
  let base: CType;
  if (baseToks[0] === "struct") {
    if (baseToks.length !== 2) fail(file, decl, "malformed struct type");
    const tag = baseToks[1];
    if (!opaques.has(tag)) {
      fail(file, decl, `struct ${tag} is not declared in this header (declare it as \`struct ${tag};\` or \`typedef struct ${tag} name;\`)`);
    }
    base = { kind: "opaque", tag, spelled: tag };
  } else if (baseToks.length === 1 && typedefs.has(baseToks[0])) {
    base = { kind: "opaque", tag: typedefs.get(baseToks[0]) as string, spelled: baseToks[0] };
  } else if (baseToks.length === 1 && baseToks[0] === "void") {
    base = { kind: "void" };
  } else {
    const c = baseToks.join(" ");
    const info = INT_TYPES[c];
    if (!info) {
      if (c === "bool" || c === "_Bool") fail(file, decl, "`bool` is outside the subset (use an integer type)");
      if (/float|double/.test(c)) fail(file, decl, "floating-point types are outside the subset");
      fail(file, decl, `type \`${c}\` is outside the subset (integer types, size_t, stdint types and opaque structs only)`);
    }
    base = { kind: "int", c, info };
  }
  if (base.kind === "opaque" && pointers === 0) fail(file, decl, "opaque structs can only be passed by pointer");
  if (base.kind === "void" && pointers > 0) fail(file, decl, "`void *` has no element type; use a typed pointer");
  return { base, isConst, pointers };
}

function tokenize(s: string): string[] {
  return s.match(/[A-Za-z_]\w*|\*|\S/g) ?? [];
}

/**
 * Parse a header into opaque structs and function prototypes. Throws
 * ShimError naming the first declaration outside the subset.
 */
export function parseHeader(src: string, file = "header.h"): ParsedHeader {
  const text = preprocess(file, src);
  const pieces = text.split(";");
  const trailing = pieces.pop() ?? "";
  if (trailing.trim()) fail(file, trailing, "declaration without a terminating `;` (or a block outside the subset)");
  const decls = pieces.map((p) => p.replace(/\s+/g, " ").trim()).filter((p) => p.length);

  const opaques = new Map<string, Opaque>();
  const typedefs = new Map<string, string>();
  const funcDecls: string[] = [];
  for (const d of decls) {
    if (/[{}]/.test(d)) fail(file, d, "struct, union and enum bodies (and any `{ }` block) are outside the subset; only opaque structs are supported");
    let m: RegExpMatchArray | null;
    if ((m = d.match(/^struct ([A-Za-z_]\w*)$/))) {
      if (!opaques.has(m[1])) opaques.set(m[1], { tag: m[1], typedefs: [] });
    } else if ((m = d.match(/^typedef struct ([A-Za-z_]\w*) ([A-Za-z_]\w*)$/))) {
      const o = opaques.get(m[1]) ?? { tag: m[1], typedefs: [] };
      o.typedefs.push(m[2]);
      opaques.set(m[1], o);
      typedefs.set(m[2], m[1]);
    } else if (/^typedef\b/.test(d)) {
      fail(file, d, "only `typedef struct tag name;` (an opaque struct) is supported");
    } else if (/^(enum|union)\b/.test(d)) {
      fail(file, d, "enums and unions are outside the subset");
    } else {
      funcDecls.push(d);
    }
  }

  const functions: CFunction[] = [];
  const seen = new Set<string>();
  for (const d0 of funcDecls) {
    let d = d0;
    if (/^extern "C"/.test(d)) fail(file, d0, "`extern \"C\"` outside an `#ifdef __cplusplus` block");
    if (/^extern\b/.test(d)) d = d.replace(/^extern\s+/, "");
    if (/^(static|inline)\b|__attribute__|__declspec|\b__asm/.test(d)) {
      fail(file, d0, "storage classes, inline functions and attributes are outside the subset");
    }
    const m = d.match(/^([^()]*?)([A-Za-z_]\w*)\s*\(([^()]*)\)$/);
    if (!m) {
      if (!d.includes("(")) fail(file, d0, "variables are outside the subset (functions only)");
      fail(file, d0, "function pointers, macros and nested parentheses are outside the subset");
    }
    const [, retText, name, paramText] = m;
    if (RUST_KEYWORDS.has(name)) fail(file, d0, `function name \`${name}\` is a Rust keyword`);
    if (RESERVED_NAMES.has(name) || name.startsWith("fva_")) fail(file, d0, `\`${name}\` is reserved by the generated shim`);
    if (seen.has(name)) fail(file, d0, `\`${name}\` is declared twice`);
    seen.add(name);
    const ret = parseType(file, d0, tokenize(retText), opaques, typedefs);
    const params: CParam[] = [];
    const pt = paramText.trim();
    if (pt === "") fail(file, d0, "an empty parameter list is unprototyped in C; write `(void)`");
    if (pt !== "void") {
      const parts = pt.split(",").map((p) => p.trim());
      parts.forEach((p, i) => {
        if (p === "...") fail(file, d0, "variadic functions are outside the subset");
        if (/\[/.test(p)) fail(file, d0, `parameter ${i + 1}: array parameters are outside the subset; write a pointer and a size_t length`);
        const toks = tokenize(p);
        const last = toks[toks.length - 1];
        if (!last || last === "*" || TYPE_WORDS.has(last) || INT_TYPES[last] || typedefs.has(last) || toks.length < 2 || (toks.length === 2 && toks[0] === "struct")) {
          fail(file, d0, `parameter ${i + 1} has no name (names are needed for the safe API)`);
        }
        if (!/^[A-Za-z_]\w*$/.test(last)) fail(file, d0, `parameter ${i + 1}: unexpected \`${last}\``);
        if (UNRAWABLE.has(last)) fail(file, d0, `parameter name \`${last}\` cannot be used in Rust`);
        if (last.startsWith("fva_")) fail(file, d0, `parameter name \`${last}\` is reserved by the generated shim`);
        const type = parseType(file, d0, toks.slice(0, -1), opaques, typedefs);
        if (type.base.kind === "void") fail(file, d0, `parameter \`${last}\` has type void`);
        params.push({ name: last, type });
      });
    }
    functions.push({ name, ret, params, decl: d0 + ";" });
  }
  for (const o of opaques.values()) {
    if (RESERVED_NAMES.has(o.tag)) fail(file, `struct ${o.tag}`, `\`${o.tag}\` is reserved by the generated shim`);
  }
  if (!functions.length) throw new ShimError(`${file}: no function prototypes found`);
  return { file, opaques: [...opaques.values()], functions };
}

// ---------------------------------------------------------------------------
// Classification: what each parameter means at the boundary.

export type ParamRole =
  | { role: "scalar"; name: string; rust: string }
  | { role: "cstr"; name: string }
  | { role: "buffer"; name: string; len: string; mut: boolean; elem: IntInfo; char: boolean; cElem: string }
  | { role: "out"; name: string; elem: IntInfo }
  | { role: "in"; name: string; elem: IntInfo }
  | { role: "handle"; name: string; tag: string; spelled: string; mut: boolean };

export type FnKind = "status" | "value" | "void" | "constructor" | "destructor";

export interface ShimFunction {
  name: string;
  decl: string;
  kind: FnKind;
  roles: ParamRole[];
  /** The C-level parameters, for the extern signature. */
  params: CParam[];
  ret: CTypeRef;
}

export interface ShimOptions {
  /** Functions that free a handle (void f(struct T *)). */
  free?: string[];
  /** int-returning functions whose int is a plain value, not a status. */
  value?: string[];
}

function rustIdent(n: string): string {
  return RUST_KEYWORDS.has(n) ? `r#${n}` : n;
}

/** Classify every function; throws ShimError for combinations outside the subset. */
export function classify(h: ParsedHeader, opts: ShimOptions = {}): ShimFunction[] {
  const free = new Set(opts.free ?? []);
  const value = new Set(opts.value ?? []);
  const names = new Set(h.functions.map((f) => f.name));
  for (const n of [...free, ...value]) {
    if (!names.has(n)) throw new ShimError(`${h.file}: --free/--value names \`${n}\`, which the header does not declare`);
  }
  return h.functions.map((f) => {
    const roles: ParamRole[] = [];
    for (let i = 0; i < f.params.length; i++) {
      const p = f.params[i];
      const t = p.type;
      const next = f.params[i + 1];
      const nextIsLen = next && next.type.pointers === 0 && next.type.base.kind === "int" && next.type.base.c === "size_t";
      if (t.pointers === 0) {
        if (t.base.kind !== "int") fail(h.file, f.decl, `parameter \`${p.name}\` is outside the subset`);
        roles.push({ role: "scalar", name: p.name, rust: t.base.info.rust });
      } else if (t.base.kind === "opaque") {
        roles.push({ role: "handle", name: p.name, tag: t.base.tag, spelled: t.base.spelled, mut: !t.isConst });
      } else if (t.base.kind === "int") {
        const isChar = CHAR_TYPES.has(t.base.c);
        if (nextIsLen) {
          roles.push({
            role: "buffer",
            name: p.name,
            len: next.name,
            mut: !t.isConst,
            elem: t.base.info,
            char: t.base.c === "char",
            cElem: t.base.c,
          });
          i++;
        } else if (t.base.c === "char" && t.isConst) {
          roles.push({ role: "cstr", name: p.name });
        } else if (t.base.c === "char" || (isChar && !t.isConst)) {
          fail(h.file, f.decl, `\`${p.name}\` is a writable character pointer with no following size_t capacity (unbounded writes are outside the subset)`);
        } else if (t.isConst) {
          roles.push({ role: "in", name: p.name, elem: t.base.info });
        } else {
          roles.push({ role: "out", name: p.name, elem: t.base.info });
        }
      }
    }
    const hasPointer = roles.some((r) => r.role !== "scalar");
    const outs = roles.filter((r) => r.role === "out");
    let kind: FnKind;
    const r = f.ret;
    if (free.has(f.name)) {
      if (!(r.base.kind === "void" && r.pointers === 0)) fail(h.file, f.decl, "a --free function must return void");
      if (roles.length !== 1 || roles[0].role !== "handle" || !roles[0].mut) {
        fail(h.file, f.decl, "a --free function takes exactly one non-const opaque handle");
      }
      kind = "destructor";
    } else if (r.base.kind === "void") {
      if (hasPointer) {
        fail(h.file, f.decl, "a void function with pointer parameters has no way to report a bad pointer; return int (or name it with --free if it frees a handle)");
      }
      kind = "void";
    } else if (r.base.kind === "opaque") {
      if (r.isConst) fail(h.file, f.decl, "a constructor must return a non-const handle");
      if (outs.length) fail(h.file, f.decl, "a constructor with out-parameters is outside the subset");
      kind = "constructor";
    } else if (r.base.kind === "int" && r.pointers > 0) {
      // An integer *return* is a pointer the C caller expects to dereference;
      // it is neither a scalar status/value nor an opaque handle. (Checking
      // the normalized base alone would misclassify `signed int *f(...)`.)
      fail(h.file, f.decl, "an integer pointer return is outside the subset: return a scalar, void, or an opaque handle");
    } else if (r.base.kind === "int" && r.pointers === 0 && r.base.info.rust === "c_int" && !value.has(f.name)) {
      kind = "status";
    } else {
      if (hasPointer) {
        fail(h.file, f.decl, `returns \`${r.base.c}\` but takes pointer parameters: there is no error channel for a bad pointer; return int (0 or -errno) and use an out-parameter`);
      }
      kind = "value";
    }
    return { name: f.name, decl: f.decl, kind, roles, params: f.params, ret: f.ret };
  });
}

// ---------------------------------------------------------------------------
// Generation.

export interface UnsafeEntry {
  id: string;
  fn: string;
  line: number;
  operation: string;
  justification: string;
  assumed: string;
  harnesses: string[];
}

export interface GeneratedShim {
  /** Files the generator owns; `--check` compares every one of them. */
  files: Record<string, string>;
  /** The initial safe.rs (written only when absent, never compared). */
  safeStub: string;
  unsafeEntries: UnsafeEntry[];
  harnesses: string[];
  functions: ShimFunction[];
}

function camel(tag: string): string {
  const s = tag
    .split(/_+/)
    .filter(Boolean)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join("");
  return /^[A-Za-z]/.test(s) ? s : `T${s}`;
}

/** rustfmt's rule for one-line vs vertical parameter lists (max width 100). */
function signature(indent: string, head: string, params: string[], tail: string): string[] {
  const one = `${indent}${head}(${params.join(", ")})${tail}`;
  if (one.length <= 100) return [one];
  return [`${indent}${head}(`, ...params.map((p) => `${indent}    ${p},`), `${indent})${tail}`];
}

function cPtrType(p: CParam): string {
  const t = p.type;
  const inner = t.base.kind === "opaque" ? t.base.spelled : t.base.kind === "int" ? t.base.info.rust : "c_void";
  if (t.pointers === 0) return inner;
  return `${t.isConst ? "*const" : "*mut"} ${inner}`;
}

function safeElem(r: { elem: IntInfo; char: boolean }): string {
  return r.char ? "u8" : r.elem.rust;
}

function safeSig(f: ShimFunction): { params: string[]; ret: string } {
  const params: string[] = [];
  for (const r of f.roles) {
    const n = rustIdent(r.name);
    switch (r.role) {
      case "scalar":
        params.push(`${n}: ${r.rust}`);
        break;
      case "cstr":
        params.push(`${n}: &[u8]`);
        break;
      case "buffer":
        // A mutable C buffer may be uninitialised on entry (write-only
        // output): expose MaybeUninit so safe code never reads it as
        // initialised. Const buffers stay initialised slices.
        params.push(`${n}: ${r.mut ? `&mut [core::mem::MaybeUninit<${safeElem(r)}>]` : `&[${safeElem(r)}]`}`);
        break;
      case "in":
        params.push(`${n}: ${r.elem.rust}`);
        break;
      case "handle":
        params.push(`${n}: ${r.mut ? "&mut " : "&"}${camel(r.tag)}`);
        break;
      case "out":
        break;
    }
  }
  const outs = f.roles.filter((r): r is Extract<ParamRole, { role: "out" }> => r.role === "out");
  let ret = "";
  if (f.kind === "status") {
    const ok = outs.length === 0 ? "()" : outs.length === 1 ? outs[0].elem.rust : `(${outs.map((o) => o.elem.rust).join(", ")})`;
    ret = ` -> Result<${ok}, Errno>`;
  } else if (f.kind === "value") {
    ret = ` -> ${(f.ret.base as { info: IntInfo }).info.rust}`;
  } else if (f.kind === "constructor") {
    ret = ` -> Result<${camel((f.ret.base as { tag: string }).tag)}, Errno>`;
  }
  return { params, ret };
}

function usedFfiTypes(fns: ShimFunction[], extra: string[]): string[] {
  const s = new Set<string>(extra);
  for (const f of fns) {
    for (const p of f.params) if (p.type.base.kind === "int") s.add(p.type.base.info.rust);
    if (f.ret.base.kind === "int") s.add(f.ret.base.info.rust);
  }
  return [...s].filter((t) => t.startsWith("c_")).sort();
}

/** Generate every file of the shim crate for `module` from a parsed header. */
export function generateShim(h: ParsedHeader, module: string, opts: ShimOptions = {}): GeneratedShim {
  if (!/^[a-z][a-z0-9_]*$/.test(module)) {
    throw new ShimError(`module name \`${module}\` must match [a-z][a-z0-9_]* (it names the crate and the build switches)`);
  }
  const fns = classify(h, opts);
  // Distinct opaque tags must not collapse onto one safe-module struct name
  // (io_state vs io__state both camel-case to IoState): reject before any
  // file is written rather than emitting duplicate/conflicting definitions.
  const camelSeen = new Map<string, string>();
  for (const o of h.opaques) {
    const c = camel(o.tag);
    const prev = camelSeen.get(c);
    if (prev !== undefined && prev !== o.tag) {
      throw new ShimError(`${h.file}: opaque types \`struct ${prev}\` and \`struct ${o.tag}\` both map to \`safe::${c}\`; rename one tag`);
    }
    camelSeen.set(c, o.tag);
    if (c === "Errno") throw new ShimError(`${h.file}: opaque type \`struct ${o.tag}\` maps to \`safe::Errno\`, which the shim reserves`);
  }
  const header = basename(h.file);
  const crate = `fva_shim_${module}`;
  const pkg = `fva-shim-${module}`;
  const M = module.toUpperCase();
  const fail = "Errno::Inval.code()";

  // ---- lib.rs
  const L: string[] = [];
  const entries: UnsafeEntry[] = [];
  const harnessNames: string[] = [];
  const harnessBodies: string[][] = [];
  const kaniAssumes: string[] = [];
  const freeFor = new Map<string, string>();
  const ctorFor = new Map<string, string>();
  for (const f of fns) {
    if (f.kind === "destructor") freeFor.set((f.roles[0] as { tag: string }).tag, f.name);
    if (f.kind === "constructor") ctorFor.set((f.ret.base as { tag: string }).tag, f.name);
  }

  L.push(
    `//! C ABI shim for module \`${module}\`, generated by \`fva shim\` from \`${header}\`.`,
    "//!",
    "//! Do not edit: `fva shim --check` fails when this file drifts from the",
    "//! header. Implement the module in `src/safe.rs`, where `unsafe` is",
    "//! forbidden. Every `unsafe` block below carries an `fva-unsafe:` id that",
    "//! is listed, with its justification and covering Kani harnesses, in",
    "//! `trusted.md`.",
    "//!",
    "//! Error convention: an `int` status is 0 on success or a negated Linux",
    "//! errno from [`DOCUMENTED_CODES`]. Every failed argument check returns",
    "//! `-EINVAL` before any pointer is dereferenced. Out-parameters are",
    "//! written only on success. Constructors return NULL on any error.",
    "#![deny(unsafe_op_in_unsafe_fn)]",
    "#![deny(clippy::undocumented_unsafe_blocks)]",
    "// C names are kept verbatim.",
    "#![allow(non_camel_case_types, non_snake_case)]",
    "",
    "#[cfg(not(all(",
    '    target_os = "linux",',
    "    any(",
    '        target_arch = "x86",',
    '        target_arch = "x86_64",',
    '        target_arch = "aarch64",',
    '        target_arch = "arm",',
    '        target_arch = "riscv32",',
    '        target_arch = "riscv64"',
    "    )",
    ")))]",
    'compile_error!("the error codes in this shim are the asm-generic Linux errno values, which not every Linux ABI uses (for example ENODATA differs on Linux/SPARC); build for a supported Linux target or port the table");',
    "",
    "#[forbid(unsafe_code)]",
    "pub mod safe;",
    "",
  );
  const ffi = usedFfiTypes(fns, ["c_int"]);
  L.push(ffi.length === 1 ? `use core::ffi::${ffi[0]};` : `use core::ffi::{${ffi.join(", ")}};`, "");
  L.push(
    "/// The documented error set. `safe.rs` reports failures with these",
    "/// variants; the shim returns `code()` to C.",
    "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
    "pub enum Errno {",
  );
  for (const e of ERRNO_SET) L.push(`    /// ${e.name} (${e.value}): ${e.doc}.`, `    ${e.variant},`);
  L.push("}", "", "impl Errno {", "    /// Every variant, in declaration order.");
  L.push(`    pub const ALL: [Errno; ${ERRNO_SET.length}] = [`);
  for (const e of ERRNO_SET) L.push(`        Errno::${e.variant},`);
  L.push("    ];", "", "    /// The value returned to C: the negated Linux errno.", "    pub const fn code(self) -> c_int {", "        match self {");
  for (const e of ERRNO_SET) L.push(`            Errno::${e.variant} => -${e.value},`);
  L.push("        }", "    }", "}", "");
  L.push(
    "/// Every value an `int` status in this shim can take: 0 (success) or a",
    "/// negated errno.",
    `pub const DOCUMENTED_CODES: [c_int; ${ERRNO_SET.length + 1}] = [0, ${ERRNO_SET.map((e) => `-${e.value}`).join(", ")}];`,
  );
  // rustfmt wraps the array if it is too long; keep it on one line only when it fits.
  if (L[L.length - 1].length > 100) {
    L.pop();
    L.push(`pub const DOCUMENTED_CODES: [c_int; ${ERRNO_SET.length + 1}] = [`, "    0,");
    for (const e of ERRNO_SET) L.push(`    -${e.value},`);
    L.push("];");
  }

  for (const o of h.opaques) {
    L.push(
      "",
      `/// Opaque C view of \`struct ${o.tag}\`; the Rust value behind it is`,
      `/// \`safe::${camel(o.tag)}\`.`,
      "#[repr(C)]",
      `pub struct ${o.tag} {`,
      "    _opaque: [u8; 0],",
      "}",
    );
    // A typedef spelled like its tag reuses the struct name; an alias would
    // redeclare it. Distinct typedef names (tok/tok_t) still get an alias.
    for (const t of o.typedefs) if (t !== o.tag) L.push("", `/// \`typedef struct ${o.tag} ${t};\``, `pub type ${t} = ${o.tag};`);
  }

  for (const f of fns) {
    const hasPtr = f.params.some((p) => p.type.pointers > 0);
    const failRet = f.kind === "constructor" ? "core::ptr::null_mut()" : fail;
    const cparams = f.params.map((p) => `${rustIdent(p.name)}: ${cPtrType(p)}`);
    let retTy = "";
    if (f.ret.base.kind === "int") retTy = ` -> ${f.ret.base.info.rust}`;
    else if (f.ret.base.kind === "opaque") retTy = ` -> *mut ${f.ret.base.spelled}`;
    L.push("", `/// \`${f.decl}\``);
    if (hasPtr) {
      L.push(
        "///",
        "/// # Safety",
        "///",
        "/// The caller contract is listed per pointer in `trusted.md`; the",
        "/// checks this function makes before dereferencing are proved by the",
        "/// Kani harnesses named there.",
      );
    }
    L.push("#[no_mangle]");
    L.push(...signature("", `pub ${hasPtr ? "unsafe " : ""}extern "C" fn ${f.name}`, cparams, `${retTy} {`));

    // Harness bookkeeping per unsafe block.
    const harnessesFor = new Map<string, string[]>();
    const addHarness = (target: string, suffix: string, body: string[]) => {
      const hn = `${f.name}_${target}_${suffix}`;
      harnessNames.push(hn);
      harnessBodies.push([`    #[kani::proof]`, `    fn ${hn}() {`, ...body, "    }"]);
      const arr = harnessesFor.get(target) ?? [];
      arr.push(hn);
      harnessesFor.set(target, arr);
    };

    // Kani harness argument set-up: `bad` is the parameter under test.
    const harnessCall = (bad: string, how: "null" | "misaligned" | "huge", doc: string): string[] => {
      const body: string[] = [`        // ${doc}`];
      for (let i = 0; i < f.roles.length; i++) {
        const r = f.roles[i];
        const n = rustIdent(r.name);
        if (r.role === "scalar") {
          body.push(`        let ${n}: ${r.rust} = kani::any();`);
          continue;
        }
        const p = f.params.find((q) => q.name === r.name) as CParam;
        const ty = cPtrType(p);
        const nul = ty.startsWith("*mut") ? "core::ptr::null_mut()" : "core::ptr::null()";
        let init: string;
        if (r.name === bad && how === "null") init = nul;
        else if (r.name === bad && how === "misaligned") {
          body.push(`        let fva_aligned: ${ty} = core::ptr::NonNull::dangling().as_ptr();`);
          init = "fva_aligned.wrapping_byte_add(1)";
        }
        else init = "core::ptr::NonNull::dangling().as_ptr()";
        body.push(`        let ${n}: ${ty} = ${init};`);
        if (r.role === "buffer") {
          const ln = rustIdent(r.len);
          body.push(`        let ${ln}: usize = kani::any();`);
          if (r.name === bad && how === "null") {
            body.push(`        kani::assume(${ln} > 0);`);
            kaniAssumes.push(`\`${f.name}_${r.name}_null_with_len\`: \`${r.len} > 0\` (a null pointer with length 0 is a valid empty buffer, not an error)`);
          } else if (r.name === bad && how === "huge") {
            body.push(`        kani::assume(${ln} > isize::MAX as usize / core::mem::size_of::<${safeElem(r)}>());`);
            kaniAssumes.push(`\`${f.name}_${r.name}_len_too_large\`: \`${r.len}\` exceeds what a Rust slice may span`);
          }
        }
      }
      const args = f.params.map((p) => rustIdent(p.name));
      body.push(
        "        // fva-unsafe(kani-only): the call under test. No pointer here may be",
        "        // dereferenced; Kani fails the harness if the shim does.",
        "        // SAFETY: see above.",
      );
      const call = `        let fva_rc = unsafe { super::${f.name}(${args.join(", ")}) };`;
      if (call.length <= 100) body.push(call);
      else body.push(`        let fva_rc = unsafe {`, `            super::${f.name}(`, ...args.map((a) => `                ${a},`), "            )", "        };");
      if (f.kind === "constructor") body.push("        assert!(fva_rc.is_null());");
      else if (f.kind === "destructor") body.push("        let _ = fva_rc;");
      else body.push("        assert_eq!(fva_rc, Errno::Inval.code());");
      return body;
    };

    // 1. Argument checks: every one runs before any dereference.
    if (f.kind === "destructor") {
      const r = f.roles[0];
      const n = rustIdent(r.name);
      L.push(`    if ${n}.is_null() {`, "        return;", "    }");
      const id = `${module}.${f.name}.${r.name}`;
      L.push(`    // fva-unsafe: ${id}`);
      const line = L.length;
      L.push(
        `    // SAFETY: \`${r.name}\` is non-null (checked above). Caller contract: it was`,
        `    // returned by this module's constructor and is not used again.`,
        `    drop(unsafe { Box::from_raw(${n}.cast::<safe::${camel((r as { tag: string }).tag)}>()) });`,
        "}",
      );
      addHarness(r.name, "null_is_noop", [
        `        // \`${f.name}(NULL)\` is a no-op, like free(NULL).`,
        `        // fva-unsafe(kani-only): the call under test with a null handle.`,
        "        // SAFETY: see above.",
        `        unsafe { super::${f.name}(core::ptr::null_mut()) };`,
      ]);
      entries.push({
        id,
        fn: f.name,
        line,
        operation: "`Box::from_raw` (takes back and drops the handle)",
        justification: "NULL returns before this block; the handle is the `Box` the constructor leaked.",
        assumed: `the pointer was returned by \`${ctorFor.get((r as { tag: string }).tag) ?? "this module's constructor"}\` and is freed at most once`,
        harnesses: harnessesFor.get(r.name) ?? [],
      });
      continue;
    }

    for (const r of f.roles) {
      if (r.role === "scalar") continue;
      const n = rustIdent(r.name);
      if (r.role === "buffer") {
        const ln = rustIdent(r.len);
        L.push(`    if ${n}.is_null() && ${ln} != 0 {`, `        return ${failRet};`, "    }");
        L.push(`    if ${ln} > isize::MAX as usize / core::mem::size_of::<${safeElem(r)}>() {`, `        return ${failRet};`, "    }");
        if (!r.elem.align1) L.push(`    if !${n}.is_null() && !${n}.is_aligned() {`, `        return ${failRet};`, "    }");
      } else {
        L.push(`    if ${n}.is_null() {`, `        return ${failRet};`, "    }");
        if ((r.role === "out" || r.role === "in") && !r.elem.align1) {
          L.push(`    if !${n}.is_aligned() {`, `        return ${failRet};`, "    }");
        }
      }
    }

    // 1b. Aliased handles: two parameters naming the same live handle must
    // not become overlapping references when at least one is &mut. Distinct
    // handles and shared+shared pairs keep the current behaviour.
    const handleRoles = f.roles.filter((r): r is Extract<ParamRole, { role: "handle" }> => r.role === "handle");
    for (let i = 0; i < handleRoles.length; i++) {
      for (let j = i + 1; j < handleRoles.length; j++) {
        const a = handleRoles[i];
        const b = handleRoles[j];
        if (!a.mut && !b.mut) continue;
        L.push(`    if ${rustIdent(a.name)} as *const u8 == ${rustIdent(b.name)} as *const u8 {`, `        return ${failRet};`, "    }");
      }
    }

    // 2. Conversions (the unsafe blocks), in parameter order.
    for (const r of f.roles) {
      if (r.role === "scalar" || r.role === "out") continue;
      const n = rustIdent(r.name);
      const id = `${module}.${f.name}.${r.name}`;
      if (r.role === "handle") {
        const T = camel(r.tag);
        L.push(`    // fva-unsafe: ${id}`);
        const line = L.length;
        L.push(
          `    // SAFETY: \`${r.name}\` is non-null (checked above). Caller contract: it came`,
          "    // from this module's constructor, has not been freed, is not in use",
          "    // by another call, and does not alias another handle argument of this call.",
          `    let ${n} = unsafe { ${r.mut ? "&mut " : "&"}*${n}.cast::<safe::${T}>() };`,
        );
        addHarness(r.name, "null", harnessCall(r.name, "null", `A null \`${r.name}\` is rejected before anything is dereferenced.`));
        entries.push({
          id,
          fn: f.name,
          line,
          operation: `\`${r.mut ? "&mut " : "&"}*\` (handle to \`safe::${T}\`)`,
          justification: "NULL is rejected before this block; a non-null handle points to the value the constructor boxed.",
          assumed: `the handle came from \`${ctorFor.get(r.tag) ?? "this module's constructor"}\`, has not been freed${freeFor.has(r.tag) ? ` with \`${freeFor.get(r.tag)}\`` : ""}, is not used by another call at the same time${r.mut ? ", and does not alias another handle argument passed to the same call" : ""}`,
          harnesses: harnessesFor.get(r.name) ?? [],
        });
      } else if (r.role === "cstr") {
        L.push(`    // fva-unsafe: ${id}`);
        const line = L.length;
        L.push(
          `    // SAFETY: \`${r.name}\` is non-null (checked above). Caller contract: it`,
          "    // points to a NUL-terminated string that outlives this call.",
          `    let ${n} = unsafe { core::ffi::CStr::from_ptr(${n}) }.to_bytes();`,
        );
        addHarness(r.name, "null", harnessCall(r.name, "null", `A null \`${r.name}\` is rejected before anything is dereferenced.`));
        entries.push({
          id,
          fn: f.name,
          line,
          operation: "`CStr::from_ptr` (reads up to the NUL)",
          justification: "NULL is rejected before this block.",
          assumed: "the pointer refers to a NUL-terminated string, readable up to and including the NUL, not modified during the call",
          harnesses: harnessesFor.get(r.name) ?? [],
        });
      } else if (r.role === "in") {
        L.push(`    // fva-unsafe: ${id}`);
        const line = L.length;
        L.push(
          `    // SAFETY: \`${r.name}\` is non-null${r.elem.align1 ? "" : " and aligned"} (checked above). Caller contract: it`,
          "    // points to one readable value.",
          `    let ${n} = unsafe { ${n}.read() };`,
        );
        addHarness(r.name, "null", harnessCall(r.name, "null", `A null \`${r.name}\` is rejected before anything is dereferenced.`));
        if (!r.elem.align1) addHarness(r.name, "misaligned", harnessCall(r.name, "misaligned", `A misaligned \`${r.name}\` is rejected before anything is dereferenced.`));
        entries.push({
          id,
          fn: f.name,
          line,
          operation: "`read` (one input value)",
          justification: `NULL${r.elem.align1 ? " is" : " and misaligned pointers are"} rejected before this block.`,
          assumed: "the pointer refers to one readable, initialised value",
          harnesses: harnessesFor.get(r.name) ?? [],
        });
      } else if (r.role === "buffer") {
        const ln = rustIdent(r.len);
        const E = safeElem(r);
        // Mutable buffers may hold uninitialised bytes: build a MaybeUninit
        // slice (valid over uninitialised memory) instead of an initialised
        // &mut [T], which from_raw_parts_mut would require to be valid already.
        const cast = r.mut ? `.cast::<core::mem::MaybeUninit<${E}>>()` : r.char ? `.cast::<u8>()` : "";
        const sliceTy = r.mut ? `&mut [core::mem::MaybeUninit<${E}>]` : `&[${E}]`;
        L.push(`    let ${n}: ${sliceTy} = if ${ln} == 0 {`, `        ${r.mut ? "&mut " : "&"}[]`, "    } else {");
        L.push(`        // fva-unsafe: ${id}`);
        const line = L.length;
        L.push(
          `        // SAFETY: \`${r.name}\` is non-null (NULL with a non-zero length is rejected`,
          `        // above)${r.elem.align1 ? "" : ", aligned"} and \`${r.len}\` elements fit in isize::MAX bytes.`,
          ...(r.mut
            ? ["        // The elements may be uninitialised: a MaybeUninit slice is valid over them."]
            : []),
          `        // Caller contract: \`${r.name}\` points to \`${r.len}\` ${r.mut ? "writable (possibly uninitialised)" : "readable"} elements, not`,
          "        // aliased by another buffer or out-parameter of this call.",
        );
        // rustfmt would wrap the unsafe block once the line exceeds 100 cols; emit that form directly.
        const unsafeBody = `core::slice::${r.mut ? "from_raw_parts_mut" : "from_raw_parts"}(${n}${cast}, ${ln})`;
        const unsafeOne = `        unsafe { ${unsafeBody} }`;
        if (unsafeOne.length <= 100) L.push(unsafeOne);
        else L.push("        unsafe {", `            ${unsafeBody}`, "        }");
        L.push("    };");
        addHarness(r.name, "null_with_len", harnessCall(r.name, "null", `A null \`${r.name}\` with a non-zero \`${r.len}\` is rejected (ptr/len mismatch).`));
        addHarness(r.name, "len_too_large", harnessCall(r.name, "huge", `A \`${r.len}\` larger than a Rust slice may span is rejected.`));
        if (!r.elem.align1) addHarness(r.name, "misaligned", harnessCall(r.name, "misaligned", `A misaligned \`${r.name}\` is rejected before anything is dereferenced.`));
        entries.push({
          id,
          fn: f.name,
          line,
          operation: `\`slice::${r.mut ? "from_raw_parts_mut" : "from_raw_parts"}\` (${r.cElem} buffer of length \`${r.len}\`)`,
          justification: `Length 0 never reaches this block; NULL with a non-zero length${r.elem.align1 ? " and" : ","} a length beyond isize::MAX bytes${r.elem.align1 ? "" : " and a misaligned pointer"} are rejected before it.`,
          assumed: `\`${r.name}\` points to \`${r.len}\` ${r.mut ? "writable (possibly uninitialised; safe code receives MaybeUninit and must write before reading)" : "readable, initialised"} elements that no other buffer or out-parameter of the call overlaps`,
          harnesses: harnessesFor.get(r.name) ?? [],
        });
      }
    }
    // Out-parameter harnesses (their unsafe blocks come after the call).
    for (const r of f.roles) {
      if (r.role !== "out") continue;
      addHarness(r.name, "null", harnessCall(r.name, "null", `A null \`${r.name}\` is rejected before anything is dereferenced.`));
      if (!r.elem.align1) addHarness(r.name, "misaligned", harnessCall(r.name, "misaligned", `A misaligned \`${r.name}\` is rejected before anything is dereferenced.`));
    }

    // 3. The call into safe.rs.
    const args = f.roles.filter((r) => r.role !== "out").map((r) => rustIdent(r.name));
    const callArgs = args.join(", ");
    const callLines = (prefix: string, suffix: string): string[] => {
      const one = `    ${prefix}safe::${f.name}(${callArgs})${suffix}`;
      if (one.length <= 100 && callArgs.length <= 60) return [one];
      return [`    ${prefix}safe::${f.name}(`, ...args.map((a) => `        ${a},`), `    )${suffix}`];
    };
    if (f.kind === "value" || f.kind === "void") {
      L.push(...callLines("", ""));
    } else if (f.kind === "constructor") {
      L.push(...callLines("match ", " {"));
      // Fallible allocation (Box::try_new is unstable): allocate by hand; on
      // failure drop the prepared value and return NULL, as the C contract
      // requires, instead of aborting inside Box::new.
      const safeTy = camel((f.ret.base as { tag: string }).tag);
      const spelled = (f.ret.base as { spelled: string }).spelled;
      const allocId = `${module}.${f.name}.alloc`;
      const writeId = `${module}.${f.name}.handle`;
      L.push("        Ok(fva_v) => {");
      L.push(`            let fva_layout = core::alloc::Layout::new::<safe::${safeTy}>();`);
      L.push("            let fva_p = if fva_layout.size() == 0 {", "                core::ptr::NonNull::<u8>::dangling().as_ptr()", "            } else {");
      L.push(`                // fva-unsafe: ${allocId}`);
      const allocLine = L.length;
      L.push(
        "                // SAFETY: this branch has a nonzero layout (alloc requires",
        "                // one; the zero-sized branch above uses a dangling pointer,",
        "                // valid for writing a ZST and for the destructor's Box).",
        "                // alloc returns suitably aligned memory or null; on null",
        "                // the value is dropped (released) and NULL returned below.",
        "                unsafe { std::alloc::alloc(fva_layout) }",
        "            };",
        "            if fva_p.is_null() {",
        "                drop(fva_v);",
        "                core::ptr::null_mut()",
        "            } else {",
        `                // fva-unsafe: ${writeId}`,
      );
      const writeLine = L.length;
      L.push(
        `                // SAFETY: fva_p is the non-null allocation above (or the`,
        `                // dangling pointer for a zero-sized value), sized and aligned`,
        `                // for safe::${safeTy}; writing moves the value into it.`,
        `                unsafe { core::ptr::write(fva_p.cast::<safe::${safeTy}>(), fva_v) };`,
        `                fva_p.cast::<${spelled}>()`,
        "            }",
        "        }",
        "        Err(_) => core::ptr::null_mut(),",
        "    }",
      );
      const ctorHarnesses = [...harnessesFor.values()].flat();
      entries.push({
        id: allocId,
        fn: f.name,
        line: allocLine,
        operation: "`alloc` (fallible handle allocation)",
        justification: "Zero-sized values take the dangling-pointer branch and never reach alloc; otherwise allocation failure drops the prepared value and returns NULL, and the write below runs only on a non-null allocation.",
        assumed: "the global allocator honours `Layout` (the same contract `Box` relies on)",
        harnesses: ctorHarnesses,
      });
      entries.push({
        id: writeId,
        fn: f.name,
        line: writeLine,
        operation: "`ptr::write` (handle value into its allocation)",
        justification: "NULL is handled above; size and alignment come from `Layout::new` for the safe value type.",
        assumed: "the allocation is exclusively owned here and not aliased",
        harnesses: ctorHarnesses,
      });
    } else {
      const outs = f.roles.filter((r): r is Extract<ParamRole, { role: "out" }> => r.role === "out");
      L.push(...callLines("match ", " {"));
      if (!outs.length) {
        L.push("        Ok(()) => 0,");
      } else {
        const binds = outs.map((_, i) => (outs.length === 1 ? "fva_v" : `fva_v${i}`));
        L.push(`        Ok(${outs.length === 1 ? binds[0] : `(${binds.join(", ")})`}) => {`);
        outs.forEach((r, i) => {
          const id = `${module}.${f.name}.${r.name}`;
          L.push(`            // fva-unsafe: ${id}`);
          const line = L.length;
          L.push(
            `            // SAFETY: \`${r.name}\` is non-null${r.elem.align1 ? "" : " and aligned"} (checked above). Caller`,
            "            // contract: it points to one writable value.",
            `            unsafe { ${rustIdent(r.name)}.write(${binds[i]}) };`,
          );
          entries.push({
            id,
            fn: f.name,
            line,
            operation: "`write` (out-parameter, on success only)",
            justification: `NULL${r.elem.align1 ? " is" : " and misaligned pointers are"} rejected before the call into safe.rs.`,
            assumed: "the pointer refers to one writable value that no buffer of the call overlaps",
            harnesses: harnessesFor.get(r.name) ?? [],
          });
        });
        L.push("            0", "        }");
      }
      L.push("        Err(fva_e) => fva_e.code(),", "    }");
    }
    L.push("}");
  }

  // Kani harnesses.
  L.push(
    "",
    "/// Kani harnesses for the shim itself: argument checks happen before any",
    "/// dereference, and every `Errno` maps into the documented code set.",
    "/// They do not verify `safe.rs`; that is the provers' job on the safe API.",
    "#[cfg(kani)]",
    "mod fva_kani_harnesses {",
    "    use super::*;",
    "",
    "    /// Every `Errno` variant maps to a negative code in `DOCUMENTED_CODES`.",
    "    #[kani::proof]",
    "    fn errno_codes_documented() {",
    "        let fva_i: usize = kani::any();",
    "        kani::assume(fva_i < Errno::ALL.len());",
    "        let fva_code = Errno::ALL[fva_i].code();",
    "        assert!(matches!(",
    "            fva_code,",
    `            ${ERRNO_SET.map((e) => `-${e.value}`).join(" | ")}`,
    "        ));",
    "        assert!(fva_code < 0);",
    "    }",
  );
  harnessNames.unshift("errno_codes_documented");
  kaniAssumes.unshift("`errno_codes_documented`: the index is in range of `Errno::ALL`");
  for (const b of harnessBodies) L.push("", ...b);
  L.push("}", "");
  const libRs = L.join("\n");
  // Unused-import guard: the c_* aliases used only by harnesses are imported by `use super::*`.

  // ---- safe.rs (initial stubs only)
  const S: string[] = [
    `//! Safe implementation of module \`${module}\`: the part you (or an agent)`,
    "//! write and the provers check. `fva shim` generated these stubs once and",
    "//! never overwrites this file. `unsafe` is forbidden here (see",
    "//! `#[forbid(unsafe_code)]` on `mod safe` in lib.rs).",
    "// Remove once every stub is implemented.",
    "#![allow(unused_variables)]",
    "",
  ];
  const needsErrno = fns.some((f) => f.kind === "status" || f.kind === "constructor");
  // Collect FFI imports from the structured types in the safe signature,
  // never from its text: a parameter merely named c_count is not a type.
  const safeFfi = new Set<string>();
  const addFfi = (t: string): void => {
    if (t.startsWith("c_")) safeFfi.add(t);
  };
  for (const f of fns) {
    if (f.kind === "destructor") continue;
    for (const r of f.roles) {
      if (r.role === "scalar") addFfi(r.rust);
      else if (r.role === "in" || r.role === "out") addFfi(r.elem.rust);
      else if (r.role === "buffer") addFfi(safeElem(r));
    }
    if (f.kind === "value") addFfi((f.ret.base as { info: IntInfo }).info.rust);
    else if (f.kind === "status") {
      for (const r of f.roles) if (r.role === "out") addFfi(r.elem.rust);
    }
  }
  if (needsErrno) S.push("use crate::Errno;");
  const sf = [...safeFfi].sort();
  if (sf.length) S.push(sf.length === 1 ? `use core::ffi::${sf[0]};` : `use core::ffi::{${sf.join(", ")}};`);
  if (needsErrno || sf.length) S.push("");
  for (const o of h.opaques) {
    S.push(`/// The Rust value behind \`struct ${o.tag}\` (boxed by the shim).`, `pub struct ${camel(o.tag)} {}`, "");
  }
  for (const f of fns) {
    if (f.kind === "destructor") continue;
    const sig = safeSig(f);
    S.push(`/// \`${f.decl}\``);
    S.push(...signature("", `pub fn ${f.name}`, sig.params, `${sig.ret} {`));
    S.push(`    todo!("${f.name}")`, "}", "");
  }
  const safeStub = S.join("\n").replace(/\n+$/, "\n");

  // ---- trusted.md
  const T: string[] = [
    `# Trusted register: ${module} shim`,
    "",
    `Generated by \`fva shim\` from \`${header}\`. Do not edit: \`fva shim --check\``,
    "fails when this file drifts from the header.",
    "",
    "Every `unsafe` block of the shim is in `src/lib.rs` and listed below.",
    "`src/safe.rs` is compiled with `#[forbid(unsafe_code)]`.",
    "",
    "What the Kani harnesses prove: each argument check runs before any",
    "dereference and returns the documented code (or NULL from a",
    "constructor), so a null, misaligned or over-long argument never",
    "reaches an unsafe block; every `Errno` variant maps into",
    "`DOCUMENTED_CODES`.",
    "",
    "What they do not prove: that a non-null pointer from C is valid. That",
    "is the caller contract in the \"Assumed\" column. It is assumed, not",
    "checked, and should be covered by the module's tests (both",
    "implementations, same results).",
    "",
    "## Unsafe blocks",
    "",
    "| Id | Location | Operation | Justification | Assumed (caller contract) | Kani harnesses |",
    "| --- | --- | --- | --- | --- | --- |",
  ];
  if (!entries.length) T.push("| (none) | | | | | |");
  for (const e of entries) {
    T.push(
      `| \`${e.id}\` | \`src/lib.rs:${e.line}\` | ${e.operation} | ${e.justification} | ${e.assumed} | ${e.harnesses.map((x) => `\`${x}\``).join(", ") || "(none)"} |`,
    );
  }
  T.push(
    "",
    "## Verification-only unsafe",
    "",
    "Each harness calls the shim inside one `unsafe` block tagged",
    "`fva-unsafe(kani-only)`. These compile only under `cfg(kani)` and are",
    "not part of the library.",
    "",
    "## Assumptions in harnesses (`kani::assume`)",
    "",
    ...kaniAssumes.map((a) => `- ${a}`),
    "",
    "## Harnesses",
    "",
    ...harnessNames.map((n) => `- \`${n}\``),
    "",
    "Run them with `cargo kani` in this directory (needs Kani).",
    "",
  );
  const trusted = T.join("\n");

  // ---- Cargo.toml
  const cargo = [
    `# Generated by \`fva shim\` for module \`${module}\`; \`fva shim --check\` fails if`,
    "# this drifts. No dependencies.",
    "[package]",
    `name = "${pkg}"`,
    'version = "0.1.0"',
    'edition = "2021"',
    "publish = false",
    "",
    "[lib]",
    `name = "${crate}"`,
    'path = "src/lib.rs"',
    'crate-type = ["staticlib", "rlib"]',
    "",
    "[dependencies]",
    "",
    "[lints.rust]",
    'unexpected_cfgs = { level = "warn", check-cfg = ["cfg(kani)"] }',
    "",
    "# A panic must never unwind into C.",
    "[profile.dev]",
    'panic = "abort"',
    "",
    "[profile.release]",
    'panic = "abort"',
    "",
    "# Standalone: not a member of any enclosing workspace.",
    "[workspace]",
    "",
  ].join("\n");

  // ---- cbindgen.toml
  const cbindgen = [
    `# For users who have cbindgen (FVA does not run it). From this directory:`,
    `#   cbindgen --config cbindgen.toml --output ${module}.cbindgen.h`,
    `# then compare the prototypes with ${header}. \`fva shim --check\` keeps`,
    "# lib.rs in step with the header without cbindgen.",
    'language = "C"',
    `include_guard = "FVA_SHIM_${M}_H"`,
    'sys_includes = ["stddef.h", "stdint.h"]',
    "no_includes = true",
    "usize_is_size_t = true",
    'style = "both"',
    "",
    "[export]",
    'exclude = ["Errno", "DOCUMENTED_CODES"]',
    "",
  ].join("\n");

  // ---- Make fragment
  const lib = `lib${crate}.a`;
  const mk = [
    `# Link-time switch for module ${module}. Generated by \`fva shim\`; do not`,
    "# edit (`fva shim --check` fails on drift).",
    "#",
    `# Before including: set ${M}_C_OBJS to the legacy object files.`,
    "# Also set .DEFAULT_GOAL (for example `.DEFAULT_GOAL := all`) BEFORE",
    "# including this fragment: in Rust mode the phony archive rule below",
    "# would otherwise become the default goal.",
    `# After including: link $(${M}_OBJS) and $(${M}_LDLIBS).`,
    `# Select the implementation with IMPL_${M}=c (default) or IMPL_${M}=rust.`,
    `IMPL_${M} ?= c`,
    `FVA_SHIM_${M}_DIR := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))`,
    `FVA_SHIM_${M}_TARGET ?= $(FVA_SHIM_${M}_DIR)/target`,
    `# Cargo puts the archive under <target>/release/, or <target>/<triple>/release/`,
    "# when CARGO_BUILD_TARGET is set; mirror that here.",
    `FVA_SHIM_${M}_LIB := $(FVA_SHIM_${M}_TARGET)/$(if $(CARGO_BUILD_TARGET),$(CARGO_BUILD_TARGET)/)release/${lib}`,
    "CARGO ?= cargo",
    "",
    `ifeq ($(IMPL_${M}),rust)`,
    `${M}_OBJS := $(FVA_SHIM_${M}_LIB)`,
    "# The Rust standard library's native dependencies on Linux.",
    `${M}_LDLIBS := -lgcc_s -lutil -lrt -lpthread -lm -ldl`,
    "# Phony so cargo, not make, decides whether the library is up to date.",
    `.PHONY: $(FVA_SHIM_${M}_LIB)`,
    `$(FVA_SHIM_${M}_LIB):`,
    `\t$(CARGO) build --release --manifest-path $(FVA_SHIM_${M}_DIR)/Cargo.toml --target-dir $(FVA_SHIM_${M}_TARGET) $(if $(CARGO_BUILD_TARGET),--target $(CARGO_BUILD_TARGET))`,
    `else ifeq ($(IMPL_${M}),c)`,
    `${M}_OBJS := $(${M}_C_OBJS)`,
    `${M}_LDLIBS :=`,
    "else",
    `$(error IMPL_${M} must be c or rust, not '$(IMPL_${M})')`,
    "endif",
    "",
  ].join("\n");

  // ---- CMake fragment
  const cm = [
    `# Link-time switch for module ${module}. Generated by \`fva shim\`; do not`,
    "# edit (`fva shim --check` fails on drift).",
    "#",
    `# Before include(): set ${M}_C_SOURCES (and optionally ${M}_C_INCLUDE_DIRS)`,
    `# to the legacy sources. Link the target fva_${module}.`,
    `option(FVA_${M}_RUST "Link the Rust implementation of module ${module}" OFF)`,
    "",
    `if(FVA_${M}_RUST)`,
    "  find_program(FVA_CARGO cargo REQUIRED)",
    `  set(FVA_SHIM_${M}_TARGET "\${CMAKE_CURRENT_BINARY_DIR}/fva-shim-${module}")`,
    "  # Cargo puts the archive under <target>/release/, or <target>/<triple>/release/",
    "  # when CARGO_BUILD_TARGET is set (variable or environment); mirror that here.",
    `  if(DEFINED CARGO_BUILD_TARGET AND NOT CARGO_BUILD_TARGET STREQUAL "")`,
    `    set(FVA_SHIM_${M}_TRIPLE "\${CARGO_BUILD_TARGET}")`,
    `  elseif(DEFINED ENV{CARGO_BUILD_TARGET} AND NOT "$ENV{CARGO_BUILD_TARGET}" STREQUAL "")`,
    `    set(FVA_SHIM_${M}_TRIPLE "$ENV{CARGO_BUILD_TARGET}")`,
    "  else()",
    `    set(FVA_SHIM_${M}_TRIPLE "")`,
    "  endif()",
    `  if(FVA_SHIM_${M}_TRIPLE)`,
    `    set(FVA_SHIM_${M}_LIB "\${FVA_SHIM_${M}_TARGET}/\${FVA_SHIM_${M}_TRIPLE}/release/${lib}")`,
    "  else()",
    `    set(FVA_SHIM_${M}_LIB "\${FVA_SHIM_${M}_TARGET}/release/${lib}")`,
    "  endif()",
    `  set(FVA_SHIM_${M}_CARGO_ARGS --release --manifest-path "\${CMAKE_CURRENT_LIST_DIR}/Cargo.toml" --target-dir "\${FVA_SHIM_${M}_TARGET}")`,
    `  if(FVA_SHIM_${M}_TRIPLE)`,
    `    list(APPEND FVA_SHIM_${M}_CARGO_ARGS --target "\${FVA_SHIM_${M}_TRIPLE}")`,
    "  endif()",
    `  add_custom_target(fva_shim_${module}_build`,
    `    COMMAND "\${FVA_CARGO}" build \${FVA_SHIM_${M}_CARGO_ARGS}`,
    `    BYPRODUCTS "\${FVA_SHIM_${M}_LIB}"`,
    "    VERBATIM)",
    `  add_library(fva_${module} STATIC IMPORTED GLOBAL)`,
    `  set_target_properties(fva_${module} PROPERTIES`,
    `    IMPORTED_LOCATION "\${FVA_SHIM_${M}_LIB}"`,
    '    INTERFACE_LINK_LIBRARIES "gcc_s;util;rt;pthread;m;dl")',
    `  add_dependencies(fva_${module} fva_shim_${module}_build)`,
    "else()",
    `  if(NOT DEFINED ${M}_C_SOURCES)`,
    `    message(FATAL_ERROR "set ${M}_C_SOURCES before including fva-shim.cmake")`,
    "  endif()",
    `  add_library(fva_${module} STATIC \${${M}_C_SOURCES})`,
    `  if(DEFINED ${M}_C_INCLUDE_DIRS)`,
    `    target_include_directories(fva_${module} PRIVATE \${${M}_C_INCLUDE_DIRS})`,
    "  endif()",
    "endif()",
    "",
  ].join("\n");

  return {
    files: {
      "Cargo.toml": cargo,
      "src/lib.rs": libRs,
      "trusted.md": trusted,
      "cbindgen.toml": cbindgen,
      "fva-shim.mk": mk,
      "fva-shim.cmake": cm,
    },
    safeStub,
    unsafeEntries: entries,
    harnesses: harnessNames,
    functions: fns,
  };
}

// ---------------------------------------------------------------------------
// Write and check.

export interface ShimWriteResult {
  written: string[];
  safeKept: boolean;
}

/** Write the generated files; safe.rs only when it does not exist yet. */
export function writeShim(outDir: string, g: GeneratedShim): ShimWriteResult {
  const written: string[] = [];
  for (const [rel, content] of Object.entries(g.files)) {
    const p = join(outDir, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
    written.push(rel);
  }
  const safe = join(outDir, "src", "safe.rs");
  mkdirSync(dirname(safe), { recursive: true });
  try {
    // Exclusive create: a safe.rs appearing concurrently is kept, never truncated.
    writeFileSync(safe, g.safeStub, { flag: "wx" });
    written.push("src/safe.rs");
    return { written, safeKept: false };
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return { written, safeKept: true };
    throw e;
  }
}

export interface ShimDrift {
  file: string;
  problem: "missing" | "differs" | "invalid";
  /** First differing line (1-based), when the file differs. */
  line?: number;
  expected?: string;
  actual?: string;
}

/** Compare the generated files with what is on disk. safe.rs must exist; its content is yours. */
export function checkShim(outDir: string, g: GeneratedShim): ShimDrift[] {
  const drift: ShimDrift[] = [];
  for (const [rel, content] of Object.entries(g.files)) {
    const p = join(outDir, rel);
    if (!existsSync(p)) {
      drift.push({ file: rel, problem: "missing" });
      continue;
    }
    const actual = readFileSync(p, "utf-8");
    if (actual !== content) {
      const a = actual.split("\n");
      const e = content.split("\n");
      let i = 0;
      while (i < Math.max(a.length, e.length) && a[i] === e[i]) i++;
      drift.push({ file: rel, problem: "differs", line: i + 1, expected: e[i] ?? "(end of file)", actual: a[i] ?? "(end of file)" });
    }
  }
  // safe.rs is the user's (content is never compared), but it must be a
  // regular file Cargo can compile: a directory there is not "in sync".
  const safePath = join(outDir, "src", "safe.rs");
  try {
    if (!statSync(safePath).isFile()) drift.push({ file: "src/safe.rs", problem: "invalid" });
  } catch {
    drift.push({ file: "src/safe.rs", problem: "missing" });
  }
  return drift;
}

/** Collect every value of a repeatable flag; values may also be comma-separated. */
function repeated(argv: string[], flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < argv.length - 1; i++) {
    if (argv[i] === flag) out.push(...argv[i + 1].split(",").filter(Boolean));
  }
  return out;
}

/**
 * `fva shim --header <h> --module <name> --out <dir> [--free <fn>]...
 * [--value <fn>]... [--check] [--json]`. Returns the process exit code.
 */
export function shimCommand(argv: string[], log: (s: string) => void = console.log): number {
  const get = (flag: string): string | undefined => {
    const i = argv.indexOf(flag);
    const v = i >= 0 ? argv[i + 1] : undefined;
    return v && !v.startsWith("--") ? v : undefined;
  };
  const header = get("--header");
  const module = get("--module");
  const out = get("--out");
  if (!header || !module || !out) throw new Error("shim needs --header <file>, --module <name> and --out <dir>");
  const opts: ShimOptions = { free: repeated(argv, "--free"), value: repeated(argv, "--value") };
  const json = argv.includes("--json");
  const parsed = parseHeader(readFileSync(header, "utf-8"), header);
  const g = generateShim(parsed, module, opts);
  if (argv.includes("--check")) {
    const drift = checkShim(out, g);
    if (json) {
      log(JSON.stringify({ module, inSync: drift.length === 0, drift }, null, 2));
    } else if (!drift.length) {
      log(`shim ${module}: in sync with ${basename(header)} (${g.functions.length} functions, ${g.unsafeEntries.length} unsafe blocks, ${g.harnesses.length} Kani harnesses)`);
    } else {
      log(`shim ${module}: DRIFT from ${basename(header)}; regenerate with fva shim (safe.rs is never overwritten)`);
      for (const d of drift) {
        log(
          d.problem === "missing"
            ? `  ${d.file}: missing`
            : d.problem === "invalid"
              ? `  ${d.file}: not a regular file`
              : `  ${d.file}:${d.line}: expected ${JSON.stringify(d.expected)}, found ${JSON.stringify(d.actual)}`,
        );
      }
    }
    return drift.length ? 1 : 0;
  }
  const res = writeShim(out, g);
  if (json) {
    log(JSON.stringify({ module, written: res.written, safeKept: res.safeKept, unsafeBlocks: g.unsafeEntries.length, harnesses: g.harnesses }, null, 2));
  } else {
    log(`shim ${module}: wrote ${res.written.join(", ")} in ${out}`);
    if (res.safeKept) {
      log("  kept src/safe.rs (yours; never overwritten). If the header changed, update it to match these signatures:");
      for (const l of g.safeStub.split("\n").filter((x) => x.startsWith("pub fn") || x.startsWith("    ") && !x.includes("todo!"))) log(`    ${l}`);
    }
    log(`  ${g.unsafeEntries.length} unsafe blocks (see trusted.md), ${g.harnesses.length} Kani harnesses (run cargo kani; not run by fva shim)`);
  }
  return 0;
}
