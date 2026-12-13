/**
 * Strangler glue (issue #7): the header parser's subset, the generated
 * shim crate, `fva shim --check` drift detection, and an end-to-end build
 * of examples/strangler-c with the tokenizer module in C and in Rust
 * (make with gcc and clang, and CMake), which must print identical output.
 *
 * The e2e and build tests need make, gcc, clang, cmake, cargo, rustc and
 * rustfmt. They are not skipped when a tool is missing: they fail and name
 * it. The Kani harnesses are only type-checked here, against the stub in
 * test/fixtures/kani-typecheck-stub (it verifies nothing); `cargo kani`
 * runs them for real in CI (generic-example job).
 */
import { describe, it, expect, beforeAll } from "vitest";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  ShimError,
  checkShim,
  classify,
  generateShim,
  parseHeader,
  shimCommand,
  writeShim,
} from "../src/shim.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..", "..");
const EXAMPLE = join(REPO, "examples", "strangler-c");
const SHIM_DIR = join(EXAMPLE, "tokenizer-shim");
const TOK_H = join(EXAMPLE, "include", "tokenizer.h");
const STUB = join(HERE, "fixtures", "kani-typecheck-stub");

// The shim crates build with the default (stable) toolchain. CI's
// generic-example job pins RUSTUP_TOOLCHAIN to Kani's minimal nightly
// (no rustfmt) for the whole harness suite, so it is dropped here.
const BASE_ENV: NodeJS.ProcessEnv = { ...process.env };
delete BASE_ENV.RUSTUP_TOOLCHAIN;

function run(cmd: string, args: string[], cwd: string, env: Record<string, string> = {}): string {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf-8", env: { ...BASE_ENV, ...env } });
  if (r.error) throw new Error(`${cmd} could not run: ${r.error.message}`);
  if (r.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} failed (exit ${r.status}) in ${cwd}\n${r.stdout}\n${r.stderr}`);
  }
  return r.stdout;
}

/** Fail loudly (never skip) when a required tool is missing. */
function requireTools(tools: [string, string[]][]): void {
  const missing = tools.filter(([t, a]) => spawnSync(t, a, { encoding: "utf-8", env: BASE_ENV }).status !== 0).map(([t]) => t);
  if (missing.length) {
    throw new Error(
      `shim.test: required tool(s) missing: ${missing.join(", ")}. ` +
        "This test is not skipped; install them (make, gcc, clang, cmake, cargo, rustc, rustfmt) and rerun.",
    );
  }
}

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function rejects(src: string, pattern: RegExp, opts = {}): void {
  let err: unknown;
  try {
    classify(parseHeader(src, "t.h"), opts);
  } catch (e) {
    err = e;
  }
  expect(err).toBeInstanceOf(ShimError);
  expect((err as Error).message).toMatch(pattern);
}

describe("shim header parser: the subset", () => {
  it("parses the example header", () => {
    const h = parseHeader(readFileSync(TOK_H, "utf-8"), TOK_H);
    expect(h.opaques).toEqual([{ tag: "tok", typedefs: ["tok_t"] }]);
    expect(h.functions.map((f) => f.name)).toEqual(["tok_new", "tok_next", "tok_count", "tok_free"]);
    const fns = classify(h, { free: ["tok_free"] });
    expect(fns.map((f) => f.kind)).toEqual(["constructor", "status", "status", "destructor"]);
    const next = fns[1];
    expect(next.roles.map((r) => r.role)).toEqual(["handle", "buffer", "out"]);
    expect(next.roles[1]).toMatchObject({ name: "buf", len: "cap", mut: true, char: true });
  });

  it("classifies every parameter role and return kind", () => {
    const h = parseHeader(
      `#ifndef G_H
#define G_H
#include <stdint.h>
#define G_MAX 64
#pragma once
struct ctx;
int g(const struct ctx *c, const char *s, const uint32_t *w, size_t n,
      const int16_t *one, uint64_t *out, unsigned long long k);
unsigned long g_version(void);
int g_add(int a, int b);
void g_reset(int level);
#endif
`,
      "g.h",
    );
    const fns = classify(h, { value: ["g_add"] });
    expect(fns[0].roles.map((r) => r.role)).toEqual(["handle", "cstr", "buffer", "in", "out", "scalar"]);
    expect(fns[0].roles[0]).toMatchObject({ mut: false });
    expect(fns.map((f) => f.kind)).toEqual(["status", "value", "value", "void"]);
  });

  it("skips C++-only blocks and comments", () => {
    const h = parseHeader(
      `/* int not_me(void); */
// int nor_me(void);
#ifdef __cplusplus
extern "C" {
#endif
int f(void);
#if defined(__cplusplus)
}
#endif
`,
    );
    expect(h.functions.map((f) => f.name)).toEqual(["f"]);
  });

  const cases: [string, string, RegExp, object?][] = [
    ["struct body", "struct s { int a; };", /bodies/],
    ["typedef of a non-struct", "typedef int myint;", /only `typedef struct tag name;`/],
    ["enum", "enum e;", /enums and unions/],
    ["variable", "extern int counter;", /variables are outside/],
    ["float", "int f(double x);", /floating-point/],
    ["bool", "int f(bool x);", /`bool` is outside/],
    ["unknown type", "int f(widget_t x);", /`widget_t` is outside the subset/],
    ["void pointer", "int f(void *p, size_t n);", /`void \*` has no element type/],
    ["pointer to pointer", "int f(int **pp);", /pointers to pointers/],
    ["const pointer", "int f(int *const p);", /const-qualified pointer/],
    ["volatile", "int f(volatile int *p);", /volatile/],
    ["variadic", "int f(const char *fmt, ...);", /variadic/],
    ["function pointer", "int f(int (*cb)(int));", /function pointers/],
    ["unnamed parameter", "int f(int);", /has no name/],
    ["unnamed pointer parameter", "int f(const char *);", /has no name/],
    ["array parameter", "int f(int a[4]);", /array parameters/],
    ["empty parameter list", "int f();", /unprototyped/],
    ["static", "static int f(void);", /storage classes/],
    ["attribute", "int f(void) __attribute__((pure));", /attributes/],
    ["undeclared struct", "int f(struct s *p);", /struct s is not declared/],
    ["opaque by value", "struct s; int f(struct s v);", /only be passed by pointer/],
    ["writable char without capacity", "int f(char *out);", /no following size_t capacity/],
    ["value return with pointers", "uint32_t f(const uint8_t *b, size_t n);", /no error channel/],
    ["void return with pointers", "void f(int *out);", /no way to report a bad pointer/],
    ["Rust-unusable parameter name", "int f(int self);", /cannot be used in Rust/],
    ["reserved name", "int fva_x(void);", /reserved/],
    ["conditional compilation", "#ifdef FEATURE\nint f(void);\n#endif", /conditional compilation/],
    ["non-guard #ifndef", "#ifndef FEATURE\nint f(void);\n#endif", /include guards/],
    ["function-like macro", "#define MAX(a, b) ((a) > (b) ? (a) : (b))\nint f(void);", /function-like macros/],
    ["missing semicolon", "int f(void)", /terminating `;`/],
    ["duplicate", "int f(void); int f(void);", /declared twice/],
    ["no functions", "struct s;", /no function prototypes/],
    ["--free on a non-handle", "int f(int x);", /--free function must return void/, { free: ["f"] }],
    ["--free unknown name", "int f(void);", /does not declare/, { free: ["g"] }],
    ["constructor with out-parameter", "struct s; struct s *mk(int *err);", /constructor with out-parameters/],
  ];
  for (const [what, src, re, opts] of cases) {
    it(`rejects ${what}, naming the declaration`, () => rejects(src, re, opts));
  }

  it("names the offending declaration in the message", () => {
    rejects("int ok(void);\nint bad(float x);", /cannot shim `int bad\(float x\)`/);
  });
});

describe("shim generator", () => {
  const g = generateShim(parseHeader(readFileSync(TOK_H, "utf-8"), TOK_H), "tokenizer", { free: ["tok_free"] });
  const lib = g.files["src/lib.rs"];

  it("emits the crate files, with all unsafe in lib.rs and every block tagged and registered", () => {
    expect(Object.keys(g.files).sort()).toEqual(
      ["Cargo.toml", "cbindgen.toml", "fva-shim.cmake", "fva-shim.mk", "src/lib.rs", "trusted.md"].sort(),
    );
    expect(g.files["Cargo.toml"]).toMatch(/crate-type = \["staticlib", "rlib"\]/);
    expect(g.files["Cargo.toml"]).toMatch(/\[dependencies\]\n\n/);
    expect(g.safeStub).not.toMatch(/unsafe\s*\{/);
    expect(lib).toMatch(/#\[forbid\(unsafe_code\)\]\npub mod safe;/);

    const lines = lib.split("\n");
    const kaniStart = lines.findIndex((l) => l.startsWith("mod fva_kani_harnesses"));
    const trusted = g.files["trusted.md"];
    let blocks = 0;
    lines.slice(0, kaniStart).forEach((l, i) => {
      if (!/\bunsafe \{/.test(l)) return;
      blocks++;
      // The id comment sits just above the SAFETY comment of the block.
      const above = lines.slice(Math.max(0, i - 8), i).reverse();
      const idLine = above.find((x) => x.includes("// fva-unsafe: "));
      expect(idLine, `unsafe block at lib.rs:${i + 1} has no fva-unsafe id`).toBeDefined();
      const id = (idLine as string).split("// fva-unsafe: ")[1].trim();
      const idLineNo = i - above.indexOf(idLine as string);
      expect(trusted).toContain(`| \`${id}\` | \`src/lib.rs:${idLineNo}\` |`);
    });
    expect(blocks).toBe(9);
    expect(g.unsafeEntries).toHaveLength(9);
    for (const e of g.unsafeEntries) expect(e.harnesses.length).toBeGreaterThan(0);
  });

  it("generates a Kani harness for every check and lists each in trusted.md", () => {
    for (const h of g.harnesses) {
      expect(lib).toContain(`fn ${h}()`);
      expect(g.files["trusted.md"]).toContain(`- \`${h}\``);
    }
    expect(g.harnesses).toEqual(
      expect.arrayContaining([
        "errno_codes_documented",
        "tok_new_text_null",
        "tok_next_t_null",
        "tok_next_buf_null_with_len",
        "tok_next_buf_len_too_large",
        "tok_next_out_len_null",
        "tok_free_t_null_is_noop",
      ]),
    );
    expect(lib).toMatch(/#\[cfg\(kani\)\]\nmod fva_kani_harnesses/);
  });

  it("emits build switches for Make and CMake", () => {
    expect(g.files["fva-shim.mk"]).toMatch(/^IMPL_TOKENIZER \?= c$/m);
    expect(g.files["fva-shim.mk"]).toContain("libfva_shim_tokenizer.a");
    expect(g.files["fva-shim.cmake"]).toMatch(/option\(FVA_TOKENIZER_RUST /);
  });

  it("is deterministic", () => {
    const again = generateShim(parseHeader(readFileSync(TOK_H, "utf-8"), TOK_H), "tokenizer", { free: ["tok_free"] });
    expect(again.files).toEqual(g.files);
  });

  it("rejects a module name that cannot name a crate", () => {
    expect(() => generateShim(parseHeader("int f(void);"), "Bad-Name")).toThrow(/module name/);
  });

  it("writes safe.rs once and never overwrites it", () => {
    const dir = tmp("fva-shim-write-");
    const r1 = writeShim(dir, g);
    expect(r1.safeKept).toBe(false);
    expect(readFileSync(join(dir, "src", "safe.rs"), "utf-8")).toContain('todo!("tok_next")');
    writeFileSync(join(dir, "src", "safe.rs"), "// mine\n");
    const r2 = writeShim(dir, g);
    expect(r2.safeKept).toBe(true);
    expect(readFileSync(join(dir, "src", "safe.rs"), "utf-8")).toBe("// mine\n");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("fva shim --check", () => {
  const args = (dir: string, header = TOK_H) => ["shim", "--header", header, "--module", "tokenizer", "--out", dir, "--free", "tok_free"];

  it("the committed example shim is in sync with its header", () => {
    const logs: string[] = [];
    expect(shimCommand([...args(SHIM_DIR), "--check"], (s) => logs.push(s))).toBe(0);
    expect(logs.join("\n")).toMatch(/in sync with tokenizer\.h \(4 functions, 9 unsafe blocks, 11 Kani harnesses\)/);
  });

  it("detects a header change, a hand edit and a missing file; a missing --free is an error", () => {
    const dir = tmp("fva-shim-drift-");
    cpSync(EXAMPLE, dir, { recursive: true, filter: (s) => !/\/(target|build)$/.test(s) });
    const shim = join(dir, "tokenizer-shim");
    const header = join(dir, "include", "tokenizer.h");
    const quiet = () => undefined;
    expect(shimCommand([...args(shim, header), "--check"], quiet)).toBe(0);

    // The header grows a function: lib.rs and trusted.md drift.
    const orig = readFileSync(header, "utf-8");
    writeFileSync(header, orig.replace("void tok_free", "int tok_reset(tok_t *t);\nvoid tok_free"));
    const drift = checkShim(shim, generateShim(parseHeader(readFileSync(header, "utf-8"), header), "tokenizer", { free: ["tok_free"] }));
    expect(drift.map((d) => d.file)).toEqual(expect.arrayContaining(["src/lib.rs", "trusted.md"]));
    const logs: string[] = [];
    expect(shimCommand([...args(shim, header), "--check"], (s) => logs.push(s))).toBe(1);
    expect(logs.join("\n")).toMatch(/DRIFT/);
    writeFileSync(header, orig);

    // A hand edit of a generated file.
    const libPath = join(shim, "src", "lib.rs");
    const lib = readFileSync(libPath, "utf-8");
    writeFileSync(libPath, lib.replace("if t.is_null() {", "if false {"));
    expect(shimCommand([...args(shim, header), "--check"], quiet)).toBe(1);
    writeFileSync(libPath, lib);

    // Forgetting --free is an error, not a guess: a void function taking a pointer is outside the subset.
    expect(() => shimCommand(["shim", "--header", header, "--module", "tokenizer", "--out", shim, "--check"], quiet)).toThrow(
      /cannot shim `void tok_free\(tok_t \*t\);`/,
    );

    // A missing fragment.
    rmSync(join(shim, "fva-shim.mk"));
    const d2 = checkShim(shim, generateShim(parseHeader(orig, header), "tokenizer", { free: ["tok_free"] }));
    expect(d2).toEqual([{ file: "fva-shim.mk", problem: "missing" }]);

    // safe.rs is the user's: its content never counts as drift, but it must exist.
    writeShim(shim, generateShim(parseHeader(orig, header), "tokenizer", { free: ["tok_free"] }));
    writeFileSync(join(shim, "src", "safe.rs"), "// anything\n");
    expect(shimCommand([...args(shim, header), "--check"], quiet)).toBe(0);
    rmSync(join(shim, "src", "safe.rs"));
    expect(shimCommand([...args(shim, header), "--check"], quiet)).toBe(1);
    rmSync(dir, { recursive: true, force: true });
  });

  it("needs --header, --module and --out", () => {
    expect(() => shimCommand(["shim", "--header", TOK_H])).toThrow(/needs --header/);
  });
});

describe("review fixes (shim generator)", () => {
  const gen = (src: string, opts = {}) => generateShim(parseHeader(src, "t.h"), "tmod", opts);

  it("treats `signed int` as an int status return; --value still overrides", () => {
    expect(classify(parseHeader("signed int read_count(size_t *out);"))[0].kind).toBe("status");
    expect(classify(parseHeader("signed int f(int x);"), { value: ["f"] })[0].kind).toBe("value");
  });

  it("reports a malformed include guard through ShimError, not SyntaxError", () => {
    expect(() => parseHeader("#ifndef [\nint f(void);\n#endif")).toThrow(ShimError);
    expect(() => parseHeader("#ifndef [\nint f(void);\n#endif")).toThrow(/include guards/);
  });

  it("rejects #else/#elif at the skipped __cplusplus wrapper's own depth, but tolerates nested ones", () => {
    expect(() =>
      parseHeader("#ifdef __cplusplus\nextern \"C\" {\n#else\nint c_only(void);\n#endif\nint common(void);\n"),
    ).toThrow(ShimError);
    expect(() =>
      parseHeader("#ifdef __cplusplus\nextern \"C\" {\n#else\nint c_only(void);\n#endif\nint common(void);\n"),
    ).toThrow(/#else/);
    const h = parseHeader(
      "#ifdef __cplusplus\n#ifdef X\nextern \"C\" {\n#else\nint cpp_only(void);\n#endif\n}\n#endif\nint f(void);\n",
    );
    expect(h.functions.map((f) => f.name)).toEqual(["f"]);
  });

  it("rejects opaque tags whose PascalCase names collide, before anything is written", () => {
    const h = parseHeader("struct io_state; struct io__state; struct io_state *a(void); struct io__state *b(void); int f(void);");
    expect(() => generateShim(h, "tmod")).toThrow(ShimError);
    expect(() => generateShim(h, "tmod")).toThrow(/IoState/);
  });

  it("skips a same-name typedef alias but keeps distinct aliases", () => {
    const lib = gen("typedef struct widget widget; widget *open_widget(void); int f(void);").files["src/lib.rs"];
    expect(lib).toContain("pub struct widget");
    expect(lib).not.toContain("pub type widget = widget;");
    expect(gen("typedef struct tok tok_t; tok_t *mk(void); int f(void);").files["src/lib.rs"]).toContain("pub type tok_t = tok;");
  });

  it("collects safe FFI imports from structured types, not parameter names", () => {
    const s = gen("int f(int c_count);").safeStub;
    expect(s).toContain("c_count: c_int");
    expect(s).toMatch(/use core::ffi::c_int;/);
    expect(s).not.toMatch(/use core::ffi::[^\n]*c_count/);
  });

  it("qualifies Kani harness calls with super:: so a like-named parameter cannot shadow the callee", () => {
    const lib = gen("int measure(int measure, size_t *out);").files["src/lib.rs"];
    expect(lib).toContain("super::measure(measure, out)");
    expect(lib).not.toMatch(/unsafe \{ measure\(/);
  });

  it("narrows the Linux errno guard to ABIs matching the errno table", () => {
    const lib = gen("int f(void);").files["src/lib.rs"];
    expect(lib).toContain('target_arch = "x86_64"');
    expect(lib).not.toContain('target_arch = "sparc64"');
    expect(lib).toMatch(/compile_error!/);
  });

  it("exposes mutable buffers as MaybeUninit slices; const buffers stay initialized slices", () => {
    const g = gen("int wr(char *buf, size_t n); int rd(const char *buf, size_t n);");
    expect(g.safeStub).toContain("buf: &mut [core::mem::MaybeUninit<u8>]");
    expect(g.safeStub).toContain("buf: &[u8]");
    const lib = g.files["src/lib.rs"].replace(/\s+/g, " ");
    expect(lib).toContain("from_raw_parts_mut(buf.cast::<core::mem::MaybeUninit<u8>>(), n)");
  });

  it("rejects equal handle pointers when at least one handle is mutable, before conversion", () => {
    const lib = gen(
      "struct h; typedef struct h h_t; int f(h_t *a, h_t *b); int g(const h_t *a, const h_t *b); h_t *mk(void); void fr(h_t *h);",
      { free: ["fr"] },
    ).files["src/lib.rs"];
    expect(lib).toContain("if a as *const u8 == b as *const u8 {");
    const gSection = lib.slice(lib.indexOf("fn g("), lib.indexOf("fn mk("));
    expect(gSection).not.toContain("as *const u8 ==");
    const fSection = lib.slice(lib.indexOf("fn f("), lib.indexOf("fn g("));
    expect(fSection).toContain("return Errno::Inval.code();");
    expect(fSection.indexOf("as *const u8 ==")).toBeLessThan(fSection.indexOf("&mut *a"));
  });

  it("allocates constructor handles fallibly and returns NULL on failure", () => {
    // Box::try_new is unstable, so the emitter allocates fallibly by hand:
    // on allocation failure the prepared value is dropped and NULL returned.
    const lib = gen("struct h; typedef struct h h_t; h_t *mk(int x); void fr(h_t *h);", { free: ["fr"] }).files["src/lib.rs"];
    expect(lib).toContain("core::alloc::Layout::new::<safe::H>()");
    expect(lib).toContain("std::alloc::alloc(fva_layout)");
    expect(lib).toContain("drop(fva_v);");
    expect(lib).not.toContain("Box::new(fva_v)");
  });

  it("build fragments honour CARGO_BUILD_TARGET and warn about .DEFAULT_GOAL ordering", () => {
    const g = gen("int f(void);");
    const mk = g.files["fva-shim.mk"];
    expect(mk).toContain("$(if $(CARGO_BUILD_TARGET),$(CARGO_BUILD_TARGET)/)release/");
    expect(mk).toContain("--target $(CARGO_BUILD_TARGET)");
    expect(mk).toContain(".DEFAULT_GOAL");
    const cm = g.files["fva-shim.cmake"];
    expect(cm).toContain("ENV{CARGO_BUILD_TARGET}");
    expect(cm).toContain("--target");
    expect(cm).toContain("BYPRODUCTS");
  });

  it("checkShim reports a directory in place of src/safe.rs as invalid, not in sync", () => {
    const dir = tmp("fva-shim-safedir-");
    const g = generateShim(parseHeader(readFileSync(TOK_H, "utf-8"), TOK_H), "tokenizer", { free: ["tok_free"] });
    writeShim(dir, g);
    rmSync(join(dir, "src", "safe.rs"));
    mkdirSync(join(dir, "src", "safe.rs"));
    expect(checkShim(dir, g)).toEqual([{ file: "src/safe.rs", problem: "invalid" }]);
    // Exclusive create must not truncate it either: the directory is kept, not replaced.
    const r = writeShim(dir, g);
    expect(r.safeKept).toBe(true);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("review fixes round 2 (shim)", () => {
  it("rejects integer pointer returns before status/value classification; scalar signed int status stays", () => {
    expect(() => classify(parseHeader("signed int *lookup(int *out);"))).toThrow(ShimError);
    expect(() => classify(parseHeader("signed int *lookup(int *out);"))).toThrow(/pointer return/);
    expect(() => classify(parseHeader("int *lookup(void);"))).toThrow(/pointer return/);
    expect(classify(parseHeader("signed int read_count(size_t *out);"))[0].kind).toBe("status");
  });

  it("only accepts a verified outer include guard", () => {
    const hidden = "#define FEATURE\n#ifndef FEATURE\n#define FEATURE\nint hidden(void);\n#endif\nint visible(void);\n";
    expect(() => parseHeader(hidden)).toThrow(ShimError);
    expect(() => parseHeader(hidden)).toThrow(/include guards/);
    expect(() => parseHeader("#define X 1\n#ifndef X_H\n#define X_H\nint f(void);\n#endif\n")).toThrow(/include guards/);
    expect(() => parseHeader("int decl(void);\n#ifndef X_H\n#define X_H\nint f(void);\n#endif\n")).toThrow(/include guards/);
    // A genuine outer guard (comments/includes before it are fine) still works.
    const ok = parseHeader("/* license */\n#include <stddef.h>\n#ifndef T_H\n#define T_H\nint f(void);\n#endif\n");
    expect(ok.functions.map((f) => f.name)).toEqual(["f"]);
  });

  it("special-cases zero-sized handle values before calling alloc", () => {
    const lib = generateShim(parseHeader("struct h; typedef struct h h_t; h_t *mk(void); void fr(h_t *h);"), "tmod", {
      free: ["fr"],
    }).files["src/lib.rs"];
    expect(lib).toContain(".size() == 0");
    expect(lib).toContain("NonNull::<u8>::dangling()");
    expect(lib).toContain("std::alloc::alloc(fva_layout)");
  });
});

describe("generated crates build, are rustfmt-clean, and their Kani harnesses type-check", () => {
  let stubDir = "";
  beforeAll(() => {
    requireTools([
      ["cargo", ["--version"]],
      ["rustc", ["--version"]],
      ["rustfmt", ["--version"]],
    ]);
    // Type-check stub for the Kani API (verifies nothing; see its header).
    stubDir = tmp("fva-kani-stub-");
    run("rustc", ["--edition", "2021", "--crate-type", "proc-macro", "--crate-name", "kani_macros", join(STUB, "kani_macros.rs"), "--out-dir", stubDir], stubDir);
    run(
      "rustc",
      ["--edition", "2021", "--crate-type", "rlib", "--crate-name", "kani", join(STUB, "kani.rs"), "--extern", `kani_macros=${join(stubDir, "libkani_macros.so")}`, "-L", stubDir, "--out-dir", stubDir],
      stubDir,
    );
  });

  const kaniTypeCheck = (libRs: string) =>
    run(
      "rustc",
      ["--edition", "2021", "--crate-type", "lib", "--crate-name", "shim_typecheck", "--cfg", "kani", "--emit=metadata", "--extern", `kani=${join(stubDir, "libkani.rlib")}`, "-L", stubDir, "-D", "warnings", "-A", "dead_code", libRs, "--out-dir", stubDir],
      stubDir,
    );

  it("the example shim (hand-written safe.rs)", () => {
    run("rustfmt", ["--check", "--edition", "2021", join(SHIM_DIR, "src", "lib.rs")], SHIM_DIR);
    kaniTypeCheck(join(SHIM_DIR, "src", "lib.rs"));
  });

  it("a header using the whole subset (fresh todo!() stubs)", () => {
    const dir = tmp("fva-shim-subset-");
    const header = join(dir, "all.h");
    writeFileSync(
      header,
      `#ifndef ALL_H
#define ALL_H
#include <stddef.h>
#include <stdint.h>
struct ctx;
typedef struct ctx ctx_t;
typedef struct other other_t;
ctx_t *ctx_new(uint32_t seed, const char *name);
int ctx_feed(ctx_t *c, const uint32_t *words, size_t n, const int16_t *scale, int64_t *sum, uint8_t *flags);
int ctx_peek(const ctx_t *c, char *buf, size_t cap);
int ctx_raw(const unsigned char *bytes, size_t len, signed char *vals, size_t nvals, unsigned short *hist, size_t nhist);
unsigned long ctx_version(void);
void ctx_reset_all(int level, long long when, unsigned u, short s, char ch);
int ctx_add(int a, int b);
int ctx_type(int type, const char *restrict match, size_t *out);
void ctx_free(ctx_t *c);
#endif
`,
    );
    const logs: string[] = [];
    expect(shimCommand(["shim", "--header", header, "--module", "allsubset", "--out", join(dir, "crate"), "--free", "ctx_free", "--value", "ctx_add"], (s) => logs.push(s))).toBe(0);
    const crate = join(dir, "crate");
    run("rustfmt", ["--check", "--edition", "2021", join(crate, "src", "lib.rs")], crate);
    run("cargo", ["build", "--quiet"], crate, { RUSTFLAGS: "-D warnings" });
    expect(existsSync(join(crate, "target", "debug", "libfva_shim_allsubset.a"))).toBe(true);
    kaniTypeCheck(join(crate, "src", "lib.rs"));
    expect(shimCommand(["shim", "--header", header, "--module", "allsubset", "--out", crate, "--free", "ctx_free", "--value", "ctx_add", "--check"], () => undefined)).toBe(0);
    rmSync(dir, { recursive: true, force: true });
  });

  it("a zero-sized handle value constructs, frees, and links from C", () => {
    const dir = tmp("fva-shim-zst-");
    const header = join(dir, "zh.h");
    writeFileSync(
      header,
      `#ifndef ZH_H
#define ZH_H
struct zh;
typedef struct zh zh_t;
zh_t *zh_new(void);
void zh_free(zh_t *z);
#endif
`,
    );
    expect(shimCommand(["shim", "--header", header, "--module", "zstmod", "--out", join(dir, "crate"), "--free", "zh_free"], () => undefined)).toBe(0);
    const crate = join(dir, "crate");
    writeFileSync(
      join(crate, "src", "safe.rs"),
      "pub struct Zh {}\npub fn zh_new() -> Result<Zh, crate::Errno> {\n    Ok(Zh {})\n}\n",
    );
    run("rustfmt", ["--check", "--edition", "2021", join(crate, "src", "lib.rs")], crate);
    run("cargo", ["build", "--quiet"], crate, { RUSTFLAGS: "-D warnings" });
    const driver = join(dir, "main.c");
    writeFileSync(
      driver,
      '#include <stdio.h>\n#include "zh.h"\nint main(void) {\n    zh_t *z = zh_new();\n    if (z == NULL) return 1;\n    zh_free(z);\n    zh_free(NULL);\n    puts("zst ok");\n    return 0;\n}\n',
    );
    const bin = join(dir, "main");
    run("cc", ["-I", dir, "-o", bin, driver, join(crate, "target", "debug", "libfva_shim_zstmod.a"), "-lgcc_s", "-lutil", "-lrt", "-lpthread", "-lm", "-ldl"], dir);
    expect(run(bin, [], dir)).toContain("zst ok");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("e2e: examples/strangler-c with the tokenizer in C and in Rust", () => {
  let work = "";
  beforeAll(() => {
    requireTools([
      ["make", ["--version"]],
      ["gcc", ["--version"]],
      ["clang", ["--version"]],
      ["cmake", ["--version"]],
      ["cargo", ["--version"]],
    ]);
    // Build in a copy so the repository tree is never written to.
    work = tmp("fva-strangler-");
    cpSync(EXAMPLE, work, { recursive: true, filter: (s) => !/\/(target|build)$/.test(s) });
  });

  const binary = (p: string) => readFileSync(p).includes("fva_shim_tokenizer");

  for (const cc of ["gcc", "clang"]) {
    it(`make (CC=${cc}): both implementations pass the C tests with identical output`, () => {
      const build = `build-${cc}`;
      const outC = run("make", ["-s", "test", `CC=${cc}`, `BUILD=${build}`, "IMPL_TOKENIZER=c"], work);
      const outRust = run("make", ["-s", "test", `CC=${cc}`, `BUILD=${build}`, "IMPL_TOKENIZER=rust", `FVA_SHIM_TOKENIZER_TARGET=${join(work, "target-" + cc)}`], work);
      expect(outC).toMatch(/PASSED \(0 failures\)/);
      expect(outRust).toBe(outC);
      // The switch really swapped the implementation.
      expect(binary(join(work, build, "c", "test_lib"))).toBe(false);
      expect(binary(join(work, build, "rust", "test_lib"))).toBe(true);
    });
  }

  it("make rejects an unknown IMPL_TOKENIZER", () => {
    const r = spawnSync("make", ["-s", "test", "IMPL_TOKENIZER=go"], { cwd: work, encoding: "utf-8", env: BASE_ENV });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/IMPL_TOKENIZER must be c or rust/);
  });

  it("cmake: FVA_TOKENIZER_RUST=OFF and ON give identical output", () => {
    const outs: string[] = [];
    for (const on of ["OFF", "ON"]) {
      const b = join(work, `cmake-${on}`);
      run("cmake", ["-S", work, "-B", b, `-DFVA_TOKENIZER_RUST=${on}`], work);
      run("cmake", ["--build", b], work);
      outs.push(run(join(b, "test_lib"), [], work));
      expect(binary(join(b, "test_lib"))).toBe(on === "ON");
    }
    expect(outs[0]).toMatch(/PASSED \(0 failures\)/);
    expect(outs[1]).toBe(outs[0]);
  });
});
