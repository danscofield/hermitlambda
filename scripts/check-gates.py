#!/usr/bin/env python3
"""Build gates for R-NFR-04, R-NFR-05, R-NFR-07. Exits non-zero on any violation."""
import json, pathlib, re, subprocess, sys, tomllib

root = pathlib.Path(__file__).resolve().parent.parent
errors = []

# 1. Every workspace crate inherits workspace lints (which set unsafe_code = "forbid").
ws = tomllib.loads((root / "Cargo.toml").read_text())
if ws.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code") != "forbid":
    errors.append("workspace lints must set unsafe_code = \"forbid\"")
for member in ws["workspace"]["members"]:
    m = tomllib.loads((root / member / "Cargo.toml").read_text())
    if m.get("lints", {}).get("workspace") is not True:
        errors.append(f"{member}: missing [lints] workspace = true")

# 2. No `unsafe` token or lint-relaxing attribute in source (comments/strings stripped roughly).
allowed = {l.strip() for l in (root / "unsafe-exceptions.txt").read_text().splitlines()
           if l.strip() and not l.startswith("#")}
pat = re.compile(r"\bunsafe\b|allow\s*\(\s*unsafe_code|warn\s*\(\s*unsafe_code|expect\s*\(\s*unsafe_code")
for f in (root / "crates").rglob("*.rs"):
    rel = str(f.relative_to(root))
    if rel in allowed:
        continue
    text = re.sub(r"//[^\n]*|/\*.*?\*/", "", f.read_text(), flags=re.S)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    if pat.search(text):
        errors.append(f"{rel}: contains `unsafe` or relaxes unsafe_code (R-NFR-04)")

# 3. Native-library dependencies need a justification.
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked"], cwd=root))
just = {n["crate"]: n.get("justification", "").strip()
        for n in tomllib.loads((root / "native-deps.toml").read_text()).get("native", [])}
for n, j in just.items():
    if not j:
        errors.append(f"native-deps.toml: {n} has an empty justification")
ws_ids = set(meta["workspace_members"])
for p in meta["packages"]:
    if p["id"] in ws_ids:
        continue
    # `links` declares a native library; `-sys` names alone (e.g. windows-sys, linux-raw-sys)
    # are pure-Rust declarations and are only flagged via links/build-script compilers.
    native = bool(p.get("links"))
    # Packages with a build script that compile C/C++ via cc/cmake/bindgen
    deps = {d["name"] for d in p["dependencies"] if d.get("kind") == "build"}
    if deps & {"cc", "cmake", "bindgen", "pkg-config", "vcpkg"}:
        native = True
    if native and not just.get(p["name"]):
        errors.append(f"{p['name']} {p['version']}: native-library dependency without "
                      "justification in native-deps.toml (R-NFR-05)")

if errors:
    print("Build gate FAILED:", *errors, sep="\n  ")
    sys.exit(1)
print("Build gates passed (unsafe, native-deps).")
