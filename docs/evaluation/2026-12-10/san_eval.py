#!/usr/bin/env python3
"""Reproduce the 2026-12-10 real-code evaluation of san. Stdlib only; run with `python3 -I`.

  san_eval.py rustsec            # cited RustSec advisories: last vulnerable vs fixed release
  san_eval.py top [N]            # top-N crates.io crates by downloads (latest version)
  san_eval.py top-allfeatures    # same crates with --all-features: build status + counts only
  san_eval.py sample [K]         # stratified sample of top-N findings -> results/triage.csv template
  san_eval.py summarize          # per-rule tables from results/*.csv (+ triage verdicts)
  san_eval.py breakdown          # whole-population checks behind the noisiest rules
  san_eval.py pack-locks         # bundle the Cargo.lock of every analyzed crate -> results/lockfiles.tar.gz

Environment:
  SAN_REPO             san checkout (default: three levels up from this file)
  SAN_SCRATCH          download/build area, kept OUT of the repo (default: ~/san-eval-scratch)
  SAN_JOBS             crates analyzed in parallel for `top` (default 3, as in the published run)
  SAN_ADVISORY_DB_REV  advisory-db commit to check out (default 94bf588e60c2, the published run's)
  SAN_LOCKED=1         reuse the dependency versions of the published run: each crate gets its
                       Cargo.lock from results/lockfiles.tar.gz and cargo runs with --locked

Each crate is analyzed exactly as a user would: `cargo san --message-format=json` (the
cargo-san shim -> `cargo check` with RUSTC_WORKSPACE_WRAPPER=san-driver) inside the
extracted .crate, on the pinned nightly, default features. Only the crate itself is
analyzed; dependencies are compiled by plain rustc.

SECURITY: this runs the build scripts and proc macros of a few hundred downloaded crates.
Run it only in a throwaway VM, container or separate user account that holds no
credentials (no SSH keys or agent, no GitHub/cloud tokens, no cargo registry token).
cargo is started with an allowlisted environment (see `base_env`), but that does not stop
a build script from reading files the account can read. Each .crate is kept next to its
extracted sources and checked against the sha256 `cksum` in the crates.io index, both when
it is downloaded and again whenever the cached copy is reused.

Dependency versions float unless SAN_LOCKED=1: a crate published without a Cargo.lock
(e.g. smallvec 0.6.9) resolves its dependencies on the day of the run. Every run copies
the Cargo.lock that cargo actually used to $SAN_SCRATCH/locks/, and `pack-locks` bundles
them into results/lockfiles.tar.gz.

Paths in the results are written relative to the crate root; anything outside it is
shown as $SAN_SCRATCH/..., $CARGO_HOME/... or ~/..., so no local paths are recorded.
"""
import csv
import collections
import functools
import hashlib
import concurrent.futures as cf
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path(os.environ.get("SAN_REPO", HERE.parents[2]))
SCRATCH = Path(os.environ.get("SAN_SCRATCH", Path.home() / "san-eval-scratch"))
RESULTS = HERE / "results"
UA = {"User-Agent": "san-eval (static analysis research; stdlib urllib)"}
CARGO_HOME = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
ADVISORY_DB_REV = os.environ.get("SAN_ADVISORY_DB_REV", "94bf588e60c2b4779286058de56a44d65725d6ec")
TOOLCHAIN = tomllib.loads((REPO / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
BIN = REPO / "target" / "release"
TIMEOUT = 1800
# Only one timing rerun runs at a time, but the other worker threads keep building, so timings
# are still taken on a loaded machine; treat them as rough.
TIMING_LOCK = threading.Lock()
LOCKS = SCRATCH / "locks"
LOCKFILES = RESULTS / "lockfiles.tar.gz"
LOCKED = os.environ.get("SAN_LOCKED") == "1"


# ---------------------------------------------------------------- environment / crate fetch

def sysroot():
    return subprocess.run(["rustup", "run", TOOLCHAIN, "rustc", "--print", "sysroot"],
                          capture_output=True, text=True, check=True).stdout.strip()


def build_san():
    subprocess.run(["cargo", "build", "--release", "-q", "-p", "san-driver", "-p", "cargo-san"],
                   cwd=REPO, check=True)


def tool_version():
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                         capture_output=True, text=True).stdout.strip()
    rustc = subprocess.run(["rustup", "run", TOOLCHAIN, "rustc", "-V"],
                           capture_output=True, text=True).stdout.strip()
    n_rules = len({r for p in (REPO / "crates/san/src/checkers").rglob("*.rs")
                   for r in re.findall(r'rule_id:\s*"([a-z0-9_]+)"', p.read_text())})
    return {"san_commit": rev, "toolchain": TOOLCHAIN, "rustc": rustc, "rules": n_rules}


def http(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def fetch(crate, version):
    """Download, verify and extract a published crate into its own directory; return the source dir."""
    root = SCRATCH / "src" / f"{crate}-{version}"
    src = root / f"{crate}-{version}"
    blob = root / f"{crate}-{version}.crate"
    want = next((x["cksum"] for x in index_entries(crate) if x["vers"] == version), None)
    if not want:
        raise RuntimeError(f"{crate} {version} not in the crates.io index")
    if (src / "Cargo.toml").exists():
        # Reuse the cached copy only if its .crate still matches the index.
        if blob.exists() and hashlib.sha256(blob.read_bytes()).hexdigest() == want:
            return src
        shutil.rmtree(root)
    data = http(f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate")
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise RuntimeError(f"checksum mismatch for {crate} {version}: {got} != index {want}")
    root.mkdir(parents=True, exist_ok=True)
    blob.write_bytes(data)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        t.extractall(root, filter="data")
    return src


@functools.lru_cache(maxsize=None)
def index_entries(crate):
    n = crate.lower()
    prefix = {1: "1", 2: "2", 3: f"3/{n[0]}"}.get(len(n), f"{n[:2]}/{n[2:4]}")
    return tuple(json.loads(l) for l in http(f"https://index.crates.io/{prefix}/{n}").decode().splitlines() if l)


def index_versions(crate):
    # Yanked releases are kept: vulnerable versions are often yanked after an advisory.
    # Note: new releases and yanks on crates.io can change which versions pick_pair chooses.
    return [x["vers"] for x in index_entries(crate)]


def scrub(s, src=None):
    """Make a path or message free of local paths: relative to the crate root when inside it,
    otherwise $SAN_SCRATCH / $CARGO_HOME / ~ prefixes."""
    if src is not None:
        s = s.replace(str(src) + os.sep, "")
    for real, shown in ((SCRATCH, "$SAN_SCRATCH"), (CARGO_HOME, "$CARGO_HOME"),
                        (Path(tempfile.gettempdir()), "$TMPDIR"), (Path.home(), "~")):
        s = s.replace(str(real), shown)
    # Any other absolute path in a home, temp or system-private directory: keep only the file name.
    return re.sub(r"(?<![\w.$~])/(?:Users|home|root|tmp|private|var/folders)/[^\s:'\"`,)]*/", "…/", s)


# ---------------------------------------------------------------- running cargo san

def unscrub(file, crate, version):
    """Inverse of scrub() for a finding's file: the real path to read it from on this machine."""
    for shown, real in (("$SAN_SCRATCH", SCRATCH), ("$CARGO_HOME", CARGO_HOME), ("~", Path.home())):
        if file.startswith(shown + "/"):
            return real / file[len(shown) + 1:]
    if file.startswith("/"):
        return Path(file)
    return SCRATCH / "src" / f"{crate}-{version}" / f"{crate}-{version}" / file


def outside_crate(file):
    return file.startswith(("/", "$", "~"))


def parse_findings(stdout, src=None):
    out = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        if m.get("reason") != "compiler-message":
            continue
        msg = m["message"]
        mm = re.match(r"\[san::([a-z0-9_]+)\]\s*(.*)", msg.get("message", ""), re.S)
        if not mm:
            continue
        span = next((s for s in msg.get("spans", []) if s.get("is_primary")), None)
        out.append({
            "rule": mm.group(1),
            "file": scrub(span["file_name"], src) if span else "",
            "line": span["line_start"] if span else 0,
            "col": span["column_start"] if span else 0,
            "target": ",".join(m.get("target", {}).get("kind", [])),
            "message": scrub(mm.group(2).split("\n")[0], src)[:300],
        })
    # cargo can replay the same diagnostic for lib + bin targets sharing a module; dedupe.
    seen, uniq = set(), []
    for f in out:
        k = (f["rule"], f["file"], f["line"], f["col"], f["message"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq


# Only these variables of the caller's environment reach cargo and the crates' build scripts;
# tokens, GH_CONFIG_DIR, SSH_AUTH_SOCK, RUSTFLAGS and the like are not passed on.
ENV_ALLOW = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR",
             "CARGO_HOME", "RUSTUP_HOME",
             # network setup needed to reach crates.io from behind a proxy / custom CA
             "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
             "http_proxy", "https_proxy", "no_proxy", "all_proxy",
             "SSL_CERT_FILE", "SSL_CERT_DIR", "CARGO_HTTP_CAINFO", "CARGO_HTTP_PROXY")


def base_env(tag):
    sr = sysroot()
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env.update(RUSTUP_TOOLCHAIN=TOOLCHAIN, SYSROOT=sr,
               DYLD_FALLBACK_LIBRARY_PATH=f"{sr}/lib", LD_LIBRARY_PATH=f"{sr}/lib",
               CARGO_TARGET_DIR=str(SCRATCH / "target" / tag), CARGO_TERM_COLOR="never")
    # Belt and braces: none of these can come from ENV_ALLOW, but never let them through.
    for k in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
              "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_TARGET_DIR", "CARGO_REGISTRY_TOKEN"):
        env.pop(k, None)
    return env


def cargo(src, args, tag, san=True, timeout=TIMEOUT):
    env = base_env(tag)
    env["PATH"] = f"{BIN}{os.pathsep}{env.get('PATH', os.defpath)}"
    cmd = ["cargo", "san" if san else "check", "--message-format=json", *args]
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, cwd=src, env=env, capture_output=True, text=True, timeout=timeout)
        rc, so, se = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, so, se = -9, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT"
    return rc, so, se, round(time.monotonic() - t0, 1)


def clean_pkg(src, crate, tag):
    subprocess.run(["cargo", "clean", "-p", crate], cwd=src, env=base_env(tag), capture_output=True)


def first_error(stdout, stderr):
    return scrub(_first_error(stdout, stderr))


def _first_error(stdout, stderr):
    if stderr == "TIMEOUT":
        return f"timeout after {TIMEOUT}s"
    for kw in ("panicked at", "unexpectedly panicked"):
        for l in stderr.splitlines():
            if kw in l:
                return l.strip()[:200]
    # The first compiler error, with its code and location, says more than "could not compile".
    for line in stdout.splitlines():
        if line.startswith("{") and '"level":"error"' in line:
            try:
                m = json.loads(line)["message"]
                span = next((s for s in m.get("spans", []) if s.get("is_primary")), None)
                code = (m.get("code") or {}).get("code")
                loc = f" at {span['file_name']}:{span['line_start']}" if span else ""
                return (f"error[{code}]: " if code else "error: ") + m["message"].split("\n")[0][:150] + loc
            except Exception:
                pass
    for kw in ("error: could not compile", "failed to run custom build command", "error: failed to", "error:"):
        for l in stderr.splitlines():
            if kw in l:
                return l.strip()[:200]
    return "nonzero exit (see log)"


def published_lock(crate, version):
    if not LOCKFILES.exists():
        return None
    with tarfile.open(LOCKFILES) as t:
        try:
            return t.extractfile(f"{crate}-{version}.Cargo.lock").read()
        except KeyError:
            return None


def cmd_pack_locks():
    """Bundle $SAN_SCRATCH/locks/*.Cargo.lock into results/lockfiles.tar.gz (deterministic)."""
    files = sorted(LOCKS.glob("*.Cargo.lock"))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for p in files:
            data = p.read_bytes()
            info = tarfile.TarInfo(p.name)
            info.size, info.mtime, info.mode = len(data), 0, 0o644
            t.addfile(info, io.BytesIO(data))
    import gzip
    LOCKFILES.write_bytes(gzip.compress(buf.getvalue(), mtime=0))
    print(f"wrote {LOCKFILES} ({len(files)} lockfiles)")


def analyze(crate, version, args=(), tag=None, timings=False):
    """Run cargo san on one published crate. Returns a result dict incl. findings."""
    tag = tag or f"{crate}-{version}" + ("-" + "-".join(a.strip("-") for a in args) if args else "")
    logdir = SCRATCH / "logs"
    logdir.mkdir(parents=True, exist_ok=True)
    res = {"crate": crate, "version": version, "args": " ".join(args), "status": "", "reason": "",
           "total_s": "", "analysis_s": "", "baseline_s": "", "findings": []}
    try:
        src = fetch(crate, version)
    except Exception as e:
        res.update(status="fetch_failed", reason=scrub(f"{type(e).__name__}: {e}")[:200])
        return res
    shutil.rmtree(SCRATCH / "target" / tag, ignore_errors=True)
    if LOCKED:
        lock = published_lock(crate, version)
        if lock is None:
            res.update(status="no_lockfile", reason="SAN_LOCKED=1 but results/lockfiles.tar.gz has no lock for it")
            return res
        (src / "Cargo.lock").write_bytes(lock)
        args = (*args, "--locked")
    rc, so, se, dt = cargo(src, list(args), tag)
    (logdir / f"{tag}.stderr").write_text(se)
    if (src / "Cargo.lock").exists():  # the dependency versions this run actually used
        LOCKS.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / "Cargo.lock", LOCKS / f"{crate}-{version}.Cargo.lock")
    res["total_s"] = dt
    ran = "san: analyzing crate" in se
    if rc != 0:
        # Distinguish "the crate does not build on this nightly" from "san broke the build".
        rc2, so2, se2, _ = cargo(src, list(args), tag + "-plain", san=False)
        (logdir / f"{tag}-plain.stderr").write_text(se2)
        if rc2 != 0:
            res.update(status="crate_build_failed", reason=first_error(so2, se2))
        else:
            res.update(status="san_failed", reason=first_error(so, se))
        shutil.rmtree(SCRATCH / "target" / (tag + "-plain"), ignore_errors=True)
        return res
    if not ran:
        res.update(status="san_not_run", reason="build ok but driver never analyzed the crate")
        return res
    res["findings"] = parse_findings(so, src)
    res["status"] = "ok"
    if timings:
        with TIMING_LOCK:  # analysis-only and plain-rustc times, measured one crate at a time
            clean_pkg(src, crate, tag)
            _, _, _, res["analysis_s"] = cargo(src, list(args), tag)
            clean_pkg(src, crate, tag)
            _, _, _, res["baseline_s"] = cargo(src, list(args), tag, san=False)
    shutil.rmtree(SCRATCH / "target" / tag, ignore_errors=True)
    return res


# ---------------------------------------------------------------- semver (enough for advisory-db)

def vkey(v):
    core = v.split("+")[0]
    nums = [int(x) for x in re.findall(r"\d+", core.split("-")[0])[:3]] + [0, 0, 0]
    return tuple(nums[:3]) + ((0,) if "-" in core else (1,))


def req_match(req, v):
    """True if version v satisfies a Cargo-style requirement string (comma = AND)."""
    for part in [p.strip() for p in req.split(",") if p.strip()]:
        m = re.match(r"(>=|<=|>|<|=|\^|~)?\s*(\d+(?:\.\d+){0,2})", part)
        if not m:
            return False
        op, base = m.group(1) or "^", m.group(2)
        bn = [int(x) for x in base.split(".")]
        b = tuple((bn + [0, 0, 0])[:3]) + (1,)
        k = vkey(v)
        if op == ">=" and not k >= b: return False
        if op == ">" and not k > b: return False
        if op == "<=" and not k <= b: return False
        if op == "<" and not k < b: return False
        if op == "=" and k[:3] != b[:3]: return False
        if op in ("^", "~"):
            if op == "~":
                upper = (bn[0] + 1, 0, 0) if len(bn) == 1 else (bn[0], bn[1] + 1, 0)
            elif bn[0] > 0 or len(bn) == 1:
                upper = (bn[0] + 1, 0, 0)
            elif (len(bn) > 1 and bn[1] > 0) or len(bn) == 2:
                upper = (0, bn[1] + 1, 0)
            else:
                upper = (0, 0, bn[2] + 1)
            if not (b <= k and k[:3] < upper):
                return False
    return True


# ---------------------------------------------------------------- 1) RustSec citations

def citations():
    """{advisory: sorted rules} from RUSTSEC ids in each checker file (rule ids in the same file)."""
    cites = collections.defaultdict(set)
    for p in sorted((REPO / "crates/san/src/checkers").rglob("*.rs")):
        t = p.read_text()
        rules = set(re.findall(r'rule_id:\s*"([a-z0-9_]+)"', t))
        for adv in set(re.findall(r"RUSTSEC-\d{4}-\d{4}", t)):
            cites[adv].update(rules)
    return {a: sorted(r) for a, r in sorted(cites.items())}


def advisory(adv_db, adv):
    hits = list(adv_db.glob(f"crates/*/{adv}.md"))
    if not hits:
        return None
    text = hits[0].read_text()
    meta = tomllib.loads(re.search(r"```toml\n(.*?)```", text, re.S).group(1))
    v = meta.get("versions", {})
    a = meta["advisory"]
    title = re.search(r"^# (.+)$", text.split("```", 2)[-1], re.M)  # first heading after the TOML block
    return {"package": a["package"], "title": title.group(1) if title else "", "informational": a.get("informational", ""),
            "patched": v.get("patched", []), "unaffected": v.get("unaffected", [])}


def pick_pair(adv):
    vers = [v for v in index_versions(adv["package"]) if "-" not in v]
    ok = lambda v: any(req_match(r, v) for r in adv["patched"] + adv["unaffected"])
    vulnerable = sorted((v for v in vers if not ok(v)), key=vkey)
    if not vulnerable:
        return None, None
    last = vulnerable[-1]
    fixed = sorted((v for v in vers if vkey(v) > vkey(last) and any(req_match(r, v) for r in adv["patched"])), key=vkey)
    return last, (fixed[0] if fixed else None)


def write_rustsec_findings(dump):
    """All findings (every rule) on each analyzed advisory crate version, without messages."""
    with (RESULTS / "rustsec_findings.csv").open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["advisory", "crate_version", "features", "rule", "file", "line"])
        for key, fs in dump.items():
            parts = key.split(" ")
            for x in fs:
                w.writerow([parts[0], parts[1], parts[2] if len(parts) > 2 else "default",
                            x["rule"], x["file"], x["line"]])


def cmd_rustsec(only=()):
    build_san()
    adv_db = SCRATCH / "advisory-db"
    if not adv_db.exists():
        subprocess.run(["git", "init", "-q", str(adv_db)], check=True)
        subprocess.run(["git", "remote", "add", "origin", "https://github.com/rustsec/advisory-db.git"],
                       cwd=adv_db, check=True)
    # Pin the database so citations and version ranges match the published run.
    # (crates.io releases and yanks can still change the versions pick_pair chooses.)
    if subprocess.run(["git", "cat-file", "-e", f"{ADVISORY_DB_REV}^{{commit}}"], cwd=adv_db,
                      capture_output=True).returncode != 0:
        subprocess.run(["git", "fetch", "-q", "origin", "main"], cwd=adv_db, check=True)
    subprocess.run(["git", "-c", "advice.detachedHead=false", "checkout", "-q", ADVISORY_DB_REV],
                   cwd=adv_db, check=True)
    db_rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=adv_db, capture_output=True,
                            text=True).stdout.strip()
    RESULTS.mkdir(parents=True, exist_ok=True)
    cols = ["advisory", "crate", "title", "rules", "vuln", "fixed", "vuln_status", "fixed_status",
            "vuln_hits", "fixed_hits", "vuln_all_rules", "fixed_all_rules", "vuln_locs", "fixed_locs",
            "rules_dropped_in_fixed", "allfeat_vuln_status", "allfeat_fixed_status", "allfeat_vuln_hits",
            "allfeat_fixed_hits", "allfeat_vuln_locs", "error"]
    out = RESULTS / "rustsec.csv"
    rows, findings_dump = [], {}
    cache = {}

    def run(crate, ver, args=()):
        if (crate, ver, args) not in cache:
            cache[(crate, ver, args)] = analyze(crate, ver, args)
        return cache[(crate, ver, args)]

    for adv_id, rules in citations().items():
        if only and adv_id not in only:
            continue
        row = {"advisory": adv_id, "rules": " ".join(rules)}
        a = advisory(adv_db, adv_id)
        if not a:
            row["error"] = "not in advisory-db"
            rows.append(row); continue
        row.update(crate=a["package"], title=a["title"][:120])
        try:
            vuln, fixed = pick_pair(a)
        except Exception as e:
            row["error"] = scrub(f"index lookup: {e}")[:150]
            rows.append(row); continue
        row.update(vuln=vuln or "", fixed=fixed or "")
        per_side = {}
        for side, ver in (("vuln", vuln), ("fixed", fixed)):
            if not ver:
                row[f"{side}_status"] = "no such release"
                continue
            r = run(a["package"], ver)
            row[f"{side}_status"] = r["status"] + (f": {r['reason']}" if r["reason"] else "")
            if r["status"] != "ok":
                continue
            per_side[side] = collections.Counter(f["rule"] for f in r["findings"])
            hits = [f for f in r["findings"] if f["rule"] in rules]
            row[f"{side}_hits"] = len(hits)
            row[f"{side}_all_rules"] = len(r["findings"])
            row[f"{side}_locs"] = " ".join(f"{f['rule']}@{f['file']}:{f['line']}" for f in hits[:8])
            findings_dump[f"{adv_id} {a['package']}-{ver}"] = r["findings"]
        if "vuln" in per_side and "fixed" in per_side:
            row["rules_dropped_in_fixed"] = " ".join(
                f"{k}:{v}->{per_side['fixed'][k]}" for k, v in sorted(per_side["vuln"].items())
                if v > per_side["fixed"][k])
        # Cited code is sometimes behind a non-default feature: retry with --all-features when
        # the cited rule stayed quiet (or default features did not build).
        if not row.get("vuln_hits") and vuln:
            for side, ver in (("vuln", vuln), ("fixed", fixed)):
                if not ver:
                    continue
                r = run(a["package"], ver, ("--all-features",))
                row[f"allfeat_{side}_status"] = r["status"] + (f": {r['reason']}" if r["reason"] else "")
                if r["status"] == "ok":
                    hits = [f for f in r["findings"] if f["rule"] in rules]
                    row[f"allfeat_{side}_hits"] = len(hits)
                    if side == "vuln":
                        row["allfeat_vuln_locs"] = " ".join(f"{f['rule']}@{f['file']}:{f['line']}" for f in hits[:8])
                    findings_dump[f"{adv_id} {a['package']}-{ver} --all-features"] = r["findings"]
        rows.append(row)
        print(f"{adv_id} {row.get('crate')} {vuln}->{fixed} rules={rules}: "
              f"vuln={row.get('vuln_hits', '-')} fixed={row.get('fixed_hits', '-')} "
              f"allfeat={row.get('allfeat_vuln_hits', '-')}/{row.get('allfeat_fixed_hits', '-')} "
              f"{row.get('vuln_status', '')[:60]} | {row.get('fixed_status', '')[:60]}", flush=True)
        with out.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        write_rustsec_findings(findings_dump)
    meta = tool_version() | {"advisory_db": db_rev, "date": time.strftime("%Y-%m-%d")}
    (RESULTS / "rustsec_meta.json").write_text(json.dumps(meta, indent=1))
    print(f"wrote {out}")


# ---------------------------------------------------------------- 2) top crates

def top_crates(n):
    path = RESULTS / f"top{n}_list.json"
    if path.exists():
        return json.loads(path.read_text())
    out, page = [], 1
    while len(out) < n:
        d = json.loads(http(f"https://crates.io/api/v1/crates?sort=downloads&per_page=100&page={page}"))
        out += [{"crate": c["name"], "version": c["max_stable_version"] or c["newest_version"],
                 "downloads": c["downloads"]} for c in d["crates"]]
        page += 1
        time.sleep(1)
    out = out[:n]
    path.write_text(json.dumps(out, indent=1))
    return out


def cmd_top(n=100):
    build_san()
    RESULTS.mkdir(parents=True, exist_ok=True)
    crates = top_crates(n)
    jobs = int(os.environ.get("SAN_JOBS", "3"))
    done = {}
    cache_dir = SCRATCH / "top-results"
    cache_dir.mkdir(parents=True, exist_ok=True)

    def one(c):
        p = cache_dir / f"{c['crate']}-{c['version']}.json"
        if p.exists():
            return json.loads(p.read_text())
        r = analyze(c["crate"], c["version"], timings=True)
        r["downloads"] = c["downloads"]
        p.write_text(json.dumps(r))
        print(f"{c['crate']:28s} {c['version']:12s} {r['status']:20s} findings={len(r['findings']):4d} "
              f"total={r['total_s']}s analysis={r['analysis_s']}s plain={r['baseline_s']}s {r['reason'][:70]}",
              flush=True)
        return r

    with cf.ThreadPoolExecutor(jobs) as ex:
        for c, r in zip(crates, ex.map(one, crates)):
            done[c["crate"]] = r
    write_top(crates, done)


def write_top(crates, done):
    rules = sorted({f["rule"] for r in done.values() for f in r["findings"]})
    with (RESULTS / "top100_crates.csv").open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["rank", "crate", "version", "downloads", "status", "reason", "findings",
                    "total_s", "analysis_s", "plain_check_s", "findings_by_rule"])
        for i, c in enumerate(crates, 1):
            r = done[c["crate"]]
            by = collections.Counter(x["rule"] for x in r["findings"])
            w.writerow([i, c["crate"], c["version"], c["downloads"], r["status"], r["reason"], len(r["findings"]),
                        r["total_s"], r["analysis_s"], r["baseline_s"],
                        " ".join(f"{k}={v}" for k, v in by.most_common())])
    with (RESULTS / "top100_findings.csv").open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["id", "crate", "version", "rule", "file", "line", "col", "target", "message"])
        i = 0
        for c in crates:
            for x in done[c["crate"]]["findings"]:
                i += 1
                w.writerow([i, c["crate"], c["version"], x["rule"], x["file"], x["line"], x["col"], x["target"],
                            x["message"]])
    (RESULTS / "top100_meta.json").write_text(json.dumps(tool_version() | {"date": time.strftime("%Y-%m-%d"),
                                                                         "rules_seen": rules}, indent=1))
    print(f"wrote {RESULTS / 'top100_crates.csv'} and top100_findings.csv")


def cmd_top_allfeatures(n=100):
    """Supplementary robustness/volume pass: same crates with --all-features (no timing, no triage)."""
    build_san()
    crates = top_crates(n)
    jobs = int(os.environ.get("SAN_JOBS", "3"))
    cache_dir = SCRATCH / "top-results-allfeat"
    cache_dir.mkdir(parents=True, exist_ok=True)

    def one(c):
        p = cache_dir / f"{c['crate']}-{c['version']}.json"
        if p.exists():
            return json.loads(p.read_text())
        r = analyze(c["crate"], c["version"], ("--all-features",))
        p.write_text(json.dumps(r))
        print(f"{c['crate']:28s} {r['status']:20s} findings={len(r['findings']):4d} {r['reason'][:80]}", flush=True)
        return r

    with cf.ThreadPoolExecutor(jobs) as ex:
        res = list(ex.map(one, crates))
    with (RESULTS / "top100_allfeatures.csv").open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["rank", "crate", "version", "status", "reason", "findings", "total_s", "findings_by_rule"])
        for i, (c, r) in enumerate(zip(crates, res), 1):
            by = collections.Counter(x["rule"] for x in r["findings"])
            w.writerow([i, c["crate"], c["version"], r["status"], r["reason"], len(r["findings"]), r["total_s"],
                        " ".join(f"{k}={v}" for k, v in by.most_common())])
    print(f"wrote {RESULTS / 'top100_allfeatures.csv'}")


# ---------------------------------------------------------------- 3) sampling for triage

def read_findings():
    with (RESULTS / "top100_findings.csv").open() as f:
        return list(csv.DictReader(f))


def cmd_sample(per_rule=4, big=12, big_threshold=100, seed=20261210):
    """Stratified sample: every finding of rules with <= per_rule findings, else per_rule at random
    (spread across crates first); rules with more than big_threshold findings get `big` samples.
    The first per_rule picks of a big rule are the same as with big == per_rule. Writes results/triage.csv (verdict/reason left blank) and prints
    source context for each sampled finding to results/triage_context.txt."""
    rng = random.Random(seed)
    by_rule = collections.defaultdict(list)
    for x in read_findings():
        by_rule[x["rule"]].append(x)
    picked = []
    for rule, xs in sorted(by_rule.items()):
        k = big if len(xs) > big_threshold else per_rule
        if len(xs) <= k:
            picked += xs
            continue
        by_crate = collections.defaultdict(list)
        for x in xs:
            by_crate[x["crate"]].append(x)
        pools = [rng.sample(v, len(v)) for v in by_crate.values()]
        rng.shuffle(pools)
        take = []
        while len(take) < k:  # round-robin over crates so one crate cannot dominate a rule
            for pool in pools:
                if pool and len(take) < k:
                    take.append(pool.pop())
        picked += take
    triage = RESULTS / "triage.csv"
    prior = {}
    if triage.exists():
        with triage.open() as f:
            prior = {r["id"]: r for r in csv.DictReader(f)}
    with triage.open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["id", "crate", "version", "rule", "file", "line", "verdict", "reason"])
        for x in picked:
            p = prior.get(x["id"], {})
            w.writerow([x["id"], x["crate"], x["version"], x["rule"], x["file"], x["line"],
                        p.get("verdict", ""), p.get("reason", "")])
    with (SCRATCH / "triage_context.txt").open("w") as f:
        for x in picked:
            src = unscrub(x["file"], x["crate"], x["version"])
            f.write(f"\n===== #{x['id']} {x['rule']} {x['crate']}-{x['version']} {x['file']}:{x['line']}\n")
            f.write(f"msg: {x['message'][:200]}\n")
            try:
                lines = src.read_text(errors="replace").splitlines()
                ln = int(x["line"])
                for i in range(max(0, ln - 13), min(len(lines), ln + 6)):
                    f.write(f"{'>' if i + 1 == ln else ' '}{i + 1:5d} {lines[i]}\n")
            except OSError:
                f.write("  (source not under crate dir)\n")
    print(f"sampled {len(picked)} findings over {len(by_rule)} rules -> {triage}")


# ---------------------------------------------------------------- summary

def cmd_summarize():
    findings = read_findings()
    counts = collections.Counter(x["rule"] for x in findings)
    crates_hit = collections.defaultdict(set)
    for x in findings:
        crates_hit[x["rule"]].add(x["crate"])
    verdicts = collections.defaultdict(collections.Counter)
    tp = RESULTS / "triage.csv"
    if tp.exists():
        with tp.open() as f:
            for r in csv.DictReader(f):
                if r["verdict"]:
                    verdicts[r["rule"]][r["verdict"]] += 1
    rows = []
    for rule, n in counts.most_common():
        v = verdicts[rule]
        s = sum(v.values())
        rows.append({"rule": rule, "findings": n, "crates": len(crates_hit[rule]), "sampled": s,
                     "real_bug": v["real_bug"], "true_harmless": v["true_harmless"],
                     "false_alarm": v["false_alarm"],
                     "false_alarm_rate": f"{v['false_alarm'] / s:.0%}" if s else ""})
    with (RESULTS / "per_rule.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    tot = collections.Counter()
    for v in verdicts.values():
        tot.update(v)
    s = sum(tot.values())
    # Weighted estimate: each rule's sampled false-alarm rate applied to its population.
    est = sum(counts[r] * verdicts[r]["false_alarm"] / sum(verdicts[r].values())
              for r in verdicts if sum(verdicts[r].values()))
    print(f"findings={len(findings)} rules={len(counts)} sampled={s} {dict(tot)}")
    if s:
        print(f"sample false-alarm rate {tot['false_alarm'] / s:.1%}; population-weighted "
              f"{est / sum(counts[r] for r in verdicts):.1%} over the {sum(counts[r] for r in verdicts)} "
              f"findings in sampled rules")


# ---------------------------------------------------------------- population-level breakdowns

def source_lines(x, before):
    """The finding's line and up to `before` lines above it."""
    path = unscrub(x["file"], x["crate"], x["version"])
    try:
        lines = path.read_text(errors="replace").splitlines()
        i = int(x["line"]) - 1
        return lines[max(0, i - before):i + 1]
    except (OSError, ValueError):
        return []


def source_line(x):
    path = unscrub(x["file"], x["crate"], x["version"])
    try:
        return path.read_text(errors="replace").splitlines()[int(x["line"]) - 1]
    except (OSError, IndexError, ValueError):
        return ""


def cmd_breakdown():
    """Whole-population checks for the systematic misfires seen in triage -> results/breakdown.json."""
    findings = read_findings()
    out = {}
    # 1. What does nonzero_new_unchecked actually match? (it is meant for NonZero*::new_unchecked)
    c = collections.Counter()
    for x in findings:
        if x["rule"] != "nonzero_new_unchecked":
            continue
        line = source_line(x)
        m = re.search(r"(\w+)::new_unchecked", line)
        if "Pin::new_unchecked" in line:
            k = "Pin::new_unchecked"
        elif ".await" in line:
            k = ".await desugaring"
        elif "NonNull::new_unchecked" in line:
            k = "NonNull::new_unchecked"
        elif "NonZero" in line:
            k = "NonZero*::new_unchecked"
        elif m:
            k = "other type's new_unchecked"
        else:
            k = "no new_unchecked on the line (macro/desugaring)"
        c[k] += 1
        if k == "other type's new_unchecked" and not any("unsafe" in l for l in source_lines(x, 6)):
            c["  of which: no `unsafe` on the line or the 6 lines before (callee likely a safe fn)"] += 1
    out["nonzero_new_unchecked_targets"] = dict(c.most_common())
    # 2. arch_intrinsic / target_feature_call on aarch64: baseline NEON vs crypto extension vs not an intrinsic
    c = collections.Counter()
    for x in findings:
        if x["rule"] not in ("arch_intrinsic", "target_feature_call"):
            continue
        m = re.match(r"`([\w:]+)`", x["message"])
        name = m.group(1).split("::")[-1] if m else "?"
        feats = re.search(r"feature\(s\) \[([^\]]*)\]", x["message"])
        if x["rule"] == "target_feature_call":
            k = "requires only neon (aarch64 baseline)" if feats and feats.group(1).strip() == "neon" \
                else f"requires [{feats.group(1) if feats else '?'}]"
        elif not name.startswith("v"):
            k = "not an intrinsic (crate's own fn)"
        elif re.search(r"sha|aes|crc|sm3|sm4|eor3|rax1|xar|bcax", name):
            k = "crypto-extension intrinsic"
        else:
            k = "baseline NEON intrinsic"
        c[f"{x['rule']}: {k}"] += 1
    out["aarch64_feature_findings"] = dict(c.most_common())
    # 3. precond_violation: which callees, and is the callee unsafe at all?
    c = collections.Counter()
    for x in findings:
        if x["rule"] == "precond_violation":
            m = re.match(r"`([^`]+)` requires (arg\[\d+\] to be \w+)", x["message"])
            c[f"{m.group(1)} ({m.group(2)})" if m else x["message"][:80]] += 1
    out["precond_violation_callees"] = dict(c.most_common())
    # 4. Same source location reported by more than one rule.
    sites = collections.defaultdict(set)
    for x in findings:
        sites[(x["crate"], x["file"], x["line"])].add(x["rule"])
    multi = {k: v for k, v in sites.items() if len(v) > 1}
    pairs = collections.Counter(" + ".join(sorted(v)) for v in multi.values())
    out["multi_rule_sites"] = {"sites": len(sites), "sites_with_2plus_rules": len(multi),
                               "findings_at_those_sites": sum(1 for x in findings
                                                              if (x["crate"], x["file"], x["line"]) in multi),
                               "site_rule_pairs_at_those_sites": sum(len(v) for v in multi.values()),
                               "top_rule_combinations": dict(pairs.most_common(12))}
    # 5. Findings inside dependency code (macro expansions attributed to another crate's source).
    out["findings_in_dependency_sources"] = sum(1 for x in findings if outside_crate(x["file"]))
    # 6. Triage: how many true_harmless findings had the precondition discharged within a few lines.
    tp = RESULTS / "triage.csv"
    if tp.exists():
        with tp.open() as f:
            t = list(csv.DictReader(f))
        out["triage_locally_evident"] = sum(1 for r in t if "locally evident" in r["reason"])
        out["triage_wrong_rule_id"] = sum(1 for r in t if "wrong rule id" in r["reason"])
        out["triage_unsafe_fn_forwarding"] = sum(1 for r in t if r["verdict"] == "true_harmless" and
                                                 re.search(r"unsafe fn|forward", r["reason"]))
    (RESULTS / "breakdown.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    cmd, *rest = sys.argv[1:] or ["help"]
    if cmd == "rustsec":
        cmd_rustsec(set(rest))
    elif cmd == "top":
        cmd_top(int(rest[0]) if rest else 100)
    elif cmd == "top-allfeatures":
        cmd_top_allfeatures(int(rest[0]) if rest else 100)
    elif cmd == "write-top":
        n = int(rest[0]) if rest else 100
        cs = top_crates(n)
        write_top(cs, {c["crate"]: json.loads((SCRATCH / "top-results" / f"{c['crate']}-{c['version']}.json")
                                              .read_text()) for c in cs})
    elif cmd == "sample":
        cmd_sample(*(int(x) for x in rest))
    elif cmd == "summarize":
        cmd_summarize()
    elif cmd == "breakdown":
        cmd_breakdown()
    elif cmd == "pack-locks":
        cmd_pack_locks()
    else:
        print(__doc__)
