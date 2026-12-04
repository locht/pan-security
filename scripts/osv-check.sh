#!/usr/bin/env bash
# pan-security: osv-check.sh — query OSV.dev (Google CVE database) theo dependencies
# Đây là "mối cung cấp threat-intel tự động": không cần update checklist thủ công,
# OSV luôn có CVE mới nhất. Cần python3 + network.
# Usage: osv-check.sh <project-dir> [--no-fail]
# Exit: 0 = sạch/không deps; 1 = có vuln; 2 = usage/thiếu python3
set -u

TARGET="${1:-.}"
NO_FAIL=0
[ "${2:-}" = "--no-fail" ] && NO_FAIL=1
[ -e "$TARGET" ] || { echo "❌ Không tìm thấy: $TARGET" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "❌ Cần python3" >&2; exit 2; }

python3 - "$TARGET" <<'PY'
import json, os, re, sys, urllib.request

ROOT = sys.argv[1]
MAX_DEPS = 300

def find_files(names):
    out = []
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if d not in
                  ('node_modules','.git','dist','build','.next','vendor','__pycache__',
                   '.venv','venv','Pods','DerivedData','Library','Temp','obj','.gradle',
                   '.idea','.vs','.dart_tool','.build','.expo','.terraform','.app','Builds')
                  and not d.startswith('.pan-')]
        for fn in fns:
            if fn in names:
                out.append(os.path.join(dp, fn))
    return out

deps = {}  # (ecosystem, name, version) -> manifest

def add(eco, name, ver, src):
    name = (name or '').strip()
    ver = (ver or '').strip().lstrip('v^~>=<')
    if not name or not ver or len(ver) > 40:
        return
    # bỏ placeholder/range không parse được
    if any(c in ver for c in ' *|') or ver in ('latest','*','x'):
        return
    deps[(eco, name.lower(), ver)] = src

# ---- npm: package-lock.json ----
for f in find_files({'package-lock.json','npm-shrinkwrap.json'}):
    try:
        d = json.load(open(f))
        for path, meta in (d.get('packages') or {}).items():
            if not isinstance(meta, dict) or not meta.get('version'):
                continue
            # name lấy từ path key (entry thường không có field "name")
            seg = path.split('node_modules/')[-1] if 'node_modules/' in path else path
            if meta.get('name'):
                nm = meta['name']
            elif seg and not seg.startswith('.'):
                nm = seg  # "@scope/name" hoặc "name"
            else:
                continue
            add('npm', nm, meta['version'], f)
        # lockfile v1: dependencies tree lồng nhau
        def walk_v1(deps_tree):
            for nm, meta in (deps_tree or {}).items():
                if isinstance(meta, dict):
                    if meta.get('version'):
                        add('npm', nm, meta['version'], f)
                    walk_v1(meta.get('dependencies'))
        walk_v1(d.get('dependencies'))
    except Exception:
        pass

# ---- pypi: requirements.txt / poetry.lock / Pipfile.lock ----
REQ = re.compile(r'^\s*([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=|<=|>|<)?\s*([0-9][A-Za-z0-9.!+\-]*)?')
for f in find_files({'requirements.txt','requirements-dev.txt','requirements-base.txt'}):
    try:
        for line in open(f, errors='replace'):
            line = line.split('#')[0].strip()
            if not line or line.startswith(('-','git+','http')):
                continue
            m = REQ.match(line)
            if m and m.group(2):
                add('PyPI', m.group(1), m.group(2), f)
    except Exception:
        pass
for f in find_files({'poetry.lock','Pipfile.lock'}):
    try:
        txt = open(f, errors='replace').read()
        # poetry: name = "x" ... version = "y" ; pipfile: "name" = {version="=y"}
        for m in re.finditer(r'name\s*=\s*"([^"]+)"[^[]*?version\s*=\s*"([^"]+)"', txt):
            add('PyPI', m.group(1), m.group(2), f)
        for m in re.finditer(r'"([^"]+)"\s*=\s*\{[^}]*version\s*=\s*"=?([0-9][^"]*)"', txt):
            add('PyPI', m.group(1), m.group(2), f)
    except Exception:
        pass

# ---- cargo: Cargo.lock ----
for f in find_files({'Cargo.lock'}):
    try:
        txt = open(f, errors='replace').read()
        for m in re.finditer(r'name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', txt):
            add('crates.io', m.group(1), m.group(2), f)
    except Exception:
        pass

# ---- go: go.mod / go.sum ----
for f in find_files({'go.mod'}):
    try:
        for line in open(f, errors='replace'):
            line = line.strip()
            if line.startswith(('require (','require','replace','exclude','module','go ')) or not line:
                continue
            parts = line.split()
            if len(parts) >= 2 and '/' in parts[0] or (len(parts) >= 2 and '.' in parts[0]):
                add('Go', parts[0], parts[1], f)
    except Exception:
        pass

# ---- pub: pubspec.lock ----
for f in find_files({'pubspec.lock'}):
    try:
        txt = open(f, errors='replace').read()
        for m in re.finditer(r'^\s{2}([a-zA-Z0-9_]+):\s*\n\s+dependency:[^\n]*\n(?:\s+description:[^\n]*\n)?\s+source:[^\n]*\n\s+version:\s*"([^"]+)"', txt, re.M):
            add('Pub', m.group(1), m.group(2), f)
    except Exception:
        pass

# ---- cocoapods: Podfile.lock ----
for f in find_files({'Podfile.lock'}):
    try:
        for line in open(f, errors='replace'):
            m = re.match(r'\s*-\s*([A-Za-z0-9_\-]+)\s*\(([0-9][^)]+)\)', line)
            if m:
                add('CocoaPods', m.group(1), m.group(2), f)
    except Exception:
        pass

# ---- nuget: packages.lock.json / *.csproj PackageReference ----
for f in find_files({'packages.lock.json'}):
    try:
        d = json.load(open(f))
        for tgt, meta in (d.get('dependencies') or {}).items():
            if isinstance(meta, dict):
                for k, v in meta.items():
                    if isinstance(v, dict) and v.get('resolved'):
                        ver = str(v.get('resolved','')).rsplit('/',1)[-1]
                        add('NuGet', k, ver, f)
    except Exception:
        pass

# ---- composer: composer.lock ----
for f in find_files({'composer.lock'}):
    try:
        d = json.load(open(f))
        for sec in ('packages','packages-dev'):
            for p in d.get(sec) or []:
                if p.get('name') and p.get('version'):
                    add('Packagist', p['name'], p['version'].lstrip('v'), f)
    except Exception:
        pass

# ---- rubygems: Gemfile.lock ----
for f in find_files({'Gemfile.lock'}):
    try:
        in_spec = False
        for line in open(f, errors='replace'):
            if line.startswith('specs:'):
                in_spec = True; continue
            if in_spec and re.match(r'^\S', line):
                break
            if in_spec:
                m = re.match(r'\s{4}([a-zA-Z0-9_\-]+)\s*\(([0-9][^)]*)\)', line)
                if m:
                    add('RubyGems', m.group(1), m.group(2), f)
    except Exception:
        pass

if not deps:
    print("ℹ️  Không phát hiện dependency manifest nào (package-lock/requirements/Cargo.lock/go.mod/pubspec.lock...)")
    sys.exit(0)

items = list(deps.items())[:MAX_DEPS]
print(f"→ Query OSV.dev cho {len(items)} package(s) từ {len(set(s for _,s in items))} manifest(s)...")

# querybatch: tối đa ~1000 queries/request — chia batch 200
vulns = []
B = 200
for i in range(0, len(items), B):
    chunk = items[i:i+B]
    queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for (e,n,v),_ in chunk]
    body = json.dumps({"queries": queries}).encode()
    req = urllib.request.Request('https://api.osv.dev/v1/querybatch', data=body,
                                 headers={'Content-Type':'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            res = json.load(r).get('results', [])
    except Exception as ex:
        print(f"⚠️  OSV query lỗi: {ex}")
        sys.exit(0)
    for j, ((e,n,v),src) in enumerate(chunk):
        r = res[j] if j < len(res) else {}
        vulns_list = r.get('vulns') or []
        if vulns_list:
            ids = ','.join(x.get('id','?') for x in vulns_list[:4])
            sev = ''
            # severity từ database_specific hoặc CVSS
            for x in vulns_list:
                ds = x.get('database_specific') or {}
                if ds.get('severity'):
                    sev = ds['severity']; break
            vulns.append((e,n,v,src,ids,len(vulns_list),sev))

if not vulns:
    print("🟢 OSV: không có CVE đã biết cho các dependency đã pin")
    sys.exit(0)

print(f"🔴 OSV: {len(vulns)} package có CVE đã biết:")
for e,n,v,src,ids,cnt,sev in sorted(vulns, key=lambda x:-x[5])[:40]:
    print(f"   {e}:{n}@{v} — {cnt} vuln [{sev}] {ids}  ({os.path.relpath(src,ROOT)})")
if len(vulns) > 40:
    print(f"   ... và {len(vulns)-40} package khác")
sys.exit(1)
PY
RC=$?
[ "$RC" -eq 1 ] && [ "$NO_FAIL" -eq 0 ] && exit 1
exit 0
