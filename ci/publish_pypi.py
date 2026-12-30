#!/usr/bin/env python3
"""Publish the files of an already verified Forgejo release to PyPI (run by .forgejo/workflows/publish-pypi.yml).

Manual, one tag at a time (workflow_dispatch with the tag as input). It never builds anything: it uploads the SAME wheel
and sdist that ci/release.py built, verified and signed. Automatic publishing on a tag push stays off (PYPI_PUBLISH in
ci/release.py).

  1. the release for the tag exists and holds SHA256SUMS, SHA256SUMS.asc, one wheel and one sdist
  2. SHA256SUMS.asc verifies with gpgv against keys/release-signing.asc, and the wheel and sdist hash as listed
  3. the metadata names this project and version, the author is Errant Solutions, and a scan of the wheel and the sdist
     finds no private key, token, personal mail address, home path or internal host name
  4. the contents list and the long description are printed (for the run log), `twine check` passes
  5. the PyPI name is free, or is already one of ours (never somebody else's)
  6. only with UPLOAD=yes: twine upload (one try for a new project; an existing project waits and goes on at HTTP 429), then PyPI's file hashes must equal the release's
     and `pipx install NAME==VERSION` in a clean container must install it and run `--version`

The token (PYPI_API_TOKEN) stays in the job environment: it is handed to twine by name, never on a command line, and
is removed from any output. Stdlib only.
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = "3.13"

# A published package must not carry any of these (checked in the wheel and in the sdist's own files).
DENY = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "a private key"),
    (r"pypi-AgEI[A-Za-z0-9_-]{20,}", "a PyPI token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "an AWS access key id"),
    (r"\bghp_[A-Za-z0-9]{30,}\b", "a GitHub token"),
    # the owner's name in a LICENSE copyright line is not a finding (owner approved publishing 2026-12-29); mail addresses are
    (r"(?i)farrer@|@gmail\.com", "a personal mail address"),
    (r"(?i)/home/[a-z][\w-]*/|/Users/[A-Za-z][\w-]*/", "a home directory path"),
    (r"(?i)\b(rw-man-\d+\w*|rw-server-\d+|crystalcave|redweek\.internal)\b", "an internal host name"),
]
# test fixtures may hold fake keys (AKIA...FAKE...), so the tests directory is scanned for keys, tokens and personal mail addresses only
SECRET_ONLY = [DENY[0], DENY[1], DENY[3], DENY[4]]


def sh(*cmd, capture=False, check=True, env=None, cwd=None):
    shown = " ".join(cmd)
    print("+ " + shown[:300], flush=True)
    p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE if capture else None, env=env, cwd=cwd)
    if check and p.returncode != 0:
        sys.exit("command failed (%d): %s" % (p.returncode, shown[:200]))
    return p.stdout if capture else p.returncode


def pyproject():
    with open(os.path.join(ROOT, "pyproject.toml")) as f:
        text = f.read()
    return re.search(r'^name = "([^"]+)"', text, re.M).group(1), re.search(r'^\[project\.scripts\]\n([\w-]+) = ', text, re.M).group(1)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def http(url, token=None, timeout=120):
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", "token " + token)
    req.add_header("User-Agent", "errant-publish-pypi")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_release(tag):
    base = os.environ.get("GITHUB_SERVER_URL", "https://git.canutethegreat.com").rstrip("/")
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ.get("FORGEJO_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("no FORGEJO_TOKEN/GITHUB_TOKEN in the environment")
    try:
        rel = json.loads(http("%s/api/v1/repos/%s/releases/tags/%s" % (base, repo, tag), token))
    except urllib.error.HTTPError as e:
        sys.exit("no release for tag %s (HTTP %d)" % (tag, e.code))
    files = {}
    for a in rel.get("assets", []):
        files[a["name"]] = http(a["browser_download_url"], token)
    return files


def verify_signature(files):
    pub = os.path.join(ROOT, "keys", "release-signing.asc")
    if not os.path.exists(pub):
        sys.exit("no keys/release-signing.asc in this repo")
    if not (shutil.which("gpg") and shutil.which("gpgv")):
        sudo = [] if os.getuid() == 0 else ["sudo"]
        if subprocess.call(sudo + ["apt-get", "update", "-qq"], stdout=subprocess.DEVNULL) or \
           subprocess.call(sudo + ["apt-get", "install", "-y", "-qq", "gnupg", "gpgv"], stdout=subprocess.DEVNULL):
            sys.exit("gpg/gpgv missing and could not be installed")
    work = tempfile.mkdtemp(prefix="pubsign.")
    try:
        os.chmod(work, 0o700)
        with open(os.path.join(work, "SHA256SUMS"), "wb") as f:
            f.write(files["SHA256SUMS"])
        with open(os.path.join(work, "SHA256SUMS.asc"), "wb") as f:
            f.write(files["SHA256SUMS.asc"])
        sh("gpg", "--homedir", work, "--batch", "--quiet", "--import", pub)
        with open(os.path.join(work, "pub.gpg"), "wb") as out:
            subprocess.check_call(["gpg", "--homedir", work, "--batch", "--export"], stdout=out)
        sh("gpgv", "--keyring", os.path.join(work, "pub.gpg"), os.path.join(work, "SHA256SUMS.asc"),
           os.path.join(work, "SHA256SUMS"))
    finally:
        subprocess.run(["gpgconf", "--homedir", work, "--kill", "all"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(work, ignore_errors=True)
    print("signature of SHA256SUMS verifies against keys/release-signing.asc", flush=True)


def review(name, version, whl_name, whl, sdist_name, sdist):
    """Print what goes to PyPI and refuse anything that must not."""
    problems = []
    zf = zipfile.ZipFile(io.BytesIO(whl))
    tf = tarfile.open(fileobj=io.BytesIO(sdist), mode="r:gz")
    texts = {}
    print("wheel %s:" % whl_name)
    for n in zf.namelist():
        print("   " + n)
        texts["wheel:" + n] = zf.read(n)
    print("sdist %s:" % sdist_name)
    for m in tf.getmembers():
        if m.isfile():
            rel = m.name.split("/", 1)[-1]
            print("   " + rel)
            texts["sdist:" + rel] = tf.extractfile(m).read()
    meta = [k for k in texts if k.endswith(".dist-info/METADATA")]
    if len(meta) != 1:
        sys.exit("wheel has no single METADATA")
    md = texts[meta[0]].decode("utf-8")
    head, _, long_desc = md.partition("\n\n")
    print("--- METADATA headers ---\n" + head + "\n--- long description (%d chars) ---\n%s\n--- end ---" % (len(long_desc), long_desc))
    hd = dict(l.split(": ", 1) for l in head.splitlines() if ": " in l and not l.startswith(" "))
    if hd.get("Name") != name or hd.get("Version") != version:
        problems.append("METADATA says %s %s, expected %s %s" % (hd.get("Name"), hd.get("Version"), name, version))
    if not hd.get("Author-email", "").startswith("Errant Solutions <"):
        problems.append("the author is %r, it must stay Errant Solutions" % hd.get("Author-email"))
    if "Author" in hd and hd["Author"] != "Errant Solutions":
        problems.append("Author is %r" % hd["Author"])
    for key, data in sorted(texts.items()):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            problems.append("%s is binary" % key)
            continue
        rules = SECRET_ONLY if key.startswith("sdist:tests/") else DENY
        for rx, what in rules:
            m = re.search(rx, text)
            if m:
                problems.append("%s holds %s (%r)" % (key, what, m.group(0)[:40]))
    if problems:
        sys.exit("REFUSED, not publishing %s %s:\n  - " % (name, version) + "\n  - ".join(problems))
    print("content review: nothing found (name/version/author, no keys, tokens, personal mail addresses, home paths, internal hosts)", flush=True)


def twine_container(files_dir, upload, new_project=False):
    """twine check always; twine upload (with the token handed over by name) only when asked. Returns nothing, exits on failure."""
    cname = "publish-%s-%s-%d" % (os.path.basename(ROOT), os.environ.get("GITHUB_RUN_ID", "local"), os.getpid())
    sh("docker", "run", "-d", "--name", cname, "--memory", "1g", "--cpus", "2", "--pids-limit", "512",
       "python:%s-bookworm" % PY, "sleep", "3000")
    try:
        sh("docker", "cp", files_dir, cname + ":/dist")
        sh("docker", "exec", cname, "sh", "-c", "python -m pip install -q --upgrade pip twine && python -m twine check /dist/*.whl /dist/*.tar.gz")
        if upload != "yes":
            print("UPLOAD is not 'yes': checked only, nothing was uploaded", flush=True)
            return False
        token = os.environ.get("PYPI_API_TOKEN", "")
        if not token:
            sys.exit("PYPI_API_TOKEN is not configured for this repo")
        env = dict(os.environ, TWINE_USERNAME="__token__", TWINE_PASSWORD=token)
        # A 429 on a project that does not exist yet is PyPI's limit on creating new projects: it is per day, and every
        # further try can push it back (PM 2026-12-30). So: one try, then stop; the next call is made by a person or by
        # the one scheduled retry, not by a loop. A project that exists already may wait and go on.
        waits = [0] if new_project else [0, 120, 300, 600, 900]
        for attempt, wait in enumerate(waits):
            if wait:
                print("PyPI said 429 (rate limit); waiting %ds before try %d" % (wait, attempt + 1), flush=True)
                time.sleep(wait)
            cmd = ["docker", "exec", "-e", "TWINE_USERNAME", "-e", "TWINE_PASSWORD", cname, "sh", "-c",
                   "python -m twine upload --non-interactive --skip-existing /dist/*.whl /dist/*.tar.gz 2>&1"]
            print("+ docker exec ... twine upload (token passed by name)", flush=True)
            p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, env=env)
            out = p.stdout.replace(token, "***")
            print(out, flush=True)
            if p.returncode == 0:
                return True
            flat = " ".join(out.split())
            if "429" in flat or "Too Many Requests" in flat:
                if new_project:
                    sys.exit("PYPI-429-NEW-PROJECT: PyPI answered 429 to the creation of a new project; one try only, nothing uploaded. "
                             "The limit is per day: do not try again within 24 hours.")
                continue
            if "too similar to an existing project" in flat:
                sys.exit("PYPI-NAME-REFUSED: PyPI refuses this project name as too similar to an existing project; nothing uploaded")
            if "403" in flat or "Forbidden" in flat:
                sys.exit("PYPI-FORBIDDEN: the token may not upload or create this project; nothing uploaded")
            sys.exit("twine upload failed (%d)" % p.returncode)
        sys.exit("PyPI kept answering 429 after %d tries; run again later" % len(waits))
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cname], stdout=subprocess.DEVNULL)


def check_name(name, version, command):
    """The name must be free (404) or already ours: never touch somebody else's project."""
    try:
        d = json.loads(http("https://pypi.org/pypi/%s/json" % name, timeout=30))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print("PyPI name %s is free (new project)" % name, flush=True)
            return True
        sys.exit("PyPI lookup failed: HTTP %d" % e.code)
    info = d["info"]
    urls = " ".join((info.get("project_urls") or {}).values()) + " " + (info.get("home_page") or "")
    repo = os.environ["GITHUB_REPOSITORY"].split("/")[-1]
    ours = "errant solutions" in (info.get("author_email") or info.get("author") or "").lower() and repo in urls
    if not ours:
        sys.exit("PYPI-NAME-TAKEN: %s exists on PyPI and does not look like ours (author %r, urls %r): not touching it"
                 % (name, info.get("author_email"), urls[:200]))
    print("PyPI project %s exists and is ours (versions: %s)" % (name, ", ".join(sorted(d["releases"]))), flush=True)
    return False


def verify_on_pypi(name, version, command, want):
    """PyPI's file hashes equal the release's; pipx installs that version in a clean container."""
    deadline = time.time() + 600
    got = {}
    while time.time() < deadline:
        try:
            d = json.loads(http("https://pypi.org/pypi/%s/%s/json" % (name, version), timeout=30))
            got = {u["filename"]: u["digests"]["sha256"] for u in d["urls"]}
            if set(want) <= set(got):
                break
        except urllib.error.HTTPError:
            pass
        time.sleep(15)
    bad = [f for f in want if got.get(f) != want[f]]
    if bad:
        sys.exit("PYPI-HASH-MISMATCH: %s: PyPI has %r, the release has %r" % (bad, {f: got.get(f) for f in bad}, {f: want[f] for f in bad}))
    print("PYPI-HASHES-EQUAL %s %s: %s" % (name, version, json.dumps(got, sort_keys=True)), flush=True)
    cname = "pipx-%s-%s-%d" % (os.path.basename(ROOT), os.environ.get("GITHUB_RUN_ID", "local"), os.getpid())
    sh("docker", "run", "-d", "--name", cname, "--memory", "1g", "--cpus", "2", "--pids-limit", "512",
       "python:%s-bookworm" % PY, "sleep", "900")
    try:
        script = """set -e
python -m pip install -q --upgrade pip pipx
export PATH=/root/.local/bin:$PATH PIPX_DEFAULT_PYTHON=python
for i in 1 2 3 4 5 6 7 8 9 10; do
  if pipx install --pip-args='--no-cache-dir' '{n}=={v}' >/tmp/pipx.log 2>&1; then ok=1; break; fi
  sleep 30
done
[ "${{ok:-}}" = 1 ] || {{ cat /tmp/pipx.log; exit 1; }}
out=$({c} --version); echo "$out"
case "$out" in *" {v}"*) echo "PIPX-INSTALL-OK {n} {v}";; *) echo "--version printed '$out', expected {v}"; exit 1;; esac
""".format(n=name, v=version, c=command)
        sh("docker", "exec", cname, "sh", "-c", script)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cname], stdout=subprocess.DEVNULL)


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else ""
    if not re.match(r"^v\d+\.\d+\.\d+$", tag):
        sys.exit("not a release tag: %r" % tag)
    version = tag[1:]
    upload = os.environ.get("UPLOAD", "no")
    name, command = pyproject()
    files = fetch_release(tag)
    wheels = [n for n in files if n.endswith(".whl")]
    sdists = [n for n in files if n.endswith(".tar.gz")]
    if "SHA256SUMS" not in files or "SHA256SUMS.asc" not in files or len(wheels) != 1 or len(sdists) != 1:
        sys.exit("release %s must hold SHA256SUMS, SHA256SUMS.asc, one wheel and one sdist; has %s" % (tag, sorted(files)))
    verify_signature(files)
    sums = {}
    for line in files["SHA256SUMS"].decode().splitlines():
        h, _, fn = line.partition("  ")
        sums[fn.strip()] = h
    want = {}
    for fn in (wheels[0], sdists[0]):
        if sums.get(fn) != sha256(files[fn]):
            sys.exit("%s does not hash as SHA256SUMS lists it" % fn)
        want[fn] = sums[fn]
    print("wheel and sdist hash as SHA256SUMS lists them: " + json.dumps(want), flush=True)
    review(name, version, wheels[0], files[wheels[0]], sdists[0], files[sdists[0]])
    new_project = check_name(name, version, command)
    work = tempfile.mkdtemp(prefix="pubdist.")
    try:
        dist = os.path.join(work, "dist")
        os.mkdir(dist)
        for fn in want:
            with open(os.path.join(dist, fn), "wb") as f:
                f.write(files[fn])
        uploaded = twine_container(dist, upload, new_project)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if uploaded:
        verify_on_pypi(name, version, command, want)
        print("PUBLISHED %s %s" % (name, version), flush=True)


if __name__ == "__main__":
    main()
