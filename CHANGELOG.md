# Changelog

All notable changes. Versions are git tags; each tag has a Forgejo release with checksums.

## 1.5.0 - 2026-12-29

Errant command-line standard (docs/CLI-STANDARD.md).

- **Changed: no arguments prints the help and exits 2.** A bare `docker-baseline-auditor` used to run the live audit. Use
  `docker-baseline-auditor --live` for that; any non-empty argument list (`--json`, `--fail-on medium`, `--all` ...) works as before.
  `--live` alone also audits the live daemon (as before); its help text now says so.
- `--help` is rewritten: one-line summary, option groups (Target, Checks, Output, Failing), examples, one exit-code table,
  at most 80 columns wide.
- Every error is one line `docker-baseline-auditor: error: <what> (<what to do>)` on stderr (before: `ERROR --`, bare
  `<module>: error: Type: message`). Exit codes are unchanged: 2 for usage and input errors, 3 for unexpected errors.
- A missing `docker` CLI or an unreachable daemon still exits 2 (legacy) and now prints the extra stderr line
  `exit 2 (legacy: unreachable target)`. Legacy codes are removed in the next major version, not before 2027-07-01.
- A mistyped option or value says `did you mean ...?`; options can no longer be abbreviated (`--docker` is an error, not a guess).
- `--fail-on` is unchanged (`high` default, `medium`, `low`, `never`); the mapping is documented in `--help` and the README.
- The download name is the command name: `docker-baseline-auditor.py`.

## 1.4.0 - 2026-11-23

- Shared CLI contract across the Errant Solutions tools ([docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)): exit 0 clean, 1 findings, 2 usage/input error, 3 unexpected runtime error (an uncaught exception used to be a traceback with exit 1). Exit codes this tool already documented for other cases are kept and marked legacy in the README.
- New `--quiet` / `-q`: no stdout, exit code only (errors stay on stderr).
- `--json` now carries `schema_version` (1), `tool` and `exit_code` next to the existing keys (nothing removed or renamed).
- The JSON Schema of the `--json` output is in `schema/`; contract tests (exit codes, JSON against the schema, quiet, stderr) run on every push, and the push trigger now covers every branch.

## 1.3.0 - 2026-11-10

- **Static scan of Dockerfiles and Compose files:** `--dockerfile PATH` and `--compose PATH` (repeatable; files or
  directories) check the same CIS ids before anything is built or started, with no docker CLI or daemon needed.
  Dockerfile: root user (4.1), no HEALTHCHECK (4.6), package index update alone on a RUN line (4.7), ADD instead of COPY
  or ADD of a URL (4.9), secrets in ENV/ARG (4.10), `:latest` base images, a download piped into a shell, EXPOSE 22,
  world-writable chmod. Compose: every container check a compose key can express, plus hardcoded secrets in `environment`.
  `--live` adds the live daemon audit to a static run. `--json` gains a `files` list and `summary.files`.

## 1.2.1 - 2026-10-17

- CIS 5.15 now follows the benchmark's audit: a restart policy that restarts without bound (`always`,
  `unless-stopped`, `on-failure` with no cap or more than 5 retries) is reported; no restart policy at all
  is compliant (it used to be the other way round). Found by the new Docker Bench differential suite.

## 1.2.0 - 2026-10-16

- **CI gate fixed:** the tool used to exit 0 after every run even with HIGH findings. It now exits 1 when
  any finding is at or above `--fail-on` (default `high`; `medium`, `low` or `never` also accepted).
- Every finding carries its CIS Docker Benchmark v1.6.0 id; `--include`/`--exclude` select checks by id or section.
- New daemon checks: icc on the default bridge (2.2), log level (2.3), insecure registries (2.5), aufs (2.6),
  TCP socket without TLS (2.7), user namespaces/rootless (2.9), centralized logging (2.13), no-new-privileges
  default (2.14), live restore (2.15), userland proxy (2.16), experimental features (2.18), read from
  `docker info`, the default bridge, `daemon.json` and the local dockerd command line.
- New host file checks (local daemon only): docker.service/docker.socket, /etc/docker, daemon.json and the
  Docker socket owner and mode (3.1-3.6, 3.15-3.18). Docker Content Trust (4.5).
- New container checks: sensitive host paths mounted (5.6), privileged host ports (5.8), writable root
  filesystem (5.13), ports published on every interface (5.14), host devices (5.18), shared mount propagation
  (5.20), host UTS/user namespaces (5.21/5.31), no-new-privileges (5.26), health check (5.27), pids limit (5.29).
- `--all` also audits stopped containers.
- **Breaking:** `--json` is now an object (`version`, `engine`, `daemon`, `containers`, `summary`) and each
  finding is `{"id", "severity", "message"}` instead of a `[severity, message]` pair.
- The script is now `docker_baseline_auditor.py` (an importable module name); the command is `docker-baseline-auditor`.
- Installable as a package: `pipx install git+https://git.canutethegreat.com/CanuteTheGreat/docker-baseline-auditor.git`
  puts a `docker-baseline-auditor` command on PATH (pyproject.toml, MIT license metadata).
- `--version` flag.
- Exit codes follow the shared convention: 0 = clean, 1 = findings at/above the gate, 2 = error or bad usage.
- Every tag now publishes a Forgejo release with this changelog, the wheel, the sdist and SHA256SUMS.
- CI installs the package with pip in a clean venv and checks `--version`/`--help` on every push.

## 1.1.0 - 2026-10-16

- Normalize CAP_-prefixed capability names reported by newer Docker engines
- Fix restart-policy, root-user and image-tag checks; add CI tests
- Add MIT LICENSE file

## 1.0.0 - 2026-09-30

- First public release.
