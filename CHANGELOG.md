# Changelog

All notable changes to monedula-acl-rbac are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Go 1.27.5 and `golang.org/x/net` v0.64.0** (from v0.63.0), clearing the
  16 advisories `govulncheck` reported against a build with Go 1.27.0, among
  them GO-2026-7051 and GO-2026-7052. `go.mod` gains a `toolchain go1.27.5`
  line, so building from a checkout with an older Go downloads 1.27.5 by
  default; the minimum stays 1.27.0. With `GOTOOLCHAIN=local`, install Go
  1.27.5 or newer yourself. `golang.org/x/crypto` moves to v0.60.0, which
  `x/net` requires.

### Changed

- **The documentation moved to
  [monedula.dev](https://monedula.dev/flock/docs/acl-rbac-converter/).** The
  README is now a short landing page that links to it, and the root
  `--help`, QUICKSTART.md and the release notes point there instead of to
  README sections.
- **Minimum Go version** raised to 1.27.0 (from 1.26.11) in `go.mod`, which
  the Kubernetes 0.38 client libraries require. This only affects building
  from source. CI and releases now build with the newest `1.27.x`, and
  golangci-lint moves to v2.15.0, since v2.12.2 cannot load Go 1.27 packages.

## [0.20.0] - 2026-11-12

A security and maintenance release on top of `0.11.0`: the MDS client no
longer follows redirects that could leak MDS credentials, `--mds-url` is
validated before anything uses it, and the minimum Go version moves to
1.26.11 alongside dependency updates that clear every advisory
`govulncheck` reported. `--mds-url` values with embedded credentials, a
query or fragment, or no `http://`/`https://` scheme are now rejected (see
Security). No change to the artefact schemas or the safety gates.

### Security

- **The MDS client no longer follows HTTP redirects.** Go's HTTP client
  keeps the `Authorization` header on a redirect to the same hostname on
  any port or scheme, so a redirecting MDS endpoint could hand the bearer
  token, or the Basic-auth password during the token exchange, to another
  service on that host, possibly over plain `http`. A 3xx from MDS is now
  an error that names the redirect target; point `--mds-url` at the MDS
  listener directly.
- **`--mds-url` is validated up front.** It must be an `http://` or
  `https://` URL with a host and no embedded credentials, query or
  fragment. Previously a value like `mds.example.com:8090` failed later
  with an opaque "unsupported protocol scheme" error, and credentials in
  the URL could surface in error messages, `verify.json` and `apply.log`.
  `delete-deny-acls` applies the same check before it writes
  `runtime.env` and the generated script, which both record the URL, so
  a rejected URL no longer yields scripts that fail only when run. The
  rejection message never repeats the URL.

### Changed

- **Minimum Go version** raised to 1.26.11 (from 1.26.3) in `go.mod`, so
  source builds and `go install` pick up the standard-library security
  fixes in 1.26.4–1.26.11 (`net/http`, `net/textproto`, `net/url`,
  `crypto/tls`, `crypto/x509`). CI already builds with the newest `1.26.x`.
- **`golang.org/x/net`** bumped to v0.62.0 (from v0.57.0), resolving the
  HTTP/2 advisories GO-2026-6603, GO-2026-6610, GO-2026-6611, GO-2026-6612
  and GO-2026-6617. Used by `k8s.io/client-go` in the live-Kubernetes
  extractor.
- **`klauspost/compress`** bumped to v1.20.4 (from v1.20.0), resolving
  GO-2026-6865 (panic on two-block frames). Used by the Kafka client in the
  live-cluster extractor.
- **Kafka client** `github.com/twmb/franz-go` bumped to v1.22.3 (from
  v1.22.1), with `kadm` v1.20.0 and `kmsg` v1.15.1.
- **Kubernetes client** `k8s.io/client-go` and `k8s.io/apimachinery` bumped
  to v0.37.2 (from v0.37.1). `kube-openapi` stays at the version client-go
  pins; its newest snapshot requires Go 1.27.
- **Keystore support** `software.sslmate.com/src/go-pkcs12` bumped to
  v0.7.4.
- **Other updates**: `golang.org/x/crypto` v0.59.0, `golang.org/x/sys`
  v0.50.0, `golang.org/x/term` v0.48.0, `golang.org/x/text` v0.44.0, and
  `pierrec/lz4` v4.1.33.
- **Test-only dependencies** `testcontainers-go` and its Kafka module bumped
  to v0.45.0, and OpenTelemetry (pulled in by testcontainers) to v1.47.0 —
  integration and e2e suites only, not shipped in the binary.

### Build

- CI and release workflows moved to `goreleaser/goreleaser-action` v7.3.0,
  and the release workflow to `sigstore/cosign-installer` v4.1.3 (both
  pinned to their commit SHAs).
- CI, integration and release workflows set `check-latest` on
  `actions/setup-go`, so `1.26.x` resolves to the newest patch instead of
  the Go cached on the runner image, which lagged behind `go.mod`'s
  minimum and failed every job.

## [0.11.0] - 2026-10-11

A security and maintenance release on top of `0.10.0`: a TLS fix in the
live extractor that anyone setting `ssl.endpoint.identification.algorithm=`
should pick up, a dry-run logging fix, and dependency updates. No change to
the artefact schemas or the safety gates.

### Security

- **`extract --from live` now validates the broker's certificate chain when
  hostname verification is disabled.** An empty
  `ssl.endpoint.identification.algorithm` in the `--command-config` file
  turned off *all* certificate verification — the configured
  `ssl.truststore.location` was loaded and then ignored — rather than only
  the hostname check, as it does for Java clients. With `SASL_SSL`, a
  man-in-the-middle could present any certificate and capture the extraction
  principal's credentials. The chain is now verified against the truststore
  (or the system roots when none is configured), including intermediates the
  broker sends; only the hostname check is skipped. Affects 0.9.0 and
  0.10.0. **Behaviour change:** a connection that only succeeded because
  verification was off — a broker certificate that does not chain to the
  configured truststore — now fails the handshake; add the issuing CA to the
  truststore.

### Fixed

- **`apply --dry-run` logs the request a real apply sends.**
  `would-apply.log` showed a snake_case body (`resource_patterns`,
  `scope.kafka_cluster`) and an unescaped principal — a request MDS rejects
  with HTTP 400 — instead of the camelCase body and percent-escaped path that
  `apply --confirm` POSTs. Both now come from the same request builder.
- **Releases now ship `checksums.txt.pem`.** The goreleaser signing config
  never named a certificate file, so 0.9.0 and 0.10.0 published
  `checksums.txt.sig` without the keyless-signing certificate that
  [Verifying a release](README.md#verifying-a-release) downloads and passes
  to `cosign verify-blob`. Releases from 0.11.0 on include it.

### Changed

- **Kafka client** `github.com/twmb/franz-go` bumped to v1.22.1 (from
  v1.21.6), with `kadm` v1.19.0 and `kmsg` v1.14.0 — used by the
  live-cluster extractor. Upstream's behaviour changes in this release are
  consumer/producer-side; the extractor uses only the admin ACL APIs.
- **Kubernetes client** `k8s.io/client-go` and `k8s.io/apimachinery` bumped
  to v0.37.1 (from v0.37.0).
- **Shell parser** `mvdan.cc/sh/v3` bumped to v3.14.1 (from v3.13.1), used
  to read `kafka-acls --add` setup scripts.
- **Other updates**: `golang.org/x/term` v0.46.0, `golang.org/x/sys`
  v0.48.0, `klauspost/compress` v1.20.0, and `pierrec/lz4` v4.1.30.
- **Test-only dependencies** `github.com/moby/moby/api` bumped to v1.56.1 and
  `github.com/moby/go-archive` to v0.3.3, the latter resolving
  GHSA-hfg8-hc9c-6c3h. Both come in through the testcontainers integration
  harness and are not shipped in the binary.

### Build

- CI and integration workflows now run with a read-only `GITHUB_TOKEN`
  (`permissions: contents: read`).
- Release workflow moved to `anchore/sbom-action/download-syft` v0.24.3
  (pinned to its commit SHA).
- The README drops the retired Go Report Card badge.

## [0.10.0] - 2026-08-31

A maintenance release on top of `0.9.0`: one Windows durability fix, plus
dependency and CI-toolchain updates. No change to the artefact schemas or
the safety gates.

### Fixed

- **Atomic writes no longer fail on Windows while another process holds the
  artefact open.** `os.Open` on Windows takes no `FILE_SHARE_DELETE`, so the
  rename that publishes `plan.json` / `acls.json` / `verify.json` is blocked
  for as long as any reader (a `status` run, an editor, a virus scanner)
  holds the file open — not for the microseconds an interleaving race would.
  The retry budget was a fixed 50 attempts (~0.5s of wall clock) and could be
  exhausted on a loaded machine, surfacing `rename ...: Access is denied` and
  failing the write. It is now a 5s wall-clock budget, so slower machines get
  proportionally more chances instead of the same handful of attempts, and the
  error names the wait when it does give up. Unix behaviour is unchanged
  (rename over an open file always succeeds there).

### Changed

- **Kubernetes client** bumped to `k8s.io/client-go` and
  `k8s.io/apimachinery` v0.37.0 (from v0.36.2), with the matching
  `kube-openapi`, `utils`, and `structured-merge-diff` updates. Affects the
  Strimzi `KafkaUser`, CFK-manifest, and live-Kubernetes extractors.
- **Kafka client** `github.com/twmb/franz-go` bumped to v1.21.6 (from
  v1.21.3) — used by the live-cluster extractor.
- **Keystore support** `software.sslmate.com/src/go-pkcs12` bumped to
  v0.7.3, used for PKCS12 truststore/keystore loading.
- **Transitive updates** across `golang.org/x/*` (crypto, net, oauth2, sys,
  term, text, time), OpenTelemetry v1.44.0, and the `go-openapi/swag` split
  into per-concern modules.
- **Test-only dependencies** `testcontainers-go` and its Kafka module bumped
  to v0.44.0, and `github.com/moby/moby/api` to v1.55.0 — integration and
  e2e suites only, not shipped in the binary.

### Build

- Release and CI workflows moved to `actions/setup-go` v7,
  `golangci/golangci-lint-action` v9.3.0,
  `goreleaser/goreleaser-action` v7.2.3, and
  `anchore/sbom-action/download-syft` v0.24.2. Third-party actions stay
  pinned to commit SHAs per SLSA L2+ guidance.

## [0.9.0] - 2026-06-17

First tagged release — a feature-complete preview ahead of `1.0.0`.

### Added

- **Extract** Apache Kafka ACLs from nine sources: live cluster (`--from live`),
  `kafka-acls.sh --list` text dumps, structured `acls.json`/`acls.yaml`,
  CSV, shell scripts of `kafka-acls --add`, Strimzi `KafkaUser` CRs,
  CFK (Confluent for Kubernetes) manifests, a running Kubernetes cluster,
  and a stateless one-shot `convert` pipeline.
- **Plan** transforms `acls.json` into a `plan.json` + `report.txt` against
  user-supplied scopes and rules. Co-emits the report; refuses unhealthy
  plans unless `--allow-unmapped` / `--allow-rejected` are explicit.
- **Implicitly-derived operations** are expanded during planning: an Allow
  ACL granting only `Read`/`Write`/`Delete`/`Alter` is treated as also
  granting `Describe` (and `AlterConfigs` as granting `DescribeConfigs`),
  mirroring Kafka's authorizer. A lone `Write` ACL now maps cleanly to
  `DeveloperWrite` instead of landing in `UNMAPPED`. DENY ACLs are left
  untouched (denial is not transitive through implication).
- **Greedy multi-role coverage.** A principal that holds both consume and
  produce access on a resource (e.g. `Read`+`Write` on a Topic) now yields
  **both** `DeveloperRead` and `DeveloperWrite` bindings rather than a single
  `DeveloperRead` with the `Write` grant dropped to a warning. Rules are
  applied greedily in priority order until every operation is covered; an
  `ALL` group still collapses to one `ResourceOwner`/`SystemAdmin` binding.
  `PARTIAL_RULE_COVERAGE` now warns only when an operation is covered by no
  rule at all.
- **Apply** creates RBAC bindings in MDS, idempotent against the existing
  state, with per-binding parallelism. Emits a structured text/JSON
  summary on stdout (`--format text|json`) and a per-call audit trail
  in `apply.log`.
- **Verify** checks effective access of each binding in MDS (`--mode
  effective` default, `--mode bindings-exist` alternate). Emits an
  envelope `{schema_version, results, counts}` to both disk and stdout.
- **MDS retry middleware**: 5xx, 429, `io.EOF`, and connection resets
  retry with exponential backoff + jitter. Default 3 retries;
  `--mds-max-retries 0` disables; honours `Retry-After` (capped 60s).
- **JKS / PKCS12 / PEM** truststore + keystore support in the live
  Kafka extractor, detected by file extension.
- **JSON Schemas** for four stdout envelopes (`apply`, `verify`, `status`,
  `report`) and the two on-disk artefacts (`acls.json`, `plan.json`); all
  use string `schema_version: "1"`. (`diff` and `mds list-bindings` emit
  envelopes too — see their `--format json` output — but ship without a
  formal schema in v1.)
- **Cosign** keyless signing + **Syft** SBOMs in the release pipeline.

### Safety

- **Script-only deletion.** `delete-acls` and `delete-deny-acls` emit
  inspectable `kafka-acls --remove` scripts plus symmetric rollbacks rather
  than executing destructive changes themselves; there is no in-process
  deletion path.
- **Generated scripts re-verify integrity at run time.** They re-hash
  `plan.json` and refuse to run (exit 5) on a mismatch or when it cannot be
  hashed at all (fail-closed; override with `MONEDULA_SKIP_PLAN_HASH_CHECK=1`
  when the run directory is intentionally absent, e.g. inside a broker
  container).
- **Wildcard-principal DENYs are never removable.** `User:*`, the bare `*`,
  and any `<Type>:*` are classified `UNKNOWN` (their blast radius is
  unbounded) and are refused by both the generator and the `delete-deny-one`
  helper — there is no confirmation-token override.
- **DENY-removal safety** uses set-intersection overlap analysis with a live
  MDS re-check per ACL at script-execution time, not generation time.
- **MDS error bodies are length-capped** before they enter `verify.json`,
  stderr, or `apply.log` — the auth-token exchange caps at 256 B and every
  other HTTP call at 4 KiB. Defence-in-depth against a misbehaving server
  echoing the `Authorization` header or session state into an error body,
  and against an unbounded multi-MB body inflating memory or log files.
- **Malformed `client.properties` errors name the line number only** — the
  raw line content (which may be a misformatted `sasl.jaas.config` carrying
  `password="..."`) is never echoed into the error message.
- **Plan binding fields reject control characters** symmetrically with the
  ACL field gate. Tabs, NULs, and other C0/C1 controls are refused at plan
  load to keep them out of generated `kafka-acls --remove` scripts and the
  rolebinding payloads sent to MDS.
- **`diff` catches Scope and ResourcePattern drift.** A plan whose binding
  switched cluster scope or resource patterns (but kept Action/Role) is
  now reported as `changed` instead of silently matching.
- **`apply --apply-parallelism` is hard-capped at 64** (was previously
  unbounded). Above 64 the goroutine pool yields negligible additional
  throughput against MDS while exhausting file descriptors and risking
  rate-limit cascade. Pass `--apply-parallelism 64` to opt back in
  explicitly.
- **AGPL-3.0-or-later**; SPDX headers on every source file.

See [README.md](README.md) for the operator workflow.
