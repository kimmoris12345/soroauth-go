# Changelog

All notable changes to this project are documented here:

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Classify the workflows and supply-chain SARIF steps added by the latest main
  merge for the CI runtime budget and `make ci-local`, and make the action's
  `verify.sh` portable to Bash 3.2 so its local tests pass. (#632, #635)
- Fix #668, #666, #665, #667: test: assert every golden vector declares the
  current schema version, add binding failure template, mutation target, and
  CODEOWNERS entries
- docs: record the pre-merge supply-chain audit in CONTRIBUTING (#658)
- docs: document the credential arm constants (#656)
- docs: document the ci-local manifest's classification vocabulary (#660)

- docs: record pre-merge supply-chain audit, document credential arm constants,
  and explain ci-local manifest classification vocabulary (#658, #656, #660, PR
  #700)

- Fix #658: docs: record the pre-merge supply-chain audit in CONTRIBUTING
- Fix #656: docs: document the credential arm constants
- Fix #660: docs: document the ci-local manifest's classification vocabulary

- Fix #658: docs: record the pre-merge supply-chain audit in CONTRIBUTING
- Fix #656: docs: document the credential arm constants
- Fix #660: docs: document the ci-local manifest's classification vocabulary

### Added

- Classify this branch's three new workflows in the pull-request runtime budget
  registry, and give every supply-chain finding a SARIF location. GitHub code
  scanning rejects an entire SARIF run when any one result has no location
  (`locationFromSarifResult: expected at least one location`), and three
  findings named no file -- the dependency-change warning and, more seriously,
  the known-malicious-package and campaign-indicator blocks. Each now leads with
  the file it concerns, and the writer reports anything still unlocated against
  the scanner itself rather than emitting a run the upload will refuse. (#709,
  #713)
- Give the advisory scan a written policy, `.github/advisory-policy.json`, and
  apply it in `advisory_scan_report.py`. A finding fails the build only when it
  comes from a lockfile whose contents reach a consumer of this library and its
  advisory is not acknowledged there with a reason and the command that
  establishes it. Previously any advisory in any of the 22 lockfiles in the
  repository failed the job, including the e2e Rust test contract's `Cargo.lock`
  and Node dev dependencies, so the job could never pass and therefore gated
  nothing. A missing or malformed policy is an error, not a clean scan. (#709)
- Bump `github.com/klauspost/compress` to 1.20.2 for GO-2026-6865, a panic on
  two-block frames. The advisory names `compress/fse` and `compress/huff0`, and
  `go list -deps` puts both in this module's build graph, reached through
  `go-stellar-sdk/xdr` -> `compress/zstd` -> `huff0` -- the path that decodes
  untrusted XDR. Also bump `golang.org/x/crypto` to 0.56.0, which clears
  GO-2026-6354 and GO-2026-6355; those name `x/crypto/ssh`, which is not in the
  graph, so the bump removes noise rather than exposure. (#709)
- Set `GOTOOLCHAIN: auto` on the advisory scan step. `setup-go` exports
  `GOTOOLCHAIN=local`, which made osv-scanner's call analysis fail on five
  modules, so reachability was unavailable and every advisory was reported as
  though the vulnerable code were called. (#709)
- Add `timeout-minutes` bounds to CI workflow jobs and enforce workflow timeouts
  in `scripts/cilocal` tests. (#663, PR #706)
- Give every job in every workflow a job-level `timeout-minutes`, and enforce it
  with a meta-check in `scripts/cilocal` so a job added without one fails the
  build. GitHub's default for a job that omits it is the 6-hour runner maximum,
  so one hung job otherwise holds a runner for six hours. The check reads the
  workflows through the package's own parser, rejects a step-level
  `timeout-minutes` as a substitute for the job-level one, holds each job to a
  120-minute ceiling, and fails rather than passing vacuously if it parses no
  jobs. (#663, PR #705)
- Add a `make audit` target that runs the supply-chain scan against
  `origin/main..HEAD`, so a contributor can run locally the scan that the
  required `security / supply chain scan` check runs. It calls the script
  directly rather than through a pipe, so the exit status is the script's.
  (#664, PR #704)
- Strengthen CI's action-pinning check to require a full 40-character commit SHA
  on every `uses:`. It previously matched `@v<digit>`, so `@main`, `@master` or
  any branch name passed it, and it is now anchored to real `uses:` keys so it
  no longer matches its own source line. Verified by injecting `@main`, `@v7`
  and `@some-branch` in turn: each fails the check. (#662, PR #704)
- Extend the golden vector set to 30 cases, covering all four credential arms
  across the contract-fn, create-contract and create-contract-v2 invocation
  types, plus boundary cases (empty argument lists, expiration 1 and the
  maximum, a muxed address inside an argument, and a delegate address that
  appears at two nesting levels). Every case is generated by the pinned
  `@stellar/stellar-sdk@17.1.0` and committed, and
  `TestGoldenVectorsCoverEveryCredentialArm` asserts the arm distribution so a
  dropped case fails the build. (#620, #621)
- Derive the golden-vector verification test's expectation for a delegates
  entry's top-level node from the entry's own signature instead of assuming it
  is always a Void placeholder. CAP-71-01 permits a Void top-level signature for
  an account that authenticates purely through its delegates but does not
  require one, and a top-level address that is also a delegate is signed by the
  same `AuthorizeEntry` call. (#620)
- Serve an unknown `soroauth` subcommand from an executable named
  `soroauth-<command>` on `PATH`, run with the remaining arguments. Every
  built-in is dispatched first, including `help` and the version flags, so no
  file placed on `PATH` can shadow one. The plugin is given the sanitized
  environment `sanitizeHelperEnv` builds for an external signer helper rather
  than this process's environment, so the variable `--secret-env` names never
  reaches it. (#638)
- Set artifact retention explicitly, 7 days for a pull-request build and 30 for
  a `main` build. A pull-request artifact is built from untrusted fork code, so
  it is kept for the shortest useful window, while a `main` artifact is kept
  long enough to bisect a regression against. (#639)
- Document the air-gapped signing procedure in `docs/air-gapped-signing.md`: the
  threat model, the offline and online steps, how to record and re-check the
  payload binding on receipt, and what the air gap does not protect against.
  (#646)
- Add `EstimateEntrySignatureDelta`, which reports a `SignatureSizeEstimate` for
  how much a signature adds to an entry, so the resource-fee impact of signing
  can be accounted for before a transaction is assembled. (#306)
- Commit the branch protection and ruleset configuration as
  `.github/branch-protection.json` and add a drift check that compares it with
  the repository's live settings and reports any difference. (#628)
- Scan the full git history for committed secrets with gitleaks. The config
  extends gitleaks' default ruleset rather than replacing it, and adds a rule
  for a Stellar `S…` secret seed, which the default rules do not detect: a
  strkey's base32 body does not clear the generic-api-key entropy threshold, and
  an ed25519 seed is the one secret in this repository that signs transactions.
  Public strkeys are allowlisted by a prefix-restricted regex (`G`, `C`, `M`,
  `T`, `X`, `L`, `B`) rather than by path, so a seed committed into an
  allowlisted file still trips the scan; `S` is deliberately excluded. (#629)
- Scan every lockfile in the repository for known vulnerabilities with
  osv-scanner, walking the tree so the nested modules under `adapters/`,
  `bindings/`, `examples/`, `integrations/`, `mutation/`, `server/` and
  `testdata/` are covered. The job distinguishes a scanner fault from a finding
  and refuses to report a clean scan when no report was written. (#630)
- Record every verification and risk decision the verification service makes as
  a structured audit record, so an operator can reconstruct what was decided and
  why. No entry, signature or secret is written to the record. (#553)
- Add streaming batch signing over gRPC, with a per-item result so a caller
  learns which entries succeeded rather than only that the batch failed. (#555)
- Complete the browser extension's passkey flow, so the extension signs the same
  entry it has explained rather than stopping at the explanation. (#556)
- Scan published artifacts for known vulnerabilities on a schedule. (#563)
- Add a golden vector whose credential address is a `C…` contract,
  `v2_contract_address_testnet`, and point the browser passkey example's offline
  test at it. Every other vector names a classic `G…` account, and the host
  treats the two differently: `check_account_authentication` requires a classic
  account's signature to be the ed25519 `AccountEd25519Signature` vector, while
  a custom account's signature is whatever its `__check_auth` decodes — for a
  passkey, a `{public_key, signature}` map. The example was signing a `G…`
  vector with a passkey, which produced an entry the host would have rejected
  and which the delegate-tree validation added in #715 now refuses outright. The
  vector is recorded unsigned, because no keypair can sign for a contract.
- Keep the offline page's fixture honest from `vet and test`, with a Go test
  that writes a real passkey signature from the committed passkey vector onto
  the fixture's credential node. The Playwright job that caught this is
  `paths:`-filtered, so it shows no check row at all on a pull request that does
  not touch its paths, and could go red unnoticed.

- `CheckEnvelopeCorrespondence` verifies that each authorization entry's root
  invocation matches the `InvokeHostFunction` operation it accompanies field by
  field, reporting mismatches with field paths as well as unmatched operations
  or entries. (#619)
- `CheckProtocolCompatibility` checks whether an authorization entry (including
  nested delegates) is accepted, rejected, or accepted with different semantics
  on a target Stellar protocol version, citing CAP-46-11, CAP-71-01, and
  CAP-71-02. (#618)
- Add `EntryInfo.SigningStatus`, which reports from `Inspect`'s report whether
  every credential node of an entry, at every delegate depth, is signed
  (`SigningComplete`), some node is not (`SigningIncomplete`), or the entry is a
  source-account entry that needs no signature (`SigningNotRequired`). (#675)

- Add `CredentialArm.String`, returning the arm's stable identifier, the same
  value `Inspect` reports as `credential_type`. The arm constants are now
  declared from the `CredentialType` constants so the two cannot drift, and an
  unknown arm renders as `unknown("<value>")` rather than an empty string.
  (#673)
- Add `terraform/aws`, a Terraform module that deploys the verification service
  on AWS ECS Fargate inside a private VPC, with an internal-only load balancer
  and a read-only container root filesystem, plus a CI job that runs
  `terraform validate` and `terraform fmt -check` against it. (#561)
- Generate and sign an SBOM for every published artifact with syft and cosign,
  with a CI job that exercises the same toolchain on every push so a release
  does not discover a broken SBOM step at tag time. `docs/SBOM.md` records how
  the SBOMs are produced and how to verify one. (#562)
- Add a weekly RPC fixture replay that detects drift in testnet behaviour and
  opens an issue naming the fixtures that changed, with the recorded flows under
  `testdata/rpcflow/` and the replay harness in `rpcflow/`. (#567)
- Add a weekly wallet-adapter conformance run that regenerates the golden
  vectors, fails if the committed vectors moved, and asserts the OKX wallet SDK
  adapter still agrees with them. (#568)

- Add runnable Go documentation examples across signers, policy, and threshold
  signing. (#652, #653, #655, #654, PR #703)
- Add `adapters/pkcs11`, a signer for HSMs and smartcards over a PKCS#11
  binding. The user PIN is supplied by a `PINFunc` callback invoked per
  signature and is never stored on the signer or included in any error, and the
  adapter logs nothing. (#325)
- Ship the cross-language conformance suite: one committed case list at
  `testdata/conformance/cases.json`, a format spec in
  `testdata/conformance/README.md`, a Go oracle under `conformance/`, and
  reference thin runners for Python (`bindings/python/conformance/run.py`) and
  Node (`bindings/node/conformance/run.mjs`). A Go test asserts the oracle's
  output matches the committed golden vectors and that every error case is
  rejected with an acceptable kind. (#545)

- Guarantee no Go panic crosses an FFI boundary: every `//export` in
  `bindings/c/soroauth.go` now defers a recover that converts a panic into the
  ABI's error envelope (a new `PANIC` kind), writes the Go stack to stderr
  instead of the caller's return value, and strips embedded newlines. An
  enumeration test fails if a new `//export` is added without the guard or
  without the named return value the guard needs to write through. (#546)

- Make the HTTP verification service's authentication pluggable and
  per-operation: a new `Authenticator` interface, a shipped bearer-token scheme
  that accepts the legacy single-token form plus a richer `id:token:ops;...`
  form, and per-operation authorization that lets a caller be allowed to verify
  but not to run risk analysis. Tests cover a missing credential (401), a wrong
  credential (401), and an authenticated-but-unauthorized call (403), each
  asserting the rejected body carries no information about the submitted entry.
  (#548)

- Runnable Go examples show how to compare canonical JSON, distinguish entries
  by signature, mutate a cloned entry, and reserve a nonce before signing.
  (#649, #650, #651, PR #702)
- Add a verification-service capacity guide with measured request costs by entry
  shape and a repeatable benchmark. (#648)
- Add identifiable abort to FROST threshold signing: a failed round returns a
  `*ContributionError` naming the participant whose contribution was invalid,
  with `AbortEvidence` that `VerifyAbortEvidence` re-checks using only public
  group data. Missing contributions and timeouts are reported separately as
  `*UnavailableError` and are never accusations; a cancelled context returns its
  error unchanged. `AddCommitment` and `AddSignatureShare` now take the
  transport-authenticated sender ID, so a participant cannot frame another by
  labeling a crafted contribution with the victim's identifier. This is a
  breaking signature change for direct callers. (#571)
- Add typed constants for the three authorized function types, with
  round-tripping to and from the SDK's enum, so callers can branch on a function
  type without reaching into the generated XDR names. An unrecognised value
  returns the existing unsupported-function-type error rather than a zero value.
  (#674)

- Add `IsFullySigned`, which reports whether every node of an entry that needs a
  signature has one, at every delegate depth. A source-account entry is reported
  as not requiring a signature rather than as unsigned, and an empty `ScvVec`
  counts as unsigned, matching `Inspect`. (#675)

- The verification service's health response now reports the library version and
  build commit, so an operator can tell what is actually running rather than
  inferring it from the deployed image tag. (#677)
- Add `CheckBatchNonces`, which refuses a batch where one address reuses a
  nonce. `AuthorizeAll` runs it before any signer is called, so a hardware
  wallet is never asked to approve a batch the host would reject on chain.
  (#312)

- Add offline account-policy evaluation: `EvaluateAccountPolicy` reports a
  `PolicyEvalResult` with `PolicyViolation` entries for an entry against an
  `AccountPolicy`, with `RequiredSigner` as a built-in policy. (#314)

- Add the `VersionedSigner` interface, which reports the key version behind each
  signature so a mid-batch key rotation is detected and refused rather than
  producing a batch signed by two different keys. `Address` is unchanged by
  rotation: it identifies the account, not the key material. (#328)

- Cover authorization entries spread across a multi-operation transaction in the
  envelope tests. (#311)

- Publish `@soroauth/node` from a version tag with a prebuilt bindings pair for
  `linux-x64`, `linux-arm64`, `darwin-x64` and `darwin-arm64`, so `npm install`
  no longer needs a Go toolchain. Publishing is tag-gated and carries npm
  provenance, and the tarball is refused unless every platform pair is present
  and each binary matches the architecture its directory names. Installing on a
  platform without a prebuild still falls back to the source build, and CI
  exercises that fallback as well as the prebuild path.
- `HostRules` enumerates every rule the Soroban host enforces on an
  authorization entry, each with its `rs-soroban-env` source citation, and marks
  the rules that cannot be checked offline with the reason instead of omitting
  them. `ValidateEntry` checks every offline rule in one place — delegate order
  and uniqueness, delegate depth, value depth, map key order in the host's value
  order (not XDR byte order), value and symbol form, address types, the classic
  multisig vector, and create-contract authorization — and reports a violation
  as a `*HostRuleError` that matches the new `ErrHostRuleViolation`.
  `AuthorizeEntry` and `StreamingSign` run it before any signer is called and
  again on the signed result. [docs/host-rules.md](docs/host-rules.md) is the
  documented copy, and a test fails if it and the code disagree. (#623)
- The delegate tree depth limit is established from the host source and
  enforced: the host reads a delegate at depth k only when k + 1 +
  depth(signature) <= 100 (98 levels with Void signatures, 96 with ed25519), and
  soroauth applies one policy, `MaxDelegateDepth = 54`, the deepest fully signed
  tree its own bounded decoder can read back. `WithDelegates`, `ValidateEntry`,
  `AuthorizeEntry` and `StreamingSign` refuse a deeper tree with the new
  `ErrDelegateDepthLimit` before signing. The host has no breadth limit; the
  per-delegate resource cost is measured and documented instead.
  `testdata/host-probe` (`make host-probe`) measures every boundary against the
  real soroban-env-host 30.0.1, and e2e scenarios S, S-host and S-over confirm
  them on testnet. (#622)

- Add five AST-based repository invariant linters (`NoPanic`, `NoLogging`,
  `NoMathRand`, `NoFloats`, `NoMutation`) in `internal/invariants`, each with
  violating and compliant test fixtures and an exemption directive
  (`// invariant-allow: <rule> <reason>`). A root-level test runs all analyzers
  across the full repo tree. (#627)

- Load custom risk rules from JSON or YAML configuration via `LoadRiskRules`,
  evaluated alongside built-in heuristics. Four rule types are supported:
  `contract_allowlist`, `function_allowlist`, `max_amount` and
  `forbidden_sac_admin`. Malformed rules fail at load time naming the offending
  rule, and configured rules cannot suppress built-in findings. (#626)

- Add `VerifyInvocationTree` to compare the library's invocation tree against
  the host's reported tree structurally. A divergence reports the exact path
  where the trees differ. Comparison covers function type, contract address,
  function name, arguments and sub-invocations recursively at arbitrary depth.
  (#625)

- Audit every address-handling site for muxed account behaviour. Muxed addresses
  in invocation arguments are now reported in full (`M…` strkey) via
  `FormatArgumentAddress` and `FormatScVal`, never truncated to the underlying
  account. The canonical JSON encoder/decoder round-trips the `muxed_account`
  type, and credentials still refuse muxed addresses unchanged. (#624)

- `examples/opentelemetry` traces the whole `rpcflow.SignAndSubmit` flow as one
  OpenTelemetry trace: record pass, signing, enforcing pass, submission and
  polling, with the two passes' resource fees and their difference as
  attributes. It wraps `rpcflow.Client` and each `soroauth.Signer` rather than
  forking the flow, lives in its own module so OpenTelemetry never enters the
  root `go.mod`, ships `cmd/trace-transfer` for testnet with a real captured
  trace in its README, and asserts that no span carries a secret, an entry or a
  signature. (#422)

- Add Go doc examples for signer chain fallback/quorum, threshold signer, policy
  package, and document authorized function types. (#652, #653, #654, #655,
  #703)

- test: assert every golden vector declares the current schema version (#668)
- chore: issue template for a platform-specific binding failure (#666)
- chore: a make target for the mutation suite (#665)
- chore: CODEOWNERS entries for the bindings and adapters (#667)
- Fix CI on PR #701: add issue reference for commits (#668)
- Add a per-caller token-bucket rate limit to the verification service, checked
  before the body is read and before a concurrency slot is taken. A refusal is
  `429` with `Retry-After`; `AUTH_TOKEN` accepts a comma-separated list so
  distinct clients get distinct quotas, and a new limit-rejection metric splits
  sheds by rate, concurrency and body. (#549)

- Add `testentry`, a package of deterministic builders for downstream test
  suites: `Key`, `MustKey`, `ContractAddress` and `MustContractAddress` derive
  the same keys the repository's own vectors use, from public labels. These are
  public test keys and must never be funded on mainnet. (#323)
- Add `adapters/trezor`, a Trezor hardware-wallet signer behind a `Transport`
  interface so the device protocol can be driven or faked without the library
  depending on a USB stack. (#326)
- Add mutual TLS and optional certificate pinning for the gRPC service:
  `integrations/grpc/tls.go` builds `grpc.credentials.TransportCredentials` that
  require and verify client certificates at the handshake, so an unverified
  client is refused before any method runs. Pinning is optional and expressed as
  the hex SHA-256 of the peer's SPKI. Tests cover an untrusted client, an
  expired certificate, a pin mismatch, and the happy path; test certificates are
  generated at test time and never committed. (#554)

- Run the OpenAPI conformance check on pull requests when its inputs change, and
  prove the check rejects an extra field, a renamed field, an undeclared status
  and the wrong body shape rather than only passing on a correct response.
  (#552)

- Add `adapters/azurekv`, an Azure Key Vault signer behind a `SignerClient`
  interface, with its own CI job alongside the other adapters. (#324)

- Add golden vectors for contract addresses used as delegates, including a
  contract nested under an account and a level mixing account and contract
  delegates, generated by the pinned JS SDK. (#307)
- Add batched user presence for hardware and passkey signers:
  `WithPresenceBatcher` and the `PresenceBatcher` interface let one
  user-presence confirmation cover a batch of entries, instead of prompting per
  entry. (#327)

- Add a golden vector covering every `ScVal` argument type at its boundary
  values, generated by the pinned JS SDK. (#310)
- Add a Helm chart and plain Kubernetes manifests for the verification service.
  The chart runs the server from the published image, uses `/healthz` for all
  probes, separates metrics onto their own Service, and refuses to render
  without an existing token Secret. CI lints and validates both, then deploys
  the chart in kind and verifies a golden vector through the service. (#560)

- Make the WebAssembly signing core reproducible: both targets are built with
  `-trimpath -buildvcs=false`, `scripts/reproduce-wasm.sh` rebuilds a tag twice
  and writes `soroauth-wasm-checksums.txt`, and the release and npm package
  publish that digest. A `reproduce-wasm` CI job rebuilds the published tag and
  fails on any difference. (#558)

- Add a WASI build of the signing core (`cmd/soroauthwasi`, `GOOS=wasip1`) that
  speaks one JSON request over stdin and one response over stdout, needs no
  JavaScript host, and replays the golden vectors under Node's WASI runtime.
  Both wasm targets share `internal/wasmcore`. (#565)

- Extend the composite action with `envelope` and `envelope-file` inputs, which
  report every authorization entry by operation, index and address in the job
  summary, plus a `fail-on` input for envelope-wide verdict conditions. (#559)

- Add the mixed-arm e2e scenario: one transaction carries source-account,
  legacy, V2 and delegates entries, and a negative control removes the V2
  signature and requires the host to refuse it. The `modular-account` fixture
  gains a `require_all` entry point for it. (#566)

- Publish the Python binding to PyPI on each `v*` tag: a per-platform wheel
  matrix (linux-x86\_64, linux-aarch64, darwin-x86\_64, darwin-aarch64) bundles
  the `libsoroauth` native library, auditwheel / delocate repair satisfies the
  manylinux and macOS policies, and PyPI trusted publishing (OIDC) replaces any
  long-lived token. A golden-vector smoke test runs before and after publish.
  (#540)

- Add PEP 561 `py.typed` marker and `__init__.pyi` stubs to the Python binding:
  all public symbols, exception classes, and result types are typed, a mypy
  harness in `bindings/python/typecheck/` verifies the stubs, and
  `ci-python.yml` runs `mypy --strict` on every push to `main`. (#541)

- Publish the JVM binding to Maven Central on each `v*` tag: the pom now carries
  all required Central metadata (licenses, developers, scm, issueManagement), a
  `release` profile adds sources, Javadoc, and GPG signatures via the new
  Central Portal (`central-publishing-maven-plugin`), a four-platform native
  matrix builds and bundles `libsoroauth`, and a cross-platform consumer smoke
  test resolves the published artifact from `repo1.maven.org` and replays all
  golden vectors. (#544)

- Document the C ABI threading contract in `bindings/c/THREADING.md`: every
  exported symbol is concurrency-safe with no initialisation call and no
  library-wide lock; the caller owns every returned `char *` and must call
  `SoroauthFree` exactly once. `TestABIThreadingContract` proves the contract on
  the Go side with `GOMAXPROCS*4` goroutines running 24 iterations each under
  `go test -race`. (#547)

- Expose `Version` constant in the root package and document it in package docs,
  ensuring programmatic access to the library version and aligning CLI defaults
  with the library version. (#676)

- Report the exact `soroauth` build identity (tag, commit, build timestamp, Go
  version) in the composite GitHub Action outputs (`version`) and job summary
  (`$GITHUB_STEP_SUMMARY`), with tests and reproducible pinning documentation.
  (#678)

- Assert structured platform support documentation in each binding README across
  supported operating systems and architectures. (#670)

- Assert help lines for every public `.PHONY` target and establish documented
  conventions for internal targets. (#672)

- Add a FROST distributed key generation ceremony in `frost/dkg.go`: every
  participant contributes a VSS commitment and proof of knowledge, verifies
  every peer's contributions, and finishes with exactly the `DKGShare` the FROST
  signer consumes. No participant or coordinator ever holds the full key.
  `DKGTranscript` is the public, independently verifiable record of the
  ceremony; a participant that aborts or sends a malformed contribution is named
  in a `*DKGError` and the ceremony fails closed. (#569)

- Add proactive share refresh in `frost/refresh.go`: every participant
  contributes a zero-constant-term polynomial, so the group verification key and
  account address are unchanged while every secret share and public key share
  moves to a new epoch. Old shares cannot be combined with refreshed ones to
  sign, a missed refresh is named, and a contribution that fails `vss_verify` or
  changes the constant term is refused. (#570)

- Add signed session transcripts: `SessionTranscript`, `TranscriptRecorder` and
  `VerifyTranscript`, attached to a `Coordinator` with `WithSessionTranscript`.
  Every session records its participants, payload hash, rounds, outcome and
  audit records; failed and aborted sessions record their reason. The
  coordinator signs the transcript once with Ed25519 and the public key travels
  inside it, so verification needs no coordinator cooperation. A transcript
  carries no key share, seed, nonce or signature value. (#572)

- Add `POST /risk` to the verification service and the OpenAPI document: it
  returns the structural analyzer's findings with their exported, stable `code`s
  and severities, under the same authentication and concurrency bound as
  `/verify`. Every report carries the analyzer's note that findings are
  heuristics, not a safety guarantee. The finding identifiers are now exported
  as `FindingCode*` constants. (#564)

- Add a structured audit record for every signing decision: `AuditRecord` and
  the `AuditSink` interface, attached with the `WithAudit` option. A record is
  written whether the decision was to sign or to refuse, and an audit write
  failure fails the call rather than being dropped. The record carries hashes
  and metadata only — never a seed, key or signature value, which a test
  asserts. (#319)

- Add `StreamingSign`, which walks a delegate tree node by node through a
  `NodeVisitor` instead of materialising the whole tree, so a very large tree
  can be signed without holding every node in memory at once. (#315)

- Add `WithRateLimit`, a signer wrapper with `RateLimitConfig` and
  `RateLimitMode`, for remote signers behind a provider quota. (#329)

### Fixed

- `Clone` decodes the binary XDR produced by its encoder so it can return an
  independent copy of the original authorization entry. (#650)

- The `delegates_chain_depth_57` golden vector claimed to be the deepest
  delegate nesting the library accepts end to end, but soroauth signed that
  chain and then refused to decode its own output: signing the leaf adds three
  levels of XDR nesting. The vector is regenerated at depth 54
  (`delegates_chain_depth_54`), the deepest signed chain that decodes, and a
  test decodes its signed entry. No emitted bytes change. (#622)
- Document the intermittent macOS crash in the Node binding under `node:test` in
  `bindings/node/README.md`: Go's cgo entry reuses the g0 stack bounds recorded
  on an earlier entry, so being re-entered on another thread trips
  `morestack on g0`. Linux is unaffected, and ordinary synchronous use was not
  reproduced as failing. (#518)
- Add entry expiry and freshness helpers: `CheckExpiration` reports an
  `EntryValidity` for an entry against a current ledger, and `IsExpired` and
  `WithinMargin` answer the two questions callers were writing by hand. The
  expiration ledger itself is still valid, matching the host, which rejects only
  once the current ledger is past it. (#320)

- Add `MergeEntries`, which combines independently signed copies of one
  authorization entry and reports a `MergeConflict` rather than silently
  preferring one copy, so two parties signing the same entry in parallel can
  combine their results. (#321)

- Add a pluggable signature-shape registry: `ShapeRegistry` with
  `ShapeRegistration`, `ShapeMatcher` and `ShapeVerifier`, plus
  `DefaultShapeRegistry` for the shapes the library already knows. A custom
  account's signature shape can be registered without changing the library.
  (#322)

- The C ABI ships a committed, hand-written `bindings/c/libsoroauth.h` instead
  of whatever cgo generated, with a test that fails when the header and the
  exported functions disagree, so a signature change can no longer reach
  consumers unnoticed. (#539)

- Add `make ci-local`, which runs everything CI runs, in CI's order, with the
  commands CI uses. `scripts/cilocal` reads the `run:` steps out of
  `.github/workflows/*.yml` and executes them as written under bash, from each
  step's working directory and with the workflow, job and step `env`, and
  provides `$GITHUB_PATH`, `$GITHUB_ENV`, `$GITHUB_OUTPUT` and
  `$GITHUB_STEP_SUMMARY` so steps that hand state to later steps keep working.
  The commands are read rather than copied, so a step added to an existing job
  runs locally with no edit here.

  What cannot be read from a workflow is classified in
  `scripts/cilocal/manifest.json`: a job names the tools it `requires` (a
  missing one skips the job and says which), a job a laptop cannot do carries
  the reason it is skipped, and a step written against the Actions runtime gets
  a local stand-in with a stated reason. Every skip is printed with its reason
  and counted, and `make ci-local CI_LOCAL_FLAGS=-strict` turns any skip into a
  failure, so a missing prerequisite is never silent.

  `go test ./scripts/cilocal` is the drift check and runs as part of
  `go test ./...`: it fails when a workflow, job or step is unclassified, when a
  job uses a non-plumbing action with no classification, or when the manifest
  names something that no longer exists. `make ci-local-check` runs only that
  check, and the runner runs it first and refuses to run a subset on a mismatch.

  Plain `make` stays `fmt`, `vet` and `test`: `ci-local` is the thorough target,
  not a replacement for the fast loop. (#423)

- Add an optional dev container (`.devcontainer`) with Go, Node, Rust and
  `stellar-cli` at the versions the repository pins, for VS Code Dev Containers
  and GitHub Codespaces. The versions are read from `go.mod`, the
  `rust-toolchain.toml` files, the vector generator's `package.json` and the new
  `e2e/contracts/stellar-cli.version`, never restated, and every download is
  checksum-verified. The `ci / devcontainer` workflow builds it and checks the
  tools and `make`, `make vectors-check` and the build half of `make e2e` inside
  it. (#421)

- Audit where key material is held, in `docs/signers.md`. The finding is that
  nothing in the library is zeroed, and for the CLI's `--secret-env` path
  nothing can be: `os.Getenv` returns an immutable string, so there is no
  library-owned buffer to overwrite, and the bytes remain in the process
  environment block regardless. `TestNoKeyMaterialZeroingIsClaimed` keeps the
  audit and the code in step. (#417)

- Add ten README recipes with compile-checked source snippets, a contributor
  guide, a security policy, and an issue backlog. (#408, #409, #410, #411)

- Add the `explain-error` CLI subcommand and vector-discrepancy issue template
  reference. (#400, #401, #402, #403)

### Changed

- `AuthorizeEntry` and `StreamingSign` now refuse, with `ErrHostRuleViolation`,
  an entry or a signature the host would refuse for its ordering or canonical
  form — including a signature on a classic `G…` node that is not the account
  signature vector, which the host cannot accept. `WithDelegates` refuses a tree
  deeper than `MaxDelegateDepth` (54) rather than 64; that refusal still matches
  `ErrDecodeLimit`. `ValidateDelegateOrder` errors are now `*HostRuleError`s
  with unchanged messages. The CLI reports the new sentinels as
  `delegate_depth_limit` and `host_rule_violation` and exits with the
  signing-refusal code. (#622, #623)
- `soroauth explain-error` now exits 1 when the entry decodes but cannot be
  inspected (for example, a muxed credential address), in text mode as well as
  with `--json`. Text mode used to print the error and exit 0, and the `--json`
  exit 1 was undocumented; the code is now listed in `explain-error -h`. Found
  by the new test that holds every documented exit code to the implementation.
  (#669)
- **C shared-library ABI** (`bindings/c`) builds the signing core as a
  `c-shared` library and exposes the authorization operations and typed errors
  through a JSON-based C interface. (#339)

- `Equal` and `Clone` are available from the Go package: `Equal` compares
  authorization entries by their encoded XDR bytes, and `Clone` returns a deep
  copy that can be mutated without changing the original entry. (#385)

- `Inspect` returns `ErrUnsupportedFunctionType` for invocation function types
  it does not support, so callers can distinguish unsupported input from a
  successful inspection. (#387)

- Decode limits are exposed through `MaxDecodeDepth`, `MaxDecodeInputBytes` and
  `LimitOptions`. Callers may tighten the bounds used when decoding
  authorization entries and transaction envelopes, but cannot loosen the
  defaults. (#388)

- **The minimum Go version is now 1.26.3** (was 1.25.0). `go.mod`, every
  `adapters/*/go.mod`, the README and CONTRIBUTING name the same version, and no
  `toolchain` line is present. `go mod tidy` removes a `toolchain` line that
  equals the `go` directive and keeps one that names a higher version, so with
  both at 1.26.3 the `go` directive alone selects the compiler. An earlier entry
  here claimed the line was "restored"; it was not, and could not be while the
  two versions match. (#517)

  The move was forced, not chosen: `github.com/prometheus/client_golang` v1.25.0
  declares `go 1.26.0`, and a module cannot require less than its dependencies.
  It arrived as a Dependabot bump that also deleted the `toolchain` line, so the
  floor moved with no document saying so and four workflows went red on `main` —
  `ci-adapters` (all three adapters), `ci-go`, `ci-image` and `ci-node`.

  It then moved again, from 1.26.0 to 1.26.3, when the FROST threshold-signer
  dependencies landed. Both times the adapter modules were left behind and
  `ci / adapters` went red; `internal/doccheck` now fails the build when an
  adapter or the README disagrees with `go.mod`, so the next move cannot be
  partial.

  Consumers on Go 1.25 must upgrade. `docs/sdk-support.md` carries the policy
  for moving the floor.

- Signer work. `signertest.Run` is an importable conformance suite for the
  `Signer` contract (stable address, honoured context without signing, an
  untouched preimage, no partial value on failure, and determinism only when the
  caller declares it); every signer this module ships passes it, and a nil
  signer fails it loudly. `CheckPossession` signs a throwaway payload bound to a
  network ID no network uses and verifies it against the claimed address,
  reporting `cannot_check` where the library cannot decide offline;
  `soroauth doctor` runs it for the seed named by `--secret-env` (with
  `--address` to name the account it should sign for). `NewFallbackSigner` and
  `NewQuorumSigner` combine signers for one address: only errors marked with
  `MarkTransient` fall through, a policy refusal or any unclassified error stops
  the chain, disagreeing quorum signatures are refused, and every attempt
  reaches an audit sink. `VerifyAttestation` verifies a passkey registration
  (`none` and `packed`, other formats refused) and separates what was proven
  from what was asserted.
- The CLI can obtain an authorization entry and submit one, which are the two
  steps its whole workflow was missing. `soroauth simulate` runs the record pass
  for a transaction envelope and prints every entry the host recorded with its
  operation index, entry index and credential arm, plus the minimum resource
  fee, the `SorobanTransactionData`, the ledger it ran against and the input
  envelope rebuilt with the recorded entries attached — the thing the next step
  has to sign. The arm is reported as the host recorded it, not as the caller
  asked for, because `--use-upgraded-auth` is best-effort. `soroauth submit`
  then takes that envelope, runs the enforcing pass, signs the envelope with the
  seed named by `--secret-env` (never a flag value), sends it and polls to a
  terminal state, printing the hash the moment the RPC accepts it so a timeout
  still leaves something to look up. It refuses to submit a transaction whose
  address entries are unsigned unless `--allow-unsigned` says otherwise, naming
  the address; a delegates entry's Void top-level node is not a refusal, because
  CAP-71-01 permits it. Neither subcommand invents an endpoint: `--rpc-url` or
  `$SOROAUTH_RPC_URL` is required. (#368, #369)

- `rpcflow` exposes the two halves of the flow the CLI needed. `SimulateRecord`
  runs the record pass and returns the recorded entries with their positions and
  arms, the minimum resource fee, the transaction data and a rebuilt envelope;
  `Submit` runs the enforcing pass, assembles, signs the envelope, sends and
  polls. `SignAndSubmit` now ends by calling `Submit`, so the enforcing pass has
  one implementation rather than one per entry point, and `Submit` carries an
  `OnSent` hook that fires between the send and the poll. `Submission.Arm` is
  reported with the library's own credential-type names (`address_v2`) rather
  than the XDR enum name, matching what `inspect` reports for the same entry.
  (#368, #369)

- `soroauth.DecodeTransactionEnvelope` bounds a transaction envelope the way
  `DecodeAuthorizationEntry` bounds an entry: `MaxDecodeDepth` and the 1 MiB
  decoded input limit instead of the Go SDK's much looser defaults. (#377)

- A check over the AST enforces that no exported function of this module reaches
  the SDK's unbounded XDR decoders. `internal/decodepolicy` resolves the `xdr`
  package's local name from each file's imports so `encoding/json.Unmarshal` is
  not a false positive, follows package-local calls so moving the decode into a
  helper does not hide it, reports the whole call chain, and treats
  `SafeUnmarshalBase64WithOptions` as the bounded call it is. A deliberate
  exception is an explicit `decode-allow:` comment with a reason, and a run that
  finds no exported function at all fails rather than passing vacuously. The
  violations it found are fixed: `TUI` decoded its `--entry` with the SDK
  default, `rpcflow` decoded recorded entries that way, and the README
  Quickstart and the migration guide taught it. (#377)

- A nightly workflow builds and tests against `go-stellar-sdk@main` in a
  workflow of its own, so a break there cannot turn the pinned build red. It
  runs the build, the race-detector suite and the golden vectors — the wire
  format is what a bump is most likely to move — updates one rolling tracking
  issue on failure rather than filing one per night, and reports a green run in
  the job summary and in a README badge so a job that has stopped running is
  distinguishable from one that keeps passing. (#376)

- Entries signed by the `v0.1.0` release are frozen under
  `testdata/frozen/v0.1.0/` and checked against the current code: each must
  still decode to the same bytes, rebuild the payload the release recorded,
  verify, and inspect to the same structure. The set is produced by
  `scripts/frozengen` running inside the release's checkout, is never
  regenerated, and lives outside `testdata/vectors` so `make vectors` cannot
  move it; `make vectors-check` and CI diff it too. A frozen entry that stops
  verifying is a wire-format regression and fails the build. (#360)

- The wasm build is checked against the generated corpora, not only the golden
  vectors. `wasm/parity.mjs` now replays the differential fuzzing corpus and its
  frozen regressions, and the fuzz seed corpus, through
  `wasm/dist/soroauth.wasm` and asserts byte equality against the native build.
  The fuzz seeds' native results are recorded in
  `testdata/wasm-parity/fuzz_expectations.json` by `cmd/gencorpus`, so they are
  drift-checked with the seeds they describe; a seed the native build refused
  must be refused by the wasm build too. The harness reports the case counts and
  its elapsed time against a 60-second budget. (#364)

- The signing-path benchmark gate is split per operation and per credential arm.
  `bench_arms_test.go` adds `BenchmarkVerifyEntry` and `BenchmarkDiffEntries` on
  legacy, V2 and delegates, plus `BenchmarkDelegateTree` parameterised by node
  count, so a regression in one arm cannot hide behind an improvement in
  another. `scripts/checkbench` now reports a failure by the operation and arm
  it gates (`verification/delegates`) with the measured value and the committed
  baseline, and `testdata/bench/budgets.json` carries a separate baseline per
  arm. (#365)

- The documentation directory has an index: [`docs/README.md`](docs/README.md)
  lists every document in the repository with one line on the question it
  answers, and the README links to it. (#173)

- Markdown is normalised by Prettier, with the config committed
  (`.prettierrc.json`, `.prettierignore`) and every existing file reformatted
  once, so a prose diff is about content rather than about re-wrapping. The
  check runs as a step of the existing `vet and test` job rather than as a new
  workflow, because pull requests are capped at three checks. The README's
  protocol-version table parser was relaxed to tolerate the column padding a
  formatter emits. (#174)

- The signing-flow and delegate-tree diagrams in `ARCHITECTURE.md` are now
  rendered SVGs committed alongside their Graphviz sources under
  `docs/diagrams/`. Each keeps its ASCII text as a `<details>` fallback for
  terminal readers, both render on a white background so they stay legible in
  either GitHub theme, and a CI drift check fails if a source is edited without
  re-rendering. (#175)

- The issue label taxonomy — the complexity labels and the points they carry,
  the area labels, the type labels and the `Stellar Wave` program label — is
  documented in [`docs/labels.md`](docs/labels.md), linked from
  `CONTRIBUTING.md`, and states that the maintainer has the final say on
  complexity. (#176)

- The P-256 primitives have a runnable doc example each: `ExampleSignSecp256r1`,
  `ExampleVerifySecp256r1`, `ExampleParseSecp256r1Signature`,
  `ExampleParseDERECDSASignature` and `ExampleSecp256r1SignatureScVal`. These
  are the helpers someone writing their own signer reaches for first, so each is
  shown with the property that makes it safe rather than only its happy path:
  the fixed-width low-S output, the refusal of a wrong payload and of a high-S
  encoding, the refusal to pad a short signature or to accept DER with trailing
  bytes, and the sorted `{public_key, signature}` map a custom account's
  `__check_auth` decodes. The two parse examples share the key material from the
  committed passkey vector, so they can be read side by side and cannot drift
  from it. The 64 signature bytes are non-deterministic — ES256 draws a fresh
  nonce per signature — so every example prints the invariants rather than the
  signature. `go test` runs them, so a change to any of the five is caught
  rather than described. (#33)

- `NewPasskeySigner` has a runnable end-to-end example.
  `ExampleNewPasskeySigner_authorizeEndToEnd` signs a passkey wallet's
  address-bound credential node: it derives the wallet address and its P-256
  credential key from fixed labels, signs with `SignSecp256r1` and
  `Secp256r1SignatureScVal`, writes the result with `AuthorizeEntry` and
  `ForAddress`, and then checks the signature that landed in the entry against
  the payload rebuilt from that same entry. It also shows the user-verification
  guard refusing an assertion that only proves presence. Every printed line is
  stable across runs; the 64 signature bytes are not, because ES256 signs with a
  fresh nonce each time, so they are verified rather than printed. Examples are
  compiled and run by `go test`, so this one cannot rot the way a prose snippet
  can. (#32)

- `ExpirationAfter` has a runnable doc example. `ExampleExpirationAfter` walks
  the "about an hour" case and both refusals (a zero lifetime, and a sum that
  would overflow a ledger sequence), so the function's contract is executed by
  `go test` rather than described in prose that can go stale. (#139)

- `soroauth --version` reports the build version, commit and Go toolchain. The
  three build fields are stamped with `-ldflags`: the release workflow passes
  the tag, the commit and the run's date, and `make build` stamps the checkout
  it built from. A binary built with neither reports `dev`/`unknown` rather than
  an empty string, and the toolchain version is read from the running binary so
  it cannot drift from the toolchain that produced it. A test fails if the
  release workflow stops passing the fields. (#140)

- New subcommand: `soroauth man` emits a roff man page for the CLI, to stdout or
  to a file with `--out`. The page is generated from the same command/flag table
  the shell completions come from, so it cannot document a flag the binary does
  not accept, and it carries no build timestamp — two builds of the same source
  emit identical bytes. `make man` writes `bin/soroauth.1`, and every `v*`
  release attaches `soroauth.1` alongside the binaries. (#141)

- `--entry` input failures now say which of the two problems a value has: it is
  not base64 at all, or it decodes as base64 but is not an authorization entry
  (or a transaction envelope with an invokeHostFunction operation). The two used
  to read identically, and they call for different fixes. Neither message echoes
  the input, which may be a signed entry. (#142)

- Passkey signature-shape golden vectors. `testdata/gen/gen-passkey.mjs` drives
  a pinned `smart-account-kit@0.8.0` (the OpenZeppelin/Stellar SDK for smart
  accounts with WebAuthn passkeys) and records the `{ public_key, signature }`
  map it builds for fixed P-256 keys and signatures, including the leading-zero
  and high-bit edge bytes. It refuses to run against any other library version,
  `passkey_golden_test.go` asserts `Secp256r1SignatureScVal` reproduces every
  vector byte for byte, and CI regenerates them and fails on drift. The passkey
  signature shape is no longer only asserted in a guide. (#27)

- `examples/browser-passkey` now signs _and submits_: it builds a native-XLM SAC
  transfer from the wallet contract, simulates in record mode, derives and signs
  the payload in the browser, re-simulates in enforce mode, submits, and prints
  the transaction hash with a `stellar.expert` link. The fee payer is either a
  relayer URL (no secret in the page) or a throwaway testnet secret held in
  memory for one call. `examples/browser-passkey/app.test.mjs` runs the page's
  SDK calls, credential-arm walk and signature ScVal shape against the pinned
  SDK, because the ceremony itself needs a browser. (#55)

- Differential fuzzing across implementations. `cmd/difffuzz` generates a
  deterministic corpus of random, structurally valid authorization entries
  across every credentials arm and records this library's preimage and payload
  for each; `make differential` requires `@stellar/stellar-sdk` and the Python
  `stellar-sdk` to reproduce every payload, and a case that diverged is frozen
  into `testdata/differential/regressions/` so it keeps being checked. Fixed
  vectors only cover the cases someone thought of. (#47)

- The parity suites run on a weekly schedule and on published releases as well
  as on push to `main`, and the matrix now includes the JS vector drift check
  and the differential suite. A failure names the suite in its job name and the
  case in its log. (#48)

- `NewPasskeySignerFromAssertion`, the full passkey signer: it takes a parsed
  WebAuthn assertion and the credential's P-256 public key, verifies the
  assertion itself — the UP/UV flags the options require, the challenge binding,
  and the ES256 signature over
  `SHA-256(authenticatorData || SHA-256(clientDataJSON))` — and only then writes
  the `{public_key, signature}` ScVal a passkey wallet's `__check_auth` decodes.
  A failure is `ErrVerificationFailed` or `ErrSignatureMismatch`, and it works
  through `AuthorizeEntry` with `ForAddress` unchanged. `ParseDERECDSASignature`
  and `WebAuthnAssertion.SignedBytes` are the two primitives it is built from.
  (#26)

- `docs/passkeys.md` teaches the correct challenge check. It previously compared
  `SHA-256(clientDataJSON)` against the payload, which never held — the
  authenticator does not sign the client data alone, and its hash is not the
  payload. It now uses `ParseWebAuthnAssertionForPayload`, which compares the
  challenge in the received client data against the payload, and the signing
  example uses `NewPasskeySignerFromAssertion` rather than hand-rolled ES256
  verification and a callback signer.

- `DescribeSignature` and `SignatureShape` report structural descriptions of
  uncheckable custom account signatures best-effort without upgrading them into
  verification verdicts. (#63)

- `VerifyAll` batch verification API with configurable concurrency
  (`WithConcurrency`), reporting per-entry verdicts without aborting the entire
  batch on individual entry failures. (#62)

- `payload`, `sign` and `delegates` accept `--entry -`, reading the entry from
  standard input, so the subcommands compose in a pipeline:

  ```sh
  soroauth delegates --entry entry.b64 --valid-until 1234567 --delegate GABC... | \
    soroauth sign --entry - --valid-until 1234567 --network testnet --secret-env SEED --for GABC...
  ```

  The value read is trimmed of surrounding whitespace, because every subcommand
  prints its base64 with a trailing newline and the XDR decoder refuses a blob
  carrying one. (#84)

- Every golden vector carries a `schema_version`, written by the generator, and
  `golden_test.go` refuses a vector whose version it does not know rather than
  reading fields that may have moved. (#50)

- `e2e/contracts/policy-account`, a new contract fixture with unit tests: a
  custom account whose `__check_auth` reads the _amount_ out of the invocation
  arguments it is being asked to authorize and refuses a transfer that would
  take the account past a per-period limit, with its own `SpendingLimitExceeded`
  error. It is the first fixture that decides on what is being authorized rather
  than only on who signed. Test fixture code, not a product: no policies beyond
  the one limit, no upgradability, not for mainnet. Two e2e scenarios drive it
  against a live host, one within the limit and one over it. (#72)

### Fixed

- **`scripts/gen-formula.sh` lost its executable bit**, which broke
  `ci / packaging`'s homebrew jobs on both runners with exit 126 and would have
  broken the next release. #480 changed the file's mode from `100755` to
  `100644` with no change to its contents — the blob hash is identical either
  side — and the two callers that run it directly,
  `.github/workflows/ci-packaging.yml` and `.github/workflows/release.yml`, then
  failed with `scripts/gen-formula.sh: Permission denied`. The bit is restored.
  (`.github/scripts/record-tool-versions.sh` is also mode `100644`, but every
  one of its call sites invokes it as `bash <script>`, so its mode does not
  matter.) (#480)

- The daily **CI cost report** never produced a report. The step read
  `${GITHUB_TOKEN}` under `set -u`, which is unset by default, so it failed on
  its first line every run; it also read the REST response
  `{total_count, workflow_runs: [...]}` as an array, so `jq length` returned 2
  (the key count) and the loop read a number and an array as if they were runs,
  and it summed a `duration_in_seconds` field that endpoint does not return. It
  now passes `github.token` as `GH_TOKEN`, lists runs with `gh run list --json`,
  and derives each run's wall-clock minutes from `startedAt`/`updatedAt`. The
  summary says plainly that this is elapsed time, not billed runner minutes. Its
  artifact step also uploaded `.github/workflows/cost-report.yml` — the workflow
  file, not any report — and was the one action in the repository pinned to a
  mutable tag rather than a commit SHA. It now uploads `report.tsv` and is
  pinned like the rest. (#508)

- The **reproducible** workflow's "record tool versions" step ran
  `.github/scripts/record-tool-versions.sh` from a checkout of the _released
  tag_, where that script does not exist, so it exited 127 on every release
  there is. The step is now guarded and records the versions inline when the
  script is absent. (#475)

- The **Nix flake check** failed every exec-signer test with exit 127. The
  helper script those tests write pipes its input through `cat`, and the build
  sandbox carries no coreutils on `PATH`. `coreutils` is now in
  `nativeCheckInputs` and on the check's `PATH`. This is a different failure
  from the shebang one fixed in #494, and was only reachable once that was out
  of the way. (#494, #517)

- `adapters/awskms`, `adapters/gcpkms` and `adapters/walletsdk` were untidy, and
  four entries in `testdata/coverage/floors.json` named floors that CI never
  met. Both are now consistent with what the tree actually builds and measures.
  (#517)

### Added

**HTTP verification service**

- `server/` exposes `VerifyEntry` as `POST /verify` for wallets and custody
  systems that want a pre-submission check without embedding Go. Verdicts and
  JSON shapes are identical to `soroauth verify --json` (one object per entry,
  an array with positions per envelope); a completed verification is HTTP 200
  whatever the verdicts say, mapping the CLI's exit code 4. (#61)
- The service is stateless and holds no keys: there is no field that accepts a
  secret, nothing is stored, and request bodies are never logged. Rate limiting,
  authentication and TLS are the operator's concern, stated in
  `docs/verification-service.md` rather than invented here.
- `server/main_test.go` serves the real routes over `httptest` and covers a
  signed entry, a partially signed delegates tree, malformed requests, a
  tampered expiration, a contradicted expiration assertion, and an envelope
  input. `make server` builds `bin/soroauth-server` with the version stamped in;
  the published container image stays CLI-only.

**Security issue template**

- The security issue template now carries the full scope itself: the advisory
  link, what to include, what belongs in a public issue instead, the
  out-of-scope cases, and the supported-versions note, all mirroring
  `SECURITY.md`. A required acknowledgement checkbox blocks submission until the
  reporter confirms nothing sensitive was entered, since the form itself still
  creates a public issue. (#144)

**Continuous fuzzing**

- The `continuous-fuzz` workflow (`.github/workflows/fuzz.yml`) runs every fuzz
  target nightly, on push to `main`, and on demand with a caller-chosen budget,
  using the toolchain's own fuzzer rather than an external harness. Each target
  gets 15 minutes per run with the fuzzer cache persisted across runs, and a
  finding files (or comments on) one issue per target carrying the reproducer.
  Nothing is auto-committed: the fix and its seed land through review, and
  `make fuzz` runs the same targets locally. (#65)
- Three new targets cover the paths the seed corpus already fed: `FuzzPreimage`
  (anything decodable yields a preimage or a clean error), `FuzzPayload`
  (hashing is deterministic), and `FuzzDecodeAuthorizationEntry` (the consumed
  prefix re-encodes identically; oversize input is refused). The decode target's
  first run found that the XDR decoder reads a prefix and ignores trailing bytes
  — standard decoder behavior the property now states instead of forbidding —
  and that input is committed as the `trailing_garbage_byte_0` regression seed.
- `cmd/gencorpus` tracks what it generated in `testdata/fuzz/.gencorpus/` and
  deletes only those files on regeneration, so a committed crash reproducer
  sharing a seed directory survives the drift check instead of being wiped by
  it. `docs/fuzzing.md` documents the targets, the nightly run, and the
  crash-to-regression-seed process.

**Verification limits documented**

- `docs/verification-limits.md` states what a green `verify` result does and
  does not guarantee: custom accounts, expiration bounds, and nonce consumption,
  each with why offline code cannot decide it. `soroauth verify --help` and the
  README's verify section both point at it, so the page is reachable from the
  place that invites the belief a green result means the transaction will
  succeed. (#64)

**Offline verification**

- `VerifyEntry` rebuilds the signing payload from an entry exactly as it stands
  — including the `SignatureExpirationLedger` stored on it — and decides every
  classic-account signature against it, so an entry can be checked without
  submitting it and without paying a fee to find out. It reports a verdict per
  credential node (`verified`, `unsigned`, `invalid`, `cannot_check`) across all
  three address arms and nested delegate trees. A custom account's signature is
  reported as `cannot_check` and never as `verified`: only the contract's
  `__check_auth` defines its validity. Whether a key is a signer of the account,
  and whether enough signers signed, are account-state questions the engine
  cannot see and does not claim to answer. (#59)
- The `soroauth verify` subcommand exposes that engine from the shell, with
  `--json`, `--allow-unsigned` for the Void top-level node a delegates-only
  account legitimately has, and a non-zero exit unless every node verified. It
  accepts a whole envelope as well as a single entry. (#60)
- `remote`, a new package, defines an HTTP signing protocol that transmits the
  **preimage** alongside the payload so a remote signer can inspect what it is
  approving rather than blind-signing a digest. It ships a reference `Server`
  that recomputes SHA-256 of the preimage and refuses a mismatched payload, an
  optional `Approver` callback that observes each approval, and a client
  `Signer` that satisfies `soroauth.Signer` and attaches its context to the
  request so cancellation aborts an in-flight call. It has no authentication and
  holds no key store, and is documented as a reference, not a service. The root
  module does not depend on it. (#34)

**Shell completions (`soroauth completions`)**

- New subcommand: `soroauth completions --shell bash|zsh|fish` prints a
  completion script for that shell on stdout (`--json` wraps it with the shell
  name). The scripts complete the subcommands, each subcommand's flags, and the
  enumerable flag values (`--shell`, `--format`, and the `--network` shorthands
  `testnet`/`public`); fish additionally carries each flag's description into
  the tab menu. `--secret-env` is completed by name only: the shells never see
  or complete a variable's value. (#114)
- The scripts are generated from a spec table that is checked, in both
  directions, against the flags each subcommand really registers:
  `TestSpecsMatchTheRealFlagSets` drives every `flag`-based subcommand's real
  flag parsing and fails when the table and the `FlagSet` disagree, so a flag
  added without updating the completions cannot ship silently missing from them.
  (`tui`, which parses its arguments by hand, is checked against its own usage
  text instead.)
- The generated scripts are verified functionally in the test suite: the bash
  script is sourced by real bash and its completion function queried, the fish
  script is sourced by real fish and its `complete` rules queried, and the zsh
  script is `zsh -n`-checked and registered under a real `compinit`. All three
  are deterministic — the same shell always produces byte-identical output.

**Delegate plans and stricter batch signing for `AuthorizeAll`**

- `AuthorizeAll` now takes optional `AuthorizeAllOption`s. `WithDelegatePlans`
  wraps a named address's entry in the delegates arm (via `WithDelegates`)
  before signing, so using delegates through the batch helper no longer means
  unpacking the batch, wrapping one entry by hand, and repacking. An entry with
  no plan is signed exactly as before — this is additive, not a behavior change
  — and a plan address that matches no entry in the batch is
  `ErrDelegatePlanUnmatched`, never a silent no-op. (#104)
- `RequireAllSigned` makes `AuthorizeAll` fail with the new
  `ErrUnsignedCredentialNode` if any credential node in the resulting batch —
  including a delegates entry's top-level node — is left unsigned. It is opt-in
  and literal: a delegates-only account that deliberately leaves its top-level
  node `Void` should not pass this option for that entry. No migration is
  needed; existing callers that never pass these options see no behavior change,
  since `AuthorizeAll`'s signature only gained a trailing variadic parameter.
  (#103)

**Nonce tracking**

- `NonceTracker`, with `NewInMemoryNonceTracker`, is a pluggable,
  concurrency-safe helper for avoiding nonce collisions across concurrent
  signing within one process. It is a best-effort local aid, not a correctness
  guarantee — the host remains the sole authority on whether a nonce is valid —
  and is entirely independent of nonce generation: nothing in
  `AuthorizeInvocation` changed, and using a `NonceTracker` is opt-in. (#91)

**Protocol version matrix**

- `ArmProtocolVersion` records the Stellar protocol version each credential
  arm's CAP was introduced in (CAP-46-11 → Protocol 20 for the source-account
  and legacy arms; CAP-71-01 / CAP-71-02 → Protocol 27 for V2 and the delegates
  arm), sourced from each CAP's own preamble. The README's new "Protocol version
  support" table documents the same numbers, and
  `TestArmProtocolVersionMatchesTheReadme` fails the normal test suite if the
  two drift. (#92)

**Passkey signing guide**

- `docs/passkeys.md`: an end-to-end guide to the passkey flow — the browser
  ceremony, assertion transport, challenge binding, ES256 verification, and
  submission — with the signature shape stated for one example wallet contract
  and the guide's Go examples extracted from compiling source in
  `internal/readmesnippets/passkey.go`
  (`TestPasskeysGuideSnippetsMatchTheirSource` fails on drift). It states
  plainly what has on-chain and golden-vector evidence behind it and what has
  none yet: the passkey signature shape is proven only by the guide's own
  example until the assertion parser (#25), the full `PasskeySigner` (#26), the
  wallet-library golden vectors (#27) and the passkey e2e scenario (#28) land.
  (#31)

**The two-pass simulation requirement**

- The README gained a "The two-pass simulation requirement" section: what the
  record pass does, what the enforce pass does, and what goes wrong without the
  second one — a resource-fee failure on-chain after fees, which reads like a
  signature problem but is a pricing problem. It notes that the Go SDK has no
  `assembleTransaction` equivalent, shows the explicit assembly (attaching the
  simulated `SorobanTransactionData` to the operation, per
  `e2e/harness_test.go`), flags the enforcing pass's value as a pre-flight
  check, names the rejection-scenario exception, and commits to linking a future
  `Soroban RPC integration helpers` package once it exists (#110). The example
  is compiled by CI as `internal/readmesnippets/twopass.go` and kept
  byte-identical by `TestReadmeSnippetsMatchTheirSource`.

**Migration guide for hand-rolled signing code**

- `docs/migrating.md`: a guide for teams replacing their own signing code with
  soroauth — a mapping table from common hand-rolled patterns onto soroauth
  calls, the four documented differences from the JS SDK restated at the point a
  migration hits them, a byte-identical verification step (capture the old
  code's output as a baseline, sign the same inputs, compare `MarshalBinary`),
  the four cases where bytes legitimately differ, and a migration checklist. Its
  Go examples are compiled by CI as `internal/readmesnippets/migrate.go` and
  kept byte-identical by `TestGuideSnippetsMatchTheirSource`, which now covers
  the guides under `docs/` the way the README's snippets are covered. (#111)

### Added (docs correctness)

- The README's three Go examples (Quickstart, Delegates, the inline
  `AllowResign` snippet) are now extracted verbatim, at test time, from real,
  compiling source in `internal/readmesnippets/`, instead of living only as
  free-standing markdown text nothing checked.
  `TestReadmeSnippetsMatchTheirSource` fails and names the snippet if the README
  drifts from its source; the source itself is compiled by the `go build ./...`
  / `go vet ./...` CI already runs, since it carries no build tag, so a snippet
  that stops compiling fails the same way any other compile error does. See
  CONTRIBUTING.md § Verifying README snippets compile. In the course of this,
  the Quickstart and Delegates examples gained the error checks they were
  previously missing (three unchecked errors in Quickstart; the Delegates loop
  swallowed its error entirely, which would not even have compiled once wrapped
  in a real function — `declared and not used: err`).

### Security

- CI: every GitHub Action is now pinned to a full commit SHA (with the version
  recorded in a trailing comment), replacing mutable tags like `@v7`. A retagged
  or compromised action can no longer silently gain this repository's CI
  permissions. `.github/dependabot.yml` keeps the pins current by opening a PR
  that updates the SHA and its comment together.

### Added

**`--valid-for`: expiration as a lifetime (issue #124)**

- `payload`, `sign` and `delegates` accept `--valid-for <ledgers>` as an
  alternative to the absolute `--valid-until`. `--valid-for` is resolved against
  the current ledger, read from an RPC endpoint given by `--rpc-url` or, when
  that is unset, `SOROAUTH_RPC_URL`. There is no default endpoint: resolving an
  expiration is choosing the chain it is valid on, so an absent endpoint is
  refused with a message naming both ways to set it. The two flags are mutually
  exclusive, `--valid-for 0` is refused as already expired, and every refusal
  stays results-only on stdout in `--json` mode.

  ```sh
  soroauth sign --entry <base64> --valid-for 1000 --network testnet \
    --rpc-url https://soroban-testnet.stellar.org --secret-env SEED
  ```

  **Migration:** none. `--valid-until` is unchanged and remains the way to give
  an absolute ledger; `--valid-for` is additive. No library API and no emitted
  signature or entry bytes change, so golden vectors are unaffected.

**golangci-lint gate (issue #153)**

- `.golangci.yml` adds golangci-lint v2 on top of the existing `gofmt` +
  `go vet` bar, and a `lint` job runs it on every push and PR. The set is
  golangci-lint's standard linters (errcheck, govet, ineffassign, staticcheck,
  unused) plus `bodyclose`, `errorlint` and `misspell`. The config documents why
  each is on and why `gocyclo`/`funlen`/`goimports` are off. One class is
  excluded with a reason: errcheck's checks on `fmt.Fprint*` writes to the CLI's
  own stdout/stderr, where a failed write cannot change the process's exit code.
- The findings it raised were fixed rather than suppressed: a dead `newError`,
  an unused `benchmarkValidUntilLedger` and an unused threshold-session field
  were removed; two unused `hookList` methods were deleted; the HTTP body close
  in `doctor` and the ignored `Contribute` returns in tests are now explicit.
  There are no `//nolint` directives.

  **Migration:** none for library callers. The removed identifiers were
  unexported and unused. No emitted signature or entry bytes change.

**Documentation link check (issue #152)**

- `.github/workflows/links.yml` checks every Markdown file's links with lychee.
  Internal links — between files here, including anchors — gate a push to `main`
  and any PR that touches Markdown. External links run on a weekly schedule and
  on `workflow_dispatch` only, and are reported rather than gating, so an
  external page moving or rate-limiting an automated checker never blocks an
  unrelated PR. `lychee.toml` holds the retry and accepted-status settings. The
  check is linked from README § Contributing and ARCHITECTURE.md, and the
  reproduce-locally commands are in CONTRIBUTING.md § Documentation links.

  **Migration:** none. CI and docs only; no library or emitted bytes change.

**`soroauth doctor`**

- New CLI subcommand checking the local environment for the failures that are
  usually the real cause of a confusing `sign` or `payload` error: an old Go
  toolchain, an unreachable RPC endpoint, or a mistyped `--secret-env` variable
  name. Reports each check as pass/fail, with `--json` for structured output,
  and never prints a secret's value — only whether it is set. Exit code reflects
  overall status (0 all passed, 1 something failed).

**Batch verification API (`VerifyAll`)**

- New `VerifyAll` function verifying a slice of Soroban authorization entries in
  one call, reporting per-entry verdicts. A failure in one entry does not abort
  the rest. Concurrency is bounded and configurable via `WithConcurrency`.
  Includes Go doc examples and benchmarks ensuring no regression on the
  signing/verification path.

  **Migration:** none required. **Scoped `AllowResign`**

- `AllowResign` now accepts optional addresses:
  `AllowResign(addresses ...string)`. With no arguments it behaves exactly as
  before — the guard is lifted for whatever address the call targets. With one
  or more addresses, the guard is lifted only when the call's target
  (`ForAddress`, or the signer's own `Address()`) is among them; a target that
  is not named still refuses with `ErrAlreadySigned`, even though `AllowResign`
  was passed. This lets a caller replacing one delegate's signature grant the
  override to just that address, instead of every already-signed node an
  `AuthorizeEntry` call in the same batch might touch. The delegates arm's
  expiration guard (§5.4) is unaffected either way: no address list can lift it.

  **Migration:** none required. `AllowResign()` with no arguments is unchanged,
  so every existing call site keeps its current behaviour. No emitted signature
  or entry bytes change, so golden vectors are unaffected.

**Typed address errors**

- `NoMatchingCredentialNodeError`, `DuplicateDelegateError` and
  `MissingSignerError`: error types that wrap the existing
  `ErrNoMatchingCredentialNode`, `ErrDuplicateDelegate` and `ErrMissingSigner`
  sentinels and expose the offending address as an `Address` field. `errors.Is`
  keeps matching the sentinels unchanged, and `errors.As` recovers the address
  without parsing the error string:

  ```go
  var addrErr *soroauth.MissingSignerError
  if errors.Is(err, soroauth.ErrMissingSigner) && errors.As(err, &addrErr) {
      log.Printf("no signer for %s", addrErr.Address)
  }
  ```

  **Migration:** none required. Error messages are byte-identical to v0.1.0, and
  every existing `errors.Is(err, Err…)` check continues to work. Callers that
  previously extracted an address by substring-matching the message may switch
  to `errors.As`; that is optional. No emitted signature or entry bytes change,
  so golden vectors are unaffected.

- Go doc examples for each of the three typed errors, showing the `errors.Is` +
  `errors.As` recovery pattern.
- Signing-path benchmarks covering `Preimage`, `Payload`, `AuthorizeEntry` on
  all three arms (legacy, V2, flat delegates, depth-8 delegate chain),
  `AuthorizeAll` over a 12-entry realistic batch, and `AuthorizeInvocation`. CI
  gates allocs/op and B/op against `testdata/bench/budgets.json` via
  `scripts/checkbench`; `ns/op` is reported in PRs but never fails the build.
  See CONTRIBUTING.md § Benchmarks.

**Envelopes end to end**

- `EnvelopeEntries`, `InspectEnvelope`, `AuthorizeEnvelope`, `EnvelopePayloads`
  and `EnvelopeEntry`: the entry-shaped functions applied to a whole
  `TransactionEnvelope`, each entry reported with the operation index and entry
  index it came from. A fee-bump envelope is read through to its inner
  transaction, because a fee-bump transaction has no operations of its own
  (CAP-15). An envelope with no `invokeHostFunction` operation is refused with
  the new `ErrNoInvokeOperation` rather than reported as an empty result, and an
  envelope type this build does not implement with the new
  `ErrUnsupportedEnvelope`. The unwrapping is done in this library rather than
  through `xdr.TransactionEnvelope.Operations()`, which panics on an
  unrecognised envelope type and on a fee-bump envelope whose inner arm is
  empty.
- The CLI's `inspect`, `payload` and `sign` now accept either an authorization
  entry or a whole transaction envelope, and work out which they were handed. A
  lone entry still prints a single JSON object, so existing scripts keep
  working; an envelope prints one report per entry. `sign --for` is refused for
  an envelope, where one target address would be ambiguous.

  **Migration:** none required. No existing function changes behaviour and no
  emitted signature or entry bytes change, so golden vectors are unaffected.

**Delegation fixtures: session keys, and M-of-N**

- Two new contract fixtures under `e2e/contracts/`, each with unit tests:
  `session-keys`, whose delegates are valid only inside their own ledger window,
  and `threshold-account`, which requires M of its N registered signers. Both
  are test fixtures, not products: no policies, no upgradability, not for
  mainnet.
- E2E scenarios F to I drive them against a live host. F proves an in-window
  session key is accepted; G asserts the contract's own `SessionExpired` error
  code for an expired one; H proves an M-of-N account accepts exactly M signed
  delegates, which is the partial-signing case `AuthorizeAll` deliberately
  permits; I asserts the contract's `InsufficientSignatures` code for M-1.
- Both fixtures document the two clocks a session key lives under:
  `signature_expiration_ledger` is checked by the **host**, in
  `verify_and_consume_nonce`, and only after `__check_auth` has returned `Ok`
  (rs-soroban-env-host 27.0.1, `src/auth.rs:2492-2515`, `:2586-2602`); the
  contract's own window is checked by the **contract**, inside `__check_auth`.
  `delegatesFlow` sets the entry's expiration well past the window, so scenario
  G's refusal is the contract's, on the contract's clock, and the test says so.

**`adapters/walletsdk`, a separate module**

- A wallet-SDK-shaped adapter presenting soroauth the way a wallet holds it: an
  envelope and a keypair. It is a Go module of its own, so importing soroauth
  never drags a wallet SDK in, and CI builds and tests it in a job of its own
  because `./...` at the repository root stops at a nested module.
- `NewSigner` (and `FromOKXKeypair` for the worked integration) adapt a wallet
  SDK keypair into a `soroauth.Signer`; `Requirements` answers "what does this
  envelope want from me?" per entry, with `Wanted` and `Signed`; `Sign` signs
  every entry the key owns; `VerifyEntry` and `VerifyEnvelope` check a signature
  that is already present, comparing the **stored public key** rather than
  trusting the address a node is filed under.
- The two-pass simulation requirement is not hidden. `Sign` returns a `Signed`
  whose `Entries` are what the enforce pass needs, and whose `Envelope` refuses
  with `ErrEnforcePassMissing` until `MarkEnforced` records that the pass ran,
  so a wallet cannot obtain a submittable envelope without saying in code that
  the second simulation happened.
- The worked integration is `github.com/okx/go-wallet-sdk`
  (`coins/stellar/keypair.Full`), bound by name in `okx.go`. The adapter writes
  the same `{public_key, signature}` encoding `NewEd25519Signer` writes;
  `TestSignerMatchesNewEd25519Signer` asserts the two are byte-identical for one
  key and payload, which is what keeps the duplicate encoding honest, and
  `TestOKXKeypairEndToEnd` runs a key from that SDK through the whole adapter
  and checks the result against `crypto/ed25519`.

  **Migration:** none required. The root module gains no new dependency; the
  adapter is optional and versioned with its own module path.

### Changed

**Pooled buffers in the entry deep copy**

- `xdrcopy.Copy` — the deep copy every entry-returning function performs before
  writing — no longer allocates a fresh encoding buffer, encoder, reader and
  decoder on each call. The round-trip now reuses one pooled
  `xdr.EncodingBuffer` and one pooled `xdr.BytesDecoder` per call. They are
  transport scratch only: the copied tree is still allocated fresh (which is
  what keeps the no-aliasing guarantee), and a buffer is not returned to the
  pool until the decode has read it. Measured on INTEL XEON PLATINUM 8573C (2
  vCPU), linux/amd64, `go test -run '^$' -bench . -benchmem`:

  - `BenchmarkXDRCopy/entry`: 26 allocs / 1632 B → 20 allocs / 1064 B
  - `BenchmarkXDRCopy/preimage`: 24 allocs / 1472 B → 18 allocs / 856 B
  - `BenchmarkAuthorizeEntry/v2`: 85 allocs / 5688 B → 73 allocs / 4504 B
  - `BenchmarkAuthorizeAll`: 1501 allocs / 93505 B → 1348 allocs / 77587 B

- The copy now fails closed if the decode step does not consume exactly the
  bytes the encode step produced — the generated `UnmarshalBinary` it replaced
  discarded that count. Two regression fixtures guard the new code: one for that
  partial-round-trip guard, one for concurrent reuse of the pooled buffers.
- CI runs the test suite under `-race` (`go test -race ./...`), and the
  `BenchmarkXDRCopy` budgets sit _below_ the pre-pooling cost, so reverting the
  pooling fails the build rather than only a local run. See CONTRIBUTING.md §
  Reproducing a budget failure locally.

  **Migration:** none required. Public API unchanged; no emitted signature or
  entry bytes change — all nine golden vectors pass byte-for-byte.

**Scoped `AllowResign`**

- `AllowResign` now accepts optional addresses:
  `AllowResign(addresses ...string)`. With no arguments it behaves exactly as
  before — the guard is lifted for whatever address the call targets. With one
  or more addresses, the guard is lifted only when the call's target
  (`ForAddress`, or the signer's own `Address()`) is among them; a target that
  is not named still refuses with `ErrAlreadySigned`, even though `AllowResign`
  was passed. This lets a caller replacing one delegate's signature grant the
  override to just that address, instead of every already-signed node an
  `AuthorizeEntry` call in the same batch might touch. The delegates arm's
  expiration guard (§5.4) is unaffected either way: no address list can lift it.

  **Migration:** none required. `AllowResign()` with no arguments is unchanged,
  so every existing call site keeps its current behaviour. No emitted signature
  or entry bytes change, so golden vectors are unaffected.

**Typed address errors**

- `NoMatchingCredentialNodeError`, `DuplicateDelegateError` and
  `MissingSignerError`: error types that wrap the existing
  `ErrNoMatchingCredentialNode`, `ErrDuplicateDelegate` and `ErrMissingSigner`
  sentinels and expose the offending address as an `Address` field. `errors.Is`
  keeps matching the sentinels unchanged, and `errors.As` recovers the address
  without parsing the error string:

  ```go
  var addrErr *soroauth.MissingSignerError
  if errors.Is(err, soroauth.ErrMissingSigner) && errors.As(err, &addrErr) {
      log.Printf("no signer for %s", addrErr.Address)
  }

  **Migration:** none required. Error messages are byte-identical to v0.1.0,
  and every existing `errors.Is(err, Err…)` check continues to work. Callers
  that previously extracted an address by substring-matching the message may
  switch to `errors.As`; that is optional. No emitted signature or entry bytes
  change, so golden vectors are unaffected.

  ```

- Go doc examples for each of the three typed errors, showing the `errors.Is` +
  `errors.As` recovery pattern.
- Signing-path benchmarks covering `Preimage`, `Payload`, `AuthorizeEntry` on
  all three arms (legacy, V2, flat delegates, depth-8 delegate chain),
  `AuthorizeAll` over a 12-entry realistic batch, and `AuthorizeInvocation`. CI
  gates allocs/op and B/op against `testdata/bench/budgets.json` via
  `scripts/checkbench`; `ns/op` is reported in PRs but never fails the build.
  See CONTRIBUTING.md § Benchmarks.

**Envelopes end to end**

- `EnvelopeEntries`, `InspectEnvelope`, `AuthorizeEnvelope`, `EnvelopePayloads`
  and `EnvelopeEntry`: the entry-shaped functions applied to a whole
  `TransactionEnvelope`, each entry reported with the operation index and entry
  index it came from. A fee-bump envelope is read through to its inner
  transaction, because a fee-bump transaction has no operations of its own
  (CAP-15). An envelope with no `invokeHostFunction` operation is refused with
  the new `ErrNoInvokeOperation` rather than reported as an empty result, and an
  envelope type this build does not implement with the new
  `ErrUnsupportedEnvelope`. The unwrapping is done in this library rather than
  through `xdr.TransactionEnvelope.Operations()`, which panics on an
  unrecognised envelope type and on a fee-bump envelope whose inner arm is
  empty.
- The CLI's `inspect`, `payload` and `sign` now accept either an authorization
  entry or a whole transaction envelope, and work out which they were handed. A
  lone entry still prints a single JSON object, so existing scripts keep
  working; an envelope prints one report per entry. `sign --for` is refused for
  an envelope, where one target address would be ambiguous.

  **Migration:** none required. No existing function changes behaviour and no
  emitted signature or entry bytes change, so golden vectors are unaffected.

**Delegation fixtures: session keys, and M-of-N**

- Two new contract fixtures under `e2e/contracts/`, each with unit tests:
  `session-keys`, whose delegates are valid only inside their own ledger window,
  and `threshold-account`, which requires M of its N registered signers. Both
  are test fixtures, not products: no policies, no upgradability, not for
  mainnet.
- E2E scenarios F to I drive them against a live host. F proves an in-window
  session key is accepted; G asserts the contract's own `SessionExpired` error
  code for an expired one; H proves an M-of-N account accepts exactly M signed
  delegates, which is the partial-signing case `AuthorizeAll` deliberately
  permits; I asserts the contract's `InsufficientSignatures` code for M-1.
- Both fixtures document the two clocks a session key lives under:
  `signature_expiration_ledger` is checked by the **host**, in
  `verify_and_consume_nonce`, and only after `__check_auth` has returned `Ok`
  (rs-soroban-env-host 27.0.1, `src/auth.rs:2492-2515`, `:2586-2602`); the
  contract's own window is checked by the **contract**, inside `__check_auth`.
  `delegatesFlow` sets the entry's expiration well past the window, so scenario
  G's refusal is the contract's, on the contract's clock, and the test says so.

**`adapters/walletsdk`, a separate module**

- A wallet-SDK-shaped adapter presenting soroauth the way a wallet holds it: an
  envelope and a keypair. It is a Go module of its own, so importing soroauth
  never drags a wallet SDK in, and CI builds and tests it in a job of its own
  because `./...` at the repository root stops at a nested module.
- `NewSigner` (and `FromOKXKeypair` for the worked integration) adapt a wallet
  SDK keypair into a `soroauth.Signer`; `Requirements` answers "what does this
  envelope want from me?" per entry, with `Wanted` and `Signed`; `Sign` signs
  every entry the key owns; `VerifyEntry` and `VerifyEnvelope` check a signature
  that is already present, comparing the **stored public key** rather than
  trusting the address a node is filed under.
- The two-pass simulation requirement is not hidden. `Sign` returns a `Signed`
  whose `Entries` are what the enforce pass needs, and whose `Envelope` refuses
  with `ErrEnforcePassMissing` until `MarkEnforced` records that the pass ran,
  so a wallet cannot obtain a submittable envelope without saying in code that
  the second simulation happened.
- The worked integration is `github.com/okx/go-wallet-sdk`
  (`coins/stellar/keypair.Full`), bound by name in `okx.go`. The adapter writes
  the same `{public_key, signature}` encoding `NewEd25519Signer` writes;
  `TestSignerMatchesNewEd25519Signer` asserts the two are byte-identical for one
  key and payload, which is what keeps the duplicate encoding honest, and
  `TestOKXKeypairEndToEnd` runs a key from that SDK through the whole adapter
  and checks the result against `crypto/ed25519`.

  **Migration:** none required. The root module gains no new dependency; the
  adapter is optional and versioned with its own module path.

### Changed

**Pooled buffers in the entry deep copy**

- `xdrcopy.Copy` — the deep copy every entry-returning function performs before
  writing — no longer allocates a fresh encoding buffer, encoder, reader and
  decoder on each call. The round-trip now reuses one pooled
  `xdr.EncodingBuffer` and one pooled `xdr.BytesDecoder` per call. They are
  transport scratch only: the copied tree is still allocated fresh (which is
  what keeps the no-aliasing guarantee), and a buffer is not returned to the
  pool until the decode has read it. Measured on INTEL XEON PLATINUM 8573C (2
  vCPU), linux/amd64, `go test -run '^$' -bench . -benchmem`:

  - `BenchmarkXDRCopy/entry`: 26 allocs / 1632 B → 20 allocs / 1064 B
  - `BenchmarkXDRCopy/preimage`: 24 allocs / 1472 B → 18 allocs / 856 B
  - `BenchmarkAuthorizeEntry/v2`: 85 allocs / 5688 B → 73 allocs / 4504 B
  - `BenchmarkAuthorizeAll`: 1501 allocs / 93505 B → 1348 allocs / 77587 B

- The copy now fails closed if the decode step does not consume exactly the
  bytes the encode step produced — the generated `UnmarshalBinary` it replaced
  discarded that count. Two regression fixtures guard the new code: one for that
  partial-round-trip guard, one for concurrent reuse of the pooled buffers.
- CI runs the test suite under `-race` (`go test -race ./...`), and the
  `BenchmarkXDRCopy` budgets sit _below_ the pre-pooling cost, so reverting the
  pooling fails the build rather than only a local run. See CONTRIBUTING.md §
  Reproducing a budget failure locally.

  **Migration:** none required. Public API unchanged; no emitted signature or
  entry bytes change — all nine golden vectors pass byte-for-byte.

- A gRPC signing and verification service over the operations the HTTP service
  already exposes, with a published protobuf schema in
  `integrations/grpc/proto/soroauth.proto` and generated code checked by CI to
  be in sync with it. Parity tests assert the gRPC and HTTP surfaces return
  equivalent results for the same inputs, deadlines and cancellation propagate
  to the signer, and the honesty boundaries survive the schema: `cannot_check`
  is a distinct enum value, not a false. It is a module of its own so the root
  module stays thin, and — like the HTTP reference — it has no authentication of
  its own: the bearer-token interceptor shape an operator must add is stated in
  its README rather than deferred. (#343)

- A Stellar Wallets Kit / Freighter integration connecting `adapters/walletsdk`
  and `wasm/ts` instead of adding a third piece. `walletsdk.SignViaFreighter`
  signs through a wallet extension and verifies what comes back against the
  golden-vector path before handing it out; rejection, a locked wallet and a
  wrong network are distinct errors, and a wallet that signs for a different
  network is caught by the passphrase check rather than trusted.
  `examples/wallet-freighter` is the working page with the flow documented end
  to end, and `docs/browser.md` gains the wallet flow alongside the passkey one.
  (#342)

- A Rust crate over the signing core (`bindings/rust`), natively implemented
  rather than bound over the C ABI — a deliberate choice stated in its README,
  so the parity harness is the correctness gate from the start. It decodes with
  the same pinned `stellar-xdr =28.0.0` the host uses (exact pin, committed
  lockfile, `--locked` enforced, refused at runtime otherwise), carries
  `#![forbid(unsafe_code)]`, and replays every golden vector with byte equality
  in CI, including the 20-key multisig vector and the depth-57 delegate chain.
  Error variants mirror the Go sentinels; verification keeps four verdicts,
  never a boolean. (#341)

- A Java/JVM binding (`org.soroauth:soroauth-jvm`) in pure JVM code, so the
  published artifact installs without a local Go or Rust toolchain. The C ABI
  issue is still open, which is stated on the record: the signing path does not
  wait for it, and the native surface is exactly two symbols, enough to prove
  the Linux/macOS bundling, the selection mechanism, and the Foreign Function
  and Memory API marshalling (minimum JDK 22, JNI not used). Golden vectors
  replay through the JVM API in CI with byte equality asserted, and the
  exceptions carry the Go sentinels' distinctions with a refusal/fault kind on
  each. (#340)

### Changed

- Move the passkey signature-shape reference from `smart-account-kit@0.8.0` to
  `smart-account-kit@0.10.0` (and its nested `@stellar/stellar-sdk` from 16.3.0
  to 16.4.1). Regenerating the six passkey vectors changed only their `library`
  and `xdr_sdk` provenance strings: every `public_key`, `signature` and
  `signature_scval_xdr` byte is identical, so the newer wallet library builds
  the same `{public_key, signature}` map this library emits. (#529)

## [0.1.0] — 2026-09-16

First release. Unaudited.

### Added

**Signing payloads**

- `Preimage` builds the `HashIdPreimage` for an entry, choosing the variant from
  the credentials arm: `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION` for legacy
  `SOROBAN_CREDENTIALS_ADDRESS` (CAP-46-11), and
  `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS` for both
  `SOROBAN_CREDENTIALS_ADDRESS_V2` and
  `SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES` (CAP-71-01).
- `Payload` returns the 32 bytes a signer signs.

**Signers**

- `Signer` interface, receiving both the preimage and its payload hash so a
  remote or hardware signer can inspect what it is approving.
- `NewEd25519Signer` for a classic account with one key. It verifies its own
  signature before returning it.
- `NewAccountMultiSigner` for a classic account with several keys, sorted
  strictly ascending by raw public key and capped at 20, as the host requires.
  No JS SDK equivalent.
- `SignerFunc` for custom account contracts whose signature shape the caller
  owns.

**Authorizing**

- `AuthorizeEntry` with `ForAddress` and `AllowResign`.
- `AuthorizeInvocation` for building and signing an entry from scratch,
  defaulting to the V2 arm.
- `AuthorizeAll` for signing a batch, all or nothing.
- `UpgradeToV2` for converting an unsigned legacy entry.

**Delegates (CAP-71-01)**

- `Delegate`, `WithDelegates` and `ValidateDelegateOrder`, supporting
  arbitrarily nested trees, sorting every level by the XDR encoding of the
  address and rejecting duplicates within a level.

**Everything else**

- `Inspect` reporting an entry's structure, `ExpirationAfter`, `ParseAddress`
  and `FormatAddress`.
- Nine exported sentinel errors, each with a test that produces it.
- `soroauth` CLI with `payload`, `sign`, `delegates` and `inspect`. Secrets are
  read only from a named environment variable, never a flag value.

### Proven

- Nine golden vectors generated by `@stellar/stellar-sdk@17.1.0` assert that the
  preimage, payload hash and final signed entry are byte-identical to the
  reference, across both networks, legacy and V2 arms, sub-invocation and
  create-contract trees, the int64 nonce edges, and three delegate cases
  including one address at two nesting depths. The delegate vectors reproduce
  `WithDelegates` itself from the recorded unsorted input rather than re-reading
  an entry the reference already built. CI regenerates them on every push and
  fails on drift.
- Six scenarios on Stellar testnet, protocol version 28, covering all three
  address arms plus multisig, and two rejection scenarios that assert the host's
  specific reason. Transaction hashes in [e2e/RESULTS.md](e2e/RESULTS.md).

### Known limitations

- Unaudited.
- The CLI's `delegates` subcommand takes a flat list; nested delegates are
  library-only.
- No secp256r1 / WebAuthn signer. See `docs/ISSUE_BACKLOG.md`.
- `AuthorizeAll` does not require every delegate node to be signed, because it
  cannot know an account's delegation policy. Check `Inspect`'s per-node
  `Signed` flags before submitting.

[0.1.0]: https://github.com/soroauth/soroauth-go/releases/tag/v0.1.0

- Fix #658, #656 and #660: docs: record the pre-merge supply-chain audit in
  CONTRIBUTING, document credential arm constants, and explain ci-local manifest
  classification vocabulary.
