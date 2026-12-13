# tools

Things that support rio without being part of it. Nothing here ships in the binary, nothing here is
covered by rio's compatibility promises, and rio never calls any of it.

Supporting network-facing helpers live here. **Normalization and planning stay offline**;
root pipeline execution and explicit native delivery/reconciliation may use network clients. Rio stays static,
`CGO_ENABLED=0`. Offline demos also live here: they exercise the binary with inspectable example
inputs and remain separate from its runtime.

| tool | what it does | when you run it |
|---|---|---|
| [Test binary workflow](#temporary-linux-test-binaries) | builds a selected revision as a temporary Linux download | when reproducing a problem or testing a fix |
| [`rio-attest-sign.sh`](#signing-and-verifying-normalization-attestations) | signs and verifies normalization statements with a local key | after `rio normalize --attest` |
| [`build-p2-table.py`](#build-p2-tablepy) | builds the bundle-symbolic-name → Maven coordinate table rio repairs purls with | occasionally, on a workstation |
| [`demo-delivery/`](demo-delivery/) | demonstrates native Dependency-Track delivery and batch evidence; `project-fields.py` shows tags, parent and latest version with what the receipt observed | with Rio 0.7.0+ (`project-fields.py`: 0.10.0+) and Python 3.9+ |
| [`demo-dtrack-tls/`](demo-dtrack-tls/) | demonstrates verified TLS and explicit certificate bypass with recorded policy | with Rio 0.7.0+ and Python 3.9+ |
| [`demo-oci/`](demo-oci/) | demonstrates native standalone and attached OCI delivery | with Rio 0.7.0+ and Python 3.9+ |
| [`demo-enrichment/run.sh`](#manifest-enrichment-demo) | demonstrates shared defaults, labelled fact-sheet links, conflict refusal and explicit field replacement | with Rio 0.10.0+ and Python 3.9+ |
| [`demo-context/run.sh`](#ci-build-context-demo) | demonstrates two selected CI context entries, shipped-file digests, refusals and owned-claim replacement | with Rio 0.9.0+ and Python 3.9+ |
| [`demo-artifact-sets/`](#artifact-sets-demo) | discovers module SBOMs, refuses missing/overlapping inputs and retains offline scope/check evidence | with Rio 0.7.0+ and Python 3.9+ |
| [`demo-recovery/`](demo-recovery/) | demonstrates partial delivery, explicit retry, reconciliation and offline crash recovery | with Rio 0.7.0+ and Python 3.9+ |
| [`demo-handoff-checks/`](#handoff-checks-demo) | demonstrates the opt-in security-contact and digest checks, a BSI TR-03183-2 profile failure and its repair, and actionable gate failures | with Rio 0.9.0+ and Python 3.9+ |
| [`demo-normalization-evidence/`](demo-normalization-evidence/) | explains repair sources, exact changes and offline retention | with an installed release containing normalization evidence |
| [`demo-repair/`](#first-repair-sample) | shows optional p2 repair with an unchanged input and an audit record | when evaluating Eclipse/OSGi coordinate repair |
| [`demo-agent-integration/`](#agent-integration-examples) | tests project onboarding configurations and a one-command CI receipt step | with Rio 0.7.0+ and Python 3.9+ |
| [`source-sbom.sh`](#rios-source-sbom-and-candidate-checks) | makes rio's own CycloneDX SBOM, with its dependency graph and a complete inventory, and checks it against BSI TR-03183-2 with rio's strict gate | in CI and the release |
| [`self-sbom.py`](#self-sbom-monitoring) | prepares Rio's checked source SBOM and verifies native delivery, correlated import completion and receiver inventory | for canonical main and published releases |
| [`self-sbom-lifecycle.py`](#bounded-projects-and-publication) | coordinates the fixed main import and promotes a verified published stable release | in protected main/release jobs |
| [`install-self-sbom-rio.py`](#pinned-stable-rio-actor) | installs the reviewed stable Rio binary used by the SBOM pipeline | in CI and release jobs |
| [`demo-self-sbom/`](demo-self-sbom/README.md) | demonstrates source-SBOM delivery locally or verifies vulnerable/fixed Go canaries on a real receiver | with installed Rio 0.10.x and Python 3.9+ |
| [`rio-context.py`](#rio-contextpy) | emits one explicit build-context entry bound to original SBOM bytes | in a producing CI job |

---

## First local receipt

Run `sh tools/demo-first-run/run.sh` with an installed Rio containing `rio init`.
Set `RIO_BIN` to select a particular executable. The script copies the
[synthetic payments SBOM](demo-use-case/inputs/bom.json) to a fresh temporary
project, previews and saves its manifest, shows the plan and prints the local
receipt path. The project is retained for inspection. With an earlier Rio
release supporting the root pipeline, you can save the [generated
rio.yaml](demo-first-run/rio.yaml) beside the `target/` directory yourself and
run the last two commands from the [quick start](../docs/quick-start.md).

## Temporary Linux test binaries

Use [Actions → Test binary](https://github.com/rebaze/rio/actions/workflows/test-binary.yaml)
to share a diagnostic build without publishing a GitHub Release or updating Homebrew.
Repository write access is required to start a run.

1. Click **Run workflow**, keeping **Use workflow from: main**.
2. Set **Source branch, tag or commit to build** to your fix branch or exact commit
   (default `main`). Choose Linux `amd64` or `arm64` (default `amd64`).
3. Open the completed run and follow **Download artifact** in its summary, or select the
   `rio-test-linux-…` artifact at the bottom of the run page.

The source must be in this repository and support the current `cmd/rio` build layout and repair
example. The workflow resolves the chosen revision once and records its full commit SHA.
Each architecture builds and runs its smoke test on a native Linux runner. It performs a static
build, checks the reported version/commit, and runs the synthetic normalization/repair example.
This fast workflow does not wait for the full CI suite or perform the official release checks.

The same flow with the GitHub CLI:

```sh
gh workflow run test-binary.yaml --repo rebaze/rio --ref main \
  -f ref=YOUR_FIX_BRANCH_OR_COMMIT -f architecture=amd64
gh run list --repo rebaze/rio --workflow test-binary.yaml --limit 5
gh run watch RUN_ID --repo rebaze/rio --exit-status
gh run download RUN_ID --repo rebaze/rio --name ARTIFACT_NAME --dir rio-test
```

Replace `YOUR_FIX_BRANCH_OR_COMMIT` and `RUN_ID` with the desired source and the run ID shown
by `gh run list`, and `ARTIFACT_NAME` with the artifact name shown on that run. The run summary
provides the complete download and verification commands with these values filled in. Specifying
`--name` extracts directly into `rio-test`, rather than an artifact-name subdirectory.
Share the run URL with the tester. GitHub requires sign-in and repository read
access to download artifacts, including those from public repositories. Downloads expire after
14 days; a new run produces a new artifact and build identity.

After downloading (and unzipping the artifact if using the browser), run on the matching Linux
architecture:

```sh
cd rio-test
sha256sum -c SHA256SUMS
tar -xzf rio-test-linux-amd64.tar.gz  # use arm64 for that architecture
./rio --version
sh example/run.sh "$PWD/rio"
```

The archive preserves executable permissions and contains `rio`, `version.txt`, `build-info.json`
and `example/` with synthetic fixtures. The example runs offline, needs no Go toolchain, preserves
its input, and prints the temporary directory containing its output and repair evidence.

`rio --version` reports `test-<short-commit>.<run-id>.<attempt>`, the full source commit and build
time. `build-info.json` also records the requested source, workflow commit, architecture, Go
version, run URL, binary SHA-256 and validation scope. An outer copy is available without
extracting the archive. `SHA256SUMS` covers both the archive and that metadata file.

These are unsigned, smoke-tested diagnostic builds. Checksums detect changed download bytes;
they do not provide the signature and attestation guarantees of official releases. No tag or
release is created. In particular, do not push a `v…-rc` tag for this purpose: the existing release
workflow runs on every `v*` tag. Use the regular release process after the fix passes full CI.

## build-p2-table.py

Produces the mapping table rio consumes. It reads the SBOMs you already have, takes the bundle
symbolic names rio could not map, and resolves them against Eclipse's and Maven Central's published
metadata. Python 3.9+, standard library only.

Run it from your repository root. It needs no arguments:

```sh
cd my-product
python3 tools/build-p2-table.py
```

```
rio.yaml (sha256 a1b2c3d4e5f6...), rio 0.4.2
  sample.product  com.example.sample.withrules.product/target/bom.json   412 in-scope bundles
  sample.server   com.example.sample.standort.server/target/bom.json      38 in-scope bundles
...
wrote p2-maven.json: 431 entries: 12 new, 400 re-derived unchanged, 19 carried over, 3 changed, 7 pinned
```

### It reads rio.yaml, through rio

`rio.yaml` already says which SBOMs to read, which table to write and under which scope filter:

```yaml
version: 1
artifacts:
  - id: sample.product
    sbom: "com.example.sample.withrules.product/target/bom.json"
    transforms:
      - repair-purl:
          ecosystem: p2
          table: p2-maven.json
```

So this tool asks for none of it. It execs `rio plan --json`, which describes what a `rio normalize`
run would read and repair, and works its way back from that. Nothing here can disagree with rio
about which files were read or which table was meant, because there is only one statement of it.

That matters most for the scope filter. `repair-purl` takes `groupPrefix`, `classifier` and
`syntheticNamespace`, and a manifest that overrides one of them used to leave this tool building a
table under a *different* filter than rio would read it back with — silently, and with no way to
notice. Now those values arrive in the plan, resolved, and this tool holds no copy of them.

| flag | replaced by |
|---|---|
| the `sbom...` positionals | `artifacts[].sbom` |
| `--out` | `transforms[].repair-purl.table` |
| `--existing` | the same file as `table`, read and rewritten in place |
| `--synthetic-namespace`, `--group-prefix`, `--classifier` | the same keys on `repair-purl` |

`--manifest` points at a manifest other than `rio.yaml`. `--rio` points at the binary when it is not
on `PATH`. `--plan FILE` (or `-`) takes a plan you already have and skips the exec, which is how the
tests run with no rio binary in sight:

```sh
rio plan --json > plan.json
python3 tools/build-p2-table.py --plan plan.json
```

Artifacts are bucketed by the table their `repair-purl` names: two artifacts pointing at one table
are one pass over both their SBOMs. An artifact with no `repair-purl`/`ecosystem: p2` is skipped
with a line saying so. Two artifacts sharing a table but disagreeing on a scope key is an error, not
a first-wins.

**Someone with a loose SBOM and no manifest now needs a four-line `rio.yaml`.** That is a real
cost of this design and it is deliberate: nothing here should be sayable in two places.

### Why it exists

A bundle symbolic name is not reliably `groupId.artifactId`, and the cases where it differs are
exactly the ones that matter:

| symbolic name | actual coordinate | what splitting the name would give |
|---|---|---|
| `com.google.inject` | `com.google.inject:guice` | `com.google:inject` |
| `com.ibm.icu` | `com.ibm.icu:icu4j` | `com.ibm:icu` |
| `com.sun.jna.platform` | `net.java.dev.jna:jna-platform` | nothing resembling it |
| `org.apache.commons.cli` | `commons-cli:commons-cli` | `org.apache.commons:cli` |
| `org.apache.httpcomponents.httpclient` | `...:httpclient-osgi` | `...:httpclient` |
| `org.objectweb.asm` | `org.ow2.asm:asm` | `org.objectweb:asm` |

So the name is never split first, and a split is never trusted on its own. rio's rule is that a
wrong coordinate is worse than a missing one — it produces confident lookups against the wrong
package — and this tool inherits it.

### How it resolves

Hardest evidence first. Each stage only sees what the ones before it could not settle.

1. **Eclipse's own p2 metadata.** SimRel and Orbit publish a `content.xml` in which installable
   units carry `maven-groupId` and `maven-artifactId` properties. That is Eclipse stating the
   coordinate. Point `--p2-repo` at the release your product is built against; it defaults to
   SimRel 2021-06 plus three Orbit aggregations, and later repositories win.

   The claim is still confirmed against Central, version included. Existence alone is too weak:
   `org.eclipse.core.contenttype` is published both by a maintained `org.eclipse.platform` and by
   an `org.eclipse.core` last touched in 2010, and only one of them ships the build you have.

2. **The same claim, with the groupId looked up again.** A p2 repository records the coordinate a
   bundle was *built* under, which for Eclipse's own projects is an unpublished Tycho reactor
   groupId — `org.eclipse.core.databinding` claims `eclipse.platform.ui`, which is a git repository
   name, not a groupId. The artifactId survives that; only the groupId has to be found again.

   This is the stage that resolves most of an RCP product, and no name-splitting could reach it:
   `org.eclipse.platform` appears nowhere in the symbolic name.

3. **Maven Central, proven against the jar.** A coordinate is guessed by splitting the symbolic
   name, then the jar is fetched and its `Bundle-SymbolicName` header read back. A mismatch rejects
   the guess and the next candidate is tried. Only the first 32 KB of each jar is fetched, since the
   manifest is a jar's first entry.

   The longest groupId is tried first, and the longest of all is the whole symbolic name with the
   artifactId repeating its last label — `com.thoughtworks.xstream:xstream`,
   `com.google.guava:guava`. That shape is not a split at all, and it is one of the commonest
   conventions in Java.

   The version is evidence rather than output — the table records no version — so it only has to be
   good enough to fetch the right jar. An OSGi version has nowhere to put a Maven qualifier, so
   guava's `30.1-jre` and `30.1-android` are both the bundle's `30.1.0`, and both are searched. A
   further numeric segment is not a qualifier: `30.1.1` is a different release from `30.1`, while
   `4.1.65.Final` is `4.1.65`. Which variant a bundle came from is still a guess, so a qualified
   version may only ever reach `manifest-proven` — never `inferred`, which would be two guesses
   stacked.

4. **Maven Central by exact SHA-1.** Exact when it hits, where the SBOM's hashes are usable at all.
   It asks only about what the stages above could not settle and skips any hash shared by more than
   one component, so it is normally a handful of requests. `--no-hash` turns it off.

`--search` is separate and off by default. It lets stages 2 and 3 ask `search.maven.org` which
groupIds publish a given artifactId. On the estate this was built for it found nothing the other
stages had not already found, and it is slow, because every answer it offers still costs a jar to
verify. It is also the only rate-limited dependency here.

### What it refuses to answer

Two outcomes are reported rather than guessed at, both in `<table>.review.md`:

- **Ambiguity.** When several groupIds publish a jar declaring the same symbolic name, one of them
  is a re-publisher and the manifest cannot say which. `org.junit` is claimed by both `junit` and
  `org.mod4j.org`; a re-publisher's jar honestly carries the same header, so proof does not
  discriminate. No entry is written.
- **Absence.** No stage produced a candidate.

### Reading the output

Every entry records how it was arrived at. rio ignores the extra keys; a reviewer should not.

```json
"org.apache.commons.lang3": {
  "groupId": "org.apache.commons", "artifactId": "commons-lang3",
  "confidence": "manifest-proven", "evidence": "org.apache.commons:commons-lang3:3.12.0"
}
```

| confidence | meaning |
|---|---|
| `eclipse-asserted` | Eclipse's own metadata says so, and Central publishes it at this version |
| `manifest-proven` | the published jar's own `Bundle-SymbolicName` matches |
| `hash-exact` | a SHA-1 in the SBOM matches exactly one artifact on Central |
| `inferred` | **not proof** — see below |
| *(absent)* | a human wrote this entry; the tool will not touch it |

`inferred` means the coordinate resolves to a real artifact at the right version, but that artifact
predates OSGi and carries no `Bundle-SymbolicName`, so nothing corroborates it — `commons-logging`,
`wsdl4j` and the Oracle JDBC bundles land here. They are emitted because a reviewable guess beats a
silent gap, and marked because a wrong coordinate is worse than a missing one. Read them before you
ship them.

### One table, kept across runs

The `table:` your manifest names is read and rewritten in place. There is no second file.

> **To pin an entry, delete its `confidence` key.**
>
> That is the whole rule. An entry carrying a `confidence` key is derived and this run owns it. An
> entry without one was written by a human and is never touched — not corrected, not re-evidenced,
> not even looked up, so a decided name costs no network. Editing a derived entry *in place* and
> leaving its `confidence` key behind does not pin it; the next run will move it back, and say so
> under "Changed since last run".

Four more rules follow from the same principle, each because its absence has a failure mode:

- **Never delete.** A derived entry this run produced no answer for — an `--offline` run against a
  thin cache, Central having a bad day, a `--no-hash` pass — is carried over unchanged. Otherwise a
  flaky network quietly shrinks the table and rio starts emitting unrepaired purls, which is the
  failure this tool exists to prevent. `--prune` opts into the deliberate rebuild that drops what no
  longer resolves.
- **Never downgrade.** `inferred` is not proof and never overwrites an entry something actually
  corroborated. The three proven tiers are not ranked against each other: they are different *kinds*
  of evidence, not different strengths, and ranking them would invent a hierarchy nothing supports.
- **Changes are taken, and shown.** A run that derives different coordinates than the table records
  replaces them and lists them under **Changed since last run** in the review file. A coordinate
  flipping is the single thing a reviewer most needs to see.
- **Stay a delta over the built-in table.** rio ships a small table of its own, and an override
  always wins over it — so an entry that redundantly repeats a built-in one silently shadows every
  later fix rio makes to it. A derived entry identical to a built-in one is left out, and an
  existing redundant entry is dropped on the next run. One that *contradicts* the built-in is kept,
  because that is a deliberate local override, and flagged in the review file.

A table rio would refuse to load is refused here too, and refused *before* any of it is rewritten —
a wrong `schemaVersion`, an entry that is not a coordinate pair, an empty `groupId`. The alternative
is spending a whole run producing a file rio still will not load, having destroyed what was there in
the process.

`--overwrite` lifts the pin rule and the no-downgrade rule together. Both exist for a reason; this
is the escape hatch, not the normal path.

The run summary says what happened rather than giving one total:

```
wrote p2-maven.json: 431 entries: 12 new, 400 re-derived unchanged, 19 carried over, 3 changed, 7 pinned
```

`<table>.review.md` is written beside the table (`--review` names it instead, and is an error when
the manifest builds more than one table). It opens with what it was built from — the rio version,
the manifest path and sha256, and every SBOM read — because it is the artifact a human is asked to
trust.

### First-party bundles

They are never mapped. Under `syntheticNamespace` nothing on a component distinguishes a
first-party bundle from a third-party one, so the prefix is inferred from `metadata.component`'s own
group: a product under `com.example.acme.product` excludes everything under `com.example`. Override
with `--first-party-prefix`, and check the count the run reports.

### Cost

The cache under `--cache` is keyed by URL and never expires, because released artifacts do not
change; delete the directory to force a refresh. A first run pulls roughly 40 MB of Eclipse
metadata. Later runs fetch almost nothing but still take a few minutes, because the cached SimRel
and Orbit `content.xml` documents are re-parsed each time.

`--offline` uses only what is cached. A cache miss offline is reported as unknown rather than as a
negative answer, so an incomplete cache can never quietly cost the table an entry.

### Tests

`build-p2-table_test.py` covers the tool offline — no network, and no rio binary, because every test
drives it through `--plan`:

```sh
python3 tools/build-p2-table_test.py
```

CI runs it on Python 3.9, the version the tool advertises, whenever a `.py` file changes.

---

<a id="rio-dtrack-uploadsh"></a>

## Migrating to native Dependency-Track delivery

The retired `rio-dtrack-upload.sh` is replaced by configured native delivery. Add a Dependency-Track target to `rio.yaml`, name the API-key environment variable, then run `rio` once. [Complete native configuration](../docs/delivery.md) and [quick start](../docs/quick-start.md).

The old prefix-plus-artifact-ID project convention is not inferred: configure explicit project names/versions or UUIDs when needed. Project creation requires `autoCreate: true`. Parent-project hierarchy remains a receiver administration concern. Explicit `--allow-failed-gate` belongs to standalone delivery; root uses its effective gate policy.

Uploads return acceptance/unknown/rejection facts. Optional native reconciliation uses `/api/v1/event/token`; no processing observed does not prove ingestion. Reuse of an existing standalone journal is refused, and possible duplicates require explicit retry authorization. See the [installed-binary fault matrix](demo-delivery/README.md), [TLS policy demo](demo-dtrack-tls/README.md), and [owned real-server harness](demo-delivery/integration/README.md).

## Signing and verifying normalization attestations

`rio normalize --attest` writes unsigned `<artifact-id>.intoto.json` statements beside the
normalized SBOMs. The [statement contract](../docs/output.md#normalization-attestations) describes
their subjects, digests and normalization evidence. Normalization remains offline. The optional `rio-attest-sign.sh` tool signs these existing statements
and verifies each bundle before publishing it beside its SBOM.

### Synthetic preview and runnable example

Actual output from the helper using an installed **Rio v0.7.0** and cosign v3.0.6:

```text
Verified app.sigstore.json
Verified worker.sigstore.json
PASS: recipient verification, unchanged inputs, overwrite refusal, altered SBOM/statement refusal.
PASS: wrong trusted key, legacy bundle and mixed-format bundle refused.
```

Inspect the generated [signed bundle](demo-attest-sign/example/app.sigstore.json),
[statement](demo-attest-sign/example/app.intoto.json), [SBOM](demo-attest-sign/example/app.cdx.json)
and [synthetic public key](demo-attest-sign/example/SYNTHETIC-ONLY.pub).
These are synthetic test data; this public key is not a production trust anchor.
Copy [rio-attest-sign.sh](rio-attest-sign.sh) and [rio-attest-verify.sh](rio-attest-verify.sh) together.

Run the [demonstration](demo-attest-sign/) with an installed Rio 0.7.0+, Python 3.9+,
Bash, jq and an already installed, audited Cosign executable based on v3.1.3.
Running this demo needs no Go toolchain; building the audited Cosign executable does:

```sh
python3 tools/demo-attest-sign/run.py /path/to/rio
```

The runner copies fixtures into a private temporary directory, generates a disposable test key,
normalizes two SBOMs, signs both statements and verifies each bundle as a recipient would.
It checks unchanged inputs, refusal to overwrite evidence, and rejection of changed SBOM bytes
or a changed signed statement. The private test key is deleted even on failure; public evidence
remains available for inspection. This test identity must never sign customer data.

### Requirements and identity

The signing tool needs Bash 3.2+, jq, cosign v3.1.3 and `sha256sum` or `shasum`. The
helper's version check enforces command compatibility only; it does not verify where the
cosign executable came from.

Supply a local private key and the corresponding PEM public key explicitly. The tool checks that
they match and unlocks the private key before signing anything. It does not generate keys or
fall back to OIDC or an interactive browser. The same interface works on a workstation and in CI;
no `id-token: write` permission is needed.

If you need a new key pair, generate it once in a secure directory:

```sh
cosign generate-key-pair --output-key-prefix signer
```

Keep `signer.key` private and distribute `signer.pub` through a trusted channel. Supply its password
as `COSIGN_PASSWORD`, using your CI secret store or a prompt on a workstation:

```sh
# Bash: read the password without echoing it or putting it in shell history.
read -r -s -p 'Signing key password: ' COSIGN_PASSWORD; printf '\n'
export COSIGN_PASSWORD

result=$(rio normalize --attest --out target/rio --json)
run_directory=$(printf '%s' "$result" | jq -r .runDirectory)
./tools/rio-attest-sign.sh \
  --key /secure/signer.key --public-key /trusted/signer.pub "$run_directory"
unset COSIGN_PASSWORD
```

`COSIGN_PASSWORD` must be set; explicitly empty is allowed for a key with an empty password.
The script never prints it and never prompts for it. Key files, passwords and customer outputs
should not be committed to this repository.

### Privacy and output

This tool uses **key-based signing with public transparency-log upload disabled**. It passes
`--tlog-upload=false --use-signing-config=false` explicitly to the pinned cosign version. There
is no public-log opt-in or keyless mode in this version. Private Rekor and keyless signing with a
trusted timestamp authority require separate service and trust configuration and are not supported.
In cosign v3.0.6 the log flag still works but is deprecated; revisit these flags when changing the pin.

For every artifact in `index.json`, the tool checks that the statement's type, subject and complete
predicate match that run, and hashes the actual SBOM. Missing or stale extra statements, malformed
JSON, mismatched digests, symlinks and existing destination bundles are refused before signing.
The accepted layout is rio's flat `<artifact-id>.cdx.json` / `<artifact-id>.intoto.json` layout.
A statement recording a failed quality gate can still be signed: the signature records that result,
and does not imply the gate passed.

Each `<artifact-id>.sigstore.json` contains the original statement in a signed DSSE envelope and
its verification material. Statements, SBOMs and `index.json` are unchanged; `index.json` is not
signed. Bundles have owner-only permissions. The tool stages copies in the output directory,
verifies each bundle, and publishes it without replacing an existing file. Before returning success,
it rechecks the entire selected input set and each published bundle against private snapshots. Allow disk space for
copies of the input files. Pass the exact `runDirectory` returned by `rio normalize --json`,
not the parent `--out` directory. The automatic execution receipt remains unsigned.

Exit codes are 0 when every bundle verifies, 2 for usage or preflight errors, and 1 for signing,
verification or publication errors. Signals also fail the run and remove staging files. If a later
artifact fails, earlier verified bundles remain and the command reports failure. To retry, use a
fresh normalization output directory; existing evidence is never overwritten.

### Recipient verification

A recipient needs Bash 3.2+, jq, cosign v3.1.3, the normalized SBOM, its bundle, an independently
trusted public key, and a copy of [rio-attest-verify.sh](rio-attest-verify.sh). No Rio installation,
checkout, unsigned statement or `index.json` is needed:

```sh
bash rio-attest-verify.sh --public-key signer.pub \
  --bundle rcp-client.sigstore.json rcp-client.cdx.json
```

This is the same verification the signing tool performs. It snapshots the public key, bundle and
SBOM before checking the accepted v0.3 DSSE format and invoking cosign on those same bytes. Legacy
and mixed-format bundles are refused: cosign v3.0.6 can otherwise use an embedded legacy key in
place of the recipient's `--key`, even with `--new-bundle-format=true`. Do not use a bare cosign
command to verify arbitrary bundles with this pinned version. The verifier checks the signature,
predicate type and SBOM digest. `--insecure-ignore-tlog` deliberately skips transparency-log
verification for this private mode; cosign prints a warning. It does **not** skip signature or
subject-digest verification. A key supplied only alongside an untrusted bundle is not an
independent trust anchor: authenticate the public key through your established distribution process.

A valid signature proves that the corresponding private key signed the statement. Without a
transparency log or trusted timestamp it does not establish a trusted signing time. It also does
not independently prove the recorded normalization was performed correctly. The statement's paths
are local references, not download URIs; checking the recorded input and manifest digests requires
retaining those original files.

### Tests

The shell suite replaces cosign with a PATH shim and exercises the real argument, JSON, digest,
file and failure handling without contacting Fulcio or Rekor:

```sh
./tools/rio-attest-sign_test.sh
```

CI runs it with the other offline shell tests and checks all three scripts with ShellCheck. The
binary checks install the same pinned cosign as the release workflow and run the real-cosign
demonstration, including independent recipient verification and tamper refusals.


## Testing dependency auto-merge

The `Auto-merge security updates` workflow runs on `pull_request` and only acts when Dependabot
triggered the event. GitHub grants such a run the permissions the job names (`contents: write`,
`pull-requests: write`, `actions: write` to dispatch Scorecard after the merge, read on checks and
statuses) and no repository secrets. It never checks out or runs the PR's code.

`dependabot-auto-merge_test.py` executes the merge workflow's actual shell policy against
local GitHub API fixtures. It checks eligible patch/minor security groups and rejects routine
or major updates, upstream maintainer changes, missing metadata, edited commits, stale heads,
retargeted PRs, body edits before/during the run, and incomplete or failed required checks. The test replaces `gh` and polling sleeps locally: it makes no
network calls and cannot merge a real PR. Requires Python 3.9+, bash, and jq.

```sh
python3 tools/dependabot-auto-merge_test.py
```

CI runs it when Python tools or the merge workflow change. The live update and alert-closure
policy is documented in [SECURITY.md](../SECURITY.md#dependency-updates-and-alert-closure).


## Pinned Go vulnerability scanner

`tools/security/go.mod` and `go.sum` pin govulncheck and its dependencies separately from
rio's runtime module. Dependabot maintains both module directories. CI runs the scanner
against the rio module while continuing to fetch current Go vulnerability advisories:

```sh
go -C tools/security tool govulncheck -C ../.. -format text ./...
```

To intentionally change the scanner version, run `go -C tools/security get -tool
golang.org/x/vuln/cmd/govulncheck@<version>` and `go -C tools/security mod tidy`, then review
the module changes through a PR. Scanner code does not change merely because a new version
is published.

The same module pins cyclonedx-gomod, the generator
[`source-sbom.sh`](#rios-source-sbom-and-candidate-checks) runs, and CI scans it the same way.
Its version changes the same way, with
`github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@<version>`.

`python3 tools/ci-changes_test.py` checks that edits to every workflow and either module
trigger the Go checks. It also verifies the narrower triggers for the other CI checks.
Like the merge-policy tests, it runs offline and is included in CI's Python tests.

### Go compiler security patches

`.go-version` selects the reviewed Go minor line (`1.27`), while both `go.mod` files declare the
minimum patched compiler (`1.27.5`). Current-tree CI, CodeQL, installer tests, published-release
scanning and release builds use the selector with `check-latest: true`. This checks upstream for
the latest patch even when the runner has an older compiler cached. Setting `check-latest` on
an exact patch from `go.mod` would still select that exact patch. Patch updates are automatic;
minor upgrades require changing the selector and both module minimums together. For local
verification, use the latest patch in that line and check `go version` before running the scans.

`python3 tools/go-toolchain_test.py` guards the shared selector, module release-line alignment
and every workflow's compiler setup. It preserves the historical-source compiler selection in
`Test binary`. CI runs it on every invocation before change filtering; edits to `.go-version` force full validation.
Go-version and module policy changes go through normal PR review.

If a daily scan turns red without a source change, inspect its first failure before rerunning.
For example, November 11–14, 2026 failed on GO-2026-6859 because CI still selected Go 1.27.3;
Go 1.27.4 fixed the finding. Keep scans enabled, configure Actions failure notifications and
require the aggregate `CI complete` check as described in [SECURITY.md](../SECURITY.md#dependency-updates-and-alert-closure).
A source fix does not patch an existing release's static binaries; release a new patch version.

## Verify release assets before publication

`release-publish.py` is the publication guard used by Rio's own release workflow
([issue #51](https://github.com/rebaze/rio/issues/51)). It requires Python 3.9+, `gh` and
`cosign`; the workflow supplies GitHub credentials and pins its signing tools.

The workflow first runs `release-publish.py vacant`, which refuses a tag that already has a
release or draft before anything is built or signed. It then builds with GoReleaser's
`--skip=publish,announce,homebrew` and stages archives, their checksums and signature, the
source CycloneDX SBOM, and the changelog. The staging command writes a SHA-256 inventory last and
refuses existing output paths, so an interrupted run cannot silently reuse an earlier inventory.

```sh
python3 tools/release-publish.py stage \
  --dist dist --stage release-assets --inventory release-inventory.json \
  --tag "$TAG" --repo "$GITHUB_REPOSITORY"
```

The GitHub attestation actions consume these staged files. Build provenance covers every asset
that can carry it: the archives, `checksums.txt` and the source SBOM. Only the checksum signature
and the attestation bundle, made after it, have none. The workflow combines the bundles into
`release-bundle/rio-<tag>.intoto.jsonl`, outside the frozen asset directory, then uploads a draft:

```sh
python3 tools/release-publish.py draft \
  --stage release-assets --inventory release-inventory.json \
  --bundle "release-bundle/rio-$TAG.intoto.jsonl" --record release-draft.json \
  --tag "$TAG" --repo "$GITHUB_REPOSITORY"
```

Before creating the draft, the guard checks the asset inventory, archive checksums, both
provenance and CycloneDX attestations for each archive, provenance for the checksum file and the
source SBOM, and the checksum signature. It constrains the signer to this repository's release
workflow at the requested tag. The verified CycloneDX predicate must match the staged source SBOM.
The source SBOM lists the Go modules linked into the release binaries, as
[`source-sbom.sh`](#rios-source-sbom-and-candidate-checks) makes it. It does not list the other
files in an archive, or the archives themselves.

Verification and upload use the same private copy of the staged bytes. After the upload the guard
compares each draft asset's GitHub `digest` and its bytes, downloaded by asset ID from that
draft, with the inventory, then writes `release-draft.json` naming the draft and its assets. The
inventory and record go to the next job as job outputs. The draft is not public yet.

The `publish` job runs right after `build`, in the `release` environment, which accepts only `v*`
tags and has no approval rule: pushing the tag is the decision to release. It uses no signing
secret. It checks the draft once more and makes it public:

```sh
python3 tools/release-publish.py publish \
  --inventory release-inventory.json --record release-draft.json \
  --tag "$TAG" --repo "$GITHUB_REPOSITORY"
```

It requires all of these before it publishes the identified draft:

- the tag has exactly that one draft, with an unchanged prerelease flag;
- every asset's GitHub `digest` and downloaded bytes equal the record and the inventory;
- no asset is missing or extra.

Right after publication it lists the assets again and fails if any differ, which keeps a
swapped asset out of the tap. So what becomes public equals the bytes `draft` verified against
their attestations. `publish-tap` reads `checksums.txt` from the published
release, and only stable tags update the tap.

`vacant` and `draft` refuse a tag that already has a release **or draft**, and lookup and
verification errors also block them. The tool never deletes tags, replaces assets, or
recreates a release. When a run stops, what to do depends on where:

- **`publish` failed:** fix the cause, then re-run only the failed
  `publish` job. It reads the earlier `build` job's outputs and checks the same draft.
- **`build` failed after the draft exists:** a maintainer deletes that draft, then re-runs all
  jobs on the same tag. This is the case when no record was written, for example because the
  download check refused it. Deleting an unpublished draft is not re-creating a release. Nothing
  was published.
- **A release was published with wrong bytes:** ship the fix under a new patch tag
  ([recovery](../docs/recovery.md)).

The workflow serializes runs per tag. Its credentials, staging directory, inventory and other
release writers remain a trust boundary: this is not protection against an administrator or
another authorized process deliberately changing a draft during the final API calls.

### Run the offline terminal demo

```sh
python3 tools/demo-release-gate.py --out /tmp/rio-release-demo
python3 tools/release-publish_test.py
```

Use a new output directory for each run. The demo executes the production guard with synthetic
files and explicit offline substitutes for GitHub and signature verification. It performs real
hashing, inventory checks, byte comparisons and publication decisions, but does not authenticate
signatures or create a GitHub release. Each case runs `draft` and then `publish`. Four cases show an unchanged candidate proceeding and
replaced bytes, missing attestations and rejected verification stopping publication.

The output directory retains each scenario's files, inventories, service-call log, exact shell
commands, raw output, `results.json`, and a structured JSON/text transcript. The guided recording
inspects real demo archives, records fingerprints, and confirms publication side effects. The `remote/` directory and `published`
marker are the offline publisher's observable output. The fixtures live under
`tools/testdata/release/`; they must never be used as production verification tools.

To render that actual transcript as a short captioned MP4, install Pillow in a Python environment
and make `ffmpeg` available, then run:

```sh
python3 tools/render-release-demo.py \
  /tmp/rio-release-demo/transcript.json /tmp/rio-release-demo.mp4
```

The renderer uses Menlo on macOS or DejaVu Sans Mono on Linux; `--font /path/to/font.ttf`
selects another monospace font. On macOS, add `--voice Samantha` for spoken explanations.
Each case has a setup card, animated typing of the full commands, captured output, an explanation
and a distinct end card. MP4 chapters allow navigation between cases. The renderer writes scene
PNGs and a timeline alongside the video for visual inspection.
Only the optional renderer needs Pillow and ffmpeg; the demo and guard tests use the standard
Python library (the demo also uses bash, tar and shasum). The video preserves command output
and slows playback for reading; it clearly labels the offline service substitutes. Commands remain
on screen above their output. Version 2 transcripts require a fresh run of the demo capture command.

## The README's use case

[`demo-use-case/`](demo-use-case/README.md) is the README's lead example: one `rio.yaml` and one
`rio` that raises, enriches, checks and delivers an SBOM to a **synthetic** Dependency-Track
receiver with an owner tag, then reads it back. Its committed
[`example/`](demo-use-case/example/) holds the receipt, the delivered SBOM and the console output of
a Rio v0.10.0 run.

```sh
python3 tools/demo-use-case/run.py /path/to/rio
```

## Manifest enrichment demo

The [standalone enrichment demo](demo-enrichment/README.md) includes synthetic CycloneDX 1.6
SBOMs, three manifests and a shell runner. It uses a real installed rio release containing #202 (v0.10.0+);
Python 3.9+ reads structured results; no Go toolchain, source build, jq or network access is needed. Copy `demo-enrichment/`
with its inputs from the matching tagged source archive, or use it from a checkout:

```sh
./tools/demo-enrichment/run.sh
# Or select an installed binary:
RIO_BIN=/absolute/path/to/rio ./tools/demo-enrichment/run.sh
```

Two products inherit organization and product defaults, including issue-tracker, release-notes
and advisories links, while supplying their own identities, documentation URLs and a labelled
`Fact sheet` link. A separate case refuses a conflicting existing subject with exit 2 and no new
output files; an explicit `replace` list then permits just the named fields to change. The runner
shows plans and subject before/after values and retains the complete inputs, plans, conflict log,
SBOMs, indexes and unsigned statements in a fresh temporary directory printed at exit. See the
[demo README](demo-enrichment/README.md) for expected values, inspection paths and limits.

## CI build context demo

The [standalone context demo](demo-context/README.md) contains two synthetic CycloneDX SBOMs
from different repositories, a shared context JSON file that also declares two shipped files of
one product, three refusal cases, a prior-claim replacement case and a POSIX shell runner. Use an
installed Rio 0.9.0+ release and the matching tagged source archive; Python 3.9+ reads structured
results; no Go toolchain, source build, jq or network is needed:

```sh
./tools/demo-context/run.sh
RIO_BIN=/absolute/path/to/rio ./tools/demo-context/run.sh
```

The runner first plans while the context file is absent, then normalizes both artifacts, reruns
to compare output bytes, prints the console subject's `distribution` references and the receipt's
`distributions` list, checks stale-digest/missing-required-field/prior-revision refusals, and
applies explicit replacement for revision plus omitted workspace and build ID. It retains every
input, plan, output and diagnostic in a unique temporary directory printed at exit.

## rio-context.py

`rio-context.py` is an optional Python 3.9+ standard-library helper for a CI producer. It hashes
the **original local SBOM bytes** and prints one complete `contextVersion: 1` document containing
one artifact entry. The caller supplies every asserted value explicitly as flags. There is no
Git, CI-provider or environment discovery, clock default, network call, JSON merge, or call to
Rio. Redirect stdout to a temporary file and move it into place after the command succeeds:

```sh
set -eu
if python3 tools/rio-context.py \
  --artifact-id console --sbom target/console.cdx.json \
  --source-repository "$CI_SOURCE_URL" --source-revision "$CI_REVISION" \
  --source-workspace "$CI_WORKSPACE" --build-url "$CI_RUN_URL" \
  --build-id "$CI_RUN_ID" --generator-name 'CycloneDX Gradle Plugin' \
  > build-context.tmp.json; then
  mv build-context.tmp.json build-context.json
else
  rm -f build-context.tmp.json
  exit 1
fi
rio normalize --manifest rio.yaml
```

Pass only variables your CI job has actually established; the helper never reads these names
itself. For multiple artifacts, call it per artifact and have a producer assemble the one strict
JSON file required by Rio, or author that file directly with a JSON encoder. The helper does not
merge entries. Available flags cover all v1 leaves: `--source-repository`,
`--source-revision`, `--source-subdirectory`, `--source-ref`, `--source-workspace`,
`--build-url`, `--build-id`, `--build-timestamp`, `--build-system-name`,
`--build-system-version`, `--generator-name`, `--generator-version`, and `--lifecycle`.
`--artifact-id` and `--sbom` are mandatory. The helper checks obvious format errors before
writing any JSON; Rio remains the final validator of the context and manifest binding. See
the [native context contract](../docs/context.md) for field meaning and
authority limits.

Two further options declare the shipped files as `distributions`. `--checksums FILE` reads a
`sha256sum` or GoReleaser `checksums.txt` (`<64 lowercase hex>`, two spaces or a space and `*`,
then the file name; one per line, order kept). Malformed lines, uppercase or short digests,
duplicate names, names with `/` or `\`, an empty file and more than 1000 files are refused.
`--distribution-url PREFIX` requires `--checksums`, must be an absolute HTTP(S) URL ending in `/`,
and sets each `url` to the prefix plus the name percent-encoded as one path segment (the `name` stays as listed). The digests are the producer's assertion: the
helper and Rio do not hash the files.

```sh
python3 tools/rio-context.py --artifact-id console --sbom target/console.cdx.json \
  --checksums dist/checksums.txt \
  --distribution-url https://github.com/example/console/releases/download/v1.0.0/ \
  > build-context.tmp.json
```

Three options carry the BSI TR-03183-2 data. `--sha512-checksums FILE` reads a second checksums
file (same format, 128 lowercase hex digests) and requires `--checksums`; it must list exactly the
same names, and each distribution gains `sha512`. `--file-properties PATTERN=FLAGS` is repeatable:
`PATTERN` is an `fnmatch` glob on the name, `FLAGS` a comma list of `executable`, `archive` and
`structured`, or `none`; the first match wins and every name must match. It is required with
`--sha512-checksums` (and refused without it), because Rio takes `sha512`, `executable`,
`archive` and `structured` together or not at all; each distribution then carries them after
`sha256`, in that order. `--level {logical,identified,assembled}` sets the entry's `level`.
Any mismatch, unmatched name or unknown flag exits 2 and names the file or pattern.

```sh
python3 tools/rio-context.py --artifact-id console --sbom target/console.cdx.json \
  --checksums dist/checksums.txt --sha512-checksums dist/checksums-sha512.txt \
  --file-properties '*.tar.gz=archive' --file-properties '*.json=structured' \
  --file-properties '*=none' --level assembled > build-context.tmp.json
```

Use the same temporary-file-then-move handling as the first example. Rio then writes each file as a
`distribution` reference on the SBOM subject and lists it in the receipt; a file with SHA-512 and
properties also becomes a file component under the subject. See
[shipped files](../docs/context.md#shipped-files-distributions) and
[TR file components](../docs/context.md#tr-file-components).

## Artifact sets demo

[`demo-artifact-sets/`](demo-artifact-sets/) supplies synthetic marker files, SBOMs, manifests and a
POSIX-shell runner. Use an installed Rio release containing #71, a shell and standard utilities;
Python 3.9+ is required; no Go toolchain, Maven, jq or network is needed:

```sh
./tools/demo-artifact-sets/run.sh
# Or choose the installed binary explicitly:
./tools/demo-artifact-sets/run.sh /path/to/rio
```

The runner copies fixtures into a temporary directory and retains the inputs, logs and outputs
for inspection. Every normalize run uses a fresh output directory. It checks explicit-only,
sets-only and mixed manifests; excludes a client through the marker selector; adds a server
without changing `rio.yaml`; removes only that server's SBOM to demonstrate exit 2 in both plan
and normalize; removes the marker to demonstrate absence from the new index; applies an explicit
marker exclusion; and refuses overlapping sets before output.

The copied reporting SBOM deliberately keeps its original subject: directory names define Rio
output IDs, not software identity. Markers are selected by filename; their XML is never parsed.
See [manifest semantics and limitations](../docs/manifest.md#discovering-module-artifacts), including
context/transform path rules and stale-file behavior. The current `index.json`, rather than every
file in a reused directory, defines membership.

## Agent integration examples

The [integration guide](../docs/agent-integration.md) and [examples](demo-agent-integration/) cover explicit inputs, discovered modules, mixed configuration, missing producers and ambiguous membership. Synthetic producers copy fixture SBOMs; they do not generate a real project's inventory.

Run with an installed Rio 0.7.0+, Python 3.9+, POSIX shell and standard utilities:

```sh
./tools/demo-agent-integration/run.sh /path/to/rio
RIO_BIN=/path/to/rio python3 tools/demo-agent-integration/test.py
```

No Go/Maven toolchain or network is required for these offline fixtures. Each execution uses its returned `runDirectory` and automatic receipt. Tests retain exact membership, deterministic SBOM/index, configured metadata and failed-run output checks.

### Copyable CI step

Copy [ci.sh](demo-agent-integration/ci.sh) into an existing producer pipeline and pass its actual build command:

```sh
sh ci/rio.sh /path/to/rio sh ci/build-and-sbom.sh
```

It stops on producer failure, previews the configuration, then runs the configured root pipeline once. Connect the printed automatic receipt path to the existing CI artifact collector. No client bundle is assembled, and failed runs are not presented as completed work. Configured targets may use the network. Producer freshness remains the build's responsibility.

### Automated checks

The onboarding checks cover literal path handling, ordered membership, existing settings, inclusion/exclusion, producer/gate failures and independent run/receipt isolation. The [evaluation procedure](demo-agent-integration/EVALUATION.md) separately evaluates an agent's configuration decisions; it is not a claim about a live agent run.

## First repair sample

[demo-repair/](demo-repair/) is a specialist offline example: one synthetic CycloneDX SBOM with a Gson P2 URL, a manifest selecting repair, and before/after evidence. It requires Rio 0.7.0+, Python 3.9+, POSIX shell and ordinary utilities, without Go, Maven, jq or a mapping-table download.

```sh
./tools/demo-repair/run.sh /path/to/rio
```

The example verifies unchanged input bytes, the repaired Maven URL, counts, schema and gate. It finds SBOM/index/receipt through the structured run result and leaves its temporary output available for inspection. [Repair semantics](../docs/p2-repair.md).

## Native verified delivery

The product's [delivery reference](../docs/delivery.md) explains Dependency-Track configuration, scoped credentials, projects, TLS/HTTP policy, native journals, explicit retries and observations. Normal root use is one `rio` invocation; deliberate stage commands each produce an honestly scoped receipt.

Synthetic installed-binary demonstrations require Python 3.9+:

```sh
python3 tools/demo-delivery/run.py /path/to/rio
python3 tools/demo-delivery/project-fields.py /path/to/rio   # Rio 0.10.0+
python3 tools/demo-dtrack-tls/run.py /path/to/rio
```

The first exercises one root pipeline, exact bytes, indexed membership, fan-out/exclusions, preflight refusal, partial delivery, lost responses, explicit retry, gate override and unsupported-schema reporting. `project-fields.py` sets Dependency-Track tags, a parent by name and by UUID (an artifact override) and `isLatest`, then shows each value's receipt state: applied tags observed, tags a key without `PORTFOLIO_MANAGEMENT_UPDATE` could not change recorded as `different` (200 without the permission), everything `unknown` without `VIEW_PORTFOLIO`, and a missing parent failing with 404 as `parent_not_found`. Its receiver imitates Dependency-Track 5.2.1's upload rules and is labelled synthetic. The TLS demo checks verified custom CA, explicit bypass, policy drift refusal and source-free receipt rendering. Runtime secret canaries must not appear in retained output.

These local receiver simulations are not real-server compatibility claims. The existing [Dependency-Track integration harness](demo-delivery/integration/README.md) provisions pinned disposable services (Dependency-Track 5.1.1 or 5.2.1) with scoped synthetic credentials and verifies uploaded bytes/projects/tokens. Its `project_fields.py` runs the tags, parent and latest-version permission matrix and the subject-link check against 5.2.1. Existing CI runs this separately from synthetic demos. Do not treat a skipped integration as a pass.

## Failure and recovery demo

[`demo-recovery/`](demo-recovery/README.md) shows what happens when a delivery goes wrong:

```sh
python3 tools/demo-recovery/run.py /path/to/rio
```

It covers a partial batch with a lost response and an excluded pair, refusal to resubmit, explicit retry, three independent reconciliations, a killed delivery recovered offline without replay or lock breaking, and a failed gate. Every receipt is then inspected and rendered with the source workspace removed; earlier receipts stay byte-identical and corrupted copies are refused. Requires Rio 0.7.0+ and Python 3.9+; no Go or external receiver is needed.

## Handoff checks demo

[`demo-handoff-checks/`](demo-handoff-checks/README.md) shows the opt-in `gate.subject.require`
values `securityContact` and `digest`:

```sh
python3 tools/demo-handoff-checks/run.py /path/to/rio
```

The same synthetic SBOM passes when no contact is required, fails with a next step when it is
required but missing or unsupported, and passes once a reviewed contact is supplied through
enrichment. With `digest` required it fails until a build context file declares the shipped
files under `distributions`; then the SBOM subject and the receipt list them. Failures deliver
nothing and list `subject.securityContact` or `subject.digest` under the receipt's
`checks.failed`. Two more scenarios run `gate.profile: bsi-tr-03183-2@2.1.0` on a synthetic SBOM:
`bsi-profile-missing` fails with `sbom.creator`, `subject.creator` and `subject.deployableHash`,
and `bsi-profile-repaired` passes after `enrichment.producer`, `enrichment.subject.manufacturer`
and a build context file declaring a logical subject and two shipped files; it prints the receipt's
`checks.profile` and `profileLevels`. Requires Rio 0.9.0+ and Python 3.9+.

## Native OCI delivery

The [OCI product reference](../docs/delivery.md#oci-registries) covers repository configuration, authentication, attachment and response meanings. The [installed-binary demonstration](demo-oci/README.md) is runnable with Python 3.9+:

```sh
python3 tools/demo-oci/run.py /path/to/rio
```

It preserves standalone/attached graph checks, exact submitted representations, mixed DTrack/OCI routing, credential/policy boundaries, already-present read-back, failed gate/tampered bytes, unusable receipts, lost responses, content mismatch and an actual killed delivery process. Automatic receipts stay separate by invocation and remain inspectable after the receiver and source workspace are gone.

The [real-registry harness](demo-oci/integration/README.md) uses the existing disposable Distribution/Zot/Nexus paths. Historical committed observation JSON is labeled as historical adapter evidence, not verification of a new candidate. Final integration must identify the exact tested candidate and actual native/archive execution scope.

## Client evidence demos

**Start here:** [actual generated JSON](demo-client-record/example/record.json), [offline HTML](demo-client-record/example/report.html), and [complete runnable ZIP](demo-client-record/example/example.zip). The standard receipt is 5,729 readable UTF-8 bytes, including full digests, URLs, timestamps and tokens. Its SBOMs, receiver and tokens are explicitly synthetic.

```sh
python3 tools/demo-client-record/run.py /path/to/rio
python3 tools/demo-normalization-evidence/run.py /path/to/rio
```

All require an installed Rio 0.7.0+ and Python 3.9+; none requires a Go toolchain. The client example makes one root invocation per case, verifies exact context fields and multipart bytes/projects, then removes source state and stops the receiver before receipt-only inspection/rendering. The normalization demo keeps repair provenance and uplift in a specialist setting, with compact counts in the receipt and detailed local normalized outputs.

Each normal execution automatically publishes one `rio-run-receipt`, schema version 1. No `--evidence`, collection step, embedded source archive or legacy format reader remains. A retry/reconciliation has its own receipt with prior references, not a merged account of work from different invocations. See the [field guide, bounds and recovery semantics](../docs/output.md).

## Release notes

`release-notes.py` selects `docs/releases/<tag>.md` before `release-publish.py stage` freezes the
release inventory. The first line must identify the exact tag (`# Rio v0.6.0`, optionally followed
by a title), and the body must be nonempty. Exact bytes are copied into `dist/CHANGELOG.md`, which
remains inside the existing verification/publication boundary.

A missing file never blocks a release: a tag pushed by hand, without notes, is published with
GoReleaser's generated changelog, which must be nonempty. An authored file that exists must still
validate, so a wrong heading or an empty body stops the release before anything is built into a
draft. The `/release` skill (`.claude/skills/release/`) writes the notes and merges them before it
tags, so the notes in the source are the release body. Existing tags/releases remain immutable.

## Published-release verification

`verify-release.py` downloads the complete stable OS/architecture asset set into a fresh directory,
checks archive checksums, the Sigstore checksum bundle, and GitHub build/SBOM attestations against
the exact repository, release workflow/tag and source commit. The downloaded source SBOM must match
the signed predicate, and the public non-draft release body must match the supplied authored notes.
Without `--notes`, for a release published with generated notes, the body only has to be nonempty;
the summary's `notesSource` says which case it was.
Only after those checks does it extract and execute the native binary, assert version/commit, and
run the complete client-record demo. It does not install or replace a user's Rio binary.

```sh
python3 tools/verify-release.py --tag v0.7.0 --commit FULL_VERIFIED_COMMIT \
  --notes docs/releases/v0.7.0.md --output /absolute/new/private/verification
```

Requires Python 3.9+, `gh` and `cosign`. The `Verify published release` workflow runs the same
checks with native Linux/macOS/Windows binaries and installs the Homebrew cask only on a disposable
macOS runner. The release workflow runs it for every stable tag after the Homebrew update; start
it by hand only to re-verify an earlier release. Its input commit is the exact verified integrated commit. Architecture execution is
reported explicitly; verifying an archive is not a claim that its binary ran natively.
`--legacy-smoke` permits version-only execution for older releases before v0.6.0, which lack this
client demo. It is refused for v0.6.0 and newer, so it cannot waive this release's client gate.

Historical acceptance evidence is retained in the [v0.6.0 release verification report](../docs/release-verification/v0.6.0.md),
including exact-commit workflow results, published downloads, native execution and Homebrew installation.

## Published-release scan

`release-scan.py` scans what users already downloaded. It resolves the latest release (or `--tag`),
downloads the six archives, checks them against `checksums.txt` and verifies each archive's build
provenance against the release workflow, tag and source commit. Only then does it extract every
binary and run the pinned `govulncheck` in binary mode. Each archive is reported as clean,
vulnerable (with advisory IDs) or error; anything but clean fails the run.

```sh
python3 tools/release-scan.py --output /absolute/new/private/scan
python3 tools/release-scan.py --tag v0.7.0 --output /absolute/new/private/scan-v0.7.0
```

Requires Python 3.9+, `gh` and Go. The `Scan published release` workflow runs it every Monday and
on demand, and retains `scan.json` and the scanner output. On 2026-10-18 it reported all six v0.8.1
binaries clean and all six v0.7.0 binaries vulnerable (Go 1.27 standard library and
`golang.org/x/text`, fixed in later releases). `python3 tools/release-scan_test.py` runs offline with
real archives, a fake `gh` and a fake scanner.

## Revert the Homebrew cask

`revert-cask.py` restores the cask of an earlier release when a release is withdrawn; the
procedure is in [docs/recovery.md](../docs/recovery.md). It verifies the earlier release's
`checksums.txt` with cosign against the release workflow identity and renders the cask from the
template in `release.yaml` at that release's tag with those checksums. It then requires a
byte-identical cask somewhere in rebaze/homebrew-tap's history (all pages). Matching hashes alone
would not authenticate the cask's Ruby; a changed install hook is refused. It writes the file;
committing it to the tap is a human step.

```sh
python3 tools/revert-cask.py --to v0.8.0 --output /absolute/new/rio.rb
```

Requires Python 3.9+, `gh` and `cosign`. `python3 tools/revert-cask_test.py` runs offline with the
real published v0.8.0 and v0.8.1 casks, checksums and tagged release workflows under
`tools/testdata/cask/`, a fake `gh` and a fake `cosign`.

## Change class

`change-class.py` labels every pull request `class:standard` or `class:significant` and lists
the triggering criteria in the job summary, so each release can state which of its changes were
significant and why. The `Change class` workflow runs it on `pull_request`, with `contents: read`
and `pull-requests: write`. It checks out the base commit's copy of the tool, never the PR's, and
reads only the PR body and changed-file list through the API. A pull request from a fork gets a
read-only token, so for it the job only reports the class in its summary (`--no-label`) and a
maintainer applies the label. The workflow file itself is the PR's version, as with every
`pull_request` workflow, and a change to it is always `pipeline_or_rules`.

Both this workflow and the security auto-merge moved off `pull_request_target` (#208): GitHub is
switching to a default that blocks that trigger in public repositories, and `classify` is a
required check on `main`.

A PR is significant when any of these applies:

| Criterion | Trigger |
|---|---|
| `critical_function` | `internal/receipt/**`, `internal/gate/**` |
| `external_interface` | `internal/delivery/**` |
| `security_component` | `tools/rio-attest-sign.sh`, `tools/rio-attest-verify.sh` |
| `pipeline_or_rules` | workflows, Dependabot config, PR template, `.goreleaser.yaml`, `.go-version`, the stable self-SBOM Rio pin/installer, release and verification tools, `tools/security/**`, `install.sh`, `SECURITY.md` |
| `new_or_major_dependency` | a module path added in `go.mod` or `tools/security/go.mod`, or a higher major version on the same path (v0 to v1, `+incompatible`); patch and minor bumps stay standard |
| `cra_substantial_modification_question` | the box in the PR template is ticked |
| `incomplete_file_list` | the API did not return every changed file or a `go.mod` patch |

Automation only raises the class. Once a PR is labelled significant, later pushes or an unticked box
keep that label. A maintainer lowers the class by removing it, with a reason in the PR; a rule that
still matches raises it again on the next push.
Run against the 16 most recent merged PRs on 2026-10-18, it labelled 10 significant. All were
workflow, release-tool or gate changes, including four Dependabot action bumps; the remaining
6 were standard.
`python3 tools/change-class_test.py` runs offline with a fake `gh`.

## Full candidate validation

Run `gh workflow run ci.yaml --ref BRANCH` and `gh workflow run codeql.yaml --ref BRANCH`
for the candidate branch. Manual and scheduled CI run all check groups regardless of the
previous diff: Go/security/race/vet, shell and installer checks, Python tools, signing demo,
GoReleaser configuration, three native platforms and real OCI/Dependency-Track receivers.
The `CI complete` job fails unless every CI job succeeds. Ordinary PRs retain change filtering.

A tag-triggered release calls the same CI workflow with `full_validation: true` and the
CodeQL workflow from that tag. Publication depends on both reusable workflow results. It
therefore validates the tagged source anew instead of accepting a passing check from a
branch, an old commit or a partial run. Existing staged-asset verification remains mandatory.
A failure means no publication; fix the cause before choosing a new immutable release tag.

Main protection requires `build`, `Analyze Go`, `classify` and `CI complete`, pinned to the
GitHub Actions app, and enforces these requirements for administrators too. The aggregate
protects platform/receiver jobs for human merges as well. The security-update bot
checks `CI complete` independently of the configured required-check list, then revalidates
PR state and merges the exact head. No repository protection settings are changed by these
workflow files. An independent human approval rule is a maintainer decision: enabling one
without a second eligible reviewer would block a sole-maintainer project. Do not create
synthetic approvals to improve Scorecard.

Scorecard retains its SARIF and same-run JSON analysis, and publishes code-scanning results
before enforcing the vulnerability result. The JSON Vulnerabilities score must be 10;
inconclusive/runtime-error checks have score -1 and are omitted from SARIF. The policy rejects
vulnerability findings, execution errors, malformed reports and missing vulnerability-check
coverage. Governance findings remain independently
tracked. `python3 tools/scorecard-policy_test.py` exercises the real gate offline, including
clean, vulnerable and unusable reports. Fixture-only exceptions use exact advisory IDs in the
affected demo directories; they do not exempt real dependency manifests elsewhere.
The pinned Scorecard action supports dispatch only on the default branch. This repository's
analysis job explicitly requires `refs/heads/main`; a manual dispatch on another branch skips
analysis rather than entering an unsupported upstream context. Candidate CI still runs the
offline policy tests. End-to-end validation of a changed Scorecard workflow occurs on main
after merge; a skipped branch analysis is not a clean scan.

## rio's source SBOM and candidate checks

`source-sbom.sh` makes rio's own CycloneDX SBOM. A generated standard-library entry now reads:

```json
{"name":"stdlib","version":"1.27.4","purl":"pkg:golang/stdlib@1.27.4"}
```

Its subject is `rio` at the given version.

- **Components:** every Go module linked into any of the six release binaries, the standard
  library included, each with a package URL and its place in the dependency graph. cyclonedx-gomod,
  pinned in `tools/security`, reads them per target from a throwaway clone of the committed tree.
  Test-only modules and modules a target does not link are not components.
- **Completeness:** one root composition declares the inventory, and every listed component's
  dependencies, `complete`. The claim covers the linked Go modules only. The Go toolchain builds
  the binaries but does not ship in them (the build provenance names it), and the other files in
  the archives exist only after the build. Neither is listed.
- **Creators and licences:** [`source-sbom-modules.json`](source-sbom-modules.json) holds each
  module's creator (its project page) and its concluded SPDX licence, read from the module's
  licence files. Where cyclonedx-gomod's licence detection reports something else, the row
  records it with the reason; for example `go-digest`'s detected `CC-BY-SA-4.0` is the licence of
  its documentation. A module without a row, or a detection the row does not account for, fails
  the script, so a dependency update that adds a module also adds its row.
- **Go standard library:** the reviewed `std` table row applies before the generator identity
  `std` / `go1.27.4` / `pkg:golang/std@go1.27.4` becomes
  `stdlib` / `1.27.4` / `pkg:golang/stdlib@1.27.4`, the identity used by the vulnerability
  consumer. Stable, beta and release-candidate Go versions are checked; malformed or conflicting
  identities fail before normalization. Component `bom-ref` values and graph/composition references
  remain unchanged, even if a reference happens to contain the old package URL. This happens before
  attestation; previously signed release assets are never rewritten.
- **Levels:** the subject is a `logical` component and every module an `assembled` one, in BSI
  TR-03183-2's terms ([component levels](../docs/manifest.md#component-levels)).

rio then normalizes the SBOM, adds rebaze as the creator of the SBOM and of rio, and checks it
against `bsi-tr-03183-2@2.1.0` with name, version and purl still required. The script writes
rio's normalized SBOM and its run receipt; a failing gate fails the script, and the receipt of the
failure is still written. CI runs it on every Go change.

```sh
tools/source-sbom.sh 0.9.0 rio-source.cdx.json /tmp/rio-stable/bin/rio receipt.json
# Optional fifth argument retains the actual Rio run directory and index:
tools/source-sbom.sh 0.9.0 rio-source.cdx.json /tmp/rio-stable/bin/rio receipt.json normalized
```

Install the [pinned stable actor](#pinned-stable-rio-actor) first. The four-argument interface still
works. The optional normalization output root keeps
`runs/<run-id>/index.json` and its normalized member for native delivery; the receipt remains
at the caller-supplied path. A sixth `CLAIMS_JSON` argument, following that output root, accepts
the explicit `build.json` claims produced by `self-sbom.py prepare`. It adds native build context
before normalization; omitting it preserves the original four/five-argument behavior.

Releases up to and including v0.9.0-rc1 shipped syft's directory scan instead: the modules
`go.mod` requires, with no dependency graph and no completeness claim. Their SBOMs are unchanged.

Before a tag, run CI by hand on the candidate (`gh workflow run ci.yaml --ref main`): a dispatched
run validates everything, while a push to main runs only what the changed files touch. The
`/release` skill does this while it writes the notes. The release makes this SBOM for its tag,
gates it, and attests it against every archive. Release preflight now only runs CI and CodeQL the
way the release calls them, on pull requests that change a workflow. Up to v0.9.1-rc1 it also
attested the SBOM and rio's receipt to the candidate commit (subject
`git+https://github.com/rebaze/rio@<commit>`); those attestations stay verifiable.

`installer-tests.yaml` builds the candidate as the release does on Linux, macOS and Windows, checks
the version and commit it reports, runs the client-record demo, and on Linux and macOS the offline
installer test. It runs on every push to main, so each candidate on main has a run. Signatures,
notarization and the Homebrew cask need a published release and stay with
[published-release verification](#published-release-verification).

## Self-SBOM monitoring

Rio monitors one rolling main inventory and retains published releases under one product
collection. The configured hierarchy is:

| Project | Parent | Latest flag |
|---|---|---|
| `Rio product` collection | `rebaze` | its own latest flag includes the product in the organization rollup |
| `rio` / `main` | `Rio product` | always false; active rolling development inventory |
| `rio` / `v0.10.2` and later releases | `Rio product` | only the verified current published stable release |

The collection's name is `Rio product`, so its organization-rollup flag is separate from the
latest `rio` release. Project UUIDs and hierarchy identities are explicit in
[`self-sbom-targets.json`](self-sbom-targets.json). PRs and other CI contexts retain checked
artifacts without creating monitored development projects. Nine historical CI snapshots remain
archived inactive for their policy/audit history; the default active view shows main and retained
releases.

[Inspect the deployed lifecycle verification](demo-self-sbom/bounded-lifecycle-verification.json):
the fixed main inventory and unchanged v0.10.2 release each contain 14 components, their
specific imports completed, and only the shipped release is latest within `rio`.

### Inspect the synthetic analysis check

The deployed Dependency-Track 5.2.1 receiver produced these results on 2026-11-14 from two
**synthetic** one-component SBOMs, normalized and strictly checked by Rio:

| Go standard-library coordinate | Inventory read-back | Findings observed |
|---|---|---|
| `pkg:golang/stdlib@1.27.3` | verified | `CVE-2026-97054`, `GO-2026-6859` |
| `pkg:golang/stdlib@1.27.4` | verified | none at the time of verification |

Inspect the [actual live verification summary](demo-self-sbom/live-verification.json) or the
[local synthetic receiver summary](demo-self-sbom/example/verification.json). The live result
exercises a real receiver and its analysis feeds; the SBOMs are canaries, not Rio's dependency
inventory. The local demo now uses Go 1.27.5 for the fixed canary and verifies
delivery and inventory only. Both canaries passed
`bsi-tr-03183-2@2.1.0`. [Run the demo](demo-self-sbom/README.md) with installed Rio 0.10.x and
Python 3.9+, without a Go toolchain:

```sh
python3 tools/demo-self-sbom/run.py rio
```

### What CI and releases send

The code under development is the SBOM's subject. The Rio executable preparing, enriching,
checking and delivering that SBOM is a **previously published stable release**, selected by the
[checked-in tool pin](self-sbom-rio.json). Candidate binaries are built and exercised by product
tests; they are never the self-SBOM pipeline's actor. This also applies to release preparation
and post-publication delivery.

[`self-sbom.py`](self-sbom.py) wraps the source generator and native Rio commands. Preparation
uses `source-sbom.sh` and Rio's strict BSI gate, retaining a portable bundle containing
`source.cdx.json`, `source-receipt.json`, `normalized/runs/<run-id>/index.json`, its normalized
member, `prepared.json` and `delivery.yaml`. Delivery consumes that index with `rio deliver`;
it verifies that the copied SBOM and indexed member still have identical bytes and digests.
Python performs the receiver inventory read-back; native Rio owns normalization and upload.
The prepared bundle also keeps `rio-tool.json`, the stable installer's tag, source commit and
verified archive/binary identity, separately from the candidate's inventory. Explicit
`--source-revision`, `--build-url` and optional `--build-id` claims are retained in `build.json`.
Revision and build URL must be supplied together. The source producer binds these claims to
its canonical raw SBOM with `rio-context.py`; the same native normalization pass embeds the
source revision and build reference before gating. Nothing edits the normalized or attested
output afterward. A fixed Dependency-Track project version therefore does not erase the
source commit or workflow identity.

### Pinned stable Rio actor

[`install-self-sbom-rio.py`](install-self-sbom-rio.py) installs exactly the stable release in
[`self-sbom-rio.json`](self-sbom-rio.json), initially v0.10.2. The pin records its source commit
and the checksums of all six native archives. The installer checks the release is public and
stable, resolves the tag to the pinned commit, and verifies the selected archive's pinned SHA-256
before extracting or executing it. It then checks the binary's version and full source commit.
It never resolves `latest`, builds Rio from source, or falls back to a candidate or PATH binary.

The installer needs Python 3.9+, `gh`, and a GitHub token supplied through `GH_TOKEN`. In CI that
is the job's built-in token; the Dependency-Track key is provided only at delivery. For example:

```sh
python3 tools/install-self-sbom-rio.py --output /tmp/rio-stable
/tmp/rio-stable/bin/rio version
```

The output directory must be new. Its `installation.json` records the verified tool identity.
The six archive hashes for the initial pin come from the
[v0.10.2 published-release verification](../docs/release-verification/v0.10.2.md).

To advance the tool, first publish and verify the intended stable release, then update the single
pin's tag, full commit and all archive checksums from that release's verification evidence.
Run the installer and self-SBOM tests against that downloaded binary and review the pin change
through a PR. A candidate release never promotes itself to pipeline tool automatically. The
current source generator still reads the candidate checkout and uses its selected Go compiler;
pinning the Rio actor does not change which candidate dependencies the SBOM describes.

### Bounded projects and publication

CI prepares and retains a checked source SBOM for every context. Only the canonical `CI`
workflow in `rebaze/rio`, on `refs/heads/main`, may publish the rolling `rio` / `main` inventory:
main pushes, its schedule, and manual dispatch on main qualify. PRs (including same-repository
and fork PRs), other branches, tags, and reusable workflow calls remain **artifact-only**.
Their prepared bundle explicitly refuses delivery, even if a key is supplied. Run-specific
labels remain useful artifact metadata; they no longer create Dependency-Track snapshots.

The canonical main target selects the configured UUID, with `autoCreate`, parent and latest
upload fields omitted. The UUID must already identify active `rio` / `main` under `Rio product`,
and main must never be latest. A native offline delivery plan validates this configuration
before any import coordination or upload. The publisher rechecks the current GitHub main
revision and the workflow sequence, skipping stale or superseded observations.

Release preparation uses the exact tag as project version. After publication, the delivery
job restores the prepared bundle, downloads the published source SBOM and requires its bytes
to match the indexed and attested artifact. Native Rio uploads it under `Rio product`, without
setting `isLatest`. Released versions are retained. A separate serialized
`self-sbom-lifecycle.py promote` step verifies the public stable tag and source commit, published
asset digest, accepted native delivery, correlated import completion and receiver inventory
before changing latest metadata. It checks GitHub's latest stable release again immediately
before promotion and confirms the resulting latest flag, parent and tags afterward. Prereleases
and old release reruns cannot promote an older monitored release over a newer one.

Every managed delivery requires the specific event token captured in native Rio's receiver
acknowledgment to reach `status: COMPLETED` **and** `processing: false` at the receiver's event
endpoint. Matching an old inventory, or `processing: false` alone, is insufficient. The saved
`delivery-state.json` binds `importCompletion` to that token; `verification.json` includes the
proof. Only then does inventory read-back require the exact name/version/package-URL set,
complete pagination, expected tags, active project and correct collection parent. Main also
requires its configured UUID and `isLatest: false`. A release can already be latest during
read-only recovery. Go module package-URL paths are compared using the receiver's lowercase
representation while the attested bytes remain unchanged.

All managed projects carry `owner:team-rio`, `go`, and either `source:ci` or `source:release`.
Import completion and inventory verification establish ingestion of this submission;
vulnerability findings remain a separate analysis result. The existing daily source
`govulncheck` and weekly published-binary scans stay enabled.

### Credentials and protected jobs

The `rio-main` environment is restricted to main. Its `RIO_DTRACK_MAIN_KEY`, exposed only to
the canonical publisher as `DTRACK_MAIN_KEY`, has four permissions: `BOM_UPLOAD`,
`VIEW_PORTFOLIO`, `PORTFOLIO_MANAGEMENT_READ`, and `PORTFOLIO_MANAGEMENT_UPDATE`. It can import
into pre-existing projects and read/update coordination metadata; it cannot create or delete
projects. Its team is mapped to both fixed main and the `Rio product` collection so parent
verification can see the collection. Access on that collection propagates to its descendants,
so the key's effective upload/update scope is the managed Rio subtree. The pipeline restricts
its target to the fixed main UUID, and only main enters the protected environment. Dependency-Track
separates project access from permissions and has no per-project permission sets; see its
[portfolio access-control implementation](https://github.com/DependencyTrack/dependency-track/blob/main/docs/PORTFOLIO_ACCESS_CONTROL.md).
Artifact-only jobs never enter this environment.

Release upload uses the permission-limited `RIO_DTRACK_API_KEY` as `DTRACK_API_KEY`, including
the upload permission needed to observe the event token's completed status. The separate
`RIO_DTRACK_LIFECYCLE_KEY` in the protected `release` environment is exposed as
`DTRACK_LIFECYCLE_KEY` and has only `VIEW_PORTFOLIO` and `PORTFOLIO_MANAGEMENT_UPDATE`.
Promotion reuses the intact saved import-completion proof and performs read-back and latest
metadata updates; this key cannot upload, create or delete projects. No administrator or
1Password service-account credential is passed to these jobs. Missing publication credentials
fail the protected job rather than silently skipping monitoring.

The deployed notification rule is configured for `owner:team-rio`, and actual project read-back
confirmed that owner tag. Notification delivery to its destination has not been independently
observed.

### Persistent import coordination and recovery

The fixed main project stores the `rio-monitoring` / `main-import` property independently of
any one workflow artifact. The serialized main publisher writes and reads back `dispatching`
**before** native Rio can send a BOM. After acceptance it records the native event token. A
later run must wait for that accepted import to complete before sending another BOM, including
when an earlier job timed out while Dependency-Track kept working. The source revision,
workflow run/attempt sequence, SBOM digest and build identity prevent stale runs from replacing
newer observations.

An ambiguous POST leaves `dispatching` or `unconfirmed` coordination state and quarantines
further uploads. Recovery requires explicit inspection and reconciliation of receiver state
and retained native evidence. Do not blindly reset the property to `idle`, delete its marker,
or resend a BOM to make a blocked job green. Missing or ambiguous coordination state also
refuses publication.

The bundle retains native results, receipts and journals, `delivery-state.json`,
`verification.json`, and lifecycle results (`main-publication.json` or `promotion.json`).
Accepted retries with intact token-bound completion proof repeat inventory read-back without
uploading or querying the upload-only event endpoint. If completion is not yet proved, the
upload-capable job must confirm and persist it first. Release and main job reruns restore
prior delivery evidence; missing or expired prior evidence fails instead of falling back to a
pristine bundle. See [native delivery recovery](../docs/recovery.md).

### One-time migration

[Issue #232](https://github.com/rebaze/rio/issues/232) replaces the previous unbounded CI
snapshot scheme. The migration established `Rio product` under `rebaze`, the fixed active main
project, and the retained latest stable release. The existing published v0.10.2 source SBOM
was imported **unchanged**, with its original asset identity and verified receiver inventory.
That historical bootstrap was an explicit one-time migration: it did not fabricate a native
Rio delivery receipt or normalization index for an asset published before this lifecycle.
Previously signed release assets remain untouched. This migration is not a missing-bundle
fallback for future releases.

The nine legacy CI snapshot projects were backed up and archived inactive under `Rio product`.
At migration each had two policy violations and zero vulnerability findings, so archiving
preserves policy and audit history. No release history, main project or collection is removed. This
reviewed one-time archival is separate from routine publication; future CI runs create no new
snapshot projects.

### Historical security triage

[Security-maintenance verification, 2026-11-16](security-maintenance/2026-11-16.json) records
the source-asset digests, inspected binary versions and receiver dispositions:

| Unsupported release | Published source identities | Inspected Linux/amd64 compiler | Binary advisory matches |
|---|---:|---|---|
| v0.8.0 | 764 | Go 1.27.2 | GO-2026-6809, GO-2026-6859 |
| v0.8.2 | 26 | Go 1.27.3 | GO-2026-6859 |
| v0.9.0-rc1 | 26 | Go 1.27.3 | GO-2026-6859 |
| v0.9.0 | 14 | Go 1.27.3 | GO-2026-6859 |

Each receiver inventory matches its original published source SBOM. The broad v0.8.0 source
inventory contains repository/build/tool dependencies that are absent from its binary; it is
not a binary inventory. Package-major/version mismatches explain the three historical YAML
findings. The binary scans independently identify older vulnerable standard-library versions;
symbol matches do not establish exploitability in Rio. Historical attestations were not
freshly reverified in this bounded triage, and only Linux/amd64 historical binaries were
inspected. The latest release has its separate six-platform scan.

Following the latest-only support policy, these four older projects were backed up and marked
inactive with an upgrade-to-v0.10.2 note. Their SBOMs, findings and policy/audit history remain
available. Archival does not resolve vulnerabilities or repair downloaded binaries: users of
those releases must upgrade. No finding was blanket-suppressed or published asset rewritten.
Main and the latest stable release remain active; the two current dependency-age notices are
informational, with no corresponding known vulnerability finding.
