# Marty Verifier

Marty Verifier is a Tauri desktop kiosk for credential checks at staffed
checkpoints. It evaluates supported credentials against a configured
presentation policy using locally available trust material.

- **Run the kiosk.** Choose a Linux, macOS or Windows package from the
  [desktop releases](https://github.com/ElevenID/marty-verifier/releases).
- **Contribute.** Start with the [Linux development checks](#development)
  and the [native build access guide](docs/private-native-builds.md).
- **Report a security issue.** Use
  [private vulnerability reporting](https://github.com/ElevenID/marty-verifier/security).

Verification requires an active, locally available presentation policy from the
lane or deployment profile. The verifier captures that policy for the operation
and delegates its complete requirements to Core after protocol verification.
Missing policies and unsupported inline request policies fail closed. Protocol
labels are normalized before capability checks and dispatch; they cannot stand
in for authenticated credential-template identities.

The passport adapter binds certificate verification to the selected
owner TrustProfile and returns its exact provenance. Its canonical owner
PresentationPolicy is evaluated by Core using authenticated adapter facts.
Configured holder proofs, catalog-template identity, or freshness/status evidence
that the local adapter cannot establish are rejected explicitly. Cached status
can still identify a revoked credential; network connectivity and local display
timestamps never satisfy freshness or live-check requirements.
See [governed certificate trust](docs/governed-certificate-trust.md) for the
supported owner-policy form, deployment bootstrap boundary, and migration.
Canonical `ICAO_DTC` scans are unavailable: that public format requires ASN.1 DER
`DTCContentInfo`, while the existing DTC helper accepts a legacy JSON format.

The verification panel accepts pasted credential data or QR contents. Start
Verification submits that input to the native command using the configured
presentation policy. When liveness is requested, prepare the challenge and
complete its steps before submitting the credential. Empty input is rejected.

OID4VP and SD-JWT require an application-bound Gateway transaction. Desktop
scans for both formats are unavailable until that integration ships. Existing
`oid4vp` endpoint and token settings are ignored.

## Features

- **Offline verification** uses authenticated owner policy snapshots for passport
  scans, bounded by the deployment's cache TTL and the selected profile's
  certificate and evidence rules.
- **Multi-Credential Support**: mDL (ISO 18013-5), eMRTD (ICAO 9303), Open Badges 3.0
- **Secure Storage**: SQLCipher encrypted database with platform keychain integration
- **Open-Source Capabilities**: Every capability compiled into the OSS build is available without a license key
- **Trust provisioning** uses authenticated selected profiles for passport
  verification and signed USB packages for trust-store imports.
- **Hardware Tiers**: Simple (camera only) and Complex (NFC, BLE, biometrics, TPM) kiosks
- **Optional Reporting**: Queue-and-forward reporting with local-only mode option

Open Badges verification accepts an OB3 credential or a request with a
`credential` field. OB2 assertions and the old `assertion` request wrapper are
retired and return a migration error. Obtain a newly issued OB3 credential from
the issuer; changing the context or wrapper does not migrate an OB2 assertion.

## Architecture

```
marty-verifier/
├── src-tauri/              # Rust backend
│   ├── src/
│   │   ├── main.rs         # Tauri app entry point
│   │   ├── commands/       # IPC command handlers
│   │   ├── config.rs       # Application configuration
│   │   ├── state.rs        # Application state management
│   │   └── hardware.rs     # Hardware detection
│   └── Cargo.toml
├── crates/
│   ├── marty-secure-storage/   # SQLCipher + keychain
│   ├── marty-entitlements/     # Provider-neutral capability extension
│   ├── marty-sync/             # Trust anchor synchronization
│   ├── marty-biometrics/       # Face verification (optional)
│   └── marty-reporting/        # Event reporting (optional)
└── ui/                     # React frontend
    ├── src/
    │   ├── components/     # Reusable UI components
    │   ├── pages/          # Page components
    │   ├── services/       # Tauri IPC bindings
    │   └── store/          # Zustand state management
    └── vite.config.ts
```

## Hardware Tiers

### Simple Kiosk
- Camera for QR code scanning
- Basic mDL/Open Badge verification
- No biometrics

### Complex Kiosk
- Camera + NFC + BLE
- Full mDL + eMRTD support
- Face matching biometrics
- Optional TPM-backed key storage

## Building

Native builds use the existing CI with a scoped reader when the Rust forks
are private. See [Native build access](docs/private-native-builds.md) for
authentication, source-cache controls, and local development.

### Prerequisites

- Rust from the [repository toolchain pin](rust-toolchain.toml)
- Node.js 24 and pnpm 9, matching CI

Routine CI runs on Linux. Desktop release workflows qualify the Linux,
macOS and Windows packages on their target platforms.

### Development

```bash
# Install exact UI dependencies
pnpm --dir ui install --frozen-lockfile
pnpm --dir ui test:unit

# Run the desktop development build
pnpm --dir ui tauri dev
```

### Production Build

```bash
# Build for current platform
pnpm --dir ui tauri build

# Build a debug executable without an installer
pnpm --dir ui tauri build --debug --no-bundle

# Build with specific features through the same frontend hook
pnpm --dir ui tauri build --features "iaca,csca,oid4vp,sd-jwt,biometrics,reporting"
```

Both Tauri build commands run the configured frontend hook first. The hook
rebuilds and obfuscates `ui/dist` from the current checkout before Rust embeds
it, so an older ignored `dist` directory cannot be silently packaged. Release
workflows and local wrapper scripts use this same build contract.

### Feature Flags

| Feature | Description |
|---------|-------------|
| `iaca` | AAMVA IACA certificate validation |
| `csca` | ICAO CSCA/DSC certificate validation |
| `oid4vp` | Enables offline holder-proof conformance tests |
| `sd-jwt` | Reserved for build compatibility |
| `biometrics` | Face matching verification |
| `reporting` | Remote event reporting |
| `nfc` | NFC reader support |
| `ble` | Bluetooth Low Energy support |

### Minimal Build (Simple Kiosk)

```bash
pnpm --dir ui tauri build -- --no-default-features --features "iaca,oid4vp"
```

### Full Build (Complex Kiosk)

```bash
pnpm --dir ui tauri build --features "iaca,csca,oid4vp,sd-jwt,biometrics,reporting,nfc,ble"
```

### Native Demo Qualification Fixtures

The `marty-sync` crate has an opt-in `demo-fixtures` feature for native release
qualification. It emits reviewed, time-bounded signed public vectors without
creating or loading credential or trust-package private keys. The legacy JSON DTC
fixture tool verifies the signed USB package and its legacy DTC chain; it does
not establish conformance to the public `ICAO_DTC` wire format. The eMRTD lane verifies its real
EF.SOD, DSC chain and data groups, plus DG-tampered denial, before emitting
the artifacts. Refresh the vectors through remote custody before they expire.
Repeated runs emit the same synthetic signed vectors; they do not create a new
trust-package sequence.
Native eMRTD scans of these vectors also require a provisioned deployment and the
selected canonical owner policy/profile described in the migration guide.
The JSON DTC fixture cannot satisfy a canonical `ICAO_DTC` policy and is rejected.

```bash
cargo build -p marty-sync --features demo-fixtures --bin marty-demo-fixtures
./target/debug/marty-demo-fixtures ./temporary-output

cargo build -p marty-sync --features demo-fixtures --bin marty-emrtd-demo-fixtures
./target/debug/marty-emrtd-demo-fixtures ./temporary-emrtd-output
```

Normal verifier builds do not compile this feature.

### Isolated native instances

Set `MARTY_VERIFIER_INSTANCE` to a unique lowercase alphanumeric/hyphen identifier
to isolate the real platform keychain under `com.marty.verifier.instance.<id>`.
Empty names, `default`, `prod`, `production`, separators and names over 64 bytes
are rejected before startup. Without this variable, existing storage is unchanged.
Also set absolute `MARTY_VERIFIER_DATA_DIR` ending in that exact identifier and
`MARTY_VERIFIER_CONFIG_PATH` to a file directly inside that directory. Use a fresh,
task-owned directory; do not point an instance at an existing production database.
The native UI, encryption, trust verification and durable audit storage remain real.

After closing the instance and retiring only its task-owned data directory, run
the same executable with `--remove-instance-keys` and the same environment. Cleanup
refuses an existing data directory or missing namespace, and can remove only the
two keys belonging to that validated instance. Never delete the default service.

## Configuration

Configuration is stored in the app data directory:
- macOS: `~/Library/Application Support/com.marty.verifier/config.json`
- Windows: `%APPDATA%\com.marty.verifier\config.json`
- Linux: `~/.config/com.marty.verifier/config.json`

For an isolated test, demo recording, or parallel kiosk instance, set
`MARTY_VERIFIER_CONFIG_PATH` to an explicit config file and
`MARTY_VERIFIER_DATA_DIR` to a dedicated data directory before starting the
process. The data-directory override takes precedence over `data_dir` persisted
in that config file. Use both variables together so the isolated process cannot
read or modify the operator's normal configuration or encrypted database.

### Example Configuration

```json
{
  "sync_config": {
    "aamva_dts_endpoint": "https://dts.aamva.org/api/v1",
    "icao_pkd_endpoint": "https://pkd.icao.int/api/v1",
    "sync_interval_hours": 24,
    "max_offline_hours": 72,
    "enable_usb_import": true
  },
  "reporting_config": {
    "enabled": true,
    "local_only": false,
    "batch_interval_minutes": 15
  },
  "ui_config": {
    "theme": "system",
    "kiosk_mode": true,
    "show_offline_banner": true
  },
  "retention": {
    "verification_events_days": 30,
    "audit_log_days": 90,
    "encrypt_pii": true
  }
}
```

## Entitlement extension

The open-source distribution uses `AllowAllEntitlementProvider`: compiled
capabilities are available without registration or a license key. The
`marty-entitlements` interface is a provider-neutral integration point for
downstream distributions that need their own policy decisions.

## Updates

Updates are distributed via the Tauri updater plugin. Configure the update base
URL, signing public key, and default channel in the app configuration. Requested
channels are validated before they are incorporated into an update URL.

## Trust Anchor Sync

### Online Sync

The configuration reserves endpoints for AAMVA DTS, ICAO PKD, and Open Badge
trust sources. Those source-specific adapters do not yet authenticate and apply
a complete signed package, so the current release fails a cloud-sync request
closed instead of advancing the cache clock without new trust material.
`sync_interval_hours` is reserved for the authenticated adapters. Signed package
import is the supported provisioning path below.

### USB Import (Air-Gapped)

For environments without network access:

1. Export trust anchors on a connected system
2. Copy to USB drive as `trust_anchors.json`
3. Import via Sync page in the UI

### Trust Anchor Package Format

```json
{
  "trust_domain": "usb:default",
  "sequence": 42,
  "version": "1.0.0",
  "created_at": "2026-08-08T12:00:00Z",
  "expires_at": "2026-09-08T12:00:00Z",
  "signer_key_id": "ed25519:<BLAKE3 digest of the pinned 32-byte public key>",
  "next_signer_key_id": null,
  "recovery_signer_key_id": "ed25519:<BLAKE3 digest of the offline recovery public key>",
  "signing_cert": "informational-only",
  "signature": "base64-encoded-ed25519-signature",
  "iaca_certificates": [{
    "jurisdiction": "US-CA",
    "subject": "...",
    "issuer": "...",
    "serial": "...",
    "not_before": "2026-01-01T00:00:00Z",
    "not_after": "2027-01-01T00:00:00Z",
    "certificate_der_b64": "..."
  }],
  "csca_certificates": [],
  "dsc_certificates": [],
  "open_badge_verification_methods": [{
    "id": "did:example:issuer#key-1",
    "type": "JsonWebKey2020",
    "controller": "did:example:issuer",
    "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": "..." },
    "status": "active",
    "not_before": "2026-01-01T00:00:00Z",
    "not_after": "2027-01-01T00:00:00Z"
  }]
}
```

`trust_domain` must exactly match the verifier's out-of-band
`sync_config.usb_trust_domain` (default `usb:default`). The signature covers
RFC 8785 JSON Canonicalization Scheme bytes, excluding only `signature`.
The verifier derives `signer_key_id` from the actual configured or embedded
Ed25519 public key and rejects a signed mismatch. The stable recovery identity
is independently pinned by `USB_RECOVERY_PUBLIC_KEY_PATH` (or the compile-time
public value `USB_RECOVERY_PUBLIC_KEY`), and every package's signed
`recovery_signer_key_id` must match that key before any records are parsed or
stored. The complete package is then applied as one monotonic transaction. Every
package must include
`next_signer_key_id` (an exact key id or `null`) and a non-empty
`recovery_signer_key_id`; both fields are covered by the package signature.
`signing_cert` is never a source of trust.

Signed USB packages use Core's strict JSON parser before schema validation and
canonicalization. Fractional numbers and literal JSON objects keep their signed
meaning even when another consumer enables Serde's arbitrary-precision or raw
JSON features. Embedded verification-method documents and declared certificate
timestamps retain those exact parsed values; duplicate members, malformed
schemas, trailing data, and excessive nesting remain errors. The public-only
`crates/marty-sync/src/usb_json_shape_public.json` regression fixture includes an
independent Ed25519 signature and RFC 8785 canonical bytes for this boundary.

To rotate an operational key, the current signer first signs a higher-sequence
package whose `next_signer_key_id` is the BLAKE3-derived id of the replacement
public key. The operator then installs that already-authorized public key through
`USB_SIGNING_PUBLIC_KEY_PATH`; a package signed by it activates the transition
and consumes the old authorization. Merely changing the configured key does not
authorize a transition. For recovery, install the stable offline recovery public
key and import a higher-sequence recovery-signed package that authorizes a
distinct next operational signer. The recovery key id cannot change after it is
first committed, and an unauthorized signer or recovery change leaves all trust
state untouched.

Passport scans obtain certificate authority from the active canonical
PresentationPolicy's selected owner TrustProfile. Offline use requires bounded
authenticated policy/profile snapshots and an explicit owner response showing no
issuer-relationship obligations. Signed USB imports alone do not establish this
selection; see the [migration guide](docs/governed-certificate-trust.md).

## Offline Audit Delivery

When reporting and deployment-profile auditing are enabled, every verification
queues a privacy-minimized event in encrypted local storage. The webview reports
connectivity transitions to the Rust runtime. On reconnect, the runtime uploads
the ordered batch to `reporting_config.api_endpoint` with `POST`, or to a
presigned `batch_endpoint` with `PUT`. API delivery uses the configured bearer
token; presigned destinations do not receive that token. Events are deleted only
after a successful HTTP response. Network, rate-limit, and server failures use
bounded retries and leave the batch durable for the next reconnect. The Sync
page shows uploaded and pending event counts or the delivery error.

## Security

### Data at Rest

- Database encrypted with SQLCipher (AES-256)
- Encryption key stored in platform keychain
- PII fields encrypted with separate key
- Searchable indexes use BLAKE3 hashes

### Update protection

- Tauri update manifests and installers are verified with the configured public key
- Release artifacts include checksums, signatures, SBOMs, and build provenance

### Code Protection

Production builds use:
- Terser minification
- javascript-obfuscator for code protection
- Release builds strip debug symbols

## Development

### Running Tests

```bash
# Rust tests
cargo test --workspace

# UI tests
cd ui
pnpm test
```

For a persistent browser development loop, run `pnpm --dir ui dev` in one
terminal and use the existing test commands in another:

```bash
pnpm --dir ui test:unit
pnpm --dir ui test:e2e
pnpm --dir ui test:e2e:headed
pnpm --dir ui test:e2e:ui
```

Playwright starts Vite automatically when needed and reuses an existing server
outside CI. Its JSON/HTML reports and Vitest's JSON report remain under
`ui/test-results/`. Install Chromium first with `pnpm --dir ui playwright:install`.
These commands replace the standalone test-watch launcher; native desktop and
hardware qualification still require their own test environments.

On Ubuntu 26.04 AMD64 CI, ordinary PRs limited to TypeScript or CSS under
`ui/src/` or TypeScript under `ui/playwright/` run the production UI build and
browser tests without rebuilding Rust. The protected merge queue runs full CI
for frontend changes. Edits to existing Markdown under `docs/` or the root
`README.md` skip the unrelated UI and Rust builds. Dependency, security and
workflow contract checks still run.

### Code Quality

```bash
# Rust linting
cargo clippy --workspace

# UI linting
cd ui
pnpm lint
```

## Deployment

### Desktop App Releases

Marty Verifier uses an automated release pipeline with:

- **RC (Release Candidate) testing** before stable releases
- **Unsigned macOS builds** with checksums and GitHub build provenance
- **Updater signing** for cryptographic update verification (independent of Apple signing)
- **Auto-updater** for seamless updates
- **Multi-platform builds** (macOS x86_64/arm64, Windows x64, Linux AppImage/deb)

See [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) for the release trust model and platform limitations.

### Release Process

**Marty Core dependency proposals:**

When Marty Core publishes a stable release, repository automation may open one
draft dependency PR. It resolves the published tag to an exact commit on Core's
protected `main`, updates all six Core `rev` pins and `Cargo.lock` together, and
runs locked, all-feature workspace tests before pushing the dedicated branch.
The PR then receives the normal Rust, UI, security, license, policy, and quality
checks. GitHub places workflow runs initiated by the repository's short-lived
`GITHUB_TOKEN` in an approval-required state; a maintainer must approve those
runs before review or merge. The automation never pushes `main`, bumps the
Verifier application version, creates or moves a tag, publishes a release,
force-pushes, approves, or merges its PR.

Application versioning is a separate reviewed release change. Cargo workspace,
Tauri, UI package, and npm lockfile versions must move together. A stable tag is
created only from the reviewed merge commit after that exact protected-`main`
commit's required checks pass; a failed immutable tag is never moved or reused.

**Manual release:**

```bash
# Create RC tag
git tag v0.2.0-rc.1
git push origin v0.2.0-rc.1

# Test the RC build from GitHub Releases

# After merging the complete 0.2.0 version change, capture exact origin/main
SOURCE_SHA=$(git rev-parse origin/main)

# Only the preparation workflow creates the previously unused annotated tag.
# It requires every configured exact-main gate and dispatches the tag-bound release.
gh workflow run prepare-stable-tag.yml --ref main \
  -f tag=v0.2.0 \
  -f source_sha="$SOURCE_SHA"
```

Do not create a stable tag manually. If preparation publishes a tag but release
publication fails, retain that immutable tag as quarantined and prepare a new
version; never move, delete, or reuse the failed tag.

### Auto-Updater

The app automatically checks for updates on launch and periodically during operation:

- **Update channel:** Stable only (no beta/rc channel for end users)
- **Update manifest:** `https://github.com/ElevenID/marty-verifier/releases/latest/download/latest.json`
- **Signature verification:** Updates are cryptographically signed
- **Silent updates:** Downloads in background, prompts on next launch

Users can disable auto-updates in Settings.

### Distribution

**macOS:**
- DMG installer from GitHub Releases
- Unsigned and not Apple-notarized; macOS Gatekeeper may require explicit user approval
- SHA-256 checksums, SBOM, and GitHub build-provenance attestation are published with each release
- Supports macOS 10.15+

**Windows:**
- NSIS installer (.exe) from GitHub Releases
- SHA-256 checksums, SBOM, and GitHub build-provenance attestation are published with each release
- Supports Windows 10+

**Linux AMD64:**
- AppImage and Debian package from [GitHub Releases](https://github.com/ElevenID/marty-verifier/releases)
- Current Linux CI and release builds use Ubuntu 26.04 LTS AMD64.

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).
