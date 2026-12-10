# Vaelimago (`vimg`)

**Vaelimago** is a clean-room Rust and TypeScript/JavaScript (`VaelJS`) golden VM, OS disk, and container image builder.

It builds repeatable, sealed, signed images for **KVM/QEMU** (native or Linux containerized with `/dev/kvm` passthrough), **Proxmox VE**, **Hyper-V**, **VirtualBox**, and **Docker/Podman OCI & rootfs-to-VM** workflows — with forward-compatible configuration support for **AWS, Azure, and GCP** planned for Wave 2.

---

## Core Design Principles

1. **Decoupled Config Generation (`.vts`/`.ts`/`.js` -> Canonical IR -> Rust Builder)**
   - Embeds `vaeljs-lite-core` strictly as a **build-time configuration frontend**.
   - Recipes authored in TypeScript (`.vts` / `.ts`) or JavaScript (`.js`) get full IDE type checking (`vimg types` + `vael-imago.d.ts`) and can dynamically compute configs or resolve vault secrets (`nv://`, `env://` via `neotales-vaults`).
   - Before any hypervisor boots, the JS engine evaluates the recipe into canonical `ImageConfig` (`JSON`, `YAML`, or `TOML`) and is **completely dropped**.
   - Any external language (Python, Go, Rust, Cue, Nix, Bash) can emit `JSON`, `YAML`, or `TOML` matching `vimg schema` and pipe it straight into `vimg build - --format json`.

2. **SSH-Only Provisioning with Ephemeral Per-Build Certificates (Zero WinRM)**
   - Every build generates RAM-only ephemeral Ed25519 **User CA** and **Host CA** keys plus short-lived OpenSSH `ssh-ed25519-cert-v01@openssh.com` certificates via `neotales-ssh`.
   - The Host CA is verified during SSH handshake (`hostCertVerification: true`), eliminating interactive TOFU prompts without weakening host identity.
   - Windows builds install/enable OpenSSH Server automatically via `Autounattend.xml` + optional offline `OpenSSH-Win64.msi` fallback — **never WinRM**.

3. **Pure-Rust Cloud-Init & Windows Unattended Tooling**
   - `hadris-iso` generates deterministic ISO 9660 + Joliet + Rock Ridge seed media in pure Rust (zero `xorriso` / `genisoimage` dependency):
     - Linux/BSD: `CIDATA` NoCloud (`user-data`, `meta-data`, optional `network-config`).
     - Windows: `VIMG_SEED` (`Autounattend.xml`, `bootstrap.ps1`, optional `OpenSSH-Win64.msi`, `sysprep-unattend.xml`).
   - Standalone CLI inspection and validation via `vimg seed render`, `vimg seed iso`, `vimg seed validate`, and `vimg inspect` (pure-Rust ISO/QCOW2/VHDX/GPT/FAT32 inspection via `hadris-iso`, `imago`, `vhdx`, `gptman`, `fatfs`).

4. **First-Class Native Guest Scripting & SFTP Push of `vjs` / `vaelhearth`**
   - Run native guest scripts directly over SSH via `StepKind::Script` (`bashStep`, `pwshStep`, `pythonStep`, `scriptStep`) supporting `bash`, `sh`, `pwsh`/`powershell`, `python`/`python3`, `cmd`, and custom interpreters.
   - Push `vjs-lite` / `vjs` or `vaelhearth` (`vh`) directly to the guest over SFTP without polluting host state.
   - Execute ordered `vjsStep` scripts (local, inline, or remote `jsr:`/`https:`) and `vaelhearthStep` actions (built-in OS tools or remote `gh:` scripts), honoring `keep: false | true` during mandatory pre-seal sanitization.

5. **Mandatory Sealing, Deterministic BLAKE3 Step Cache & Signed Artifacts**
   - Every build runs pre-seal OS sanitization unless `--unsafe-no-seal` is explicitly set (recorded honestly in `manifest.vimg.json`).
   - Steps compute BLAKE3 cache keys excluding ephemeral SSH identities and secret values (`vimg plan`).
   - Emits `manifest.vimg.json`, `CHECKSUMS.txt` (SHA-256 + BLAKE3), `sbom.cdx.json` (CycloneDX 1.5), and optional detached Ed25519 `.sig` verifiable with `vimg verify`.

---

## Installation

Minimum Supported Rust Version: **1.100** (`edition = "2024"`).

```bash
cargo install --path crates/vaelimago-cli
# installs the `vimg` binary
```

---

## Quick Start

Generate `.d.ts` declarations for full TypeScript autocomplete in `.vts` recipes:

```bash
vimg types
```

Validate or render any recipe (`.vts`, `.ts`, `.js`, `.json`, `.yaml`, `.toml`, or stdin `-`):

```bash
vimg validate examples/ubuntu-kvm.vts
vimg render examples/ubuntu-kvm.vts --format yaml --output rendered.yaml
vimg plan examples/ubuntu-kvm.vts
```

Render or build standalone seed ISOs (`CIDATA` or `VIMG_SEED`) and inspect them offline:

```bash
vimg seed render examples/ubuntu-kvm.vts --out ./seed-preview
vimg seed validate ./seed-preview/user-data
vimg seed iso examples/ubuntu-kvm.vts --out ./ubuntu-seed.iso
vimg inspect ./ubuntu-seed.iso
```

Generate an Ed25519 manifest signing keypair, build an image, and verify the signed bundle:

```bash
vimg keygen --out-secret ~/.config/vimg/signing.key > signing.pub
vimg build examples/ubuntu-kvm.vts --sign-key ~/.config/vimg/signing.key --output-dir ./dist/ubuntu
vimg verify ./dist/ubuntu/manifest.vimg.json --pubkey signing.pub
```

---

## Supported Targets

### Wave 1 (Implemented)
| Builder (`builder.type`) | Transport / Control | Notes |
| --- | --- | --- |
| `kvm` | QEMU/KVM (`qemu-system-*`, `qemu-img`, QMP, SLIRP SSH) | Supports native execution and Linux container execution (`execution: container`) with `/dev/kvm` passthrough |
| `proxmox` | Direct Proxmox VE HTTPS REST API + QGA IP discovery | Uploads seed ISO/cloud image, provisions VM over SSH, seals, converts to template |
| `hyperv` | Host PowerShell Gen 2 VM + KVP IP discovery + `.avhdx` checkpoints | Provisioned strictly over SSH (no WinRM), validates output via pure-Rust `vhdx` |
| `virtualbox` | Headless `VBoxManage` + NAT SSH port forwarding + snapshots | Exports `.ova`, `.ovf`, `.vdi`, or `.vmdk` |
| `container` | `docker` / `podman` (`neotales-docker` + `neotales-oci-distribution`) | Supports `oci`, `rootfs-to-vm` (`qcow2`/`raw`/`vdi`/`vmdk`/`vhdx`), and `kvm-in-container` |

### Wave 2 (Schema & Stubs Planned)
- `aws`
- `azure`
- `gcp`

---

## Workspace Crates

- [`crates/vaelimago-core`](crates/vaelimago-core): Canonical `ImageConfig`, JSON/YAML/TOML parsing & rendering, JSON Schema generation, BLAKE3 step cache, `neotales-vaults` secret resolver + redactor, `ImageDriver` trait, CycloneDX SBOM & Ed25519 signing/verification.
- [`crates/vaelimago-ssh`](crates/vaelimago-ssh): Ephemeral Ed25519 User/Host SSH CA certificate authority, X.509 helper, `neotales-ssh` client + SFTP push for `vjs`/`vaelhearth`, boot-ID reboot verification, mandatory seal scripts.
- [`crates/vaelimago-iso`](crates/vaelimago-iso): Pure-Rust `hadris-iso` `CIDATA` & `VIMG_SEED` ISO builders, seed validators, and offline disk/ISO inspector (`imago`, `vhdx`, `gptman`, `fatfs`).
- [`crates/vaelimago-dts`](crates/vaelimago-dts): TypeScript declarations (`vael-imago.d.ts`, `vaeljs-lite.d.ts`) and `tsconfig.json` emitter.
- [`crates/vaelimago-js`](crates/vaelimago-js): Isolated `vaeljs-lite-core` recipe evaluator registering all 9 `vael:imago*` host modules.
- [`crates/vaelimago-container`](crates/vaelimago-container): Docker/Podman detection, OCI layout packaging, rootfs-to-VM disk conversion, and KVM-in-container orchestration.
- [`crates/vaelimago-kvm`](crates/vaelimago-kvm): KVM/QEMU driver, QMP client, QCOW2 backing-file checkpoints.
- [`crates/vaelimago-proxmox`](crates/vaelimago-proxmox): Proxmox VE REST API + QEMU Guest Agent driver.
- [`crates/vaelimago-hyperv`](crates/vaelimago-hyperv): Hyper-V Gen 2 VHDX driver over SSH-only provisioning.
- [`crates/vaelimago-virtualbox`](crates/vaelimago-virtualbox): Oracle VirtualBox headless `VBoxManage` driver.
- [`crates/vaelimago-cli`](crates/vaelimago-cli): `vaelimago` package providing the `vimg` binary.

---

## License

MIT — see [LICENSE.md](LICENSE.md).
