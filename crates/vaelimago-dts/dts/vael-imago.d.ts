// Auto-projected TypeScript declarations for Vaelimago (vimg) configuration recipes (.vts / .ts / .js).
// Evaluated by embedded vaeljs-lite-core to produce declarative ImageConfig (JSON / YAML / TOML).

declare module "vael:imago" {
  export type GuestOs = "linux" | "windows" | "freebsd" | "openbsd";
  export type GuestArch = "x86_64" | "aarch64";
  export type CachePolicy = "auto" | "pin" | "never";
  export type SshAuthMode = "ephemeral-cert" | "ephemeral-key" | "both";
  export type DiskFormat = "qcow2" | "raw" | "vdi" | "vmdk" | "vhdx" | "vhd";
  export type FirmwareKind = "uefi" | "bios";

  export interface SshConfig {
    username?: string;
    port?: number;
    authMode?: SshAuthMode;
    certTtlSecs?: number;
    hostCertVerification?: boolean;
    connectTimeoutSecs?: number;
    commandTimeoutSecs?: number;
    principals?: string[];
  }

  export interface SealConfig {
    enabled?: boolean;
    purgeEphemeralSsh?: boolean;
    removeSshHostKeys?: boolean;
    truncateMachineId?: boolean;
    cloudInitClean?: boolean;
    windowsSysprep?: boolean;
    purgeWindowsPanther?: boolean;
    trimDisk?: boolean;
    extraCleanupPaths?: string[];
  }

  export interface ArtifactConfig {
    outputDir?: string;
    emitSbom?: boolean;
    signKeyPath?: string;
    checksums?: boolean;
  }

  export interface SeedConfig {
    enabled?: boolean;
    linux?: Record<string, unknown>;
    windows?: Record<string, unknown>;
  }

  export interface StepBase {
    id: string;
    description?: string;
    cache?: CachePolicy;
    ttlHours?: number;
    env?: Record<string, string>;
    secretEnv?: Record<string, string>;
  }

  export type GuestToolKind = "vjs-lite" | "vjs" | "vaelhearth";

  export interface GuestRuntimeSpec {
    tool?: GuestToolKind;
    binaryPath?: string;
    downloadUrl?: string;
    sha256?: string;
    remoteStagingPath?: string;
    keep?: boolean;
    installPath?: string;
  }

  export type GuestScriptEntry =
    | { source: "local"; path: string; args?: string[] }
    | { source: "inline"; filename: string; code: string; args?: string[] }
    | { source: "remote"; specifier: string; args?: string[] };

  export type VaelhearthAction =
    | { action: "run"; target: string; args?: string[] }
    | { action: "task"; name: string; args?: string[] }
    | { action: "args"; argv: string[] }
    | { action: "script"; filename: string; code: string; args?: string[] };

  export type ScriptInterpreter =
    | "sh"
    | "bash"
    | "pwsh"
    | "powershell"
    | "python"
    | "python3"
    | "cmd"
    | { custom: string };

  export interface ScriptStepOptions extends Omit<StepBase, "id"> {
    interpreter: ScriptInterpreter;
    path?: string;
    inline?: string;
    args?: string[];
    cwd?: string;
  }

  export type ScriptSourceInput =
    | string
    | { path: string; args?: string[]; cwd?: string }
    | { inline: string; args?: string[]; cwd?: string };

  export type StepSpec =
    | (StepBase & { kind: "exec"; argv: string[] })
    | (StepBase & { kind: "shell"; command: string; interpreter?: string })
    | (StepBase & {
        kind: "script";
        interpreter: ScriptInterpreter;
        path?: string;
        inline?: string;
        args?: string[];
        cwd?: string;
      })
    | (StepBase & { kind: "upload"; source: string; destination: string; mode?: number })
    | (StepBase & {
        kind: "template";
        source: string;
        destination: string;
        vars?: Record<string, string>;
        mode?: number;
      })
    | (StepBase & { kind: "vjs"; engine?: GuestToolKind; scripts: GuestScriptEntry[]; cwd?: string })
    | (StepBase & { kind: "vaelhearth"; actions: VaelhearthAction[]; cwd?: string })
    | (StepBase & { kind: "reboot"; timeoutSecs?: number })
    | (StepBase & { kind: "seal" });

  export interface ImageConfig {
    schemaVersion?: "v1";
    name: string;
    version?: string;
    description?: string;
    os: GuestOs;
    arch?: GuestArch;
    labels?: Record<string, string>;
    variables?: Record<string, string>;
    builder: Record<string, unknown>;
    ssh?: SshConfig;
    seed?: SeedConfig;
    guestRuntimes?: GuestRuntimeSpec[];
    steps?: StepSpec[];
    seal?: SealConfig;
    artifacts?: ArtifactConfig;
  }

  export interface RecipeContext {
    vars: Record<string, string>;
    os: string;
    arch: string;
  }

  /**
   * Defines and normalizes a declarative `ImageConfig`.
   * @example
   * export default defineImage({ name: "ubuntu", os: "linux", builder: kvmIso({ iso: "ubuntu.iso" }) });
   * @throws {TypeError} When config is not an object.
   */
  export function defineImage(config: ImageConfig): ImageConfig;

  /**
   * Creates a literal-argv guest execution step (zero shell evaluation).
   * @throws {TypeError} When id or argv is invalid.
   */
  export function execStep(
    id: string,
    argv: string[],
    options?: Omit<StepBase, "id">,
  ): StepSpec;

  /**
   * Creates an interpreter shell step (`sh` on Linux/BSD, `powershell` on Windows).
   * @throws {TypeError} When id or command is invalid.
   */
  export function shellStep(
    id: string,
    command: string,
    options?: Omit<StepBase, "id"> & { interpreter?: string },
  ): StepSpec;

  /**
   * Creates a staged script file step executed by `sh`, `bash`, `pwsh`, `powershell`, `python`, `python3`, `cmd`, or a custom interpreter.
   * @throws {TypeError} When id or options are invalid.
   */
  export function scriptStep(
    id: string,
    options: ScriptStepOptions,
  ): StepSpec;

  /**
   * Creates a `bash` script step from an inline script string or `{ path }` object.
   * @throws {TypeError} When id or script input is invalid.
   */
  export function bashStep(
    id: string,
    scriptOrOptions: ScriptSourceInput,
    options?: Omit<StepBase, "id"> & { args?: string[]; cwd?: string },
  ): StepSpec;

  /**
   * Creates a PowerShell (`pwsh` by default, or `"powershell"` when overridden) script step.
   * @throws {TypeError} When id or script input is invalid.
   */
  export function pwshStep(
    id: string,
    scriptOrOptions: ScriptSourceInput,
    options?: Omit<StepBase, "id"> & {
      interpreter?: "pwsh" | "powershell";
      args?: string[];
      cwd?: string;
    },
  ): StepSpec;

  /**
   * Creates a Python (`python` by default, or `"python3"` when overridden) script step.
   * @throws {TypeError} When id or script input is invalid.
   */
  export function pythonStep(
    id: string,
    scriptOrOptions: ScriptSourceInput,
    options?: Omit<StepBase, "id"> & {
      interpreter?: "python" | "python3";
      args?: string[];
      cwd?: string;
    },
  ): StepSpec;

  /**
   * Creates an SFTP file upload step.
   */
  export function uploadStep(
    id: string,
    source: string,
    destination: string,
    options?: Omit<StepBase, "id"> & { mode?: number },
  ): StepSpec;

  /**
   * Creates a template render + SFTP upload step.
   */
  export function templateStep(
    id: string,
    source: string,
    destination: string,
    options?: Omit<StepBase, "id"> & { vars?: Record<string, string>; mode?: number },
  ): StepSpec;

  /**
   * Declares a guest runtime/tool (`vjs-lite`, `vjs`, or `vaelhearth`) pushed via SFTP.
   */
  export function guestRuntime(options?: GuestRuntimeSpec): GuestRuntimeSpec;

  /**
   * Creates an ordered `vjs` / `vjs-lite` execution step pushed over SFTP.
   */
  export function vjsStep(
    id: string,
    scripts: Array<GuestScriptEntry | string>,
    options?: Omit<StepBase, "id"> & { engine?: GuestToolKind; cwd?: string },
  ): StepSpec;

  /**
   * Creates an ordered `vaelhearth` (`vh`) step over SSH (supports built-in OS tools and remote `gh:` scripts).
   */
  export function vaelhearthStep(
    id: string,
    actions: Array<VaelhearthAction | string>,
    options?: Omit<StepBase, "id"> & { cwd?: string },
  ): StepSpec;

  /**
   * Creates a boot-ID-verified guest reboot step.
   */
  export function rebootStep(
    id: string,
    options?: Omit<StepBase, "id"> & { timeoutSecs?: number },
  ): StepSpec;

  /**
   * Creates an explicit guest seal checkpoint step.
   */
  export function sealStep(id?: string): StepSpec;

  /**
   * Builds a normalized SSH-only communicator config with ephemeral certificates enabled by default.
   */
  export function sshConfig(options?: SshConfig): SshConfig;

  /**
   * Builds a normalized pre-seal sanitization config.
   */
  export function sealConfig(options?: SealConfig): SealConfig;
}

declare module "vael:imago/kvm" {
  import type { DiskFormat, FirmwareKind } from "vael:imago";

  export interface KvmOptions {
    iso?: string;
    cloudImage?: string;
    diskSizeGb?: number;
    diskFormat?: DiskFormat;
    outputFormats?: DiskFormat[];
    memoryMb?: number;
    cpus?: number;
    firmware?: FirmwareKind;
    ovmfCode?: string;
    ovmfVars?: string;
    tpm?: boolean;
    accel?: "auto" | "kvm" | "tcg";
    qemuBinary?: string;
    extraArgs?: string[];
  }

  /**
   * Configures a native KVM/QEMU ISO installer builder.
   */
  export function kvmIso(options: KvmOptions & { iso: string }): Record<string, unknown>;

  /**
   * Configures a native KVM/QEMU cloud-image derivative builder.
   */
  export function kvmCloudImage(options: KvmOptions & { cloudImage: string }): Record<string, unknown>;

  /**
   * Configures KVM/QEMU running inside a Linux builder container (`/dev/kvm` passthrough when present).
   */
  export function kvmContainer(
    options: KvmOptions & { containerImage?: string; mountKvm?: boolean; privileged?: boolean },
  ): Record<string, unknown>;
}

declare module "vael:imago/proxmox" {
  export interface ProxmoxOptions {
    endpoint: string;
    tokenId: string;
    tokenSecret: string;
    insecureTls?: boolean;
    node: string;
    vmId?: number;
    storage: string;
    isoStorage?: string;
    iso?: string;
    cloudImage?: string;
    virtioIso?: string;
    memoryMb?: number;
    cores?: number;
    sockets?: number;
    diskSizeGb?: number;
    efiDisk?: boolean;
    tpm?: boolean;
    bridge?: string;
    vlanTag?: number;
    templateName?: string;
    templateTags?: string[];
    pool?: string;
    agentTimeoutSecs?: number;
  }

  /**
   * Configures a Proxmox VE ISO-booted template builder over direct HTTPS REST API.
   */
  export function proxmoxIso(options: ProxmoxOptions & { iso: string }): Record<string, unknown>;

  /**
   * Configures a Proxmox VE cloud-image import builder over direct HTTPS REST API.
   */
  export function proxmoxCloudImage(
    options: ProxmoxOptions & { cloudImage: string },
  ): Record<string, unknown>;
}

declare module "vael:imago/hyperv" {
  export interface HypervOptions {
    iso?: string;
    baseVhdx?: string;
    diskSizeGb?: number;
    memoryMb?: number;
    cpus?: number;
    switchName?: string;
    generation?: 1 | 2;
    secureBoot?: boolean;
    secureBootTemplate?: string;
    enableTpm?: boolean;
    outputDir?: string;
    powershellBinary?: string;
  }

  /**
   * Configures a Hyper-V Gen 2 ISO builder using SSH-only provisioning (zero WinRM).
   */
  export function hypervIso(options: HypervOptions & { iso: string }): Record<string, unknown>;

  /**
   * Configures a Hyper-V Gen 2 builder starting from an existing `.vhdx`.
   */
  export function hypervVhdx(options: HypervOptions & { baseVhdx: string }): Record<string, unknown>;
}

declare module "vael:imago/virtualbox" {
  import type { DiskFormat, FirmwareKind } from "vael:imago";

  export interface VirtualboxOptions {
    iso?: string;
    baseDisk?: string;
    guestOsType?: string;
    diskSizeGb?: number;
    diskFormat?: DiskFormat;
    memoryMb?: number;
    cpus?: number;
    firmware?: FirmwareKind;
    vboxmanageBinary?: string;
    exportFormat?: "ova" | "ovf" | "vdi" | "vmdk";
    outputDir?: string;
    headless?: boolean;
  }

  /**
   * Configures a VirtualBox headless ISO builder (`VBoxManage`).
   */
  export function virtualboxIso(options: VirtualboxOptions & { iso: string }): Record<string, unknown>;

  /**
   * Configures a VirtualBox headless builder starting from an existing `.vdi`/`.vmdk`/`.vhd`.
   */
  export function virtualboxDisk(
    options: VirtualboxOptions & { baseDisk: string },
  ): Record<string, unknown>;
}

declare module "vael:imago/container" {
  import type { KvmOptions } from "vael:imago/kvm";

  export interface ContainerOptions {
    runtime?: "auto" | "docker" | "podman";
    baseImage: string;
    builderImage?: string;
    privileged?: boolean;
    mountKvm?: boolean;
    outputFormat?: "oci-tar" | "qcow2" | "raw" | "vdi" | "vmdk" | "vhdx";
    diskSizeGb?: number;
    mounts?: string[];
  }

  /**
   * Configures a reproducible OCI image build inside Docker or Podman.
   */
  export function ociImage(options: ContainerOptions): Record<string, unknown>;

  /**
   * Configures a Linux container rootfs-to-VM disk builder (`qcow2`, `raw`, `vdi`, `vmdk`, `vhdx`).
   */
  export function rootfsToVm(options: ContainerOptions): Record<string, unknown>;

  /**
   * Configures QEMU/KVM running inside a Linux container (`kvm-in-container`).
   */
  export function kvmInContainer(
    options: Omit<ContainerOptions, "baseImage"> & { baseImage?: string; kvm: KvmOptions },
  ): Record<string, unknown>;
}

declare module "vael:imago/linux" {
  export interface SeedUserOptions {
    name: string;
    groups?: string[];
    sudo?: string;
    shell?: string;
    lockPasswd?: boolean;
    sshAuthorizedKeys?: string[];
  }

  export interface SeedWriteFileOptions {
    path: string;
    content: string;
    permissions?: string;
    owner?: string;
  }

  export interface LinuxSeedOptions {
    hostname?: string;
    timezone?: string;
    locale?: string;
    packageUpdate?: boolean;
    packageUpgrade?: boolean;
    growpart?: boolean;
    enableQemuGuestAgent?: boolean;
    users?: SeedUserOptions[];
    writeFiles?: SeedWriteFileOptions[];
    packages?: string[];
    runcmd?: string[];
    extraSshAuthorizedKeys?: string[];
    networkConfig?: string;
    userDataExtra?: string;
  }

  /**
   * Builds a `cloud-init` `NoCloud` (`CIDATA`) seed configuration.
   */
  export function cloudInit(options?: LinuxSeedOptions): { enabled: true; linux: LinuxSeedOptions };

  /**
   * Helper constructing a `cloud-init` user entry.
   */
  export function cloudInitUser(options: SeedUserOptions): SeedUserOptions;

  /**
   * Helper constructing a `cloud-init` `write_files` entry.
   */
  export function cloudInitFile(options: SeedWriteFileOptions): SeedWriteFileOptions;
}

declare module "vael:imago/windows" {
  export interface WindowsSeedOptions {
    editionIndex?: number;
    locale?: string;
    computerName?: string;
    timezone?: string;
    diskLayout?: "uefi-gpt" | "bios-mbr";
    productKey?: string;
    virtioDrivers?: boolean;
    opensshMode?: "offline-msi-fallback" | "offline-msi-only" | "inbox-only";
    opensshMsiPath?: string;
    virtioIsoPath?: string;
    defaultShell?: "powershell" | "cmd";
    bypassPressAnyKey?: boolean;
    disableUac?: boolean;
    disableHibernation?: boolean;
    installQemuGuestAgent?: boolean;
    firstLogonCommands?: string[];
    extraFiles?: Record<string, string>;
  }

  /**
   * Builds a Windows `Autounattend.xml` + offline OpenSSH Server (`VIMG_SEED`) configuration.
   */
  export function windowsAutounattend(
    options?: WindowsSeedOptions,
  ): { enabled: true; windows: WindowsSeedOptions };

  /**
   * Alias for `windowsAutounattend`.
   */
  export function windowsUnattend(
    options?: WindowsSeedOptions,
  ): { enabled: true; windows: WindowsSeedOptions };
}

declare module "vael:imago/secrets" {
  /**
   * Creates a typed `nv://` or `env://` secret reference string (never evaluated eagerly).
   * @throws {TypeError} When URI is invalid.
   */
  export function secretRef(uri: string): string;

  /**
   * Resolves a vault secret (`nv://vault/secrets/name` or `env://VAR`) via `neotales-vaults`
   * during configuration generation and registers it for automatic log redaction.
   * @throws {VaelError} When the vault URI cannot be resolved.
   */
  export function getSecret(uri: string): string;
}
