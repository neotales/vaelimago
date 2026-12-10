//! Windows `Autounattend.xml` + SSH-only bootstrap (`OpenSSH-Win64.msi`
//! offline fallback, `TrustedUserCAKeys`, `HostCertificate`, strict `icacls`,
//! GPT/MBR disk layout, UAC/hibernation/timezone controls, zero `WinRM`) seed generator.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use vaelimago_core::{ImageConfig, SshAuthMode, WindowsDiskLayout, WindowsOpensshMode};
use vaelimago_ssh::EphemeralBuildIdentity;
use zeroize::Zeroizing;

use crate::error::Result;

/// Volume label used by `Autounattend.xml` and `bootstrap.ps1` to locate the seed ISO
/// regardless of assigned Windows drive letter.
pub const WINDOWS_SEED_VOLUME_LABEL: &str = "VIMG_SEED";

/// Rendered Windows `VIMG_SEED` files.
#[derive(Clone)]
pub struct WindowsSeedFiles {
    /// `Autounattend.xml` with random ephemeral OOBE `AutoLogon` password.
    pub autounattend_xml: Zeroizing<String>,
    /// `vimg/bootstrap.ps1` executed on first logon to configure OpenSSH Server + certs.
    pub bootstrap_ps1: String,
    /// Clean zero-secret `vimg/sysprep-unattend.xml` applied during sealing.
    pub sysprep_unattend_xml: String,
    /// Public User CA line (`vimg/vimg_user_ca.pub`).
    pub user_ca_pub: String,
    /// Guest Host Key PEM (`vimg/vimg_host_ed25519_key`).
    pub host_key_pem: Zeroizing<String>,
    /// Guest Host Certificate (`vimg/vimg_host_ed25519_key-cert.pub`).
    pub host_cert_pub: String,
    /// Ephemeral user pubkey (`vimg/user_ed25519.pub`) for fallback key auth.
    pub user_pub_line: String,
}

impl std::fmt::Debug for WindowsSeedFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsSeedFiles")
            .field("bootstrap_ps1_len", &self.bootstrap_ps1.len())
            .field("sysprep_unattend_xml_len", &self.sysprep_unattend_xml.len())
            .finish_non_exhaustive()
    }
}

/// Generates a random 24-character ephemeral build OOBE password in `Zeroizing<String>`.
pub fn generate_ephemeral_build_password() -> Result<Zeroizing<String>> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%";
    let mut raw = Zeroizing::new([0u8; 18]);
    getrandom_fill(&mut *raw);
    let mut pw = Zeroizing::new(String::with_capacity(24));
    pw.push_str("V!9a");
    for b in raw.iter() {
        pw.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    Ok(pw)
}

fn getrandom_fill(buf: &mut [u8]) {
    let mut seed = Zeroizing::new(Vec::with_capacity(buf.len()));
    while seed.len() < buf.len() {
        let u = uuid::Uuid::new_v4();
        seed.extend_from_slice(u.as_bytes());
    }
    buf.copy_from_slice(&seed[..buf.len()]);
}

/// Builds Windows `VIMG_SEED` files for `config` and `identity`.
pub fn build_windows_seed(
    config: &ImageConfig,
    identity: &EphemeralBuildIdentity,
) -> Result<WindowsSeedFiles> {
    let win = config.seed.windows.clone().unwrap_or_default();
    let eph_pw = generate_ephemeral_build_password()?;
    let arch_xml = match config.arch {
        vaelimago_core::GuestArch::X86_64 => "amd64",
        vaelimago_core::GuestArch::Aarch64 => "arm64",
    };

    let computer_name = win
        .computer_name
        .clone()
        .unwrap_or_else(|| config.name.chars().take(15).collect());

    let product_key_xml = win.product_key.as_ref().map_or_else(String::new, |k| {
        format!(
            "<ProductKey><Key>{}</Key><WillShowUI>OnError</WillShowUI></ProductKey>",
            xml_escape(k)
        )
    });

    let virtio_pe_xml = if win.virtio_drivers {
        format!(
            r#"
    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="{arch_xml}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DriverPaths>
        <PathAndCredentials wcm:action="add" wcm:keyValue="1"><Path>D:\virtio</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="2"><Path>E:\virtio</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="3"><Path>F:\virtio</Path></PathAndCredentials>
      </DriverPaths>
    </component>"#
        )
    } else {
        String::new()
    };

    let (disk_xml, install_partition_id) = match win.disk_layout {
        WindowsDiskLayout::UefiGpt => (
            r#"<CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>"#,
            3,
        ),
        WindowsDiskLayout::BiosMbr => (
            r#"<CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Size>500</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Label>System Reserved</Label><Active>true</Active></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>"#,
            2,
        ),
    };

    let timezone_xml = win.timezone.as_ref().map_or_else(String::new, |tz| {
        format!("<TimeZone>{}</TimeZone>", xml_escape(tz))
    });

    let mut extra_first_logon = String::new();
    for (idx, cmd) in win.first_logon_commands.iter().enumerate() {
        let order = idx + 2;
        let _ = write!(
            extra_first_logon,
            r#"
        <SynchronousCommand wcm:action="add">
          <Order>{order}</Order>
          <Description>Vaelimago custom first-logon command {order}</Description>
          <CommandLine>{}</CommandLine>
          <RequiresUserInput>false</RequiresUserInput>
        </SynchronousCommand>"#,
            xml_escape(cmd)
        );
    }

    let autounattend = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="{arch_xml}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>{locale}</UILanguage></SetupUILanguage>
      <InputLocale>{locale}</InputLocale>
      <SystemLocale>{locale}</SystemLocale>
      <UILanguage>{locale}</UILanguage>
      <UserLocale>{locale}</UserLocale>
    </component>{virtio_pe_xml}
    <component name="Microsoft-Windows-Setup" processorArchitecture="{arch_xml}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          {disk_xml}
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>{edition_index}</Value></MetaData></InstallFrom>
          <InstallTo><DiskID>0</DiskID><PartitionID>{install_partition_id}</PartitionID></InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        {product_key_xml}
        <AcceptEula>true</AcceptEula>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{arch_xml}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>{hostname}</ComputerName>
      {timezone_xml}
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{arch_xml}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword><Value>{pw}</Value><PlainText>true</PlainText></AdministratorPassword>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{ssh_user}</Name>
            <Group>Administrators</Group>
            <Password><Value>{pw}</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>{ssh_user}</Username>
        <Password><Value>{pw}</Value><PlainText>true</PlainText></Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Vaelimago SSH-only bootstrap (zero WinRM)</Description>
          <CommandLine>powershell -NoProfile -ExecutionPolicy Bypass -Command "$vol = Get-Volume -FileSystemLabel '{label}' -ErrorAction SilentlyContinue; if ($vol) {{ &amp; \"$($vol.DriveLetter):\\vimg\\bootstrap.ps1\" -SeedRoot \"$($vol.DriveLetter):\\vimg\" }}"</CommandLine>
          <RequiresUserInput>false</RequiresUserInput>
        </SynchronousCommand>{extra_first_logon}
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"#,
        locale = xml_escape(&win.locale),
        edition_index = win.edition_index,
        hostname = xml_escape(&computer_name),
        pw = xml_escape(eph_pw.as_str()),
        ssh_user = xml_escape(&config.ssh.username),
        label = WINDOWS_SEED_VOLUME_LABEL,
    );

    let sysprep_unattend = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="{arch_xml}" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
    </component>
  </settings>
</unattend>
"#
    );

    let openssh_install_snippet = match win.openssh_mode {
        WindowsOpensshMode::OfflineMsiOnly => {
            r#"
$msi = Join-Path $SeedRoot 'OpenSSH-Win64.msi'
if (!(Test-Path $msi)) { throw "Offline OpenSSH-Win64.msi not found on VIMG_SEED" }
Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", 'ADDLOCAL=Server', '/qn', '/norestart' -Wait -NoNewWindow
"#
        }
        WindowsOpensshMode::InboxOnly => {
            r"
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
"
        }
        WindowsOpensshMode::OfflineMsiFallback => {
            r#"
$installed = $false
try {
  $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'
  if ($cap -and $cap.State -eq 'Installed') { $installed = $true }
  else {
    Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction Stop | Out-Null
    $installed = $true
  }
} catch {
  $installed = $false
}
if (-not $installed) {
  $msi = Join-Path $SeedRoot 'OpenSSH-Win64.msi'
  if (!(Test-Path $msi)) { throw "In-box OpenSSH failed and offline OpenSSH-Win64.msi missing" }
  Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", 'ADDLOCAL=Server', '/qn', '/norestart' -Wait -NoNewWindow
}
"#
        }
    };

    let extra_bootstrap_toggles = {
        let mut s = String::new();
        if win.disable_uac {
            s.push_str(
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 0 -ErrorAction SilentlyContinue\n",
            );
        }
        if win.disable_hibernation {
            s.push_str("& powercfg.exe /hibernate off\n");
        }
        if win.install_qemu_guest_agent {
            let qga_msi = match config.arch {
                vaelimago_core::GuestArch::Aarch64 => "qemu-ga-aarch64.msi",
                vaelimago_core::GuestArch::X86_64 => "qemu-ga-x86_64.msi",
            };
            let _ = writeln!(
                s,
                "$qga = Join-Path $SeedRoot '{qga_msi}'; if (Test-Path $qga) {{ Start-Process msiexec.exe -ArgumentList '/i', \"`\"$qga`\"\", '/qn', '/norestart' -Wait -NoNewWindow }}"
            );
        }
        s
    };

    let write_auth_keys = matches!(
        config.ssh.auth_mode,
        SshAuthMode::EphemeralKey | SshAuthMode::Both
    );

    let default_shell_exe = if win.default_shell.eq_ignore_ascii_case("cmd") {
        r"C:\Windows\System32\cmd.exe"
    } else {
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    };

    let bootstrap_ps1 = format!(
        r#"param([Parameter(Mandatory=$true)][string]$SeedRoot)
$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Force -Path 'C:\ProgramData\vimg' | Out-Null
Copy-Item -Force (Join-Path $SeedRoot 'sysprep-unattend.xml') 'C:\ProgramData\vimg\sysprep-unattend.xml'
{extra_bootstrap_toggles}
{openssh_install_snippet}

New-Item -ItemType Directory -Force -Path 'C:\ProgramData\ssh' | Out-Null
Copy-Item -Force (Join-Path $SeedRoot 'vimg_user_ca.pub') 'C:\ProgramData\ssh\vimg_user_ca.pub'
Copy-Item -Force (Join-Path $SeedRoot 'vimg_host_ed25519_key') 'C:\ProgramData\ssh\vimg_host_ed25519_key'
Copy-Item -Force (Join-Path $SeedRoot 'vimg_host_ed25519_key-cert.pub') 'C:\ProgramData\ssh\vimg_host_ed25519_key-cert.pub'

& icacls.exe 'C:\ProgramData\ssh\vimg_host_ed25519_key' /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null

if ({write_auth_keys_ps}) {{
  Copy-Item -Force (Join-Path $SeedRoot 'user_ed25519.pub') 'C:\ProgramData\ssh\administrators_authorized_keys'
  & icacls.exe 'C:\ProgramData\ssh\administrators_authorized_keys' /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
}}

$sshdCfg = 'C:\ProgramData\ssh\sshd_config'
$extraCfg = @"
PubkeyAuthentication yes
PasswordAuthentication no
TrustedUserCAKeys C:/ProgramData/ssh/vimg_user_ca.pub
HostKey C:/ProgramData/ssh/vimg_host_ed25519_key
HostCertificate C:/ProgramData/ssh/vimg_host_ed25519_key-cert.pub
"@
$existingCfg = if (Test-Path $sshdCfg) {{ Get-Content -Path $sshdCfg -Raw }} else {{ '' }}
$combinedCfg = if ($existingCfg) {{ $extraCfg + "`n" + $existingCfg }} else {{ $extraCfg + "`n" }}
Set-Content -Path $sshdCfg -Value $combinedCfg -Encoding Ascii -NoNewline

New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value '{default_shell_exe}' -PropertyType String -Force | Out-Null

New-NetFirewallRule -Name 'Vaelimago-OpenSSH' -DisplayName 'OpenSSH Server (Vaelimago)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction SilentlyContinue | Out-Null
Set-Service -Name sshd -StartupType Automatic
Restart-Service sshd
"#,
        write_auth_keys_ps = if write_auth_keys { "$true" } else { "$false" },
    );

    Ok(WindowsSeedFiles {
        autounattend_xml: Zeroizing::new(autounattend),
        bootstrap_ps1,
        sysprep_unattend_xml: sysprep_unattend,
        user_ca_pub: format!("{}\n", identity.user_ca.openssh_public_line()),
        host_key_pem: identity.guest_host_key.to_openssh_pem()?,
        host_cert_pub: format!("{}\n", identity.guest_host_cert.to_openssh_cert_line()),
        user_pub_line: format!("{}\n", identity.user_key.openssh_public_line()),
    })
}

/// Converts [`WindowsSeedFiles`] into relative-path -> byte-payload entries for ISO generation.
#[must_use]
pub fn windows_seed_file_map(seed: &WindowsSeedFiles) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        "Autounattend.xml".to_owned(),
        seed.autounattend_xml.as_bytes().to_vec(),
    );
    files.insert(
        "vimg/bootstrap.ps1".to_owned(),
        seed.bootstrap_ps1.as_bytes().to_vec(),
    );
    files.insert(
        "vimg/sysprep-unattend.xml".to_owned(),
        seed.sysprep_unattend_xml.as_bytes().to_vec(),
    );
    files.insert(
        "vimg/vimg_user_ca.pub".to_owned(),
        seed.user_ca_pub.as_bytes().to_vec(),
    );
    files.insert(
        "vimg/vimg_host_ed25519_key".to_owned(),
        seed.host_key_pem.as_bytes().to_vec(),
    );
    files.insert(
        "vimg/vimg_host_ed25519_key-cert.pub".to_owned(),
        seed.host_cert_pub.as_bytes().to_vec(),
    );
    files.insert(
        "vimg/user_ed25519.pub".to_owned(),
        seed.user_pub_line.as_bytes().to_vec(),
    );
    files
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
