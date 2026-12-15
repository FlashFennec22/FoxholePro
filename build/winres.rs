//! Shared build script for both executables. On Windows targets it embeds version information
//! (Explorer's Properties > Details, Task Manager), the icon, and an application manifest that
//! declares Windows 10/11 support, per-monitor DPI awareness, the modern common controls and that
//! the program runs as the invoking user (asInvoker). Generated from Cargo metadata, so the
//! version never drifts.
//!
//! Set FOXHOLEPRO_SKIP_RESOURCES=1 to type-check for Windows from another OS without a resource
//! compiler (`cargo check --target x86_64-pc-windows-msvc`).

use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=../../build/winres.rs");
    println!("cargo:rerun-if-changed=../../resources/foxholepro.ico");
    println!("cargo:rerun-if-env-changed=FOXHOLEPRO_SKIP_RESOURCES");
    println!("cargo:rerun-if-changed=../../resources/update-signing.pub");
    // The app's update checker is compiled in only once a signing key exists (see README).
    println!("cargo::rustc-check-cfg=cfg(updates)");
    if env::var("CARGO_PKG_NAME").as_deref() == Ok("foxholepro-app")
        && Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../resources/update-signing.pub").exists()
    {
        println!("cargo::rustc-cfg=updates");
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var_os("FOXHOLEPRO_SKIP_RESOURCES").is_some() {
        println!("cargo:warning=FOXHOLEPRO_SKIP_RESOURCES is set: building without icon, version info or manifest");
        return;
    }

    let bin = env::var("CARGO_PKG_NAME").unwrap();
    let description = env::var("CARGO_PKG_DESCRIPTION").unwrap();
    let out = env::var("OUT_DIR").unwrap();
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    // The resource compiler wants forward slashes (or escaped backslashes) inside string literals.
    let rc_path = |p: &Path| p.display().to_string().replace('\\', "/");
    let icon = rc_path(&Path::new(&manifest_dir).join("../../resources/foxholepro.ico"));

    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let num = |k: &str| env::var(k).unwrap().parse::<u16>().unwrap_or(0);
    let (major, minor, patch) = (num("CARGO_PKG_VERSION_MAJOR"), num("CARGO_PKG_VERSION_MINOR"), num("CARGO_PKG_VERSION_PATCH"));

    let manifest_path = Path::new(&out).join(format!("{bin}.manifest"));
    fs::write(&manifest_path, format!(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="FoxholePro.{bin}" version="{major}.{minor}.{patch}.0" processorArchitecture="*"/>
  <description>{description}</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 and 11 -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
</assembly>
"#)).unwrap();

    let rc_file = Path::new(&out).join(format!("{bin}.rc"));
    fs::write(&rc_file, format!(r#"#pragma code_page(65001)
1 ICON "{icon}"
1 24 "{manifest}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3f
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Foxhole Pro"
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{bin}"
      VALUE "LegalCopyright", "Copyright (c) 2026 FlashFennec22. MIT License."
      VALUE "OriginalFilename", "{bin}.exe"
      VALUE "ProductName", "Foxhole Pro"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#, manifest = rc_path(&manifest_path))).unwrap();

    embed_resource::compile(&rc_file, embed_resource::NONE).manifest_required().unwrap();
}
