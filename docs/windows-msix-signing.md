# FlowGate Windows MSIX 打包、本地自签测试与正式发版签名说明

本文档说明 FlowGate Windows 桌面端（WinUI 3）为何在开源 CI / Release 中产出**未签名 `.msix` 安装包**、开发者与测试人员如何在本地 Windows 真机使用**自签测试证书链**完成 MSIX 侧载安装与卸载、MSIX 下的 `WindowsApps` 服务部署机制，以及正式对外发版时接入 Authenticode 商业代码签名证书的完整流程。

---

## 1. 为什么 CI 产出未签名 MSIX？

1. **零私钥泄露风险**：本仓库严格禁止提交任何 `.pfx` / `.p12` 私钥、伪造测试证书或硬编码签名密码。
2. **不伪造不可信签名**：Windows 系统默认拒绝安装未受信任证书签名的 MSIX；在 CI 中临时生成随机自签证书只会制造“看似已签名实则无法安装”的假象，且无法跨版本保持 `Publisher` 稳定。
3. **可验证的供应链完整性**：
   - `FlowGate-Windows-x64-unsigned.msix` 内置 `Bin\flowgated.exe` 与官方 `WireGuard LLC` 签名的 `Bin\wintun.dll`（v0.14.1，CI 已核验 ZIP/DLL SHA-256 与 Authenticode）；
   - Release 同时附带统一 `SHA256SUMS.txt` 与免签名开箱即用的便携压缩包 `FlowGate-Windows-x64-portable.zip`。

> **免签名快速试用**：如果只想直接体验或排查问题，不想在本机导入测试根证书，可直接下载并解压 `FlowGate-Windows-x64-portable.zip`，双击运行其中的 `FlowGate.App.exe`。

---

## 2. 本地真机使用自签测试证书链安装 MSIX

> **前提条件**：
> - Windows 10 (1809+) 或 Windows 11 x64；
> - 已安装 Windows SDK（包含 `signtool.exe`，通常位于 `C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\signtool.exe`）；
> - 证书的 `Subject` 必须与 `windows/FlowGate.App/Package.appxmanifest` 中的 `Publisher` 完全一致：
>   ```xml
>   <Identity Name="FlowGate.WindowsClient" Publisher="CN=FlowGate" Version="0.3.0.0" />
>   ```

### 步骤 1：生成本地测试代码签名证书

以**管理员身份**打开 PowerShell：

```powershell
# 1. 创建本地测试目录（切勿放在 git 仓库内）
$certDir = "$env:USERPROFILE\FlowGate-TestCert"
New-Item -ItemType Directory -Force -Path $certDir | Out-Null

# 2. 生成与 Package.appxmanifest Publisher 完全匹配的自签代码签名证书
$cert = New-SelfSignedCertificate `
    -Type Custom `
    -Subject "CN=FlowGate" `
    -KeyUsage DigitalSignature `
    -FriendlyName "FlowGate Local Test Code Signing" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")

# 3. 导出公钥证书 (.cer) 与加密私钥 (.pfx)
$pwd = Read-Host -AsSecureString "请设置临时 PFX 密码"
Export-PfxCertificate -Cert $cert -FilePath "$certDir\FlowGate-Test.pfx" -Password $pwd | Out-Null
Export-Certificate -Cert $cert -FilePath "$certDir\FlowGate-Test.cer" | Out-Null

Write-Host "证书已生成，Thumbprint: $($cert.Thumbprint)"
```

### 步骤 2：导入测试证书到本机受信任根证书（仅限测试机）

在**管理员 PowerShell** 中执行：

```powershell
Import-Certificate `
    -FilePath "$env:USERPROFILE\FlowGate-TestCert\FlowGate-Test.cer" `
    -CertStoreLocation "Cert:\LocalMachine\TrustedPeople"

# 部分 Windows 版本侧载要求证书链可达受信任根证书颁发机构：
Import-Certificate `
    -FilePath "$env:USERPROFILE\FlowGate-TestCert\FlowGate-Test.cer" `
    -CertStoreLocation "Cert:\LocalMachine\Root"
```

### 步骤 3：用 `signtool.exe` 给未签名 MSIX 签名

```powershell
$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName

Copy-Item ".\FlowGate-Windows-x64-unsigned.msix" ".\FlowGate-Windows-x64-test-signed.msix" -Force

& $signtool sign `
    /fd SHA256 `
    /f "$env:USERPROFILE\FlowGate-TestCert\FlowGate-Test.pfx" `
    /p "<你的临时PFX密码>" `
    ".\FlowGate-Windows-x64-test-signed.msix"

# 校验签名状态
Get-AuthenticodeSignature ".\FlowGate-Windows-x64-test-signed.msix" | Format-List Status, SignerCertificate
```

### 步骤 4：安装、运行与验证

```powershell
# 侧载安装（也可直接双击 .msix 文件安装）
Add-AppxPackage -Path ".\FlowGate-Windows-x64-test-signed.msix"

# 验证已安装包路径
Get-AppxPackage -Name "FlowGate.WindowsClient" | Select-Object Name, Version, InstallLocation
```

打开「开始菜单 → FlowGate」即可启动客户端。

### 步骤 5：测试完毕后卸载应用并清理测试根证书（重要）

```powershell
# 1. 卸载 MSIX 应用
Get-AppxPackage -Name "FlowGate.WindowsClient" | Remove-AppxPackage

# 2. 若曾安装过全局 TUN 后台服务，如需彻底卸载服务：
sc.exe stop FlowGateDaemon
sc.exe delete FlowGateDaemon
Remove-Item -Recurse -Force "C:\ProgramData\FlowGate\bin" -ErrorAction SilentlyContinue

# 3. 从系统证书存储彻底移除本地测试证书（切勿长期残留自签根证书）
Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPeople, Cert:\CurrentUser\My |
    Where-Object { $_.FriendlyName -eq "FlowGate Local Test Code Signing" -or $_.Subject -eq "CN=FlowGate" } |
    Remove-Item -Force
```

---

## 3. MSIX 包内二进制定位与 `WindowsApps` 服务权限说明

FlowGate MSIX 包将两个核心二进制文件打包在包内 `Bin\` 目录：

- `<PackageInstallLocation>\Bin\flowgated.exe`
- `<PackageInstallLocation>\Bin\wintun.dll`

运行时双挡协同行为如下：

1. **一挡（本地代理模式 `local_gateway`，零 UAC）**：
   - `FlowGateBinaryLocator` 按 `AppContext.BaseDirectory\flowgated.exe` → `AppContext.BaseDirectory\Bin\flowgated.exe` 顺序定位包内 `flowgated.exe`；
   - 以当前普通用户身份直接启动，无需管理员权限。
2. **二挡（全局 TUN 模式 `utun_tun`，一次性 UAC）**：
   - MSIX 安装目录位于受保护的 `C:\Program Files\WindowsApps\<PackageFullName>\`，该目录同时存在 **受限 ACL** 与 **随 MSIX 版本号变更路径** 两个特性；
   - 当 `FlowGate.Core` 检测到 `flowgated.exe` 位于 `\WindowsApps\` 目录并触发一次性管理员提权安装 `FlowGateDaemon` 服务时，提权安装流程会自动将包内 `Bin\flowgated.exe` 与 `Bin\wintun.dll` 同步部署到稳定的服务目录 `%ProgramData%\FlowGate\bin\`，再将 SCM 服务 `binPath` 注册为：
     ```text
     "C:\ProgramData\FlowGate\bin\flowgated.exe" -service -allowed-sid <当前用户SID>
     ```
   - 这样既规避了 `LocalSystem` 访问 `WindowsApps` 的权限与版本升级路径漂移问题，也确保 `flowgated.exe` 与同目录 `wintun.dll` 始终同源配对。

---

## 4. 正式发版接入 Authenticode OV / EV 证书流程

未来正式对外发布 Windows 客户端时，可按以下方式无侵入接入商业代码签名：

1. **采购受信任证书或云签名服务**：
   - 推荐 **Microsoft Azure Trusted Signing**（支持 GitHub Actions OIDC 无私钥签名）或 DigiCert / Sectigo / GlobalSign 的 Authenticode OV / EV 代码签名证书（HSM / 硬件令牌）。
2. **对齐 `Package.appxmanifest` 的 `Publisher`**：
   - 将 `windows/FlowGate.App/Package.appxmanifest` 中的 `Publisher="CN=FlowGate"` 更新为证书实际的完整 Subject DN（例如 `CN=Your Company Ltd., O=Your Company Ltd., C=US`）。
3. **在 `.github/workflows/release.yml` 的 `build-windows` Job 中追加签名步骤**：
   - 仅在受保护的 Release Environment / `refs/tags/v*` 触发时，使用 GitHub Encrypted Secrets 或 Azure Trusted Signing Action，对 `dist/FlowGate-Windows-x64-unsigned.msix`（重命名为 `FlowGate-Windows-x64.msix`）、`dist/flowgated.exe` 以及 `FlowGate.App.exe` 执行 `signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256`（含 RFC 3161 时间戳）；
   - 重新计算并覆盖统一 `SHA256SUMS.txt` 后上传至 GitHub Release。
