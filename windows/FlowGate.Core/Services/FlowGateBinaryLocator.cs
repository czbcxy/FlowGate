namespace FlowGate.Core.Services;

/// <summary>
/// Resolves bundled flowgated.exe and official signed wintun.dll across both
/// MSIX packaged layouts (AppContext.BaseDirectory\Bin\ or AppContext.BaseDirectory\)
/// and unpacked portable ZIP directories, and detects MSIX WindowsApps paths
/// that require staging to a stable LocalSystem-accessible service directory.
/// </summary>
public static class FlowGateBinaryLocator
{
    public const string DaemonFileName = "flowgated.exe";
    public const string WintunFileName = "wintun.dll";
    public const string BundledSubdirectory = "Bin";

    /// <summary>
    /// Locates flowgated.exe under <paramref name="baseDirectory"/> (defaults to
    /// <see cref="AppContext.BaseDirectory"/>), checking the root directory first
    /// and then the bundled <c>Bin\</c> subdirectory.
    /// </summary>
    public static string? ResolveDaemonExecutablePath(
        string? baseDirectory = null,
        Func<string, bool>? fileExists = null)
    {
        var dir = string.IsNullOrWhiteSpace(baseDirectory)
            ? AppContext.BaseDirectory
            : baseDirectory.Trim();
        if (string.IsNullOrWhiteSpace(dir))
        {
            return null;
        }

        var exists = fileExists ?? File.Exists;
        string[] candidates =
        [
            Path.Combine(dir, DaemonFileName),
            Path.Combine(dir, BundledSubdirectory, DaemonFileName),
        ];
        foreach (var candidate in candidates)
        {
            if (exists(candidate))
            {
                return candidate;
            }
        }
        return null;
    }

    /// <summary>
    /// Resolves wintun.dll preferentially alongside <paramref name="daemonExecutablePath"/>
    /// (matching Go's resolveWintunDLLPath next to os.Executable()), falling back
    /// to <paramref name="baseDirectory"/> and its <c>Bin\</c> subdirectory.
    /// </summary>
    public static string? ResolveWintunDllPath(
        string? daemonExecutablePath = null,
        string? baseDirectory = null,
        Func<string, bool>? fileExists = null)
    {
        if (!string.IsNullOrWhiteSpace(daemonExecutablePath))
        {
            return ServiceCommandBuilder.ResolveSiblingWintunDllPath(daemonExecutablePath);
        }

        var dir = string.IsNullOrWhiteSpace(baseDirectory)
            ? AppContext.BaseDirectory
            : baseDirectory.Trim();
        if (string.IsNullOrWhiteSpace(dir))
        {
            return null;
        }

        var exists = fileExists ?? File.Exists;
        string[] candidates =
        [
            Path.Combine(dir, WintunFileName),
            Path.Combine(dir, BundledSubdirectory, WintunFileName),
        ];
        foreach (var candidate in candidates)
        {
            if (exists(candidate))
            {
                return candidate;
            }
        }
        return null;
    }

    /// <summary>
    /// Reports whether <paramref name="path"/> resides inside an MSIX
    /// <c>WindowsApps</c> installation directory, whose versioned folder name
    /// changes across upgrades and has restricted ACLs for LocalSystem SCM services.
    /// </summary>
    public static bool IsInsideWindowsApps(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var normalized = path.Replace('/', '\\');
        return normalized.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Returns the stable service binary directory (<c>%ProgramData%\FlowGate\bin</c>)
    /// where elevated MSIX service registration stages <c>flowgated.exe</c> and
    /// <c>wintun.dll</c> for <c>LocalSystem</c> execution.
    /// </summary>
    public static string GetServiceDeploymentDirectory(string? programDataPath = null)
    {
        var pd = string.IsNullOrWhiteSpace(programDataPath)
            ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            : programDataPath.Trim();
        if (string.IsNullOrWhiteSpace(pd))
        {
            pd = @"C:\ProgramData";
        }
        return Path.Combine(pd, "FlowGate", "bin");
    }
}
