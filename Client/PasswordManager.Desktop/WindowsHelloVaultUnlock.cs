using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Interop;
using PasswordManager.UI.Services;
using Windows.Security.Credentials.UI;

namespace PasswordManager.Desktop;

/// <summary>
/// Opt-in quick unlock for a SINGLE locally signed-in Windows account.
/// Actual Windows Hello consent is requested for each unlock, and the local copy
/// of the VAULT DATA KEY is protected by Windows DPAPI CurrentUser.
/// It is not a portable backup, and is not hardware-bound against malware running
/// with the same user's privileges. Master + offline Recovery Key remain essential.
/// </summary>
public sealed class WindowsHelloVaultUnlock : ITrustedVaultUnlock
{
    private sealed record LocalKeyFile(int Version, string ProfileFingerprint, string ProtectedKey);

    public async Task<bool> IsAvailableAsync()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var status = await UserConsentVerifier.CheckAvailabilityAsync();
            return status == UserConsentVerifierAvailability.Available;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or NotSupportedException)
        {
            return false;
        }
    }

    public Task<bool> HasKeyAsync(string account, string recoveryEnvelope)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(account) || string.IsNullOrWhiteSpace(recoveryEnvelope))
                return Task.FromResult(false);
            LocalKeyFile? file = ReadKeyFile(account);
            return Task.FromResult(file is { Version: 1 } &&
                string.Equals(file.ProfileFingerprint, Fingerprint(recoveryEnvelope), StringComparison.Ordinal));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return Task.FromResult(false);
        }
    }

    public async Task<bool> EnrollAsync(string account, string recoveryEnvelope, byte[] vaultKey)
    {
        if (!ValidInputs(account, recoveryEnvelope) || vaultKey is not { Length: 32 }) return false;
        if (!await VerifyWindowsHelloAsync("Allow Password Manager quick unlock on this PC")) return false;
        string fingerprint = Fingerprint(recoveryEnvelope);
        byte[] protectedKey = ProtectedData.Protect(vaultKey, Entropy(account, fingerprint), DataProtectionScope.CurrentUser);
        try
        {
            var directory = Path.GetDirectoryName(KeyPath(account))!;
            Directory.CreateDirectory(directory);
            string destination = KeyPath(account);
            string temporary = destination + ".tmp";
            try
            {
                File.WriteAllText(temporary,
                    JsonSerializer.Serialize(new LocalKeyFile(1, fingerprint, Convert.ToBase64String(protectedKey))),
                    new UTF8Encoding(false));
                File.Move(temporary, destination, overwrite: true);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
            return true;
        }
        finally { CryptographicOperations.ZeroMemory(protectedKey); }
    }

    public async Task<byte[]?> UnlockAsync(string account, string recoveryEnvelope)
    {
        if (!ValidInputs(account, recoveryEnvelope)) return null;
        LocalKeyFile? file;
        try
        {
            file = ReadKeyFile(account);
            if (file is not { Version: 1 } ||
                !string.Equals(file.ProfileFingerprint, Fingerprint(recoveryEnvelope), StringComparison.Ordinal))
                return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or CryptographicException)
        { return null; }
        if (!await VerifyWindowsHelloAsync("Unlock your Password Manager vault")) return null;
        try
        {
            byte[] protectedBytes = Convert.FromBase64String(file.ProtectedKey);
            try
            {
                byte[] clear = ProtectedData.Unprotect(protectedBytes,
                    Entropy(account, file.ProfileFingerprint), DataProtectionScope.CurrentUser);
                if (clear.Length == 32) return clear;
                CryptographicOperations.ZeroMemory(clear);
                return null;
            }
            finally { CryptographicOperations.ZeroMemory(protectedBytes); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or CryptographicException)
        { return null; }
    }

    public Task RemoveAsync(string account)
    {
        if (!string.IsNullOrWhiteSpace(account))
        {
            string path = KeyPath(account);
            if (File.Exists(path)) File.Delete(path);
        }
        return Task.CompletedTask;
    }

    private static bool ValidInputs(string account, string profile) =>
        !string.IsNullOrWhiteSpace(account) && !string.IsNullOrWhiteSpace(profile);

    private static string Fingerprint(string envelope) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(envelope)));

    private static string KeyPath(string account)
    {
        string accountHash = Convert.ToHexString(SHA256.HashData(
            Encoding.UTF8.GetBytes(account.Trim().ToLowerInvariant())));
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "PasswordManager", "trusted-devices", accountHash + ".json");
    }

    private static byte[] Entropy(string account, string fingerprint) => SHA256.HashData(
        Encoding.UTF8.GetBytes("PasswordManager:HelloUnlock:v1:" + account.Trim().ToLowerInvariant() + ":" + fingerprint));

    private static LocalKeyFile? ReadKeyFile(string account)
    {
        string path = KeyPath(account);
        if (!File.Exists(path)) return null;
        // Never read uncontrolled large files into the desktop process.
        if (new FileInfo(path).Length > 4096) return null;
        return JsonSerializer.Deserialize<LocalKeyFile>(File.ReadAllText(path));
    }

    private static async Task<bool> VerifyWindowsHelloAsync(string prompt)
    {
        if (!OperatingSystem.IsWindows() || Application.Current?.MainWindow is null) return false;
        try
        {
            Window window = Application.Current.MainWindow;
            // RequestVerificationForWindowAsync requires a WPF HWND (not the UWP-only API).
            IntPtr hwnd = await window.Dispatcher.InvokeAsync(() => new WindowInteropHelper(window).EnsureHandle());
            var result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, prompt);
            return result == UserConsentVerificationResult.Verified;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or NotSupportedException)
        { return false; }
    }
}
