using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

// All sensitive security helpers stay on the server. No new NuGet packages are required.
internal static class PasswordHashing
{
    private const int Iterations = 600_000; // OWASP PBKDF2-HMAC-SHA256 work factor.
    private const int SaltBytes = 16;
    private const int KeyBytes = 32;
    private const string Prefix = "pbkdf2-sha256";

    public static string Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
            password, salt, Iterations, HashAlgorithmName.SHA256, KeyBytes);
        return $"{Prefix}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(derived)}";
    }

    public static bool Verify(string password, string? stored, out bool isLegacy)
    {
        isLegacy = false;
        if (string.IsNullOrWhiteSpace(stored)) return false;
        if (stored.StartsWith(Prefix + "$", StringComparison.Ordinal))
        {
            string[] parts = stored.Split('$');
            if (parts.Length != 4 || !int.TryParse(parts[1], out int iterations) ||
                iterations < 100_000 || iterations > 2_000_000) return false;
            try
            {
                byte[] salt = Convert.FromBase64String(parts[2]);
                byte[] expected = Convert.FromBase64String(parts[3]);
                if (salt.Length != SaltBytes || expected.Length != KeyBytes) return false;
                byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
                    password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
                return CryptographicOperations.FixedTimeEquals(actual, expected);
            }
            catch (FormatException) { return false; }
        }

        // Only old v1.7 SHA-256 hashes use this fixed 64-hex-character format.
        if (!Regex.IsMatch(stored, "\\A[0-9a-fA-F]{64}\\z")) return false;
        isLegacy = true;
        byte[] legacyHash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        byte[] expectedLegacy = Convert.FromHexString(stored);
        return CryptographicOperations.FixedTimeEquals(legacyHash, expectedLegacy);
    }
}

internal static class SessionSecurity
{
    public static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    public static string TokenHash(string token) => Convert.ToHexString(
        SHA256.HashData(Encoding.ASCII.GetBytes(token)));
    public static bool IsValidToken(string? token) => token is { Length: 64 } &&
        Regex.IsMatch(token, "\\A[0-9a-fA-F]{64}\\z");
}

// Local development limit; clearing it on server restart is acceptable for this demo.
internal sealed class LoginAttemptLimiter
{
    private sealed class Entry
    {
        public int Failures;
        public DateTime BlockedUntilUtc;
        public DateTime LastSeenUtc;
    }
    private readonly ConcurrentDictionary<string, Entry> entries = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxFailures = 5;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    public bool IsBlocked(string username)
    {
        if (!entries.TryGetValue(username, out Entry? entry)) return false;
        lock (entry)
        {
            if (DateTime.UtcNow - entry.LastSeenUtc > Window)
            {
                entry.Failures = 0;
                entry.BlockedUntilUtc = default;
            }
            entry.LastSeenUtc = DateTime.UtcNow;
            return entry.BlockedUntilUtc > DateTime.UtcNow;
        }
    }
    public void Failure(string username)
    {
        Entry entry = entries.GetOrAdd(username, _ => new Entry());
        lock (entry)
        {
            if (DateTime.UtcNow - entry.LastSeenUtc > Window) entry.Failures = 0;
            entry.Failures++;
            entry.LastSeenUtc = DateTime.UtcNow;
            if (entry.Failures >= MaxFailures) entry.BlockedUntilUtc = DateTime.UtcNow.Add(Window);
        }
    }
    public void Success(string username) => entries.TryRemove(username, out _);
}

internal static class TlsCertificateLoader
{
    public static X509Certificate2 Load(string? thumbprint)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
            throw new InvalidOperationException("TLS not configured. Run Setup-Local-TLS-v1.8.0.ps1.");
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        if (matches.Count != 1) throw new InvalidOperationException("TLS certificate missing from CurrentUser/My.");
        var cert = new X509Certificate2(matches[0]);
        if (!cert.HasPrivateKey || DateTime.UtcNow < cert.NotBefore.ToUniversalTime() ||
            DateTime.UtcNow > cert.NotAfter.ToUniversalTime())
            throw new InvalidOperationException("TLS certificate is invalid, expired, or missing its private key.");
        return cert;
    }
}
