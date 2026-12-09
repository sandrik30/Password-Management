using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PasswordManager.ClientCore;

// Only this CLIENT assembly ever decrypts vault data. The server receives opaque envelopes.
public sealed record VaultProfile(string Salt, string MasterEnvelope, string RecoveryEnvelope);
public sealed record VaultMasterUpdate(string Salt, string MasterEnvelope);
public sealed record VaultRecord(Guid Id, string Blob);
public sealed class VaultItem
{
    public Guid Id { get; set; }
    public string Title { get; set; } = "";
    public string Login { get; set; } = "";
    public string Password { get; set; } = "";
    public string Website { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Category { get; set; } = "";
    // Optional category-specific fields remain inside the AES-GCM encrypted JSON blob.
    // Older saved records without these properties continue to deserialize normally.
    public string Nickname { get; set; } = "";
    public List<VaultExtraField> ExtraFields { get; set; } = new();
}
public sealed class VaultExtraField
{
    public string Label { get; set; } = "";
    public string Value { get; set; } = "";
}
public sealed record NewVault(VaultProfile Profile, string RecoveryKey, byte[] DataKey);

public static class VaultCrypto
{
    private const int SaltLength = 16;
    private const int KeyLength = 32;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int Iterations = 600_000;
    private static readonly byte[] MasterAad = Encoding.UTF8.GetBytes("PM:v1:master-key-wrap");
    private static readonly byte[] RecoveryAad = Encoding.UTF8.GetBytes("PM:v1:recovery-key-wrap");

    public static bool IsAcceptableMaster(string? master) =>
        master is { Length: >= 15 and <= 256 } && !string.IsNullOrWhiteSpace(master) &&
        !master.Contains('\n') && !master.Contains('\r');

    public static NewVault Create(string master)
    {
        if (!IsAcceptableMaster(master)) throw new ArgumentException("Master password must have 15-256 characters.");
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] dataKey = RandomNumberGenerator.GetBytes(KeyLength);
        byte[] recoveryRaw = RandomNumberGenerator.GetBytes(KeyLength);
        byte[] masterKey = DeriveMaster(master, salt);
        byte[] recoveryKey = DeriveRecovery(recoveryRaw);
        try
        {
            var profile = new VaultProfile(Convert.ToBase64String(salt),
                Seal(masterKey, dataKey, MasterAad), Seal(recoveryKey, dataKey, RecoveryAad));
            return new NewVault(profile, "PMR1-" + Convert.ToHexString(recoveryRaw), dataKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            CryptographicOperations.ZeroMemory(recoveryKey);
            CryptographicOperations.ZeroMemory(recoveryRaw);
        }
    }

    public static byte[] UnlockWithMaster(VaultProfile profile, string master)
    {
        byte[] salt = Convert.FromBase64String(profile.Salt);
        if (salt.Length != SaltLength) throw new CryptographicException("Invalid vault salt.");
        byte[] key = DeriveMaster(master, salt);
        try { return Open(key, profile.MasterEnvelope, MasterAad); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static byte[] UnlockWithRecovery(VaultProfile profile, string recovery)
    {
        if (!recovery.Trim().StartsWith("PMR1-", StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("Invalid recovery key.");
        string hex = recovery.Trim()[5..].Replace(" ", "");
        byte[] raw = Convert.FromHexString(hex);
        if (raw.Length != KeyLength) throw new CryptographicException("Invalid recovery key length.");
        byte[] key = DeriveRecovery(raw);
        try { return Open(key, profile.RecoveryEnvelope, RecoveryAad); }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // Recovery unlock never reveals the old master password; it only rewraps the same data key.
    public static VaultMasterUpdate ChangeMaster(byte[] dataKey, string newMaster)
    {
        if (dataKey.Length != KeyLength || !IsAcceptableMaster(newMaster))
            throw new ArgumentException("Invalid master password or vault key.");
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] key = DeriveMaster(newMaster, salt);
        try { return new VaultMasterUpdate(Convert.ToBase64String(salt), Seal(key, dataKey, MasterAad)); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static string EncryptEntry(VaultItem item, byte[] dataKey)
    {
        if (item.Id == Guid.Empty) throw new ArgumentException("Entry ID required.");
        byte[] clear = JsonSerializer.SerializeToUtf8Bytes(item);
        try
        {
            if (clear.Length > 3500) throw new ArgumentException("Vault entry too long (max 3500 UTF-8 bytes).");
            return Seal(dataKey, clear, EntryAad(item.Id));
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    public static VaultItem DecryptEntry(VaultRecord record, byte[] dataKey)
    {
        byte[] clear = Open(dataKey, record.Blob, EntryAad(record.Id));
        try
        {
            VaultItem entry = JsonSerializer.Deserialize<VaultItem>(clear)
                ?? throw new CryptographicException("Invalid entry format.");
            if (entry.Id != record.Id) throw new CryptographicException("Entry ID mismatch.");
            return entry;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private static byte[] EntryAad(Guid id) => Encoding.ASCII.GetBytes("PM:v1:entry:" + id.ToString("N"));
    private static byte[] DeriveMaster(string master, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(master, salt, Iterations, HashAlgorithmName.SHA256, KeyLength);
    private static byte[] DeriveRecovery(byte[] randomRecoveryBytes)
    {
        byte[] label = Encoding.ASCII.GetBytes("PM:v1:recovery-derive:");
        byte[] input = new byte[label.Length + randomRecoveryBytes.Length];
        label.CopyTo(input, 0);
        randomRecoveryBytes.CopyTo(input, label.Length);
        try { return SHA256.HashData(input); }
        finally { CryptographicOperations.ZeroMemory(input); }
    }

    // Envelope: [version=1 (1 byte)][random nonce (12)][authentication tag (16)][ciphertext].
    private static string Seal(byte[] key, byte[] plaintext, byte[] aad)
    {
        if (key.Length != KeyLength) throw new CryptographicException("Invalid encryption key.");
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLength);
        byte[] tag = new byte[TagLength];
        byte[] ciphertext = new byte[plaintext.Length];
        using (var aes = new AesGcm(key, TagLength)) aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        byte[] packed = new byte[1 + NonceLength + TagLength + ciphertext.Length];
        packed[0] = 1;
        nonce.CopyTo(packed, 1);
        tag.CopyTo(packed, 1 + NonceLength);
        ciphertext.CopyTo(packed, 1 + NonceLength + TagLength);
        return Convert.ToBase64String(packed);
    }
    private static byte[] Open(byte[] key, string encoded, byte[] aad)
    {
        if (key.Length != KeyLength) throw new CryptographicException("Invalid encryption key.");
        byte[] packed = Convert.FromBase64String(encoded);
        if (packed.Length < 1 + NonceLength + TagLength || packed[0] != 1)
            throw new CryptographicException("Unsupported vault envelope.");
        byte[] clear = new byte[packed.Length - 1 - NonceLength - TagLength];
        using (var aes = new AesGcm(key, TagLength))
            aes.Decrypt(packed.AsSpan(1, NonceLength),
                packed.AsSpan(1 + NonceLength + TagLength),
                packed.AsSpan(1 + NonceLength, TagLength), clear, aad);
        return clear;
    }
}

// HIBP k-anonymity: send only 5 SHA-1 hex characters, NEVER the master password.
// SHA-1 is used solely as a lookup identifier; vault encryption uses PBKDF2-SHA256.
public static class PasswordBreachCheck
{
    private static readonly HttpClient Client = new() { Timeout = TimeSpan.FromSeconds(8) };
    public static async Task<bool?> IsBreachedAsync(string password)
    {
        string sha = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,
                "https://api.pwnedpasswords.com/range/" + sha[..5]);
            request.Headers.TryAddWithoutValidation("Add-Padding", "true");
            using HttpResponseMessage response = await Client.SendAsync(request);
            response.EnsureSuccessStatusCode();
            string body = await response.Content.ReadAsStringAsync();
            string suffix = sha[5..];
            foreach (string line in body.Split('\n'))
            {
                int colon = line.IndexOf(':');
                if (colon >= 0 && string.Equals(line[..colon], suffix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        { return null; } // Unavailable is not the same as "not found".
    }
}
