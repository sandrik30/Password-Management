using System.Security.Cryptography;
using PasswordManager.ClientCore;

static void Assert(bool condition, string description)
{
    if (!condition) throw new Exception("FAILED: " + description);
    Console.WriteLine("PASS: " + description);
}
static bool ThrowsCrypto(Action action)
{
    try { action(); return false; }
    catch (CryptographicException) { return true; }
}

const string master = "demo-only long passphrase 72 42 !!";
NewVault vault = VaultCrypto.Create(master);
try
{
    Assert(VaultCrypto.IsAcceptableMaster(master), "Long master password is allowed");
    Assert(!VaultCrypto.IsAcceptableMaster("sandro123"), "Short master password is rejected");
    Assert(!vault.Profile.ToString().Contains(master, StringComparison.Ordinal), "Master not stored in metadata");
    Assert(!vault.Profile.ToString().Contains(vault.RecoveryKey, StringComparison.Ordinal), "Recovery key not stored in metadata");
    byte[] keyWithMaster = VaultCrypto.UnlockWithMaster(vault.Profile, master);
    byte[] keyWithRecovery = VaultCrypto.UnlockWithRecovery(vault.Profile, vault.RecoveryKey);
    try
    {
        Assert(CryptographicOperations.FixedTimeEquals(keyWithMaster, keyWithRecovery),
            "Master and recovery unlock the same randomly generated data key");
        Assert(ThrowsCrypto(() => VaultCrypto.UnlockWithMaster(vault.Profile, "wrong-passphrase")),
            "Wrong master cannot decrypt key");
        Assert(ThrowsCrypto(() => VaultCrypto.UnlockWithRecovery(vault.Profile,
            "PMR1-" + new string('0', 64))), "Wrong recovery key rejected");

        var sample = new VaultItem { Id = Guid.NewGuid(), Title = "Demo Bank",
            Login = "test@example.com", Password = "FAKE-example-Password!42",
            Website = "example.org", Category = "Finance", Notes = "Test record" };
        string blob = VaultCrypto.EncryptEntry(sample, keyWithMaster);
        Assert(!blob.Contains(sample.Password, StringComparison.Ordinal), "Ciphertext does not reveal password");
        VaultItem decrypted = VaultCrypto.DecryptEntry(new VaultRecord(sample.Id, blob), keyWithRecovery);
        Assert(decrypted.Password == sample.Password && decrypted.Title == sample.Title,
            "Encrypted record decrypts completely");
        var gaming = new VaultItem { Id = Guid.NewGuid(), Title = "Demo Game", Category = "Games",
            Login = "fake@example.com", Password = "FAKE-GAME-PASSWORD", Nickname = "SamplePlayer",
            Notes = "This is a fake test record", ExtraFields = new()
            {
                new VaultExtraField { Label = "Region", Value = "FAKE-REGION-EU-987654321" }
            } };
        string gameBlob = VaultCrypto.EncryptEntry(gaming, keyWithMaster);
        VaultItem gameRoundTrip = VaultCrypto.DecryptEntry(new VaultRecord(gaming.Id, gameBlob), keyWithRecovery);
        Assert(gameRoundTrip.Nickname == gaming.Nickname && gameRoundTrip.ExtraFields.Count == 1 &&
            gameRoundTrip.ExtraFields[0].Label == "Region" && gameRoundTrip.ExtraFields[0].Value == "FAKE-REGION-EU-987654321",
            "Category-specific nickname and extra fields survive encrypted round-trip");
        Assert(!gameBlob.Contains("SamplePlayer", StringComparison.Ordinal) &&
            !gameBlob.Contains("FAKE-REGION-EU-987654321", StringComparison.Ordinal),
            "Category-specific metadata is encrypted, not sent as plaintext");
        Assert(ThrowsCrypto(() => VaultCrypto.DecryptEntry(new VaultRecord(Guid.NewGuid(), blob), keyWithMaster)),
            "Record bound to ID by authenticated associated data");
        byte[] tampered = Convert.FromBase64String(blob);
        tampered[^1] ^= 0x80;
        Assert(ThrowsCrypto(() => VaultCrypto.DecryptEntry(new VaultRecord(sample.Id,
            Convert.ToBase64String(tampered)), keyWithMaster)), "Modified ciphertext rejected");
        byte[] tamperedTag = Convert.FromBase64String(blob);
        tamperedTag[1 + 12] ^= 0x01; // [version][12-byte nonce][16-byte authentication tag][ciphertext]
        Assert(ThrowsCrypto(() => VaultCrypto.DecryptEntry(new VaultRecord(sample.Id,
            Convert.ToBase64String(tamperedTag)), keyWithMaster)), "Modified authentication tag rejected");
        byte[] tamperedNonce = Convert.FromBase64String(blob);
        tamperedNonce[1] ^= 0x01;
        Assert(ThrowsCrypto(() => VaultCrypto.DecryptEntry(new VaultRecord(sample.Id,
            Convert.ToBase64String(tamperedNonce)), keyWithMaster)), "Modified nonce rejected");

        VaultMasterUpdate updated = VaultCrypto.ChangeMaster(keyWithMaster,
            "a different master passphrase 2026 !!!");
        var profile2 = vault.Profile with { Salt = updated.Salt, MasterEnvelope = updated.MasterEnvelope };
        byte[] keyAfter = VaultCrypto.UnlockWithMaster(profile2, "a different master passphrase 2026 !!!");
        try { Assert(CryptographicOperations.FixedTimeEquals(keyWithMaster, keyAfter),
            "Recovery/master rotation preserves the original vault data key"); }
        finally { CryptographicOperations.ZeroMemory(keyAfter); }
        Assert(ThrowsCrypto(() => VaultCrypto.UnlockWithMaster(profile2, master)), "Old master rejected after rotation");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(keyWithMaster);
        CryptographicOperations.ZeroMemory(keyWithRecovery);
    }
    Console.WriteLine("ALL CRYPTO SELF-TESTS PASSED. (Does not replace a security audit.)");
}
finally { CryptographicOperations.ZeroMemory(vault.DataKey); }
