using System.Threading.Tasks;

namespace PasswordManager.UI.Services;

/// <summary>
/// Optional Windows-only vault unlock. Requires an already authenticated TCP session.
/// The implementation MUST request Windows Hello user verification before opening a
/// locally protected key. It must never store the master passphrase or recovery key.
/// </summary>
public interface ITrustedVaultUnlock
{
    Task<bool> IsAvailableAsync();
    Task<bool> HasKeyAsync(string account, string recoveryEnvelope);
    Task<bool> EnrollAsync(string account, string recoveryEnvelope, byte[] vaultKey);
    Task<byte[]?> UnlockAsync(string account, string recoveryEnvelope);
    Task RemoveAsync(string account);
}
