using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PasswordManager.ClientCore;

// Custom Socket protocol is unchanged; SslStream protects the connection.
public sealed class TcpClientService
{
    private const int Port = 5000;
    private int googleFlowActive;
    private string? sessionToken; // In-memory only: no plaintext tokens in settings.json.
    private string? currentUsername; // Device unlock must never cross user accounts.
    public bool HasSession => !string.IsNullOrEmpty(sessionToken);
    public string CurrentUsername => HasSession ? currentUsername ?? string.Empty : string.Empty;

    public async Task<string> LoginAsync(string username, string password)
    {
        if (Volatile.Read(ref googleFlowActive) != 0) return "googleBusy";
        string result = await SendAsync(new TcpRequest("LOGIN", username, "", password));
        if (result.StartsWith("loginSuccess|", StringComparison.Ordinal))
        {
            string token = result.Substring("loginSuccess|".Length);
            if (!IsValidToken(token)) return "serverError";
            sessionToken = token;
            currentUsername = username.Trim().ToLowerInvariant();
            return "loginSuccess"; // UI and console keep the v1.7 response format.
        }
        sessionToken = null;
        currentUsername = null;
        return result;
    }

    private sealed record GoogleStart(string Handle, string State, string Url);
    private sealed record GoogleSession(string Token, string Username);

    public async Task<string> LoginWithGoogleAsync(CancellationToken cancellation, string language = "EN")
    {
        if (HasSession || Interlocked.CompareExchange(ref googleFlowActive, 1, 0) != 0)
            return "googleBusy";
        string? handle = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(5));
            using var callback = new GoogleLoopback();
            string reply = await SendAsync(new TcpRequest("GOOGLE_BEGIN", "", "", "", Offset: callback.Port), timeout.Token);
            if (!reply.StartsWith("googleStart|", StringComparison.Ordinal))
                return reply is "googleNotConfigured" or "googleBusy" ? reply : "googleFailed";

            var start = JsonSerializer.Deserialize<GoogleStart>(reply["googleStart|".Length..]);
            if (start is null || start.Handle is not { Length: 43 } || start.State is not { Length: 43 })
                return "googleFailed";
            handle = start.Handle;
            if (!Uri.TryCreate(start.Url, UriKind.Absolute, out var url) ||
                url.Scheme != "https" || url.Host != "accounts.google.com" ||
                url.Port != 443 || url.UserInfo.Length != 0 ||
                url.AbsolutePath != "/o/oauth2/v2/auth" || url.Fragment.Length != 0)
                return "googleFailed";
            var query = GoogleLoopback.ParseQuery(url.Query);
            if (query is null || !query.TryGetValue("state", out var state) || state != start.State ||
                !query.TryGetValue("redirect_uri", out var redirect) ||
                redirect != $"http://127.0.0.1:{callback.Port}/oauth/callback")
                return "googleFailed";

            // Launch the actual default browser; never show a provider password form inside our app.
            timeout.Token.ThrowIfCancellationRequested();
            using var browser = Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true });
            string? code = await callback.WaitAsync(start.State, language, timeout.Token);
            if (code is null) return "googleCancelled";
            timeout.Token.ThrowIfCancellationRequested();

            // The server does the code exchange and ID-token validation. The desktop receives only our session.
            reply = await SendAsync(new TcpRequest("GOOGLE_COMPLETE", "", "", "", Code: code,
                ItemId: handle, Payload: start.State), timeout.Token);
            if (!reply.StartsWith("googleSuccess|", StringComparison.Ordinal))
                return reply is "googleAccountExists" or "googleExpired" or "googleNotConfigured" or "googleFailed"
                    ? reply : "googleFailed";
            var session = JsonSerializer.Deserialize<GoogleSession>(reply["googleSuccess|".Length..]);
            if (session is null || session.Token is null || !IsValidToken(session.Token) ||
                session.Username is not { Length: > 0 and <= 64 } ||
                !System.Text.RegularExpressions.Regex.IsMatch(session.Username, @"\A[A-Za-z0-9_.-]{3,64}\z"))
                return "googleFailed";

            // Do not replace a separately established session or sign in after page cancellation.
            if (timeout.IsCancellationRequested || HasSession)
            {
                try
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await SendAsync(new TcpRequest("LOGOUT", "", "", "", SessionToken: session.Token), cleanup.Token);
                }
                catch (Exception) { }
                return "googleCancelled";
            }
            handle = null; // Successful completion already consumed the server-side handle.
            sessionToken = session.Token;
            currentUsername = session.Username.ToLowerInvariant();
            return "loginSuccess";
        }
        catch (OperationCanceledException) { return cancellation.IsCancellationRequested ? "googleCancelled" : "googleExpired"; }
        catch (Exception ex) when (ex is Win32Exception or SocketException or IOException or
            AuthenticationException or InvalidOperationException or JsonException or TimeoutException or
            ArgumentException or UnauthorizedAccessException or NotSupportedException)
        { return "googleFailed"; }
        finally
        {
            // Release abandoned server state as well as the local listener.
            if (handle is not null)
            {
                try
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await SendAsync(new TcpRequest("GOOGLE_CANCEL", "", "", "", ItemId: handle), cleanup.Token);
                }
                catch (Exception) { }
            }
            Interlocked.Exchange(ref googleFlowActive, 0);
        }
    }

    public Task<string> RegisterAsync(string username, string email, string password) =>
        SendAsync(new TcpRequest("REGISTER", username, email, password));

    public Task<string> VerifyEmailAsync(string email, string code) =>
        SendAsync(new TcpRequest("VERIFY_EMAIL", "", email, "", code));

    public Task<string> ResendVerificationAsync(string email) =>
        SendAsync(new TcpRequest("RESEND_VERIFY", "", email, ""));

    public Task<string> RequestResetAsync(string email) =>
        SendAsync(new TcpRequest("REQUEST_RESET", "", email, ""));

    public Task<string> VerifyResetAsync(string email, string code) =>
        SendAsync(new TcpRequest("VERIFY_RESET", "", email, "", code));

    public async Task<string> ResetPasswordAsync(string email, string code, string newPassword)
    {
        string result = await SendAsync(new TcpRequest("RESET_PASSWORD", "", email, newPassword, code));
        if (result == "passwordReset") { sessionToken = null; currentUsername = null; }
        return result;
    }

    public async Task<string> ValidateSessionAsync()
    {
        if (!HasSession) return "sessionExpired";
        string result = await SendAsync(new TcpRequest("VALIDATE_SESSION", "", "", "", "", sessionToken!));
        if (result != "sessionValid") { sessionToken = null; currentUsername = null; }
        return result;
    }

    public async Task<string> LogoutAsync()
    {
        string? token = sessionToken;
        sessionToken = null; // Clear immediately, even if network is unreachable.
        currentUsername = null;
        if (string.IsNullOrEmpty(token)) return "loggedOut";
        return await SendAsync(new TcpRequest("LOGOUT", "", "", "", "", token));
    }

    // All vault operations require the 30-minute authenticated session from v1.8.0.
    // The master password, recovery key and data key are NEVER included in TcpRequest.
    private async Task<string> VaultSendAsync(string command, string itemId = "", string payload = "", int offset = 0)
    {
        if (!HasSession) throw new UnauthorizedAccessException("Please sign in.");
        string reply = await SendAsync(new TcpRequest(command, "", "", "", "", sessionToken!, itemId, payload, offset));
        if (reply == "sessionExpired")
        {
            sessionToken = null;
            currentUsername = null;
            throw new UnauthorizedAccessException("Session expired. Please sign in again.");
        }
        return reply;
    }

    public async Task<VaultProfile?> GetVaultProfileAsync()
    {
        string reply = await VaultSendAsync("VAULT_PROFILE");
        if (reply == "vaultNotSetup") return null;
        if (!reply.StartsWith("vaultProfile|", StringComparison.Ordinal))
            throw new IOException("Could not load vault profile: " + reply);
        return JsonSerializer.Deserialize<VaultProfile>(reply["vaultProfile|".Length..])
            ?? throw new IOException("Invalid vault profile.");
    }

    public async Task SetupVaultAsync(VaultProfile profile)
    {
        string reply = await VaultSendAsync("VAULT_SETUP", payload: JsonSerializer.Serialize(profile));
        if (reply != "vaultSetup") throw new IOException("Vault setup failed: " + reply);
    }

    public async Task UpdateMasterAsync(VaultMasterUpdate update)
    {
        string reply = await VaultSendAsync("VAULT_UPDATE_MASTER", payload: JsonSerializer.Serialize(update));
        if (reply != "vaultMasterUpdated") throw new IOException("Cannot update master: " + reply);
    }

    public async Task<List<VaultRecord>> GetVaultEntriesAsync()
    {
        var entries = new List<VaultRecord>();
        for (int offset = 0; offset <= 10000; offset += 50)
        {
            string reply = await VaultSendAsync("VAULT_LIST", offset: offset);
            if (!reply.StartsWith("vaultItems|", StringComparison.Ordinal))
                throw new IOException("Cannot list vault entries: " + reply);
            var page = JsonSerializer.Deserialize<List<VaultRecord>>(reply["vaultItems|".Length..])
                ?? throw new IOException("Invalid vault list.");
            entries.AddRange(page);
            if (page.Count < 50) return entries;
        }
        throw new IOException("Vault pagination limit exceeded.");
    }

    public async Task SaveVaultEntryAsync(Guid id, string encryptedBlob)
    {
        string reply = await VaultSendAsync("VAULT_PUT", id.ToString(), encryptedBlob);
        if (reply != "vaultSaved") throw new IOException("Cannot save vault entry: " + reply);
    }

    public async Task DeleteVaultEntryAsync(Guid id)
    {
        string reply = await VaultSendAsync("VAULT_DELETE", id.ToString());
        if (reply != "vaultDeleted") throw new IOException("Cannot delete vault entry: " + reply);
    }

    private static bool IsValidToken(string token)
    {
        if (token.Length != 64) return false;
        foreach (char c in token)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    private static bool ValidateServerCertificate(
        object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (certificate is null || (errors != SslPolicyErrors.None &&
            errors != SslPolicyErrors.RemoteCertificateChainErrors)) return false;
        string pinPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "PasswordManager", "security", "server.sha256");
        if (!File.Exists(pinPath)) return false;
        try
        {
            string storedPin = File.ReadAllText(pinPath).Trim();
            if (storedPin.Length != 64) return false;
            byte[] trustedHash = Convert.FromHexString(storedPin);
            byte[] receivedHash = SHA256.HashData(certificate.GetRawCertData());
            using var serverCert = new X509Certificate2(certificate);
            DateTime now = DateTime.UtcNow;
            bool datesOk = now >= serverCert.NotBefore.ToUniversalTime() &&
                           now <= serverCert.NotAfter.ToUniversalTime();
            return datesOk && CryptographicOperations.FixedTimeEquals(trustedHash, receivedHash);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or CryptographicException)
        {
            return false;
        }
    }

    private static async Task<string> SendAsync(TcpRequest request, CancellationToken cancellation = default)
    {
        // Fail closed if the user has not installed and pinned the local certificate.
        string pinPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "PasswordManager", "security", "server.sha256");
        if (!File.Exists(pinPath))
            throw new InvalidOperationException("TLS setup missing. Run Setup-Local-TLS-v1.8.0.ps1.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(40));
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, Port, timeout.Token);
        using var transport = new NetworkStream(socket, ownsSocket: false);
        using var tls = new SslStream(transport, false, ValidateServerCertificate);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck // Pinned local dev cert.
        }, timeout.Token);
        using var writer = new StreamWriter(tls, new UTF8Encoding(false), 1024, leaveOpen: true)
        { AutoFlush = true };
        using var reader = new StreamReader(tls, Encoding.UTF8, false, 1024, true);
        string json = JsonSerializer.Serialize(request);
        if (Encoding.UTF8.GetByteCount(json) > 8192)
            throw new ArgumentException("Request exceeds 8192 bytes.");
        await writer.WriteLineAsync(json).WaitAsync(timeout.Token);
        string? reply = await reader.ReadLineAsync().WaitAsync(timeout.Token);
        return reply ?? "serverError";
    }
}

public sealed record TcpRequest(
    string Command, string Username, string Email, string Password,
    string Code = "", string SessionToken = "", string ItemId = "",
    string Payload = "", int Offset = 0);
