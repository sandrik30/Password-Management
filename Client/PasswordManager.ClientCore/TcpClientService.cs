using System;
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
    private string? sessionToken; // In-memory only: no plaintext tokens in settings.json.
    public bool HasSession => !string.IsNullOrEmpty(sessionToken);

    public async Task<string> LoginAsync(string username, string password)
    {
        string result = await SendAsync(new TcpRequest("LOGIN", username, "", password));
        if (result.StartsWith("loginSuccess|", StringComparison.Ordinal))
        {
            string token = result.Substring("loginSuccess|".Length);
            if (!IsValidToken(token)) return "serverError";
            sessionToken = token;
            return "loginSuccess"; // UI and console keep the v1.7 response format.
        }
        sessionToken = null;
        return result;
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
        if (result == "passwordReset") sessionToken = null;
        return result;
    }

    public async Task<string> ValidateSessionAsync()
    {
        if (!HasSession) return "sessionExpired";
        string result = await SendAsync(new TcpRequest("VALIDATE_SESSION", "", "", "", "", sessionToken!));
        if (result != "sessionValid") sessionToken = null;
        return result;
    }

    public async Task<string> LogoutAsync()
    {
        string? token = sessionToken;
        sessionToken = null; // Clear immediately, even if network is unreachable.
        if (string.IsNullOrEmpty(token)) return "loggedOut";
        return await SendAsync(new TcpRequest("LOGOUT", "", "", "", "", token));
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

    private static async Task<string> SendAsync(TcpRequest request)
    {
        // Fail closed if the user has not installed and pinned the local certificate.
        string pinPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "PasswordManager", "security", "server.sha256");
        if (!File.Exists(pinPath))
            throw new InvalidOperationException("TLS setup missing. Run Setup-Local-TLS-v1.8.0.ps1.");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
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
    string Code = "", string SessionToken = "");
