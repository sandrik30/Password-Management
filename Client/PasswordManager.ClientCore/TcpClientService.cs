using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace PasswordManager.ClientCore;

public sealed class TcpClientService
{
    private const int Port = 5000;

    public Task<string> LoginAsync(string username, string password) =>
        SendAsync(new TcpRequest("LOGIN", username, "", password));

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

    public Task<string> ResetPasswordAsync(string email, string code, string newPassword) =>
        SendAsync(new TcpRequest("RESET_PASSWORD", "", email, newPassword, code));

    private static async Task<string> SendAsync(TcpRequest request)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await socket.ConnectAsync(IPAddress.Loopback, Port, timeout.Token);
        using var stream = new NetworkStream(socket, ownsSocket: false);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
        using var reader = new StreamReader(stream, Encoding.UTF8);
        await writer.WriteLineAsync(JsonSerializer.Serialize(request)).WaitAsync(timeout.Token);
        string? reply = await reader.ReadLineAsync().WaitAsync(timeout.Token);
        return reply ?? "serverError";
    }
}

public sealed record TcpRequest(
    string Command, string Username, string Email, string Password, string Code = "");
