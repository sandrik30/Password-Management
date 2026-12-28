using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace PasswordManager.ClientCore;

// A short-lived, IPv4 loopback-only callback. No administrator rights or public HTTP listener.
// The custom application protocol still uses the separate pinned TCP+TLS connection.
internal sealed class GoogleLoopback : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private const int MaxHeaders = 16 * 1024;
    public int Port { get; }

    public GoogleLoopback()
    {
        listener.Server.ExclusiveAddressUse = true;
        listener.Start(4);
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public void Dispose() => listener.Stop();

    internal static Dictionary<string, string>? ParseQuery(string query)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int equals = pair.IndexOf('=');
            if (equals < 1) return null;
            string key = WebUtility.UrlDecode(pair[..equals]);
            string value = WebUtility.UrlDecode(pair[(equals + 1)..]);
            if (!values.TryAdd(key, value)) return null; // Duplicate parameters are ambiguous.
        }
        return values;
    }

    internal static bool TryCallback(string request, int port, string expectedState, out string? code)
    {
        code = null;
        string[] lines = request.Split("\r\n", StringSplitOptions.None);
        string[] first = lines[0].Split(' ');
        if (first.Length != 3 || first[0] != "GET" ||
            first[2] is not ("HTTP/1.1" or "HTTP/1.0") ||
            !first[1].StartsWith("/oauth/callback?", StringComparison.Ordinal)) return false;
        string[] hosts = lines.Skip(1).Where(x => x.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (hosts.Length != 1 || hosts[0][5..].Trim() != $"127.0.0.1:{port}") return false;
        if (!Uri.TryCreate($"http://127.0.0.1:{port}" + first[1], UriKind.Absolute, out var callback) ||
            callback.AbsolutePath != "/oauth/callback" || callback.Fragment.Length != 0) return false;
        var values = ParseQuery(callback.Query);
        if (values is null || !values.TryGetValue("state", out string? state) ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expectedState),
                Encoding.UTF8.GetBytes(state))) return false;
        if (values.ContainsKey("error")) return !values.ContainsKey("code");
        if (!values.TryGetValue("code", out string? received) ||
            received is not { Length: > 0 and <= 2048 } || received.Any(char.IsControl)) return false;
        code = received;
        return true;
    }

    public async Task<string?> WaitAsync(string expectedState, string language, CancellationToken cancellation)
    {
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(cancellation);
            using var requestTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            requestTimeout.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                using var stream = client.GetStream();
                byte[] headers = new byte[MaxHeaders];
                int count = 0;
                bool complete = false;
                while (count < headers.Length)
                {
                    int read = await stream.ReadAsync(headers.AsMemory(count, 1), requestTimeout.Token);
                    if (read == 0) break;
                    count++;
                    if (count >= 4 && headers[count - 4] == 13 && headers[count - 3] == 10 &&
                        headers[count - 2] == 13 && headers[count - 1] == 10)
                    { complete = true; break; }
                }

                string? code = null;
                bool valid = complete && TryCallback(Encoding.ASCII.GetString(headers, 0, count),
                    Port, expectedState, out code);
                // Never echo the URL, provider errors, state or authorization code into HTML.
                string body = (valid, language) switch
                {
                    (true, "HE") => "אפשר לסגור את הלשונית ולחזור ל-Password Manager כדי להשלים את ההתחברות.",
                    (false, "HE") => "התגובה אינה תקינה. חזור ל-Password Manager.",
                    (true, "RU") => "Закройте вкладку и вернитесь в Password Manager, чтобы завершить вход.",
                    (false, "RU") => "Некорректный ответ. Вернитесь в Password Manager.",
                    (true, _) => "Return to Password Manager to finish signing in. You can close this tab.",
                    _ => "Invalid callback. Return to Password Manager."
                };
                byte[] content = Encoding.UTF8.GetBytes(body);
                string status = valid ? "200 OK" : "400 Bad Request";
                byte[] response = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n" +
                    $"Content-Length: {content.Length}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n" +
                    "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n");
                try
                {
                    await stream.WriteAsync(response, requestTimeout.Token);
                    await stream.WriteAsync(content, requestTimeout.Token);
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
                if (valid) return code; // null = provider declined/cancelled.
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException)
            {
                cancellation.ThrowIfCancellationRequested();
                // Ignore slow or unrelated localhost requests; keep waiting for the valid callback.
            }
        }
    }
}
