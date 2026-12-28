using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Google.Apis.Auth;

// OAuth state is deliberately separate from the password-manager session and vault.
internal sealed record GoogleFlow(string Handle, string State, string Nonce, string Verifier,
    string RedirectUri, DateTimeOffset ExpiresAt);
internal sealed record GoogleStart(string Handle, string State, string Url);
internal sealed record GoogleIdentity(string Subject, string Email);

internal sealed class GoogleOAuth
{
    public const string PasswordlessMarker = "oauth-only";
    private const int MaxPending = 128;
    private readonly string? clientId, clientSecret;
    private readonly object gate = new();
    private readonly TimeProvider clock;
    private readonly Dictionary<string, GoogleFlow> pending = new(StringComparer.Ordinal);
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(12),
        MaxResponseContentBufferSize = 128 * 1024
    };

    public GoogleOAuth(string? clientId, string? clientSecret, TimeProvider? clock = null)
    {
        this.clock = clock ?? TimeProvider.System;
        this.clientId = clientId?.Trim();
        this.clientSecret = clientSecret?.Trim();
    }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(clientId) &&
        clientId.EndsWith(".apps.googleusercontent.com", StringComparison.Ordinal) &&
        !string.IsNullOrWhiteSpace(clientSecret);

    internal static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static string Challenge(string verifier) =>
        Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    internal static string RandomValue() => Base64Url(RandomNumberGenerator.GetBytes(32));

    public GoogleStart? Begin(int port)
    {
        if (!IsConfigured || port is < 1024 or > 65535) return null;

        // Construct the redirect here. Never accept an arbitrary redirect/host from the client.
        var flow = new GoogleFlow(RandomValue(), RandomValue(), RandomValue(), RandomValue(),
            $"http://127.0.0.1:{port}/oauth/callback", clock.GetUtcNow().AddMinutes(5));
        lock (gate)
        {
            foreach (string key in pending.Where(x => x.Value.ExpiresAt <= clock.GetUtcNow())
                         .Select(x => x.Key).ToArray())
                pending.Remove(key);
            if (pending.Count >= MaxPending) return null;
            pending.Add(flow.Handle, flow);
        }

        var fields = new Dictionary<string, string>
        {
            ["client_id"] = clientId!,
            ["redirect_uri"] = flow.RedirectUri,
            ["response_type"] = "code",
            ["scope"] = "openid email",
            ["code_challenge"] = Challenge(flow.Verifier),
            ["code_challenge_method"] = "S256",
            ["state"] = flow.State,
            ["nonce"] = flow.Nonce,
            ["prompt"] = "select_account",
            ["access_type"] = "online"
        };
        string url = "https://accounts.google.com/o/oauth2/v2/auth?" +
            string.Join("&", fields.Select(x => Uri.EscapeDataString(x.Key) + "=" + Uri.EscapeDataString(x.Value)));
        // Handle is a separate secret. It never appears in the browser URL.
        return new GoogleStart(flow.Handle, flow.State, url);
    }

    public GoogleFlow? Take(string? handle, string? state)
    {
        if (handle is not { Length: 43 } || state is not { Length: 43 }) return null;
        lock (gate)
        {
            if (!pending.TryGetValue(handle, out var flow)) return null;
            if (flow.ExpiresAt <= clock.GetUtcNow()) { pending.Remove(handle); return null; }
            if (!Same(flow.State, state)) return null;
            pending.Remove(handle); // Consume before exchanging the code; never allow replay.
            return flow;
        }
    }

    public void Cancel(string? handle)
    {
        if (handle is not { Length: 43 }) return;
        lock (gate) pending.Remove(handle);
    }

    internal static bool Same(string expected, string? supplied) =>
        supplied is not null && CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(supplied));

    public async Task<GoogleIdentity?> ExchangeAsync(GoogleFlow flow, string? code, CancellationToken ct)
    {
        if (!IsConfigured || code is not { Length: > 0 and <= 2048 } ||
            code.Any(char.IsControl)) return null;
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["code"] = code,
            ["client_id"] = clientId!,
            ["client_secret"] = clientSecret!,
            ["redirect_uri"] = flow.RedirectUri,
            ["grant_type"] = "authorization_code",
            ["code_verifier"] = flow.Verifier
        });
        using var response = await Http.PostAsync("https://oauth2.googleapis.com/token", form, ct);
        if (response.StatusCode != HttpStatusCode.OK) return null;
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        if (!json.RootElement.TryGetProperty("id_token", out var tokenElement) ||
            tokenElement.ValueKind != JsonValueKind.String) return null;
        string? token = tokenElement.GetString();
        if (token is not { Length: > 0 and <= 16384 }) return null;

        // Google's library verifies the signature, allowed issuer, audience and time claims.
        // Never accept a decoded-but-unverified JWT, or a Google access token, as identity.
        var claims = await GoogleJsonWebSignature.ValidateAsync(token,
            new GoogleJsonWebSignature.ValidationSettings { Audience = new[] { clientId! } })
            .WaitAsync(ct);
        // Check the nonce in the signed payload only AFTER library validation.
        string[] segments = token.Split('.');
        if (segments.Length != 3) return null;
        string encoded = segments[1].Replace('-', '+').Replace('_', '/');
        encoded = encoded.PadRight((encoded.Length + 3) / 4 * 4, '=');
        using var payload = JsonDocument.Parse(Convert.FromBase64String(encoded));
        if (!payload.RootElement.TryGetProperty("nonce", out var nonce) ||
            nonce.ValueKind != JsonValueKind.String || !Same(flow.Nonce, nonce.GetString())) return null;
        if (payload.RootElement.TryGetProperty("azp", out var azp) &&
            (azp.ValueKind != JsonValueKind.String || azp.GetString() != clientId)) return null;
        if (claims.Subject is not { Length: > 0 and <= 255 } || claims.Subject.Any(char.IsControl) ||
            claims.EmailVerified != true || string.IsNullOrWhiteSpace(claims.Email)) return null;
        // No Google tokens are stored or returned to the desktop.
        return new GoogleIdentity(claims.Subject, claims.Email.Trim().ToLowerInvariant());
    }
}
