using System.Collections.Generic;
using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Npgsql;

// The server continues to use the existing PostgreSQL connection string.
var configuration = new ConfigurationBuilder().AddUserSecrets<Program>().Build();
string connectionString = configuration.GetConnectionString("PostgreSQL")
    ?? throw new InvalidOperationException("PostgreSQL connection string not found in User Secrets.");

const int port = 5000;
const int maxRequestBytes = 8192;
var loginLimiter = new LoginAttemptLimiter();
var googleOAuth = new GoogleOAuth(configuration["OAuth:Google:ClientId"], configuration["OAuth:Google:ClientSecret"]);
using var tlsCertificate = TlsCertificateLoader.Load(configuration["Tls:CertificateThumbprint"]);
const int maxAttempts = 5;
TimeSpan codeLifetime = TimeSpan.FromMinutes(10);
TimeSpan resendDelay = TimeSpan.FromSeconds(60);

await InitializeSchema();
using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
listener.Bind(new IPEndPoint(IPAddress.Loopback, port));
listener.Listen(10);
Console.WriteLine("TCP Server v1.10.0-alpha.1 (TLS + Encrypted Vault + Google OAuth) started on 127.0.0.1:5000");

// The existing custom TCP Socket remains the transport. TLS is layered on top.
using var clientSlots = new SemaphoreSlim(32);
while (true)
{
    await clientSlots.WaitAsync();
    Socket client;
    try { client = await listener.AcceptAsync(); }
    catch { clientSlots.Release(); throw; }
    _ = Task.Run(async () =>
    {
        using (client)
        {
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                using var transport = new NetworkStream(client, ownsSocket: false);
                using var tls = new SslStream(transport, leaveInnerStreamOpen: false);
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = tlsCertificate,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }, deadline.Token);
                string? json = await ReadRequestLineAsync(tls, deadline.Token);
                string result = "invalidRequest";
                if (json is not null)
                {
                    TcpRequest? request = JsonSerializer.Deserialize<TcpRequest>(json);
                    if (request is not null) result = await ProcessRequest(request);
                }
                using var writer = new StreamWriter(tls, new UTF8Encoding(false), 1024, leaveOpen: true)
                { AutoFlush = true };
                await writer.WriteLineAsync(result).WaitAsync(deadline.Token);
            }
            catch (Exception ex)
            {
                // Do not log raw JSON, passwords, tokens, mail codes, or DB secrets.
                Console.Error.WriteLine($"TCP request failed: {ex.GetType().Name}");
            }
            finally { clientSlots.Release(); }
        }
    });
}

async Task<string?> ReadRequestLineAsync(Stream stream, CancellationToken ct)
{
    using var buffer = new MemoryStream();
    byte[] singleByte = new byte[1];
    while (true)
    {
        int bytes = await stream.ReadAsync(singleByte.AsMemory(0, 1), ct);
        if (bytes == 0) return buffer.Length == 0 ? null : throw new InvalidDataException("Incomplete message.");
        if (singleByte[0] == (byte)'\n') break;
        if (buffer.Length >= maxRequestBytes) throw new InvalidDataException("TCP message too large.");
        buffer.WriteByte(singleByte[0]);
    }
    byte[] payload = buffer.ToArray();
    if (payload.Length > 0 && payload[^1] == (byte)'\r')
        Array.Resize(ref payload, payload.Length - 1);
    return new UTF8Encoding(false, true).GetString(payload);
}

async Task InitializeSchema()
{
    const string sql = """
        CREATE TABLE IF NOT EXISTS oauth_accounts (
            provider TEXT NOT NULL,
            provider_user_id TEXT NOT NULL,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY(provider, provider_user_id),
            UNIQUE(provider, username)
        );
        CREATE TABLE IF NOT EXISTS pending_registrations (
            email TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            email TEXT PRIMARY KEY,
            code_hash TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS vault_profiles (
            username TEXT PRIMARY KEY,
            salt TEXT NOT NULL,
            master_envelope TEXT NOT NULL,
            recovery_envelope TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE IF NOT EXISTS vault_entries (
            username TEXT NOT NULL,
            id UUID NOT NULL,
            blob TEXT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY(username,id)
        );
        """;
    await using var db = await OpenDb();
    await using var command = new NpgsqlCommand(sql, db);
    await command.ExecuteNonQueryAsync();
}

async Task<NpgsqlConnection> OpenDb()
{
    var db = new NpgsqlConnection(connectionString);
    await db.OpenAsync();
    return db;
}

// New accounts use salted PBKDF2. Old SHA-256 accounts are upgraded after successful Login.
static string HashPassword(string password) => PasswordHashing.Hash(password);

static bool IsValidEmail(string? value)
{
    return value is { Length: <= 254 } && MailAddress.TryCreate(value, out var address) &&
           string.Equals(address.Address, value, StringComparison.OrdinalIgnoreCase) &&
           Regex.IsMatch(value, @"^[^\s@]+@[^\s@]+\.[^\s@]+$");
}

bool IsMailReady() =>
    !string.IsNullOrWhiteSpace(configuration["Smtp:Host"]) &&
    !string.IsNullOrWhiteSpace(configuration["Smtp:Username"]) &&
    !string.IsNullOrWhiteSpace(configuration["Smtp:Password"]) &&
    !string.IsNullOrWhiteSpace(configuration["Smtp:From"]) &&
    (configuration["Verification:HmacKey"]?.Length ?? 0) >= 32;

string CodeHash(string purpose, string email, string code)
{
    byte[] key = Encoding.UTF8.GetBytes(configuration["Verification:HmacKey"]
        ?? throw new InvalidOperationException("Verification HMAC key is missing."));
    byte[] value = Encoding.UTF8.GetBytes($"{purpose}:{email}:{code}");
    return Convert.ToHexString(HMACSHA256.HashData(key, value));
}

static string MakeCode() => RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");

async Task<bool> SendCodeEmail(string email, string code, string purpose)
{
    try
    {
        string host = configuration["Smtp:Host"]!;
        int port = int.TryParse(configuration["Smtp:Port"], out int parsed) ? parsed : 587;
        using var smtp = new SmtpClient(host, port)
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(configuration["Smtp:Username"], configuration["Smtp:Password"]),
            DeliveryMethod = SmtpDeliveryMethod.Network
        };
        using var message = new MailMessage(configuration["Smtp:From"]!, email)
        {
            Subject = purpose == "register" ? "Password Manager: verify your email" : "Password Manager: reset your password",
            Body = $"Your one-time code is: {code}\n\nIt expires in 10 minutes. If you did not request this, ignore this email.",
            IsBodyHtml = false
        };
        await smtp.SendMailAsync(message).WaitAsync(TimeSpan.FromSeconds(25));
        return true;
    }
    catch (Exception ex) when (ex is SmtpException or ArgumentException or InvalidOperationException or TimeoutException)
    {
        Console.Error.WriteLine($"Email delivery failed: {ex.GetType().Name}");
        if (ex is SmtpException smtpError)
        {
            Console.Error.WriteLine($"SMTP status: {smtpError.StatusCode}");
        }
        Console.Error.WriteLine($"SMTP details: {ex.Message}");
        if (ex.InnerException is not null)
        {
            Console.Error.WriteLine($"SMTP inner error: {ex.InnerException.GetType().Name}: {ex.InnerException.Message}");
        }
        return false;
    }
}

async Task<string> ProcessRequest(TcpRequest req)
{
    // Never trust data coming from the UI or console client.
    return req.Command switch
    {
        "VAULT_PROFILE" => await VaultProfileRequest(req),
        "VAULT_SETUP" => await VaultSetup(req),
        "VAULT_UPDATE_MASTER" => await VaultUpdateMaster(req),
        "VAULT_LIST" => await VaultList(req),
        "VAULT_PUT" => await VaultPut(req),
        "VAULT_DELETE" => await VaultDelete(req),
        "LOGIN" => await Login(req),
        "GOOGLE_BEGIN" => GoogleBegin(req),
        "GOOGLE_COMPLETE" => await GoogleComplete(req),
        "GOOGLE_CANCEL" => GoogleCancel(req),
        "LOGOUT" => await Logout(req),
        "VALIDATE_SESSION" => await ValidateSession(req),
        "REGISTER" => await Register(req),
        "VERIFY_EMAIL" => await VerifyEmail(req),
        "RESEND_VERIFY" => await ResendEmail(req),
        "REQUEST_RESET" => await RequestReset(req),
        "VERIFY_RESET" => await VerifyReset(req),
        "RESET_PASSWORD" => await ResetPassword(req),
        _ => "unknownCommand"
    };
}

async Task<string> Login(TcpRequest req)
{
    string username = (req.Username ?? "").Trim();
    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(req.Password)) return "emptyFields";
    if (username.Length > 64 || req.Password.Length > 1024) return "invalidLogin";
    if (loginLimiter.IsBlocked(username)) return "tooManyLoginAttempts";
    await using var db = await OpenDb();
    await using var cmd = new NpgsqlCommand("SELECT password_hash FROM users WHERE username = @u", db);
    cmd.Parameters.AddWithValue("u", username);
    string? storedHash = (await cmd.ExecuteScalarAsync()) as string;
    bool valid = PasswordHashing.Verify(req.Password, storedHash, out bool legacy);
    if (!valid)
    {
        loginLimiter.Failure(username);
        return "invalidLogin";
    }
    loginLimiter.Success(username);
    if (legacy)
    {
        // Compare-and-swap: a concurrent password change cannot be overwritten.
        await using var migrate = new NpgsqlCommand(
            "UPDATE users SET password_hash=@new WHERE username=@u AND password_hash=@old", db);
        migrate.Parameters.AddWithValue("new", HashPassword(req.Password));
        migrate.Parameters.AddWithValue("u", username);
        migrate.Parameters.AddWithValue("old", storedHash!);
        if (await migrate.ExecuteNonQueryAsync() != 1) return "invalidLogin";
    }
    string token = SessionSecurity.NewToken();
    await using var session = new NpgsqlCommand(
        "INSERT INTO auth_sessions(token_hash,username,expires_at) VALUES(@h,@u,@exp)", db);
    session.Parameters.AddWithValue("h", SessionSecurity.TokenHash(token));
    session.Parameters.AddWithValue("u", username);
    session.Parameters.AddWithValue("exp", DateTime.UtcNow.AddMinutes(30));
    await session.ExecuteNonQueryAsync();
    // Token is sent only inside an authenticated TLS stream.
    return "loginSuccess|" + token;
}

string GoogleBegin(TcpRequest req)
{
    if (!googleOAuth.IsConfigured) return "googleNotConfigured";
    if (req.Offset is < 1024 or > 65535) return "invalidRequest";
    var start = googleOAuth.Begin(req.Offset);
    return start is null ? "googleBusy" : "googleStart|" + JsonSerializer.Serialize(start);
}

string GoogleCancel(TcpRequest req)
{
    googleOAuth.Cancel(req.ItemId);
    return "googleCancelled";
}

async Task<string> GoogleComplete(TcpRequest req)
{
    if (!googleOAuth.IsConfigured) return "googleNotConfigured";
    var flow = googleOAuth.Take(req.ItemId, req.Payload);
    if (flow is null) return "googleExpired";

    GoogleIdentity? identity;
    try
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        identity = await googleOAuth.ExchangeAsync(flow, req.Code, timeout.Token);
    }
    catch (Exception ex)
    {
        // Never include provider responses, authorization codes or ID tokens in logs.
        Console.Error.WriteLine($"Google OAuth failed: {ex.GetType().Name}");
        return "googleFailed";
    }
    if (identity is null || !IsValidEmail(identity.Email)) return "googleFailed";

    await using var db = await OpenDb();
    await using var tx = await db.BeginTransactionAsync();
    // Serialize creation against normal email verification and simultaneous OAuth callbacks.
    await using (var gate = new NpgsqlCommand("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE", db, tx))
        await gate.ExecuteNonQueryAsync();

    string? username;
    await using (var lookup = new NpgsqlCommand("""
        SELECT a.username FROM oauth_accounts a
        JOIN users u ON u.username = a.username
        WHERE a.provider='google' AND a.provider_user_id=@sub
        """, db, tx))
    {
        lookup.Parameters.AddWithValue("sub", identity.Subject);
        username = await lookup.ExecuteScalarAsync() as string;
    }

    if (username is null)
    {
        // Never auto-link an existing account based on an email claim.
        if (await UserExists(db, identity.Email)) return "googleAccountExists";
        username = "google_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        if (await UserExists(db, identity.Email, username)) return "googleFailed";

        // The marker cannot be verified by PasswordHashing.Verify, and no password is generated.
        // Password reset for OAuth-only accounts is disabled until an authenticated set-password flow exists.
        await using (var insert = new NpgsqlCommand(
            "INSERT INTO users(username,email,password_hash) VALUES(@u,@e,@h)", db, tx))
        {
            insert.Parameters.AddWithValue("u", username);
            insert.Parameters.AddWithValue("e", identity.Email);
            insert.Parameters.AddWithValue("h", GoogleOAuth.PasswordlessMarker);
            await insert.ExecuteNonQueryAsync();
        }
        await using (var link = new NpgsqlCommand("""
            INSERT INTO oauth_accounts(provider,provider_user_id,username,email)
            VALUES('google',@sub,@u,@e)
            """, db, tx))
        {
            link.Parameters.AddWithValue("sub", identity.Subject);
            link.Parameters.AddWithValue("u", username);
            link.Parameters.AddWithValue("e", identity.Email);
            await link.ExecuteNonQueryAsync();
        }
    }
    else
    {
        // A changed provider email does not change the user or reassign their vault.
        await using var update = new NpgsqlCommand("""
            UPDATE oauth_accounts SET last_login_at=NOW(), email=@e
            WHERE provider='google' AND provider_user_id=@sub
            """, db, tx);
        update.Parameters.AddWithValue("sub", identity.Subject);
        update.Parameters.AddWithValue("e", identity.Email);
        await update.ExecuteNonQueryAsync();
    }

    string token = SessionSecurity.NewToken();
    await using (var session = new NpgsqlCommand(
        "INSERT INTO auth_sessions(token_hash,username,expires_at) VALUES(@h,@u,@exp)", db, tx))
    {
        session.Parameters.AddWithValue("h", SessionSecurity.TokenHash(token));
        session.Parameters.AddWithValue("u", username);
        session.Parameters.AddWithValue("exp", DateTime.UtcNow.AddMinutes(30));
        await session.ExecuteNonQueryAsync();
    }
    await tx.CommitAsync();
    // Only the Password Manager session and authoritative username return over the pinned TLS channel.
    return "googleSuccess|" + JsonSerializer.Serialize(new { Token = token, Username = username });
}

async Task<string> ValidateSession(TcpRequest req)
{
    if (!SessionSecurity.IsValidToken(req.SessionToken)) return "sessionExpired";
    await using var db = await OpenDb();
    await using var cmd = new NpgsqlCommand(
        "SELECT COUNT(*) FROM auth_sessions WHERE token_hash=@h AND expires_at>NOW()", db);
    cmd.Parameters.AddWithValue("h", SessionSecurity.TokenHash(req.SessionToken));
    return (long)(await cmd.ExecuteScalarAsync() ?? 0L) == 1 ? "sessionValid" : "sessionExpired";
}

async Task<string> Logout(TcpRequest req)
{
    if (!SessionSecurity.IsValidToken(req.SessionToken)) return "loggedOut";
    await using var db = await OpenDb();
    await using var cmd = new NpgsqlCommand("DELETE FROM auth_sessions WHERE token_hash=@h", db);
    cmd.Parameters.AddWithValue("h", SessionSecurity.TokenHash(req.SessionToken));
    await cmd.ExecuteNonQueryAsync();
    return "loggedOut";
}

async Task<bool> UserExists(NpgsqlConnection db, string email, string? username = null)
{
    const string sql = "SELECT COUNT(*) FROM users WHERE lower(email) = @e OR username = @u";
    await using var cmd = new NpgsqlCommand(sql, db);
    cmd.Parameters.AddWithValue("e", email);
    cmd.Parameters.AddWithValue("u", username ?? "");
    return (long)(await cmd.ExecuteScalarAsync() ?? 0L) > 0;
}

async Task<bool> IsCooldown(NpgsqlConnection db, string table, string email)
{
    // table is a fixed internal identifier, never taken from user input.
    await using var cmd = new NpgsqlCommand($"SELECT last_sent_at FROM {table} WHERE email = @e", db);
    cmd.Parameters.AddWithValue("e", email);
    object? last = await cmd.ExecuteScalarAsync();
    return last is DateTime date && DateTime.UtcNow - date < resendDelay;
}

async Task<string> Register(TcpRequest req)
{
    string email = (req.Email ?? "").Trim().ToLowerInvariant();
    string username = (req.Username ?? "").Trim();
    if (!IsValidEmail(email)) return "invalidEmail";
    if (!Regex.IsMatch(username, @"^[A-Za-z0-9_.-]{3,64}$")) return "invalidUsername";
    if (string.IsNullOrEmpty(req.Password) || req.Password.Length < 8 || req.Password.Length > 1024) return "weakPassword";
    if (!IsMailReady()) return "emailNotConfigured";
    await using var db = await OpenDb();
    if (await UserExists(db, email, username)) return "userAlreadyExists";
    if (await IsCooldown(db, "pending_registrations", email)) return "tooManyRequests";
    string code = MakeCode();
    if (!await SendCodeEmail(email, code, "register")) return "emailSendFailed";
    const string sql = """
        INSERT INTO pending_registrations
        (email, username, password_hash, code_hash, expires_at, attempts, last_sent_at)
        VALUES (@e, @u, @h, @c, @exp, 0, NOW())
        ON CONFLICT(email) DO UPDATE SET
        username = excluded.username, password_hash = excluded.password_hash,
        code_hash = excluded.code_hash, expires_at = excluded.expires_at,
        attempts = 0, last_sent_at = NOW()
        """;
    await using var cmd = new NpgsqlCommand(sql, db);
    cmd.Parameters.AddWithValue("e", email);
    cmd.Parameters.AddWithValue("u", username);
    cmd.Parameters.AddWithValue("h", HashPassword(req.Password));
    cmd.Parameters.AddWithValue("c", CodeHash("register", email, code));
    cmd.Parameters.AddWithValue("exp", DateTime.UtcNow.Add(codeLifetime));
    await cmd.ExecuteNonQueryAsync();
    return "verificationRequired";
}

async Task<string> ResendEmail(TcpRequest req)
{
    string email = (req.Email ?? "").Trim().ToLowerInvariant();
    if (!IsValidEmail(email)) return "invalidEmail";
    if (!IsMailReady()) return "emailNotConfigured";
    await using var db = await OpenDb();
    if (await IsCooldown(db, "pending_registrations", email)) return "tooManyRequests";
    await using var find = new NpgsqlCommand("SELECT COUNT(*) FROM pending_registrations WHERE email = @e", db);
    find.Parameters.AddWithValue("e", email);
    if ((long)(await find.ExecuteScalarAsync() ?? 0L) == 0) return "codeExpired";
    string code = MakeCode();
    if (!await SendCodeEmail(email, code, "register")) return "emailSendFailed";
    await using var cmd = new NpgsqlCommand("""
        UPDATE pending_registrations SET code_hash=@c, expires_at=@exp, attempts=0, last_sent_at=NOW()
        WHERE email=@e
        """, db);
    cmd.Parameters.AddWithValue("c", CodeHash("register", email, code));
    cmd.Parameters.AddWithValue("exp", DateTime.UtcNow.Add(codeLifetime));
    cmd.Parameters.AddWithValue("e", email);
    await cmd.ExecuteNonQueryAsync();
    return "verificationRequired";
}

async Task<string> CheckCode(NpgsqlConnection db, string table, string purpose, string email, string code)
{
    if (!Regex.IsMatch(code ?? "", @"^[0-9]{6}$")) return "invalidCode";
    await using var cmd = new NpgsqlCommand($"SELECT code_hash, expires_at, attempts FROM {table} WHERE email=@e", db);
    cmd.Parameters.AddWithValue("e", email);
    string? stored = null;
    DateTime expires = default;
    int attempts = 0;
    await using (var reader = await cmd.ExecuteReaderAsync())
    {
        if (!await reader.ReadAsync()) return "codeExpired";
        stored = reader.GetString(0);
        expires = reader.GetDateTime(1);
        attempts = reader.GetInt32(2);
    }
    if (DateTime.UtcNow >= expires) return "codeExpired";
    if (attempts >= maxAttempts) return "tooManyAttempts";
    byte[] wanted = Convert.FromHexString(CodeHash(purpose, email, code ?? ""));
    byte[] actual = Convert.FromHexString(stored);
    if (CryptographicOperations.FixedTimeEquals(wanted, actual)) return "codeValid";
    await using var update = new NpgsqlCommand($"UPDATE {table} SET attempts=attempts+1 WHERE email=@e", db);
    update.Parameters.AddWithValue("e", email);
    await update.ExecuteNonQueryAsync();
    return "invalidCode";
}

async Task<string> VerifyEmail(TcpRequest req)
{
    string email = (req.Email ?? "").Trim().ToLowerInvariant();
    await using var db = await OpenDb();
    string checkedCode = await CheckCode(db, "pending_registrations", "register", email, req.Code ?? "");
    if (checkedCode != "codeValid") return checkedCode;
    await using var tx = await db.BeginTransactionAsync();
    const string sql = """
        DELETE FROM pending_registrations WHERE email=@e AND code_hash=@h
        AND expires_at>NOW() AND attempts<5
        RETURNING username, password_hash
        """;
    string? name = null, passwordHash = null;
    await using (var del = new NpgsqlCommand(sql, db, tx))
    {
        del.Parameters.AddWithValue("e", email);
        del.Parameters.AddWithValue("h", CodeHash("register", email, req.Code ?? ""));
        await using var reader = await del.ExecuteReaderAsync();
        if (await reader.ReadAsync()) { name = reader.GetString(0); passwordHash = reader.GetString(1); }
    }
    if (name is null || passwordHash is null) return "codeExpired";
    await using (var gate = new NpgsqlCommand("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE", db, tx))
        await gate.ExecuteNonQueryAsync();
    if (await UserExists(db, email, name)) return "userAlreadyExists";
    await using var insert = new NpgsqlCommand(
        "INSERT INTO users(username, email, password_hash) VALUES(@u,@e,@h)", db, tx);
    insert.Parameters.AddWithValue("u", name);
    insert.Parameters.AddWithValue("e", email);
    insert.Parameters.AddWithValue("h", passwordHash);
    await insert.ExecuteNonQueryAsync();
    await tx.CommitAsync();
    return "emailVerified";
}

async Task<string> RequestReset(TcpRequest req)
{
    string email = (req.Email ?? "").Trim().ToLowerInvariant();
    if (!IsValidEmail(email)) return "invalidEmail";
    if (!IsMailReady()) return "emailNotConfigured";
    await using var db = await OpenDb();
    // The response does not disclose whether an account exists.
    await using (var eligible = new NpgsqlCommand(
        "SELECT COUNT(*) FROM users WHERE lower(email)=@e AND password_hash<>@marker", db))
    {
        eligible.Parameters.AddWithValue("e", email);
        eligible.Parameters.AddWithValue("marker", GoogleOAuth.PasswordlessMarker);
        if ((long)(await eligible.ExecuteScalarAsync() ?? 0L) != 1) return "resetRequested";
    }
    if (await IsCooldown(db, "password_reset_tokens", email)) return "resetRequested";
    string code = MakeCode();
    if (!await SendCodeEmail(email, code, "reset")) return "emailSendFailed";
    const string sql = """
        INSERT INTO password_reset_tokens(email,code_hash,expires_at,attempts,last_sent_at)
        VALUES(@e,@h,@exp,0,NOW())
        ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,
        expires_at=excluded.expires_at, attempts=0, last_sent_at=NOW()
        """;
    await using var cmd = new NpgsqlCommand(sql, db);
    cmd.Parameters.AddWithValue("e", email);
    cmd.Parameters.AddWithValue("h", CodeHash("reset", email, code));
    cmd.Parameters.AddWithValue("exp", DateTime.UtcNow.Add(codeLifetime));
    await cmd.ExecuteNonQueryAsync();
    return "resetRequested";
}

async Task<string> VerifyReset(TcpRequest req)
{
    string email = (req.Email ?? "").Trim().ToLowerInvariant();
    await using var db = await OpenDb();
    return await CheckCode(db, "password_reset_tokens", "reset", email, req.Code ?? "");
}

async Task<string> ResetPassword(TcpRequest req)
{
    string email = (req.Email ?? "").Trim().ToLowerInvariant();
    if ((req.Password ?? "").Length < 8 || (req.Password ?? "").Length > 1024) return "weakPassword";
    await using var db = await OpenDb();
    string checkedCode = await CheckCode(db, "password_reset_tokens", "reset", email, req.Code ?? "");
    if (checkedCode != "codeValid") return checkedCode;
    await using var tx = await db.BeginTransactionAsync();
    await using var remove = new NpgsqlCommand("""
        DELETE FROM password_reset_tokens WHERE email=@e AND code_hash=@c
        AND expires_at>NOW() AND attempts<5
        """, db, tx);
    remove.Parameters.AddWithValue("e", email);
    remove.Parameters.AddWithValue("c", CodeHash("reset", email, req.Code ?? ""));
    if (await remove.ExecuteNonQueryAsync() != 1) return "codeExpired";
    await using var change = new NpgsqlCommand(
        "UPDATE users SET password_hash=@h WHERE lower(email)=@e AND password_hash<>@marker", db, tx);
    change.Parameters.AddWithValue("marker", GoogleOAuth.PasswordlessMarker);
    change.Parameters.AddWithValue("h", HashPassword(req.Password ?? ""));
    change.Parameters.AddWithValue("e", email);
    if (await change.ExecuteNonQueryAsync() != 1) return "invalidRequest";
    await using var revoke = new NpgsqlCommand(
        "DELETE FROM auth_sessions WHERE username IN (SELECT username FROM users WHERE lower(email)=@e)", db, tx);
    revoke.Parameters.AddWithValue("e", email);
    await revoke.ExecuteNonQueryAsync();
    await tx.CommitAsync();
    return "passwordReset";
}

// Tenant isolation: for every vault command the owner comes from the SESSION,
// not from request.Username or from an ID that the caller can alter.
async Task<string?> GetSessionUsername(NpgsqlConnection db, string? token)
{
    if (!SessionSecurity.IsValidToken(token)) return null;
    await using var cmd = new NpgsqlCommand(
        "SELECT username FROM auth_sessions WHERE token_hash=@h AND expires_at>NOW()", db);
    cmd.Parameters.AddWithValue("h", SessionSecurity.TokenHash(token!));
    return (await cmd.ExecuteScalarAsync()) as string;
}

static bool IsSmallBase64(string? input, int min, int max)
{
    if (input is null || input.Length < min || input.Length > max) return false;
    try { Convert.FromBase64String(input); return true; }
    catch (FormatException) { return false; }
}

static bool ValidProfile(VaultProfileData? p) => p is not null &&
    IsSmallBase64(p.Salt, 24, 24) && Convert.FromBase64String(p.Salt).Length == 16 &&
    IsSmallBase64(p.MasterEnvelope, 80, 120) &&
    IsSmallBase64(p.RecoveryEnvelope, 80, 120);

async Task<string> VaultProfileRequest(TcpRequest req)
{
    await using var db = await OpenDb();
    string? user = await GetSessionUsername(db, req.SessionToken);
    if (user is null) return "sessionExpired";
    await using var cmd = new NpgsqlCommand(
        "SELECT salt,master_envelope,recovery_envelope FROM vault_profiles WHERE username=@u", db);
    cmd.Parameters.AddWithValue("u", user);
    await using var reader = await cmd.ExecuteReaderAsync();
    if (!await reader.ReadAsync()) return "vaultNotSetup";
    return "vaultProfile|" + JsonSerializer.Serialize(new VaultProfileData(
        reader.GetString(0), reader.GetString(1), reader.GetString(2)));
}

async Task<string> VaultSetup(TcpRequest req)
{
    VaultProfileData? p;
    try { p = JsonSerializer.Deserialize<VaultProfileData>(req.Payload ?? ""); }
    catch (JsonException) { return "invalidRequest"; }
    if (!ValidProfile(p)) return "invalidRequest";
    await using var db = await OpenDb();
    string? user = await GetSessionUsername(db, req.SessionToken);
    if (user is null) return "sessionExpired";
    await using var cmd = new NpgsqlCommand("""
        INSERT INTO vault_profiles(username,salt,master_envelope,recovery_envelope)
        VALUES(@u,@salt,@master,@recovery) ON CONFLICT(username) DO NOTHING
        """, db);
    cmd.Parameters.AddWithValue("u", user);
    cmd.Parameters.AddWithValue("salt", p!.Salt);
    cmd.Parameters.AddWithValue("master", p.MasterEnvelope);
    cmd.Parameters.AddWithValue("recovery", p.RecoveryEnvelope);
    return await cmd.ExecuteNonQueryAsync() == 1 ? "vaultSetup" : "vaultAlreadySetup";
}

async Task<string> VaultUpdateMaster(TcpRequest req)
{
    VaultMasterData? p;
    try { p = JsonSerializer.Deserialize<VaultMasterData>(req.Payload ?? ""); }
    catch (JsonException) { return "invalidRequest"; }
    if (p is null || !IsSmallBase64(p.Salt, 24, 24) ||
        Convert.FromBase64String(p.Salt).Length != 16 ||
        !IsSmallBase64(p.MasterEnvelope, 80, 120)) return "invalidRequest";
    await using var db = await OpenDb();
    string? user = await GetSessionUsername(db, req.SessionToken);
    if (user is null) return "sessionExpired";
    await using var cmd = new NpgsqlCommand(
        "UPDATE vault_profiles SET salt=@salt,master_envelope=@master WHERE username=@u", db);
    cmd.Parameters.AddWithValue("salt", p.Salt);
    cmd.Parameters.AddWithValue("master", p.MasterEnvelope);
    cmd.Parameters.AddWithValue("u", user);
    return await cmd.ExecuteNonQueryAsync() == 1 ? "vaultMasterUpdated" : "vaultNotSetup";
}

async Task<string> VaultList(TcpRequest req)
{
    if (req.Offset < 0 || req.Offset > 10000) return "invalidRequest";
    await using var db = await OpenDb();
    string? user = await GetSessionUsername(db, req.SessionToken);
    if (user is null) return "sessionExpired";
    await using var cmd = new NpgsqlCommand("""
        SELECT id,blob FROM vault_entries WHERE username=@u ORDER BY id LIMIT 50 OFFSET @offset
        """, db);
    cmd.Parameters.AddWithValue("u", user);
    cmd.Parameters.AddWithValue("offset", req.Offset);
    var list = new List<VaultRow>();
    await using var reader = await cmd.ExecuteReaderAsync();
    while (await reader.ReadAsync()) list.Add(new VaultRow(reader.GetGuid(0), reader.GetString(1)));
    return "vaultItems|" + JsonSerializer.Serialize(list);
}

async Task<string> VaultPut(TcpRequest req)
{
    if (!Guid.TryParse(req.ItemId, out Guid id) || id == Guid.Empty ||
        !IsSmallBase64(req.Payload, 48, 5500)) return "invalidRequest";
    await using var db = await OpenDb();
    string? user = await GetSessionUsername(db, req.SessionToken);
    if (user is null) return "sessionExpired";
    await using var cmd = new NpgsqlCommand("""
        INSERT INTO vault_entries(username,id,blob) VALUES(@u,@id,@blob)
        ON CONFLICT(username,id) DO UPDATE SET blob=excluded.blob,updated_at=NOW()
        """, db);
    cmd.Parameters.AddWithValue("u", user);
    cmd.Parameters.AddWithValue("id", id);
    cmd.Parameters.AddWithValue("blob", req.Payload);
    await cmd.ExecuteNonQueryAsync();
    return "vaultSaved";
}

async Task<string> VaultDelete(TcpRequest req)
{
    if (!Guid.TryParse(req.ItemId, out Guid id) || id == Guid.Empty) return "invalidRequest";
    await using var db = await OpenDb();
    string? user = await GetSessionUsername(db, req.SessionToken);
    if (user is null) return "sessionExpired";
    await using var cmd = new NpgsqlCommand(
        "DELETE FROM vault_entries WHERE username=@u AND id=@id", db);
    cmd.Parameters.AddWithValue("u", user);
    cmd.Parameters.AddWithValue("id", id);
    await cmd.ExecuteNonQueryAsync();
    return "vaultDeleted";
}

record VaultProfileData(string Salt, string MasterEnvelope, string RecoveryEnvelope);
record VaultMasterData(string Salt, string MasterEnvelope);
record VaultRow(Guid Id, string Blob);
record TcpRequest(string Command, string Username, string Email, string Password,
    string Code = "", string SessionToken = "", string ItemId = "", string Payload = "", int Offset = 0);
