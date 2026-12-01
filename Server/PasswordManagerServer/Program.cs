using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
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
const int maxAttempts = 5;
TimeSpan codeLifetime = TimeSpan.FromMinutes(10);
TimeSpan resendDelay = TimeSpan.FromSeconds(60);

await InitializeSchema();
using Socket listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
listener.Bind(new IPEndPoint(IPAddress.Loopback, port));
listener.Listen(10);
Console.WriteLine("TCP Server v1.7.0 started on 127.0.0.1:5000");

while (true)
{
    Socket client = await listener.AcceptAsync();
    _ = Task.Run(async () =>
    {
        using (client)
        {
            try
            {
                using var stream = new NetworkStream(client, ownsSocket: false);
                using var reader = new StreamReader(stream, Encoding.UTF8);
                using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
                string? json = await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
                string result = "invalidRequest";
                if (json is not null && json.Length < 16000)
                {
                    var request = JsonSerializer.Deserialize<TcpRequest>(json);
                    if (request is not null) result = await ProcessRequest(request);
                }
                await writer.WriteLineAsync(result);
            }
            catch (Exception ex)
            {
                // Never log passwords, verification codes, raw requests, or connection secrets.
                Console.Error.WriteLine($"TCP request failed: {ex.GetType().Name}");
            }
        }
    });
}

async Task InitializeSchema()
{
    const string sql = """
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

static string HashPassword(string password) => Convert.ToHexString(
    SHA256.HashData(Encoding.UTF8.GetBytes(password)));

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
        "LOGIN" => await Login(req),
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
    if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password)) return "emptyFields";
    await using var db = await OpenDb();
    const string sql = "SELECT COUNT(*) FROM users WHERE username = @u AND password_hash = @h";
    await using var cmd = new NpgsqlCommand(sql, db);
    cmd.Parameters.AddWithValue("u", req.Username);
    cmd.Parameters.AddWithValue("h", HashPassword(req.Password));
    long count = (long)(await cmd.ExecuteScalarAsync() ?? 0L);
    return count == 1 ? "loginSuccess" : "invalidLogin";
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
    if (string.IsNullOrEmpty(req.Password) || req.Password.Length < 8) return "weakPassword";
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
    if (!await UserExists(db, email)) return "resetRequested";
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
    if ((req.Password ?? "").Length < 8) return "weakPassword";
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
        "UPDATE users SET password_hash=@h WHERE lower(email)=@e", db, tx);
    change.Parameters.AddWithValue("h", HashPassword(req.Password ?? ""));
    change.Parameters.AddWithValue("e", email);
    if (await change.ExecuteNonQueryAsync() < 1) return "invalidRequest";
    await tx.CommitAsync();
    return "passwordReset";
}

record TcpRequest(string Command, string Username, string Email, string Password, string Code = "");
