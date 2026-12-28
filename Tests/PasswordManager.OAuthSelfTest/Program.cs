using PasswordManager.ClientCore;
using System.Net;
using System.Net.Sockets;
using System.Text;

static void Check(bool condition, string name)
{
    if (!condition) throw new Exception("FAIL: " + name);
    Console.WriteLine("PASS: " + name);
}

var clock = new TestClock();
var oauth = new GoogleOAuth("test.apps.googleusercontent.com", "dummy-test-value", clock);
Check(!new GoogleOAuth(null, null).IsConfigured, "missing credentials fail closed");
Check(oauth.Begin(0) is null && oauth.Begin(65536) is null, "invalid callback ports rejected");
Check(GoogleOAuth.Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") ==
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "RFC 7636 S256 vector");

var start = oauth.Begin(43123)!;
var uri = new Uri(start.Url);
var query = GoogleLoopback.ParseQuery(uri.Query)!;
Check(uri.Scheme == "https" && uri.Host == "accounts.google.com", "official Google endpoint");
Check(query["redirect_uri"] == "http://127.0.0.1:43123/oauth/callback" &&
    query["scope"] == "openid email" && query["code_challenge_method"] == "S256", "minimal scopes and local redirect");
Check(!start.Url.Contains(start.Handle) && !start.Url.Contains("dummy-test-value"), "handle and secret absent from URL");
Check(oauth.Take(start.Handle, new string('a', 43)) is null, "incorrect state rejected");
var flow = oauth.Take(start.Handle, start.State)!;
Check(flow is not null && query["nonce"] == flow.Nonce &&
    query["code_challenge"] == GoogleOAuth.Challenge(flow.Verifier), "state, nonce and PKCE bound together");
Check(oauth.Take(start.Handle, start.State) is null, "replay rejected");
var canceled = oauth.Begin(43123)!;
oauth.Cancel(canceled.Handle);
Check(oauth.Take(canceled.Handle, canceled.State) is null, "cancelled flow rejected");
var expired = oauth.Begin(43123)!;
clock.Now = clock.Now.AddMinutes(6);
Check(oauth.Take(expired.Handle, expired.State) is null, "expired flow rejected");
var bounded = new GoogleOAuth("test.apps.googleusercontent.com", "dummy-test-value", clock);
for (int i = 0; i < 128; i++) if (bounded.Begin(43123) is null) throw new Exception("unexpected limit");
Check(bounded.Begin(43123) is null, "pending flow limit");
clock.Now = clock.Now.AddMinutes(6);
Check(bounded.Begin(43123) is not null, "expired slots reclaimed");
Check(!PasswordHashing.Verify("oauth-only", GoogleOAuth.PasswordlessMarker, out _), "OAuth-only marker never authenticates as password");

const string state = "local-test-state";
static string Request(string path, int port = 43123) => $"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n";
Check(GoogleLoopback.TryCallback(Request("/oauth/callback?code=abc%2Dxyz&state=" + state),43123,state,out var code)
    && code == "abc-xyz", "valid callback");
Check(!GoogleLoopback.TryCallback(Request("/oauth/callback?code=abc&state=wrong"),43123,state,out _), "invalid state");
Check(!GoogleLoopback.TryCallback(Request("/oauth/callback?code=abc&code=other&state=" + state),43123,state,out _), "duplicate code");
Check(!GoogleLoopback.TryCallback(Request("/oauth/callback?code=abc&state=" + state,43124),43123,state,out _), "wrong Host");
Check(!GoogleLoopback.TryCallback(Request("/wrong?code=abc&state=" + state),43123,state,out _), "wrong path");
Check(GoogleLoopback.TryCallback(Request("/oauth/callback?error=access_denied&state=" + state),43123,state,out code)
    && code is null, "provider cancellation");

using (var listener = new GoogleLoopback())
using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
{
    var wait = listener.WaitAsync(state, "EN", deadline.Token);
    using var browser = new TcpClient();
    await browser.ConnectAsync(IPAddress.Loopback, listener.Port, deadline.Token);
    using var stream = browser.GetStream();
    await stream.WriteAsync(Encoding.ASCII.GetBytes(Request("/oauth/callback?code=demo&state=" + state, listener.Port)), deadline.Token);
    using var reader = new StreamReader(stream);
    string reply = await reader.ReadToEndAsync(deadline.Token);
    Check(await wait == "demo" && reply.StartsWith("HTTP/1.1 200 OK") &&
        !reply.Contains("code=demo") && reply.Contains("Cache-Control: no-store"), "live loopback callback");
}
Console.WriteLine("OAuth offline self-tests passed. No real Google or database requests were made.");

sealed class TestClock : TimeProvider
{
    public DateTimeOffset Now = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => Now;
}
