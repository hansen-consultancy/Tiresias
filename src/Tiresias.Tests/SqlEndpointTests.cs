using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Tiresias.Access;
using Tiresias.Audit;
using Tiresias.Broker;
using Tiresias.Client;
using Tiresias.Leases;
using Tiresias.Transport;
using Tiresias.Vault;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;

namespace Tiresias.Tests;

public class SqlAuthorizationTests
{
    const string ReadSecret = "Server=db.example;Database=AppDb;User ID=tiresias_provisioner;Password=p-read";

    TestVault vault = null!;
    Key identity = null!;
    ManualTime time = null!;
    string auditPath = "";
    BrokerState state = null!;

    [SetUp]
    public void SetUp()
    {
        vault = TestVault.CreateWithSql();
        identity = Key.Create(SignatureAlgorithm.Ed25519);
        time = new ManualTime(new(2026, 11, 17, 8, 0, 0, TimeSpan.Zero));
        auditPath = Path.Combine(Path.GetTempPath(), $"tir-sql-{Guid.NewGuid():N}.jsonl");
        state = new BrokerState(vault.Document, LeaseTerms.Workday(TimeZoneInfo.FindSystemTimeZoneById("Europe/Brussels")),
            new AuditLog(auditPath, time), identity, time);
        var (offer, _) = state.BeginLease("laptop");
        state.Seal(offer.LeaseId, vault.SealTo(offer), vault.ApprovalKey(offer.LeaseId));
    }

    [TearDown]
    public void TearDown()
    {
        state.Dispose();
        identity.Dispose();
        vault.Dispose();
        File.Delete(auditPath);
    }

    string Mint(string service = "appdb", string? ceiling = null) =>
        state.Mint(vault.MintApproval(new AccessRequest("claude:test", null, service, ceiling, "testing", TimeSpan.FromHours(1)), time.GetUtcNow())).Minted!.Token;

    string Audit() => File.ReadAllText(auditPath);

    [Test]
    public void A_select_on_the_read_grant_gets_the_provisioner_secret_and_is_audited_without_its_text()
    {
        var (allowed, refusal) = state.AuthorizeSql("Bearer " + Mint(), "appdb", "read", "SELECT Secretish FROM dbo.Orders");
        Assert.That(refusal, Is.Null);
        using (allowed)
        {
            Assert.That(allowed!.Grant.Name, Is.EqualTo("read"));
            Assert.That(allowed.TakeSecret(), Is.EqualTo(ReadSecret));
            allowed.Complete(200);
        }

        Assert.That(Audit(), Does.Contain("\"kind\":\"Allow\"").And.Contain("\"method\":\"SQL\"").And.Contain("\"reason\":\"select\""));
        Assert.That(Audit(), Does.Not.Contain("Secretish"));
    }

    [Test]
    public void A_grant_that_issues_logins_hands_out_its_provisioner_secret_audited_as_a_login()
    {
        var (allowed, refusal) = state.AuthorizeSqlLogin("Bearer " + Mint(), "appdb", "read");
        Assert.That(refusal, Is.Null);
        using (allowed)
        {
            Assert.That(allowed!.TakeSecret(), Is.EqualTo(ReadSecret));
            allowed.Complete(200);
        }
        Assert.That(Audit(), Does.Contain("\"kind\":\"Allow\"").And.Contain("\"method\":\"LOGIN\"").And.Contain("\"reason\":\"login\""));
    }

    [Test]
    public void A_grant_that_does_not_issue_logins_is_refused_a_login()
    {
        var (allowed, refusal) = state.AuthorizeSqlLogin("Bearer " + Mint(), "appdb", "write");
        Assert.That(allowed, Is.Null);
        Assert.That(refusal!.Status, Is.EqualTo(403));
        Assert.That(refusal.Reason, Is.EqualTo("no-logins"));
        Assert.That(Audit(), Does.Contain("\"method\":\"LOGIN\"").And.Contain("\"reason\":\"no-logins\""));
    }

    [Test]
    public void A_login_still_respects_the_placeholders_ceiling()
    {
        var (_, refusal) = state.AuthorizeSqlLogin("Bearer " + Mint(ceiling: "read"), "appdb", "write");
        Assert.That(refusal!.Reason, Is.EqualTo("not-covered"));
    }

    [Test]
    public void A_write_on_the_read_grant_is_refused_with_the_classifier_reason()
    {
        var (allowed, refusal) = state.AuthorizeSql("Bearer " + Mint(), "appdb", "read", "DELETE FROM dbo.Orders WHERE Marker = 1");
        Assert.That(allowed, Is.Null);
        Assert.That(refusal!.Status, Is.EqualTo(403));
        Assert.That(refusal.Reason, Is.EqualTo("not-read-only"));
        Assert.That(refusal.Problems, Is.EqualTo(new[] { "does not start with SELECT or WITH" }));
        Assert.That(Audit(), Does.Contain("not-read-only").And.Not.Contain("Marker"));
    }

    [Test]
    public void The_write_grant_runs_any_statement_within_the_ceiling()
    {
        var (allowed, refusal) = state.AuthorizeSql("Bearer " + Mint(), "appdb", "write", "DELETE FROM dbo.Orders");
        Assert.That(refusal, Is.Null);
        allowed!.Dispose();
    }

    [Test]
    public void A_grant_above_the_placeholders_ceiling_is_not_covered()
    {
        var (_, refusal) = state.AuthorizeSql("Bearer " + Mint(ceiling: "read"), "appdb", "write", "SELECT 1");
        Assert.That(refusal, Is.EqualTo(new Refusal(403, "not-covered")));
    }

    [TestCase("admin")]
    [TestCase("READ")]
    public void Only_the_read_and_write_grants_exist_for_sql(string grant)
    {
        var (_, refusal) = state.AuthorizeSql("Bearer " + Mint(), "appdb", grant, "SELECT 1");
        Assert.That(refusal, Is.EqualTo(new Refusal(403, "not-covered")));
    }

    [Test]
    public void A_placeholder_for_another_service_is_refused()
    {
        var (_, refusal) = state.AuthorizeSql("Bearer " + Mint("llm"), "appdb", "read", "SELECT 1");
        Assert.That(refusal, Is.EqualTo(new Refusal(403, "wrong-service")));
    }

    [Test]
    public void An_http_service_is_never_handed_to_the_sql_gateway_even_with_grants_named_read()
    {
        // Its secret is a bearer token; parsed as a connection string it must never be.
        var (allowed, refusal) = state.AuthorizeSql("Bearer " + Mint("llm"), "llm", "read", "SELECT 1");
        Assert.That(allowed, Is.Null);
        Assert.That(refusal, Is.EqualTo(new Refusal(404, "not-sql")));
    }

    [Test]
    public void Ending_a_lease_raises_LeaseEnded_with_its_id()
    {
        var ended = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        state.LeaseEnded += (id, _) => ended.TrySetResult(id);
        var token = Mint();
        var (allowed, _) = state.AuthorizeSql("Bearer " + token, "appdb", "read", "SELECT 1");
        var leaseId = allowed!.LeaseId;
        allowed.Dispose();

        state.End();

        Assert.That(ended.Task.Wait(TimeSpan.FromSeconds(5)), Is.True);
        Assert.That(ended.Task.Result, Is.EqualTo(leaseId));
    }

    [TestCase("lock", "revoked")]
    [TestCase("supersede", "superseded")]
    [TestCase("untrusted-device", "device-revoked")]
    [TestCase("shutdown", "shutdown")]
    [TestCase("heartbeat", "HeartbeatLost")]
    [TestCase("hard-cap", "HardCap")]
    public void LeaseEnded_carries_the_reason_the_lease_ended_with(string how, string reason)
    {
        var ended = new TaskCompletionSource<(string Id, string Reason)>(TaskCreationOptions.RunContinuationsAsynchronously);
        state.LeaseEnded += (id, why) => ended.TrySetResult((id, why));
        var (allowed, _) = state.AuthorizeSql("Bearer " + Mint(), "appdb", "read", "SELECT 1");
        var leaseId = allowed!.LeaseId;
        allowed.Dispose();

        switch (how)
        {
            case "lock": state.End(); break;
            case "supersede": state.BeginLease("laptop"); break;
            case "untrusted-device": Assert.That(state.EndLeaseOfUntrustedDevice(_ => false)); break;
            case "shutdown": state.Dispose(); break;
            case "heartbeat": time.Now += TimeSpan.FromMinutes(20); state.Tick(); break;
            case "hard-cap": time.Now += TimeSpan.FromHours(11); state.Tick(); break;
        }

        Assert.That(ended.Task.Wait(TimeSpan.FromSeconds(5)), Is.True);
        Assert.That(ended.Task.Result, Is.EqualTo((leaseId, reason)));
    }
}

/// <summary><c>POST /sql</c> over HTTP, with a fake gateway in place of SQL Server.</summary>
public class SqlEndpointTests
{
    string dir = "";
    TestVault vault = null!;
    Key device = null!;
    FakeGateway gateway = null!;
    WebApplicationFactory<Program> factory = null!;
    HttpClient client = null!;

    [SetUp]
    public void SetUp()
    {
        dir = Directory.CreateTempSubdirectory("tir-sql-host-").FullName;
        vault = TestVault.CreateWithSql();
        VaultFile.Save(Path.Combine(dir, "vault.json"), vault.Document);
        device = Key.Create(SignatureAlgorithm.Ed25519);
        gateway = new FakeGateway();

        factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("Broker:VaultPath", Path.Combine(dir, "vault.json"));
            b.UseSetting("Broker:AuditPath", Path.Combine(dir, "audit.jsonl"));
            b.UseSetting("Broker:IdentityKeyPath", Path.Combine(dir, "identity.key"));
            b.UseSetting("Broker:SqlMaxRows", "2");
            b.UseSetting("Broker:Devices:laptop", Convert.ToBase64String(device.PublicKey.Export(KeyBlobFormat.RawPublicKey)));
            b.ConfigureTestServices(s => s.AddSingleton<ISqlGateway>(gateway));
        });
        client = factory.CreateClient();
    }

    [TearDown]
    public void TearDown()
    {
        client.Dispose();
        factory.Dispose();
        device.Dispose();
        vault.Dispose();
        TestDirectory.Delete(dir);
    }

    HttpRequestMessage Signed(string endpoint, object? body = null, string method = "POST")
    {
        var bytes = body is null ? [] : JsonSerializer.SerializeToUtf8Bytes(body, JsonSerializerOptions.Web);
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var message = new HttpRequestMessage(new HttpMethod(method), endpoint);
        if (method == "POST")
        {
            message.Content = new ByteArrayContent(bytes);
            message.Content.Headers.ContentType = new("application/json");
        }
        message.Headers.Add(RequestSignature.DeviceHeader, "laptop");
        message.Headers.Add(RequestSignature.TimestampHeader, ts.ToString(System.Globalization.CultureInfo.InvariantCulture));
        message.Headers.Add(RequestSignature.SignatureHeader, Convert.ToBase64String(RequestSignature.Sign(device, method, endpoint, ts, bytes)));
        return message;
    }

    async Task<(string LeaseId, string Token)> OpenLeaseAndMint()
    {
        var offerJson = await (await client.SendAsync(Signed("/lease/begin"))).Content.ReadFromJsonAsync<JsonElement>();
        var offer = new LeaseOffer(offerJson.GetProperty("leaseId").GetString()!,
            Convert.FromBase64String(offerJson.GetProperty("leaseKey").GetString()!),
            DateTimeOffset.FromUnixTimeSeconds(offerJson.GetProperty("hardCapAt").GetInt64()));
        await client.SendAsync(Signed("/lease/seal", vault.SealBody(offer)));
        var mint = await client.SendAsync(Signed("/placeholder",
            vault.MintApproval(new("claude:test", null, "appdb", null, "testing", TimeSpan.FromHours(1)))));
        return (offer.LeaseId, (await mint.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!);
    }

    Task<HttpResponseMessage> Sql(string grant, string token, object body)
    {
        var message = new HttpRequestMessage(HttpMethod.Post, $"/sql/appdb/{grant}") { Content = JsonContent.Create(body) };
        message.Headers.Authorization = new("Bearer", token);
        return client.SendAsync(message);
    }

    [Test]
    public async Task A_read_runs_through_the_gateway_read_only_capped_and_needs_no_device_signature()
    {
        var (leaseId, token) = await OpenLeaseAndMint();
        var response = await Sql("read", token, new { sql = "SELECT Id FROM dbo.Orders WHERE Total > @min", parameters = new { min = 10, name = "x", flag = true, none = (string?)null } });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.That(json.GetProperty("rows").GetArrayLength(), Is.EqualTo(1));
        Assert.That(json.GetProperty("rows")[0].GetProperty("Id").GetInt32(), Is.EqualTo(7));
        Assert.That(json.GetProperty("truncated").GetBoolean(), Is.False);

        var (target, query) = gateway.Calls.Single();
        Assert.That(target.LeaseId, Is.EqualTo(leaseId));
        Assert.That(target.Grant, Is.EqualTo("read"));
        Assert.That(target.ProvisionerConnectionString, Does.Contain("tiresias_provisioner"));
        Assert.That(query.ReadOnly, Is.True);
        Assert.That(query.MaxRows, Is.EqualTo(2));
        Assert.That(query.Parameters["min"], Is.EqualTo(10L));
        Assert.That(query.Parameters["name"], Is.EqualTo("x"));
        Assert.That(query.Parameters["flag"], Is.EqualTo(true));
        Assert.That(query.Parameters["none"], Is.Null);
    }

    [Test]
    public async Task A_login_comes_back_as_a_connection_string_with_its_expiry()
    {
        var (leaseId, token) = await OpenLeaseAndMint();
        var message = new HttpRequestMessage(HttpMethod.Post, "/sql/appdb/read/login");
        message.Headers.Authorization = new("Bearer", token);
        var response = await client.SendAsync(message);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.That(json.GetProperty("connectionString").GetString(), Is.EqualTo("Server=db.example;User ID=tir_x_read;Password=temp"));
        Assert.That(json.GetProperty("expiresAt").GetInt64(), Is.EqualTo(FakeGateway.Expiry.ToUnixTimeSeconds()));
        var target = gateway.Logins.Single();
        Assert.That(target.LeaseId, Is.EqualTo(leaseId));
        Assert.That(target.ProvisionerConnectionString, Does.Contain("tiresias_provisioner"));
    }

    [Test]
    public async Task A_login_on_a_grant_that_does_not_issue_logins_never_reaches_the_gateway()
    {
        var (_, token) = await OpenLeaseAndMint();
        var message = new HttpRequestMessage(HttpMethod.Post, "/sql/appdb/write/login");
        message.Headers.Authorization = new("Bearer", token);
        var response = await client.SendAsync(message);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That(gateway.Logins, Is.Empty);
    }

    [Test]
    public async Task A_write_on_the_read_grant_never_reaches_the_gateway()
    {
        var (_, token) = await OpenLeaseAndMint();
        var response = await Sql("read", token, new { sql = "SELECT 1; DROP TABLE dbo.Orders" });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("reason").GetString(), Is.EqualTo("not-read-only"));
        Assert.That(gateway.Calls, Is.Empty);
    }

    [Test]
    public async Task The_write_grant_is_not_read_only()
    {
        var (_, token) = await OpenLeaseAndMint();
        await Sql("write", token, new { sql = "UPDATE dbo.Orders SET Total = 0" });
        Assert.That(gateway.Calls.Single().Query.ReadOnly, Is.False);
    }

    [Test]
    public async Task A_sql_error_comes_back_as_422_with_its_number()
    {
        var (_, token) = await OpenLeaseAndMint();
        gateway.Error = new SqlStatementException(208, "Invalid object name 'dbo.Nope'.");
        var response = await Sql("read", token, new { sql = "SELECT * FROM dbo.Nope" });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.UnprocessableEntity));
        Assert.That((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("number").GetInt32(), Is.EqualTo(208));
    }

    [Test]
    public async Task A_database_whose_setup_is_too_old_is_refused_with_409_and_the_upgrade_step()
    {
        var (_, token) = await OpenLeaseAndMint();
        gateway.Error = new SqlSchemaTooOldException(0, "AppDb");
        var response = await Sql("read", token, new { sql = "SELECT 1" });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Conflict));
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.That(json.GetProperty("reason").GetString(), Is.EqualTo("sql-schema-too-old"));
        Assert.That(json.GetProperty("version").GetInt32(), Is.EqualTo(0));
        Assert.That(json.GetProperty("message").GetString(), Does.Contain("Set up a SQL Server").And.Contain("01-tiresias-broker.sql"));
    }

    [Test]
    public async Task A_broker_database_too_old_for_server_mode_reports_the_server_bar()
    {
        var (_, token) = await OpenLeaseAndMint();
        gateway.Error = new SqlSchemaTooOldException(3, "AppDb", SqlSchema.ServerRequired);
        var response = await Sql("read", token, new { sql = "SELECT 1" });

        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.That(json.GetProperty("required").GetInt32(), Is.EqualTo(SqlSchema.ServerRequired));
        Assert.That(json.GetProperty("message").GetString(), Does.Contain($"at least {SqlSchema.ServerRequired}"));
    }

    [Test]
    public async Task The_schema_version_is_read_as_the_provisioner_for_a_signed_device()
    {
        await OpenLeaseAndMint();
        gateway.SetupHealth = new(1, SqlSignatures.Unknown, ConnectionDatabase: "AppDb");
        var response = await client.SendAsync(Signed("/sql-schema/appdb", method: "GET"));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        var schema = DoctorSqlSchema.FromBroker(await response.Content.ReadAsByteArrayAsync());
        Assert.That(schema, Is.EqualTo(new DoctorSqlSchema(1, SqlSchema.Required, SqlSchema.Recommended, Mode: "per-database")));
        Assert.That(gateway.HealthAsked.Single(), Does.Contain("tiresias_provisioner"));
    }

    [Test]
    public async Task The_schema_version_needs_a_device_signature()
    {
        await OpenLeaseAndMint();
        var response = await client.GetAsync("/sql-schema/appdb");
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(gateway.HealthAsked, Is.Empty);
    }

    [TestCase("bad-name", "1")]
    [TestCase("ok", "{\"nested\":1}")]
    public async Task A_parameter_that_is_not_a_named_scalar_is_refused(string name, string valueJson)
    {
        var (_, token) = await OpenLeaseAndMint();
        var body = JsonDocument.Parse($"{{\"sql\":\"SELECT @ok\",\"parameters\":{{\"{name}\":{valueJson}}}}}").RootElement;
        var response = await Sql("read", token, body);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(gateway.Calls, Is.Empty);
    }

    [Test]
    public async Task Ending_the_lease_drops_its_temporary_logins()
    {
        var (leaseId, _) = await OpenLeaseAndMint();
        await client.SendAsync(Signed("/lease/end"));
        Assert.That(gateway.Ended.Task.Wait(TimeSpan.FromSeconds(5)), Is.True);
        Assert.That(gateway.Ended.Task.Result.LeaseId, Is.EqualTo(leaseId));
    }

    [Test]
    public async Task The_gateway_hears_why_the_lease_ended()
    {
        var (leaseId, _) = await OpenLeaseAndMint();
        // A body unlike OpenLeaseAndMint's keeps the second begin from replaying the first's signature.
        await client.SendAsync(Signed("/lease/begin", new { }));
        Assert.That(gateway.Ended.Task.Wait(TimeSpan.FromSeconds(5)), Is.True);
        Assert.That(gateway.Ended.Task.Result, Is.EqualTo((leaseId, "superseded")));
    }

    [TestCase(SqlSignatures.Intact, "intact")]
    [TestCase(SqlSignatures.Missing, "missing")]
    [TestCase(SqlSignatures.Mismatch, "mismatch")]
    [TestCase(SqlSignatures.Unknown, null)]
    public async Task The_schema_answer_reports_the_signature_check(SqlSignatures signatures, string? expected)
    {
        await OpenLeaseAndMint();
        gateway.SetupHealth = new(SqlSchema.Current, signatures, ConnectionDatabase: "AppDb");
        var response = await client.SendAsync(Signed("/sql-schema/appdb", method: "GET"));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        var body = await response.Content.ReadAsByteArrayAsync();
        var json = JsonDocument.Parse(body).RootElement;
        Assert.That(json.TryGetProperty("signatures", out var field) ? field.ValueKind == JsonValueKind.String ? field.GetString() : null : null, Is.EqualTo(expected));
        Assert.That(DoctorSqlSchema.FromBroker(body), Is.EqualTo(new DoctorSqlSchema(SqlSchema.Current, SqlSchema.Required, SqlSchema.Recommended, expected, "per-database")));
    }

    [Test]
    public async Task A_login_targets_the_database_the_upstream_path_names()
    {
        var (_, token) = await OpenLeaseAndMint();
        var message = new HttpRequestMessage(HttpMethod.Post, "/sql/appdb/read/login");
        message.Headers.Authorization = new("Bearer", token);
        await client.SendAsync(message);

        Assert.That(gateway.Logins.Single().Database, Is.EqualTo("AppDb"));
    }

    [Test]
    public async Task A_target_the_broker_database_refuses_comes_back_as_403_naming_only_that_database()
    {
        var (_, token) = await OpenLeaseAndMint();
        gateway.Error = new SqlDatabaseRefusedException("AppDb", SqlTargetState.NotEnrolled, "The database AppDb is not-enrolled on this server's Tiresias broker.");
        var message = new HttpRequestMessage(HttpMethod.Post, "/sql/appdb/read/login");
        message.Headers.Authorization = new("Bearer", token);
        var response = await client.SendAsync(message);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.That(json.GetProperty("reason").GetString(), Is.EqualTo("sql-database-refused"));
        Assert.That(json.GetProperty("database").GetString(), Is.EqualTo("AppDb"));
        Assert.That(json.GetProperty("state").GetString(), Is.EqualTo("not-enrolled"));
    }

    [Test]
    public async Task The_schema_answer_in_server_mode_describes_the_target_and_the_broker()
    {
        await OpenLeaseAndMint();
        gateway.SetupHealth = new(4, SqlSignatures.Intact, SqlMode.Server, "Tiresias", BrokerVersion: 4,
            Target: SqlTargetState.Enrolled, TargetVersion: 4, TargetSignature: SqlSignatures.Intact, TidyBlocked: true);
        var response = await client.SendAsync(Signed("/sql-schema/appdb", method: "GET"));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        Assert.That(gateway.DatabasesAsked.Single(), Is.EqualTo("AppDb"));
        var schema = DoctorSqlSchema.FromBroker(await response.Content.ReadAsByteArrayAsync());
        Assert.That(schema, Is.EqualTo(new DoctorSqlSchema(4, SqlSchema.ServerRequired, SqlSchema.TargetRecommended, "intact", "server",
            "enrolled", 4, "intact", true, 4)));
    }

    [Test]
    public async Task The_schema_answer_per_database_flags_a_path_that_is_not_the_database_reached()
    {
        await OpenLeaseAndMint();
        gateway.SetupHealth = new(3, SqlSignatures.Intact, ConnectionDatabase: "OtherDb");
        var response = await client.SendAsync(Signed("/sql-schema/appdb", method: "GET"));

        var schema = DoctorSqlSchema.FromBroker(await response.Content.ReadAsByteArrayAsync());
        Assert.That(schema!.MismatchConnection, Is.EqualTo("OtherDb"));
        Assert.That(schema.MismatchPath, Is.EqualTo("AppDb"));
    }

    [Test]
    public async Task A_query_targets_the_upstream_path_and_a_refused_target_is_403_without_the_secret()
    {
        var (_, token) = await OpenLeaseAndMint();
        gateway.Error = new SqlDatabaseRefusedException("AppDb", SqlTargetState.Broken, "The database AppDb is broken on this server's Tiresias broker.");
        var response = await Sql("read", token, new { sql = "SELECT 1" });

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        var body = await response.Content.ReadAsStringAsync();
        Assert.That(body, Does.Not.Contain("p-read").And.Not.Contain("tiresias_provisioner"));
        var json = JsonDocument.Parse(body).RootElement;
        Assert.That((json.GetProperty("reason").GetString(), json.GetProperty("database").GetString(), json.GetProperty("state").GetString()),
            Is.EqualTo(("sql-database-refused", "AppDb", "broken")));
        Assert.That(gateway.Calls.Single().Target.Database, Is.EqualTo("AppDb"));
        Assert.That(File.ReadAllText(Path.Combine(dir, "audit.jsonl")), Does.Contain("sql-database-refused broken"));
    }

    [Test]
    public async Task A_refusal_without_a_state_says_none()
    {
        var (_, token) = await OpenLeaseAndMint();
        gateway.Error = new SqlDatabaseRefusedException(null, null, "The service names no database: its upstream must be mssql://host/Database.");
        var message = new HttpRequestMessage(HttpMethod.Post, "/sql/appdb/read/login");
        message.Headers.Authorization = new("Bearer", token);
        var response = await client.SendAsync(message);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("state").GetString(), Is.EqualTo("none"));
    }

    [Test]
    public async Task The_schema_answer_for_a_refused_target_is_200_and_names_only_that_database()
    {
        await OpenLeaseAndMint();
        gateway.SetupHealth = new(0, SqlSignatures.Intact, SqlMode.Server, "Tiresias", BrokerVersion: 4, Target: SqlTargetState.NotEnrolled);
        var response = await client.SendAsync(Signed("/sql-schema/appdb", method: "GET"));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        var body = await response.Content.ReadAsStringAsync();
        Assert.That(body, Does.Not.Contain("Tiresias").And.Not.Contain("p-read"));
        var schema = DoctorSqlSchema.FromBroker(Encoding.UTF8.GetBytes(body))!;
        Assert.That((schema.Version, schema.Required, schema.DatabaseState, schema.DatabaseSignatures, schema.TidyBlocked, schema.MismatchConnection),
            Is.EqualTo((0, 4, (string?)"not-enrolled", (string?)null, (bool?)null, (string?)null)));
    }

    sealed class FakeGateway : ISqlGateway
    {
        public ConcurrentQueue<(SqlLeaseTarget Target, SqlQuery Query)> Calls { get; } = new();
        public TaskCompletionSource<(string LeaseId, string Reason)> Ended { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Exception? Error { get; set; }
        public SqlSetupHealth SetupHealth { get; set; } = new(SqlSchema.Current, SqlSignatures.Intact, ConnectionDatabase: "AppDb");
        public ConcurrentQueue<string> HealthAsked { get; } = new();

        public ConcurrentQueue<string?> DatabasesAsked { get; } = new();

        public Task<SqlSetupHealth> SetupHealthAsync(string provisionerConnectionString, string? database, CancellationToken ct)
        {
            HealthAsked.Enqueue(provisionerConnectionString);
            DatabasesAsked.Enqueue(database);
            return Task.FromResult(SetupHealth);
        }

        public Task<SqlResult> QueryAsync(SqlLeaseTarget target, SqlQuery query, CancellationToken ct)
        {
            Calls.Enqueue((target, query));
            if (Error is not null)
                throw Error;
            return Task.FromResult(new SqlResult([new Dictionary<string, object?> { ["Id"] = 7 }], false, -1));
        }

        public static readonly DateTimeOffset Expiry = new(2026, 11, 18, 18, 0, 0, TimeSpan.Zero);

        public ConcurrentQueue<SqlLeaseTarget> Logins { get; } = new();

        public Task<SqlLogin> LoginAsync(SqlLeaseTarget target, CancellationToken ct)
        {
            Logins.Enqueue(target);
            if (Error is not null)
                throw Error;
            return Task.FromResult(new SqlLogin("Server=db.example;User ID=tir_x_read;Password=temp", Expiry));
        }

        public Task EndLeaseAsync(string leaseId, string reason)
        {
            Ended.TrySetResult((leaseId, reason));
            return Task.CompletedTask;
        }
    }
}
