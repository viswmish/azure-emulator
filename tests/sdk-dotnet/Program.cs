// SPDX-License-Identifier: CC0-1.0
// .NET SDK suite: Service Bus (AMQP) and Cosmos DB against a running emulator.
// Environment: EMULATOR_PORT (default 9298), EMULATOR_HOME (for the CA), as set by run.py.
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Azure.Messaging.ServiceBus;
using Azure.Messaging.ServiceBus.Administration;
using Microsoft.Azure.Cosmos;
using Newtonsoft.Json.Linq;

var port = Environment.GetEnvironmentVariable("EMULATOR_PORT") ?? "9298";
var home = Environment.GetEnvironmentVariable("EMULATOR_HOME")
    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".azure", "emulator");
var ca = new X509Certificate2(File.ReadAllBytes(Path.Combine(home, "ca.pem")));
int fails = 0;
void Check(string name, bool ok, object? extra = null)
{
    Console.WriteLine((ok ? "PASS " : "FAIL ") + name + (ok || extra is null ? "" : " " + extra));
    if (!ok) fails++;
}
async Task Run(string name, Func<Task> body)
{
    try { await body(); }
    catch (CosmosException e) { fails++; Console.WriteLine($"FAIL {name} CosmosException {(int)e.StatusCode} {e.ResponseBody}"); }
    catch (Exception e) { fails++; Console.WriteLine($"FAIL {name} {e.GetType().Name} {e.Message.Split('\n')[0]}"); }
}
// Trust the emulator's CA (and only it) for its certificates.
bool TrustEmulator(object? _, X509Certificate? cert, X509Chain? __, SslPolicyErrors errors)
{
    if (errors == SslPolicyErrors.None) return true;
    if (cert is null) return false;
    using var chain = new X509Chain();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(ca);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    return chain.Build(new X509Certificate2(cert));
}

// ---------------------------------------------------------------- Service Bus
var sbcs = $"Endpoint=sb://localhost:{port};SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;";
var admin = new ServiceBusAdministrationClient(sbcs);
await using var sb = new ServiceBusClient(sbcs);

await Run("service bus admin", async () =>
{
    var q = (await admin.CreateQueueAsync(new CreateQueueOptions("dq") { MaxDeliveryCount = 3, LockDuration = TimeSpan.FromSeconds(30) })).Value;
    Check("sb create queue", q.Name == "dq" && q.MaxDeliveryCount == 3);
    Check("sb queue exists", (await admin.QueueExistsAsync("dq")).Value);
    await admin.CreateQueueAsync(new CreateQueueOptions("dsq") { RequiresSession = true });
    await admin.CreateTopicAsync("dt");
    await admin.CreateSubscriptionAsync(new CreateSubscriptionOptions("dt", "high"), new CreateRuleOptions("prio", new SqlRuleFilter("priority > 5")));
    await admin.CreateSubscriptionAsync("dt", "all");
    var rules = new List<string>();
    await foreach (var r in admin.GetRulesAsync("dt", "high")) rules.Add(r.Name);
    Check("sb subscription rule", rules.SequenceEqual(new[] { "prio" }), string.Join(",", rules));
});

await Run("service bus messaging", async () =>
{
    await using var sender = sb.CreateSender("dq");
    using var batch = await sender.CreateMessageBatchAsync();
    foreach (var t in new[] { "a", "b", "c", "d" }) batch.TryAddMessage(new ServiceBusMessage(t) { Subject = "s-" + t, ApplicationProperties = { ["n"] = t } });
    await sender.SendMessagesAsync(batch);
    await using var receiver = sb.CreateReceiver("dq");
    var got = await receiver.ReceiveMessagesAsync(4, TimeSpan.FromSeconds(5));
    Check("sb receive batch", got.Count == 4 && got[0].Body.ToString() == "a" && got[0].Subject == "s-a" && (string)got[0].ApplicationProperties["n"] == "a", got.Count);
    Check("sb lock token and sequence", got[0].LockToken != Guid.Empty.ToString() && got[0].SequenceNumber > 0);
    await receiver.CompleteMessageAsync(got[0]);
    await receiver.AbandonMessageAsync(got[1]);
    await receiver.DeferMessageAsync(got[2]);
    await receiver.DeadLetterMessageAsync(got[3], "BadInput", "the input was bad");
    var again = await receiver.ReceiveMessageAsync(TimeSpan.FromSeconds(5));
    Check("sb abandon redelivers", again?.Body.ToString() == "b" && again.DeliveryCount == 2, again?.DeliveryCount);
    await receiver.CompleteMessageAsync(again!);
    var deferred = await receiver.ReceiveDeferredMessageAsync(got[2].SequenceNumber);
    Check("sb deferred", deferred.Body.ToString() == "c");
    await receiver.CompleteMessageAsync(deferred);
    await using var dlq = sb.CreateReceiver("dq", new ServiceBusReceiverOptions { SubQueue = SubQueue.DeadLetter });
    var dead = await dlq.ReceiveMessageAsync(TimeSpan.FromSeconds(5));
    Check("sb dead letter", dead?.DeadLetterReason == "BadInput" && dead.DeadLetterErrorDescription == "the input was bad", dead?.DeadLetterReason);
    await dlq.CompleteMessageAsync(dead!);
    var seq = await sender.ScheduleMessageAsync(new ServiceBusMessage("later"), DateTimeOffset.UtcNow.AddSeconds(2));
    var cancelled = await sender.ScheduleMessageAsync(new ServiceBusMessage("never"), DateTimeOffset.UtcNow.AddSeconds(2));
    await sender.CancelScheduledMessageAsync(cancelled);
    var peeked = await receiver.PeekMessageAsync(seq);
    Check("sb scheduled peek", peeked?.State == ServiceBusMessageState.Scheduled, peeked?.State);
    await Task.Delay(2500);
    var later = await receiver.ReceiveMessagesAsync(5, TimeSpan.FromSeconds(5));
    Check("sb scheduled arrives", later.Count == 1 && later[0].Body.ToString() == "later", later.Count);
    foreach (var m in later) await receiver.CompleteMessageAsync(m);
    var props = (await admin.GetQueueRuntimePropertiesAsync("dq")).Value;
    Check("sb queue empty", props.ActiveMessageCount == 0 && props.DeadLetterMessageCount == 0, $"{props.ActiveMessageCount}/{props.DeadLetterMessageCount}");
});

await Run("service bus sessions", async () =>
{
    await using var sender = sb.CreateSender("dsq");
    foreach (var s in new[] { "x", "y" })
        for (var i = 0; i < 2; i++) await sender.SendMessageAsync(new ServiceBusMessage($"{s}{i}") { SessionId = s });
    await using var session = await sb.AcceptSessionAsync("dsq", "y");
    var got = await session.ReceiveMessagesAsync(10, TimeSpan.FromSeconds(3));
    Check("sb session receive", got.Select(m => m.Body.ToString()).SequenceEqual(new[] { "y0", "y1" }), string.Join(",", got.Select(m => m.Body.ToString())));
    await session.SetSessionStateAsync(BinaryData.FromString("checkpoint"));
    Check("sb session state", (await session.GetSessionStateAsync()).ToString() == "checkpoint");
    foreach (var m in got) await session.CompleteMessageAsync(m);
    await using var next = await sb.AcceptNextSessionAsync("dsq");
    Check("sb next session", next.SessionId == "x", next.SessionId);
});

await Run("service bus topics", async () =>
{
    await using var sender = sb.CreateSender("dt");
    await sender.SendMessagesAsync(new[] { new ServiceBusMessage("low") { ApplicationProperties = { ["priority"] = 1 } }, new ServiceBusMessage("high") { ApplicationProperties = { ["priority"] = 9 } } });
    await using var high = sb.CreateReceiver("dt", "high");
    await using var all = sb.CreateReceiver("dt", "all");
    var h = await high.ReceiveMessagesAsync(10, TimeSpan.FromSeconds(3));
    var a = await all.ReceiveMessagesAsync(10, TimeSpan.FromSeconds(3));
    Check("sb sql filter", h.Count == 1 && h[0].Body.ToString() == "high", h.Count);
    Check("sb default rule", a.Count == 2, a.Count);
});

// ---------------------------------------------------------------- Cosmos DB
const string CosmosKey = "C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==";
var cosmos = new CosmosClient("https://localhost:8081/", CosmosKey, new CosmosClientOptions
{
    ConnectionMode = ConnectionMode.Gateway,
    LimitToEndpoint = true,
    HttpClientFactory = () => new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => TrustEmulator(m, c, ch, e) }),
});

await Run("cosmos", async () =>
{
    var db = (await cosmos.CreateDatabaseIfNotExistsAsync("netdb")).Database;
    var c = (await db.CreateContainerIfNotExistsAsync("people", "/city")).Container;
    var cities = new[] { "Paris", "Rome", "Oslo" };
    for (var i = 0; i < 9; i++)
        await c.CreateItemAsync(new { id = i.ToString(), city = cities[i % 3], age = 20 + i }, new PartitionKey(cities[i % 3]));
    var one = (await c.ReadItemAsync<JObject>("4", new PartitionKey("Rome"))).Resource;
    Check("cosmos read", (int)one["age"]! == 24);
    try { await c.ReadItemAsync<JObject>("4", new PartitionKey("Oslo")); Check("cosmos wrong partition key", false); }
    catch (CosmosException e) { Check("cosmos wrong partition key", e.StatusCode == HttpStatusCode.NotFound, e.StatusCode); }
    try { await c.CreateItemAsync(new { id = "4", city = "Rome" }, new PartitionKey("Rome")); Check("cosmos conflict", false); }
    catch (CosmosException e) { Check("cosmos conflict", e.StatusCode == HttpStatusCode.Conflict, e.StatusCode); }
    var q = new QueryDefinition("SELECT VALUE c.id FROM c WHERE c.age > @a ORDER BY c.age DESC").WithParameter("@a", 25);
    var ids = new List<string>();
    using (var it = c.GetItemQueryIterator<string>(q)) while (it.HasMoreResults) ids.AddRange(await it.ReadNextAsync());
    Check("cosmos query", ids.SequenceEqual(new[] { "8", "7", "6" }), string.Join(",", ids));
    var inRome = new List<JObject>();
    using (var it = c.GetItemQueryIterator<JObject>("SELECT * FROM c", requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey("Rome") }))
        while (it.HasMoreResults) inRome.AddRange(await it.ReadNextAsync());
    Check("cosmos partition query", inRome.Count == 3, inRome.Count);
    var patched = (await c.PatchItemAsync<JObject>("1", new PartitionKey("Rome"), new[] { PatchOperation.Increment("/age", 10), PatchOperation.Add("/tag", "vip") })).Resource;
    Check("cosmos patch", (int)patched["age"]! == 31 && (string)patched["tag"]! == "vip");
    var tx = c.CreateTransactionalBatch(new PartitionKey("Oslo")).CreateItem(new { id = "b1", city = "Oslo" }).CreateItem(new { id = "2", city = "Oslo" });
    using (var res = await tx.ExecuteAsync())
        Check("cosmos batch atomic", !res.IsSuccessStatusCode, res.StatusCode);
    try { await c.ReadItemAsync<JObject>("b1", new PartitionKey("Oslo")); Check("cosmos batch rolled back", false); }
    catch (CosmosException e) { Check("cosmos batch rolled back", e.StatusCode == HttpStatusCode.NotFound); }
    var changes = new List<JObject>();
    using (var feed = c.GetChangeFeedIterator<JObject>(ChangeFeedStartFrom.Beginning(), ChangeFeedMode.LatestVersion))
        while (feed.HasMoreResults)
        {
            var page = await feed.ReadNextAsync();
            if (page.StatusCode == HttpStatusCode.NotModified) break;
            changes.AddRange(page);
        }
    Check("cosmos change feed", changes.Count == 9, changes.Count);
    await c.DeleteItemAsync<JObject>("0", new PartitionKey("Paris"));
    await db.DeleteAsync();
    Check("cosmos delete database", !(await GetIds(cosmos)).Contains("netdb"));
});

Console.WriteLine($"FAILS {fails}");
return fails == 0 ? 0 : 1;

static async Task<List<string>> GetIds(CosmosClient client)
{
    var ids = new List<string>();
    using var it = client.GetDatabaseQueryIterator<DatabaseProperties>();
    while (it.HasMoreResults) ids.AddRange((await it.ReadNextAsync()).Select(d => d.Id));
    return ids;
}
