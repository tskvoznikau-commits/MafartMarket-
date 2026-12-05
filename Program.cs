using MafartCatalog;

var b = WebApplication.CreateBuilder(args);
b.WebHost.UseUrls(Environment.GetEnvironmentVariable("MAFART_CATALOG_URL") ?? "http://127.0.0.1:5080"); // только внутри; наружу смотрит Go-шлюз
b.Services.AddHttpClient();
b.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
    o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter(System.Text.Json.JsonNamingPolicy.CamelCase));
});
b.Services.AddSingleton<AppStoreProvider>();
b.Services.AddSingleton<GooglePlayProvider>();
b.Services.AddSingleton<AiEnricher>();
b.Services.AddSingleton<CatalogService>();
var app = b.Build();

// Принимаем запросы только от Go-шлюза (общий ключ MK_CATALOG_KEY в обоих сервисах)
var internalKey = Environment.GetEnvironmentVariable("MK_CATALOG_KEY");
if (!string.IsNullOrEmpty(internalKey))
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Headers["X-Mafart-Key"] != internalKey) { ctx.Response.StatusCode = 401; return; }
        await next();
    });

// Каталог для приложения Mafart store
app.MapGet("/api/apps", (CatalogService c) => c.AllAsync());

// Предпросмотр: найти, но не сохранять.  GET /api/find?q=Minecraft
app.MapGet("/api/find", async (string q, CatalogService c, CancellationToken ct) =>
    await c.FindAsync(q, ct) is { } item ? Results.Ok(item) : Results.NotFound());

// Найти + перевести ИИ + добавить в каталог.  POST /api/import {"query":"Minecraft"}
app.MapPost("/api/import", async (ImportRequest r, CatalogService c, CancellationToken ct) =>
    await c.ImportAsync(r.Query, ct) is { } item ? Results.Ok(item) : Results.NotFound());

app.MapDelete("/api/apps/{id}", async (string id, CatalogService c) =>
    await c.DeleteAsync(id) ? Results.NoContent() : Results.NotFound());

// Перевод описания разработчика на 9 языков (вызывает Go-сервер после публикации и после правки описания).
// Без ключа ИИ честно отвечает ai=false: тогда в карточке остаётся только язык, на котором писал разработчик.
app.MapPost("/api/translate", async (TranslateRequest r, AiEnricher ai, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ANTHROPIC_API_KEY")))
        return Results.Ok(new { ai = false, sub = "", desc = new Dictionary<string, string>() });
    var item = new AppItem { Name = r.Name, Description = r.Description };
    await ai.EnrichAsync(item, ct);
    return Results.Ok(new { ai = item.Desc.Count > 1, sub = item.Sub, desc = item.Desc });
});

app.Run();
