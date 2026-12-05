using System.Text.Json;
using System.Text.RegularExpressions;

namespace MafartCatalog;

public class CatalogService(AppStoreProvider ios, GooglePlayProvider play, AiEnricher ai)
{
    readonly string _file = Path.Combine(AppContext.BaseDirectory, "catalog.json");
    readonly SemaphoreSlim _lock = new(1, 1);
    static readonly JsonSerializerOptions Json = JsonOpts.Value;

    public async Task<List<AppItem>> AllAsync()
    {
        if (!File.Exists(_file)) return new();
        return JsonSerializer.Deserialize<List<AppItem>>(await File.ReadAllTextAsync(_file), Json) ?? new();
    }

    /// <summary>Ищет приложение в обоих магазинах и склеивает карточку.</summary>
    public async Task<AppItem?> FindAsync(string query, CancellationToken ct)
    {
        var a = Safe(play.SearchAsync(query, 5, ct));
        var i = Safe(ios.SearchAsync(query, 5, ct));
        await Task.WhenAll(a, i);

        var pa = Best(a.Result, query);
        var pi = Best(i.Result, query);
        if (pa == null && pi == null) return null;

        // одно и то же приложение на обеих платформах? тогда склеиваем
        var same = pa != null && pi != null && Sim(pa.Name, pi.Name) >= 0.6;
        var main = pa ?? pi!;
        if (same) Merge(main, pi!);
        else if (pa != null && pi != null) main = Sim(pa.Name, query) >= Sim(pi.Name, query) ? pa : pi;

        main.Id = Slug(main.Name);
        return main;
    }

    /// <summary>Находит, обогащает ИИ и сохраняет в каталог.</summary>
    public async Task<AppItem?> ImportAsync(string query, CancellationToken ct)
    {
        var item = await FindAsync(query, ct);
        if (item == null) return null;
        await ai.EnrichAsync(item, ct);

        await _lock.WaitAsync(ct);
        try
        {
            var all = await AllAsync();
            all.RemoveAll(x => x.Id == item.Id);
            all.Add(item);
            await File.WriteAllTextAsync(_file, JsonSerializer.Serialize(all, Json), ct);
        }
        finally { _lock.Release(); }
        return item;
    }

    public async Task<bool> DeleteAsync(string id)
    {
        await _lock.WaitAsync();
        try
        {
            var all = await AllAsync();
            var n = all.RemoveAll(x => x.Id == id);
            await File.WriteAllTextAsync(_file, JsonSerializer.Serialize(all, Json));
            return n > 0;
        }
        finally { _lock.Release(); }
    }

    // ---------- помощники ----------
    static async Task<List<AppItem>> Safe(Task<List<AppItem>> t)
    {
        try { return await t; } catch (Exception e) { Console.WriteLine($"Поиск: {e.Message}"); return new(); }
    }

    static AppItem? Best(List<AppItem> list, string q) =>
        list.Where(x => x.Name.Length > 0).OrderByDescending(x => Sim(x.Name, q)).FirstOrDefault();

    /// <summary>Подставляет в карточку то, чего не хватает, из версии другой платформы.</summary>
    static void Merge(AppItem main, AppItem other)
    {
        main.IosUrl ??= other.IosUrl;
        main.AndroidUrl ??= other.AndroidUrl;
        if (string.IsNullOrEmpty(main.IconUrl)) main.IconUrl = other.IconUrl;
        if (string.IsNullOrEmpty(main.Description)) main.Description = other.Description;
        if (main.Screenshots.Count == 0) main.Screenshots = other.Screenshots;
        main.Rating ??= other.Rating;
        if (string.IsNullOrEmpty(main.Age)) main.Age = other.Age;
        if (string.IsNullOrEmpty(main.Sub)) main.Sub = other.Sub;
    }

    static string Norm(string s) => Regex.Replace(s.ToLowerInvariant(), @"[^\p{L}\p{N}]+", "");
    static string Slug(string s) => Regex.Replace(s.ToLowerInvariant(), @"[^\p{L}\p{N}]+", "-").Trim('-');

    /// <summary>Похожесть строк 0..1 (Левенштейн; «содержит» считается почти совпадением).</summary>
    static double Sim(string a, string b)
    {
        a = Norm(a); b = Norm(b);
        if (a.Length == 0 || b.Length == 0) return 0;
        if (a.Contains(b) || b.Contains(a)) return 0.9;
        var d = new int[a.Length + 1, b.Length + 1];
        for (var i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (var j = 0; j <= b.Length; j++) d[0, j] = j;
        for (var i = 1; i <= a.Length; i++)
            for (var j = 1; j <= b.Length; j++)
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
        return 1.0 - (double)d[a.Length, b.Length] / Math.Max(a.Length, b.Length);
    }
}

public static class JsonOpts
{
    public static readonly JsonSerializerOptions Value = Create();
    static JsonSerializerOptions Create()
    {
        var o = new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true };
        o.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        return o;
    }
}
