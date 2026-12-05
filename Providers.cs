using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MafartCatalog;

public interface IStoreProvider
{
    string Name { get; }
    Task<List<AppItem>> SearchAsync(string query, int limit, CancellationToken ct);
}

/// <summary>App Store: официальный бесплатный iTunes Search API.</summary>
public class AppStoreProvider(IHttpClientFactory f) : IStoreProvider
{
    public string Name => "ios";

    public async Task<List<AppItem>> SearchAsync(string q, int limit, CancellationToken ct)
    {
        var http = f.CreateClient();
        var url = $"https://itunes.apple.com/search?entity=software&limit={limit}&country=us&term={Uri.EscapeDataString(q)}";
        using var doc = JsonDocument.Parse(await http.GetStringAsync(url, ct));
        var res = new List<AppItem>();
        foreach (var r in doc.RootElement.GetProperty("results").EnumerateArray())
        {
            double price = r.TryGetProperty("price", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetDouble() : 0;
            var genre = Str(r, "primaryGenreName");
            res.Add(new AppItem
            {
                Name = Str(r, "trackName"),
                Sub = Str(r, "sellerName"),
                IconUrl = Str(r, "artworkUrl512"),
                Kind = genre.Equals("Games", StringComparison.OrdinalIgnoreCase) ? Kind.Game : Kind.App,
                Btn = price > 0 ? Btn.Buy : Btn.Dl,
                Price = price > 0 ? Str(r, "formattedPrice") : null,
                Description = Str(r, "description"),
                Screenshots = Arr(r, "screenshotUrls").Concat(Arr(r, "ipadScreenshotUrls")).Take(8).ToList(),
                Rating = r.TryGetProperty("averageUserRating", out var rt) && rt.ValueKind == JsonValueKind.Number ? rt.GetDouble() : null,
                Age = Str(r, "trackContentRating"),
                IosUrl = Str(r, "trackViewUrl"),
            });
        }
        return res;
    }

    static string Str(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    static IEnumerable<string> Arr(JsonElement e, string n) =>
        e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!) : [];
}

/// <summary>
/// Google Play: официального API нет. Берём публичные страницы (поиск → ссылки на пакеты → JSON-LD на странице приложения).
/// Это может сломаться, если Google поменяет вёрстку, и формально нарушает условия Play — для боевого режима
/// замените на SerpApi / собственный парсер / данные по договорённости, интерфейс IStoreProvider не изменится.
/// </summary>
public class GooglePlayProvider(IHttpClientFactory f) : IStoreProvider
{
    public string Name => "android";

    HttpClient Client()
    {
        var c = f.CreateClient();
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36");
        c.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.9");
        return c;
    }

    public async Task<List<AppItem>> SearchAsync(string q, int limit, CancellationToken ct)
    {
        var http = Client();
        var html = await http.GetStringAsync($"https://play.google.com/store/search?c=apps&hl=en&gl=us&q={Uri.EscapeDataString(q)}", ct);
        var ids = Regex.Matches(html, @"/store/apps/details\?id=([A-Za-z0-9_.]+)")
            .Select(m => m.Groups[1].Value).Distinct().Take(limit).ToList();
        var items = await Task.WhenAll(ids.Select(id => DetailsAsync(http, id, ct)));
        return items.Where(x => x != null).Select(x => x!).ToList();
    }

    static async Task<AppItem?> DetailsAsync(HttpClient http, string id, CancellationToken ct)
    {
        try
        {
            var url = $"https://play.google.com/store/apps/details?id={id}&hl=en&gl=us";
            var html = await http.GetStringAsync(url, ct);
            var m = Regex.Match(html, "<script type=\"application/ld\\+json\"[^>]*>(.*?)</script>", RegexOptions.Singleline);
            if (!m.Success) return null;
            using var doc = JsonDocument.Parse(m.Groups[1].Value);
            var r = doc.RootElement;

            // цена: offers может быть объектом или массивом
            double price = 0; string cur = "USD";
            if (r.TryGetProperty("offers", out var o))
            {
                var first = o.ValueKind == JsonValueKind.Array ? (o.GetArrayLength() > 0 ? o[0] : default) : o;
                if (first.ValueKind == JsonValueKind.Object)
                {
                    if (first.TryGetProperty("price", out var pv)) double.TryParse(pv.ToString(), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out price);
                    if (first.TryGetProperty("priceCurrency", out var cv) && cv.ValueKind == JsonValueKind.String) cur = cv.GetString()!;
                }
            }

            var shots = new List<string>();
            if (r.TryGetProperty("screenshot", out var sc))
            {
                if (sc.ValueKind == JsonValueKind.String) shots.Add(sc.GetString()!);
                else if (sc.ValueKind == JsonValueKind.Array)
                    foreach (var e in sc.EnumerateArray())
                    {
                        if (e.ValueKind == JsonValueKind.String) shots.Add(e.GetString()!);
                        else if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("url", out var u)) shots.Add(u.GetString()!);
                    }
            }

            double? rating = null;
            if (r.TryGetProperty("aggregateRating", out var ar) && ar.TryGetProperty("ratingValue", out var rv)
                && double.TryParse(rv.ToString(), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var rd)) rating = rd;

            var category = Str(r, "applicationCategory");
            return new AppItem
            {
                Name = WebUtility.HtmlDecode(Str(r, "name")),
                Sub = category.Replace("GAME_", "").Replace("_", " ").ToLowerInvariant(),
                IconUrl = Str(r, "image"),
                Kind = category.StartsWith("GAME", StringComparison.OrdinalIgnoreCase) ? Kind.Game : Kind.App,
                Btn = price > 0 ? Btn.Buy : Btn.Dl,
                Price = price > 0 ? $"{price.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)} {cur}" : null,
                Description = WebUtility.HtmlDecode(Str(r, "description")),
                Screenshots = shots.Take(8).ToList(),
                Rating = rating,
                Age = Str(r, "contentRating"),
                AndroidUrl = url,
            };
        }
        catch { return null; }
    }

    static string Str(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}
