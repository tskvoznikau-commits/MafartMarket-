using System.Net.Http.Json;
using System.Text.Json;

namespace MafartCatalog;

/// <summary>
/// ИИ-шаг (Claude API): делает короткую подпись и переводит описание на 9 языков магазина.
/// Ключ берётся из переменной окружения ANTHROPIC_API_KEY. Без ключа шаг пропускается.
/// </summary>
public class AiEnricher(IHttpClientFactory f, IConfiguration cfg)
{
    static readonly string[] Langs = ["ru", "en", "fr", "es", "de", "it", "zh", "ja", "ko"];

    public async Task EnrichAsync(AppItem item, CancellationToken ct)
    {
        var key = Environment.GetEnvironmentVariable("ANTHROPIC_API_KEY");
        if (string.IsNullOrWhiteSpace(key)) { item.Desc["en"] = Trim(item.Description); return; }

        var model = cfg["Anthropic:Model"] ?? "claude-sonnet-5-5";
        var prompt =
            $"Приложение: {item.Name}\nОригинальное описание:\n{Trim(item.Description, 1500)}\n\n" +
            "Верни ТОЛЬКО JSON без пояснений и без ```: " +
            "{\"sub\":\"подпись до 28 символов на английском\",\"desc\":{" +
            string.Join(",", Langs.Select(l => $"\"{l}\":\"...\"")) + "}}. " +
            "В desc — краткое честное описание (2–4 предложения, до 350 символов) на каждом языке, " +
            "только на основе оригинала, ничего не выдумывай.";

        var http = f.CreateClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://api.anthropic.com/v1/messages");
        req.Headers.Add("x-api-key", key);
        req.Headers.Add("anthropic-version", "2023-06-01");
        req.Content = JsonContent.Create(new
        {
            model,
            max_tokens = 2000,
            messages = new[] { new { role = "user", content = prompt } },
        });

        try
        {
            using var resp = await http.SendAsync(req, ct);
            resp.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var text = doc.RootElement.GetProperty("content")[0].GetProperty("text").GetString() ?? "";
            text = text.Trim().Trim('`');
            if (text.StartsWith("json", StringComparison.OrdinalIgnoreCase)) text = text[4..];
            using var j = JsonDocument.Parse(text);
            if (j.RootElement.TryGetProperty("sub", out var s) && s.GetString() is { Length: > 0 } sub) item.Sub = sub;
            foreach (var l in Langs)
                if (j.RootElement.GetProperty("desc").TryGetProperty(l, out var d) && d.GetString() is { Length: > 0 } dv)
                    item.Desc[l] = dv;
        }
        catch (Exception e)
        {
            Console.WriteLine($"AI: пропущено ({e.Message})");
            item.Desc["en"] = Trim(item.Description);
        }
    }

    static string Trim(string s, int n = 400) => s.Length <= n ? s : s[..n].TrimEnd() + "…";
}
