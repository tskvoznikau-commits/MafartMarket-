namespace MafartCatalog;

public enum Kind { App, Game }
public enum Btn { Dl, Buy }   // Dl = «Скачать» (бесплатно), Buy = «Купить» (платно)

/// <summary>Готовая карточка для Mafart store. Поля совпадают с AppItem в Kotlin.</summary>
public class AppItem
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Sub { get; set; } = "";               // подпись под названием
    public string IconUrl { get; set; } = "";
    public Kind Kind { get; set; } = Kind.App;
    public Btn Btn { get; set; } = Btn.Dl;
    public string? Price { get; set; }                  // null → бесплатно
    public string Description { get; set; } = "";       // оригинал из магазина
    public Dictionary<string, string> Desc { get; set; } = new();  // перевод по языкам (ru, en, fr, ...)
    public List<string> Screenshots { get; set; } = new();
    public double? Rating { get; set; }
    public string? Age { get; set; }
    public string? AndroidUrl { get; set; }
    public string? IosUrl { get; set; }
}

public record ImportRequest(string Query);

public record TranslateRequest(string Name, string Description);
