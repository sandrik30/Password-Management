using System.Text.Json;
using System;
using System.IO;

namespace PasswordManager.UI.Services;

// Only non-sensitive interface preferences are stored locally.
public sealed class PreferencesStore
{
    private readonly string path = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "PasswordManager", "settings.json");

    public string Language { get; private set; } = "EN";
    public string Theme { get; private set; } = "dark";

    public PreferencesStore()
    {
        try
        {
            if (!File.Exists(path)) return;
            var data = JsonSerializer.Deserialize<SettingsData>(File.ReadAllText(path));
            if (data?.Language is "EN" or "HE" or "RU") Language = data.Language;
            if (data?.Theme is "dark" or "light" or "system") Theme = data.Theme;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Invalid or inaccessible preferences must not prevent application startup.
            System.Diagnostics.Debug.WriteLine(ex.Message);
        }
    }

    public void UpdateLanguage(string value)
    {
        if (value is not ("EN" or "HE" or "RU"))
            throw new ArgumentException("Unsupported language", nameof(value));
        Language = value;
        Save();
    }

    public void UpdateTheme(string value)
    {
        if (value is not ("dark" or "light" or "system"))
            throw new ArgumentException("Unsupported theme", nameof(value));
        Theme = value;
        Save();
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string temporary = path + ".tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(new SettingsData(Language, Theme)));
            File.Move(temporary, path, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine("Could not save settings: " + ex.Message);
        }
    }

    private sealed record SettingsData(string Language, string Theme);
}
