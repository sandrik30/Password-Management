using System;

namespace PasswordManager.UI.Services;

public sealed class ThemeService
{
    private readonly PreferencesStore preferences;
    public string CurrentTheme { get; private set; }

    public ThemeService(PreferencesStore preferences)
    {
        this.preferences = preferences;
        CurrentTheme = preferences.Theme;
    }

    public void SetTheme(string theme)
    {
        preferences.UpdateTheme(theme);
        CurrentTheme = theme;
    }
}
