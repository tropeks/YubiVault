using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using YubiVault.Android.Platform;
using YubiVault.Android.Resources;
using YubiVault.Core.Updates;

namespace YubiVault.Android.Views;

/// <summary>First page: open or create a vault, or pick one opened before.</summary>
sealed class StartPage : UserControl
{
    readonly MainView _main;
    readonly StackPanel _recent = new() { Spacing = 10 };
    readonly TextBlock _recentHeader = Ui.Text(Strings.RecentVaults, 16, FontWeight.SemiBold);
    readonly ContentControl _updateSlot = new();

    public StartPage(MainView main)
    {
        _main = main;
        var logo = new Image
        {
            Source = new Bitmap(AssetLoader.Open(new Uri("avares://YubiVault.Android/Assets/app-icon.png"))),
            Width = 96,
            Height = 96,
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 40, 0, 4),
        };
        var name = new TextBlock { Text = "YubiVault", FontSize = 32, FontWeight = FontWeight.Bold, HorizontalAlignment = HorizontalAlignment.Center };
        var tagline = Ui.Hint(Strings.AppTagline);
        tagline.TextAlignment = TextAlignment.Center;
        tagline.Margin = new Thickness(12, 0, 12, 16);

        _recentHeader.Margin = new Thickness(4, 20, 0, 0);
        var content = Ui.Column(
            logo, name, tagline,
            _updateSlot,
            Ui.Button(Strings.OpenVault, OpenVault, accent: true, icon: Ui.LockIcon),
            Ui.Button(Strings.CreateVault, () => _main.Show(new CreatePage(_main)), icon: Ui.PlusIcon),
            _recentHeader,
            _recent);
        content.MaxWidth = 560;
        var settings = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(8),
            Children = { LanguageButton(), ThemeButton() },
        };
        // Google Play updates its own copy, so only the GitHub build has the update switch.
        if (!BuildInfo.IsPlayStore)
            settings.Children.Insert(0, UpdatesButton());
        Content = new Panel { Children = { new ScrollViewer { Content = content }, settings } };
        LoadRecent();
        ShowUpdate(main.AvailableUpdate);
    }

    /// <summary>A card offering <paramref name="release"/> above the main buttons (nothing when null).</summary>
    public void ShowUpdate(UpdateRelease? release)
    {
        if (release is null)
        {
            // No update to offer: say why when the check failed, with the way to get it by hand.
            _updateSlot.Content = _main.UpdateProblem is { } problem && UpdateSetting.CheckAutomatically
                ? ProblemCard(problem)
                : null;
            return;
        }
        var whatsNew = Ui.TextButton(Strings.UpdateWhatsNew, () => _main.Platform.OpenLink(release.PageUrl));
        var title = Ui.Text(Ui.Format(Strings.UpdateAvailable, release.VersionText), 16, FontWeight.SemiBold);
        var card = Ui.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                title,
                Ui.Button(Strings.UpdateInstall, () => _ = _main.InstallUpdateAsync(), accent: true, icon: Ui.UpdateIcon),
                whatsNew,
            },
        });
        card.Margin = new Thickness(0, 0, 0, 8);
        _updateSlot.Content = card;
    }

    Control ProblemCard(string problem)
    {
        var card = Ui.Card(new StackPanel
        {
            Spacing = 10,
            Children =
            {
                Ui.Text(Strings.UpdateCheckFailed, 16, FontWeight.SemiBold),
                Ui.Text(problem, opacity: 0.85),
                Ui.TextButton(Strings.UpdateReleasesPage,
                    () => _main.Platform.OpenLink($"https://github.com/{UpdateChecker.Repository}/releases")),
            },
        });
        card.Margin = new Thickness(0, 0, 0, 8);
        return card;
    }

    /// <summary>Top-right button with the "check for updates automatically" switch.</summary>
    Button UpdatesButton()
    {
        var button = Ui.IconButton(Ui.UpdateIcon, Strings.CheckForUpdates);
        var item = new MenuItem { Header = Strings.CheckForUpdates, ToggleType = MenuItemToggleType.CheckBox };
        item.Click += (_, _) =>
        {
            UpdateSetting.CheckAutomatically = !UpdateSetting.CheckAutomatically;
            if (!UpdateSetting.CheckAutomatically)
                ShowUpdate(null);
        };
        var menu = new MenuFlyout { Items = { item } };
        menu.Opening += (_, _) => item.IsChecked = UpdateSetting.CheckAutomatically;
        button.Flyout = menu;
        return button;
    }

    /// <summary>Top-right button with the language choice; the pages are rebuilt in the new language at once.</summary>
    Button LanguageButton()
    {
        var button = Ui.IconButton(Ui.LanguageIcon, Strings.Language);
        var menu = new MenuFlyout();
        foreach (var (code, name) in LanguageSetting.Languages.Prepend(("", Strings.LanguageSystem)))
        {
            var item = new MenuItem { Header = name, ToggleType = MenuItemToggleType.Radio, GroupName = "language", Tag = code };
            item.Click += (_, _) =>
            {
                LanguageSetting.Set(code);
                _main.Relocalize();
            };
            menu.Items.Add(item);
        }
        menu.Opening += (_, _) =>
        {
            string current = LanguageSetting.Current;
            foreach (MenuItem item in menu.Items.Cast<MenuItem>())
                item.IsChecked = (string)item.Tag! == current;
        };
        button.Flyout = menu;
        return button;
    }

    /// <summary>Top-right button with the dark / light / same-as-phone choice.</summary>
    static Button ThemeButton()
    {
        var button = Ui.IconButton(Ui.ThemeIcon, MobileStrings.Theme);
        var menu = new MenuFlyout();
        foreach (var (value, label) in new[]
        {
            (ThemeSetting.Dark, MobileStrings.ThemeDark),
            (ThemeSetting.Light, MobileStrings.ThemeLight),
            (ThemeSetting.System, MobileStrings.ThemeSystem),
        })
        {
            var item = new MenuItem { Header = label, ToggleType = MenuItemToggleType.Radio, GroupName = "theme" };
            item.Click += (_, _) => ThemeSetting.Set(value);
            menu.Items.Add(item);
        }
        menu.Opening += (_, _) =>
        {
            string current = ThemeSetting.Current;
            int index = current == ThemeSetting.Light ? 1 : current == ThemeSetting.System ? 2 : 0;
            for (int i = 0; i < menu.Items.Count; i++)
                ((MenuItem)menu.Items[i]!).IsChecked = i == index;
        };
        button.Flyout = menu;
        return button;
    }

    void LoadRecent()
    {
        _recent.Children.Clear();
        var recent = _main.Platform.RecentVaults;
        _recentHeader.IsVisible = recent.Count > 0;
        foreach (var document in recent)
            _recent.Children.Add(RecentRow(document));
    }

    Control RecentRow(VaultDocument document)
    {
        var texts = new StackPanel
        {
            VerticalAlignment = VerticalAlignment.Center,
            Children =
            {
                new TextBlock
                {
                    Text = Path.GetFileNameWithoutExtension(document.DisplayName),
                    FontSize = 16,
                    FontWeight = FontWeight.SemiBold,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                },
            },
        };
        string location = Location(document);
        if (location.Length > 0)
            texts.Children.Add(new TextBlock { Text = location, FontSize = 13, Opacity = 0.65, TextTrimming = TextTrimming.CharacterEllipsis });
        var badge = Ui.IconBadge(Ui.LockIcon, 44);
        badge.VerticalAlignment = VerticalAlignment.Center;
        var inner = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), ColumnSpacing = 14, Children = { badge, texts } };
        Grid.SetColumn(texts, 1);
        var open = new Button
        {
            Content = inner,
            MinHeight = 64,
            Padding = new Thickness(12, 8),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Classes = { "flat" },
        };
        open.Click += (_, _) => _main.Show(new UnlockPage(_main, document));

        var more = Ui.IconButton(Ui.MoreIcon, MobileStrings.More);
        more.VerticalAlignment = VerticalAlignment.Center;
        var remove = new MenuItem { Header = MobileStrings.RemoveFromList };
        remove.Click += (_, _) =>
        {
            _main.Platform.RemoveRecent(document);
            LoadRecent();
        };
        more.Flyout = new MenuFlyout { Items = { remove } };

        var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), Margin = new Thickness(0, 0, 4, 0) };
        row.Children.Add(open);
        Grid.SetColumn(more, 1);
        row.Children.Add(more);
        return Ui.Card(row, 0);
    }

    /// <summary>Where the vault lives: the cloud service ("Google Drive"), or the local folder ("Download", "Documents/Work"); otherwise empty.</summary>
    static string Location(VaultDocument document)
    {
        // Cloud providers have opaque document ids; name the service instead of a folder.
        string? cloud = Uri.TryCreate(document.Uri, UriKind.Absolute, out var parsed) ? parsed.Host.ToLowerInvariant() switch
        {
            "com.google.android.apps.docs.storage" => "Google Drive",
            "com.microsoft.skydrive.content.storageaccessprovider" => "OneDrive",
            "com.dropbox.product.android.dbapp.document_provider.documents" => "Dropbox",
            _ => null,
        } : null;
        if (cloud is not null)
            return cloud;
        try
        {
            string uri = Uri.UnescapeDataString(document.Uri);
            int colon = uri.LastIndexOf(':');
            int slash = uri.LastIndexOf('/');
            if (colon > uri.IndexOf("/document/", StringComparison.Ordinal) && colon < slash)
                return uri[(colon + 1)..slash];
        }
        catch (UriFormatException)
        {
        }
        return "";
    }

    async void OpenVault()
    {
        try
        {
            var document = await _main.Platform.PickVaultAsync();
            if (document is not null)
                _main.Show(new UnlockPage(_main, document));
        }
        catch (Exception e)
        {
            await _main.ShowErrorAsync(e);
        }
    }
}
