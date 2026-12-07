using Avalonia.Platform.Storage;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using YubiVault.Core;

namespace YubiVault.App;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var settings = AppSettings.Load();
            Localization.Apply(settings.Language);
            // A vault passed on the command line (e.g. a double-clicked .yvault file) is selected right away;
            // one that cannot be read says why on the start page instead of being dropped.
            string? vault = FileFromArguments(desktop.Args ?? []);
            var window = new MainWindow(settings, vault);
            desktop.MainWindow = window;

            // macOS hands double-clicked files to the running app instead of the command line.
            if (TryGetFeature(typeof(IActivatableLifetime)) is IActivatableLifetime activatable)
            {
                activatable.Activated += (_, e) =>
                {
                    if (e is FileActivatedEventArgs files &&
                        files.Files.Select(f => f.TryGetLocalPath()).FirstOrDefault(p => p is not null && Vault.Exists(p)) is { } path)
                        window.OpenFromSystem(path);
                };
            }
            Dispatcher.UIThread.UnhandledException += (_, e) =>
            {
                e.Handled = true;
                _ = Dialogs.AlertAsync(window, YubiVault.App.Resources.Strings.UnexpectedError, Dialogs.Describe(e.Exception));
            };
        }
        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>
    /// The file the system asked to open: the first argument that is not an option, as a full path. Some
    /// launchers pass a file:// URI rather than a path.
    /// </summary>
    internal static string? FileFromArguments(IEnumerable<string> args)
    {
        foreach (string arg in args)
        {
            if (string.IsNullOrWhiteSpace(arg) || arg.StartsWith('-'))
                continue;
            try
            {
                string path = arg.StartsWith("file:", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(arg, UriKind.Absolute, out var uri)
                    ? uri.LocalPath : arg;
                return System.IO.Path.GetFullPath(path);
            }
            catch (Exception e) when (e is ArgumentException or NotSupportedException or System.IO.PathTooLongException)
            {
            }
        }
        return null;
    }
}
