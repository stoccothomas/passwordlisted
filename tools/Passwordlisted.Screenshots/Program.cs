// Renders every screen of Passwordlisted to PNG without opening a window (Avalonia headless + Skia).
// Usage: dotnet run -- <output folder> [language]
using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
using Passwordlisted.App;
using Passwordlisted.App.Services;
using Passwordlisted.App.ViewModels;
using Passwordlisted.App.Views;

var outDir = args.Length > 0 ? args[0] : "shots";
var lang = args.Length > 1 ? args[1] : "en";
Directory.CreateDirectory(outDir);

AppBuilder.Configure<App>()
    .UseSkia()
    .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
    .WithInterFont()
    .SetupWithoutStarting();

var shell = new ShellViewModel();
Loc.Instance.SetLanguage(lang);
var window = new MainWindow { DataContext = shell, Width = 1120, Height = 780 };
window.Show();

void Shot(string name)
{
    for (var i = 0; i < 10; i++) Dispatcher.UIThread.RunJobs();
    Thread.Sleep(300); // let the cross-fade finish
    Dispatcher.UIThread.RunJobs();
    var frame = window.CaptureRenderedFrame();
    frame?.Save(Path.Combine(outDir, $"{lang}-{name}.png"));
    Console.WriteLine($"{lang}-{name}.png");
}

if (shell.Db.IsDownloading)
{
    // Data folder with a download in progress (PASSWORDLISTED_DATA): the work screen with the bar.
    shell.ShowCheck(); Shot("2-downloading");
    shell.Check.Password = "pinocchio"; shell.Check.CheckCommand.Execute(null); Shot("2-downloading-notyet");
    shell.Check.ClearPassword();
    shell.ShowSettings(); Shot("2-downloading-settings");
    return;
}
shell.ShowWelcome(); Shot("1-welcome");
shell.ShowCheck(); Shot("3-check-idle");
shell.Check.Password = "127"; shell.Check.CheckCommand.Execute(null); Shot("3-check-found");
shell.Check.Password = "1fq9-xx-unlikely-zz"; shell.Check.CheckCommand.Execute(null); Shot("3-check-result2");
shell.Check.ClearPassword();
shell.OpenUpdateDialog(true); Shot("4-update");
shell.CloseDialog();
shell.ShowSettings(); Shot("5-settings");
// Changing the language from the settings must keep the choice visible in the menu.
if (shell.CurrentPage is SettingsViewModel sv)
{
    sv.SelectedLanguage = sv.Languages.First(l => l.Code == "en"); Shot("5-settings-language-changed");
    sv.SelectedLanguage = sv.Languages[0]; // back to "as the system", the setting it had (it is saved)
    Loc.Instance.SetLanguage(lang);
}

// A copy in progress (export, import, move): set the state directly, a real copy of the test database is too quick.
static void SetCopy(DatabaseService db, bool busy, double progress)
{
    typeof(DatabaseService).GetProperty(nameof(DatabaseService.IsBusyCopying))!.SetValue(db, busy);
    typeof(DatabaseService).GetProperty(nameof(DatabaseService.CopyProgress))!.SetValue(db, progress);
}
if (Environment.GetEnvironmentVariable("PASSWORDLISTED_SHOT_COPY") == "1")
{
    shell.ShowSettings(); SetCopy(shell.Db, true, 0.42); Shot("6-settings-copying");
    shell.ShowWelcome(); Shot("6-welcome-copying");
    SetCopy(shell.Db, false, 0); Shot("6-welcome");
}
