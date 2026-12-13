// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace Passwordlisted.App.Controls;

/// <summary>
/// One requirement of a password and whether it is met: a green tick or a red "no entry" sign, then
/// the text. Read-only: unlike a checkbox it does not look like something to click.
/// </summary>
public class RequirementMark : StackPanel
{
    public static readonly StyledProperty<bool> IsMetProperty =
        AvaloniaProperty.Register<RequirementMark, bool>(nameof(IsMet));

    public static readonly StyledProperty<string?> TextProperty =
        AvaloniaProperty.Register<RequirementMark, string?>(nameof(Text));

    private readonly StrokeIcon _icon = new() { Width = 16, Height = 16, StrokeThickness = 2.4, VerticalAlignment = VerticalAlignment.Center };
    private readonly TextBlock _text = new() { FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center };

    public RequirementMark()
    {
        Orientation = Orientation.Horizontal;
        Spacing = 7;
        Children.Add(_icon);
        Children.Add(_text);
        Update();
    }

    public bool IsMet { get => GetValue(IsMetProperty); set => SetValue(IsMetProperty, value); }
    public string? Text { get => GetValue(TextProperty); set => SetValue(TextProperty, value); }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == IsMetProperty || change.Property == TextProperty) Update();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Update();
    }

    private void Update()
    {
        _icon.Data = IsMet ? Icons.Check : Icons.Forbidden;
        _icon.Stroke = Brush(IsMet ? "CleanIcon" : "FoundIcon");
        _text.Text = Text;
        _text.Foreground = Brush(IsMet ? "Text1" : "Text2");
        // Screen readers hear the requirement and whether it is met, not just the text.
        AutomationProperties.SetName(this, $"{Text}: {(IsMet ? "✓" : "✗")}");
    }

    private IBrush? Brush(string key) =>
        this.TryFindResource(key, out var value) && value is IBrush brush ? brush : null;
}
