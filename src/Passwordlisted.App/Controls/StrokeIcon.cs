// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Passwordlisted.App.Controls;

/// <summary>A line icon drawn on a 24x24 grid, scaled to the control size, round caps and joins.</summary>
public class StrokeIcon : Control
{
    public static readonly StyledProperty<Geometry?> DataProperty =
        AvaloniaProperty.Register<StrokeIcon, Geometry?>(nameof(Data));

    public static readonly StyledProperty<IBrush?> StrokeProperty =
        AvaloniaProperty.Register<StrokeIcon, IBrush?>(nameof(Stroke), Brushes.White);

    public static readonly StyledProperty<double> StrokeThicknessProperty =
        AvaloniaProperty.Register<StrokeIcon, double>(nameof(StrokeThickness), 2);

    static StrokeIcon()
    {
        AffectsRender<StrokeIcon>(DataProperty, StrokeProperty, StrokeThicknessProperty);
    }

    public Geometry? Data { get => GetValue(DataProperty); set => SetValue(DataProperty, value); }
    public IBrush? Stroke { get => GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    public double StrokeThickness { get => GetValue(StrokeThicknessProperty); set => SetValue(StrokeThicknessProperty, value); }

    protected override Size MeasureOverride(Size availableSize) => new(
        double.IsNaN(Width) ? 20 : Width,
        double.IsNaN(Height) ? 20 : Height);

    public override void Render(DrawingContext context)
    {
        if (Data is null || Stroke is null) return;
        var scale = Math.Min(Bounds.Width, Bounds.Height) / 24.0;
        var pen = new Pen(Stroke, StrokeThickness, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        using (context.PushTransform(Matrix.CreateScale(scale, scale)))
        {
            context.DrawGeometry(null, pen, Data);
        }
    }
}

public static class Icons
{
    public static Geometry Shield { get; } = Geometry.Parse("M12 3 L19 6 L19 11 C19 15.5 16 19.3 12 21 C8 19.3 5 15.5 5 11 L5 6 Z M9 10.5 L15 10.5 L15 15.5 L9 15.5 Z M10.5 10.5 L10.5 9 C10.5 7 13.5 7 13.5 9 L13.5 10.5");
    public static Geometry WifiOff { get; } = Geometry.Parse("M2 2 L22 22 M8.5 16.5 C10.4 14.6 13.6 14.6 15.5 16.5 M5 12.9 C6.5 11.5 8.3 10.5 10.2 10.1 M19 12.9 C18.3 12.3 17.5 11.7 16.7 11.3 M12 20 L12 20.01");
    public static Geometry Settings { get; } = Geometry.Parse("M4 7 L13 7 M17 7 L20 7 M15 5 L15 9 M4 17 L7 17 M11 17 L20 17 M9 15 L9 19 M4 12 L20 12");
    public static Geometry Eye { get; } = Geometry.Parse("M2.5 12 C2.5 12 6 5 12 5 C18 5 21.5 12 21.5 12 C21.5 12 18 19 12 19 C6 19 2.5 12 2.5 12 Z M15 12 A3 3 0 1 1 9 12 A3 3 0 1 1 15 12 Z");
    public static Geometry EyeOff { get; } = Geometry.Parse("M3 3 L21 21 M10.6 10.6 A2 2 0 0 0 13.4 13.4 M9.4 5.2 C10.2 5.1 11.1 5 12 5 C18 5 21.5 12 21.5 12 C20.7 13.4 19.7 14.7 18.5 15.8 M6.2 6.7 C3.9 8.3 2.5 12 2.5 12 C2.5 12 6 19 12 19 C13.4 19 14.8 18.7 16 18.1");
    public static Geometry Warning { get; } = Geometry.Parse("M12 3 L21.5 20 L2.5 20 Z M12 10 L12 14 M12 17.5 L12 17.51");
    public static Geometry Check { get; } = Geometry.Parse("M20 6 L9 17 L4 12");
    public static Geometry Forbidden { get; } = Geometry.Parse("M21 12 A9 9 0 1 1 3 12 A9 9 0 1 1 21 12 Z M5.6 5.6 L18.4 18.4");
    public static Geometry Info { get; } = Geometry.Parse("M21 12 A9 9 0 1 1 3 12 A9 9 0 1 1 21 12 Z M12 8 L12 12 M12 16 L12 16.01");
    public static Geometry Refresh { get; } = Geometry.Parse("M21 12 A9 9 0 1 1 18.4 5.6 M21 3 L21 9 L15 9");
    public static Geometry Download { get; } = Geometry.Parse("M12 4 L12 15 M7 10 L12 15 L17 10 M5 20 L19 20");
    public static Geometry Back { get; } = Geometry.Parse("M15 18 L9 12 L15 6");
    public static Geometry Folder { get; } = Geometry.Parse("M3 7 C3 5.9 3.9 5 5 5 L9 5 L11 7 L19 7 C20.1 7 21 7.9 21 9 L21 17 C21 18.1 20.1 19 19 19 L5 19 C3.9 19 3 18.1 3 17 Z");
    public static Geometry Upload { get; } = Geometry.Parse("M12 15 L12 4 M7 9 L12 4 L17 9 M5 20 L19 20");
    public static Geometry Pause { get; } = Geometry.Parse("M9 5 L9 19 M15 5 L15 19");
    public static Geometry Globe { get; } = Geometry.Parse("M21 12 A9 9 0 1 1 3 12 A9 9 0 1 1 21 12 Z M3 12 L21 12 M12 3 C9.5 5.5 8.5 8.5 8.5 12 C8.5 15.5 9.5 18.5 12 21 M12 3 C14.5 5.5 15.5 8.5 15.5 12 C15.5 15.5 14.5 18.5 12 21");
    public static Geometry Key { get; } = Geometry.Parse("M10.5 12 A4.5 4.5 0 1 1 1.5 12 A4.5 4.5 0 1 1 10.5 12 Z M10.5 12 L22 12 M18 12 L18 16 M21 12 L21 15");
    public static Geometry Copy { get; } = Geometry.Parse("M9 9 L20 9 L20 20 L9 20 Z M5 15 L4 15 L4 4 L15 4 L15 5");
    public static Geometry ChevronDown { get; } = Geometry.Parse("M6 9 L12 15 L18 9");
    public static Geometry ChevronUp { get; } = Geometry.Parse("M6 15 L12 9 L18 15");
    public static Geometry Play { get; } = Geometry.Parse("M7 4 L19 12 L7 20 Z");
}
