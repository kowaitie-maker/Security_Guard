using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

/// <summary>
/// Build-time tool: draws the Security Guard shield and writes a multi-resolution .ico (16..256, PNG-compressed)
/// plus a tray variant. The icon is then embedded in every exe (Win32 icon + managed resource), so no exe ever
/// has to extract its icon from its own path (that fails for UNC paths like \\server\share\setup.exe).
/// Usage: IconGen.exe out\build
/// </summary>
public static class IconGen
{
    public static int Main(string[] args)
    {
        string dir = args.Length > 0 ? args[0] : ".";
        Directory.CreateDirectory(dir);
        Write(Path.Combine(dir, "SecurityGuard.ico"), Color.FromArgb(0, 94, 140), Color.FromArgb(0, 64, 98), false);
        Write(Path.Combine(dir, "SecurityGuard-Parent.ico"), Color.FromArgb(16, 124, 66), Color.FromArgb(10, 84, 44), false);
        Write(Path.Combine(dir, "SecurityGuard-Paused.ico"), Color.FromArgb(157, 93, 0), Color.FromArgb(120, 70, 0), true);
        Write(Path.Combine(dir, "SecurityGuard-Rescue.ico"), Color.FromArgb(192, 32, 38), Color.FromArgb(140, 20, 24), false);
        Console.WriteLine("icons written to " + Path.GetFullPath(dir));
        return 0;
    }

    static void Write(string path, Color top, Color bottom, bool paused)
    {
        var sizes = new[] { 16, 20, 24, 32, 40, 48, 64, 256 };
        var images = new List<byte[]>();
        foreach (int s in sizes) images.Add(Render(s, top, bottom, paused));
        using (var fs = new FileStream(path, FileMode.Create))
        using (var w = new BinaryWriter(fs))
        {
            w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length);
            int offset = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++)
            {
                int s = sizes[i];
                w.Write((byte)(s >= 256 ? 0 : s)); w.Write((byte)(s >= 256 ? 0 : s));
                w.Write((byte)0); w.Write((byte)0);
                w.Write((short)1); w.Write((short)32);
                w.Write(images[i].Length); w.Write(offset);
                offset += images[i].Length;
            }
            foreach (var img in images) w.Write(img);
        }
    }

    static byte[] Render(int size, Color top, Color bottom, bool paused)
    {
        using (var bmp = new Bitmap(size, size, PixelFormat.Format32bppArgb))
        {
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                float m = size * 0.06f, w = size - 2 * m, h = size - 2 * m;
                var shield = new GraphicsPath();
                shield.AddLine(m + w * 0.5f, m, m + w, m + h * 0.16f);
                shield.AddBezier(m + w, m + h * 0.16f, m + w, m + h * 0.62f, m + w * 0.78f, m + h * 0.86f, m + w * 0.5f, m + h);
                shield.AddBezier(m + w * 0.5f, m + h, m + w * 0.22f, m + h * 0.86f, m, m + h * 0.62f, m, m + h * 0.16f);
                shield.CloseFigure();
                using (var br = new LinearGradientBrush(new RectangleF(0, 0, size, size), top, bottom, 90f)) g.FillPath(br, shield);
                using (var pen = new Pen(Color.FromArgb(230, 255, 255, 255), Math.Max(1f, size / 24f))) g.DrawPath(pen, shield);
                float lw = Math.Max(1.6f, size / 9f);
                using (var pen = new Pen(Color.White, lw) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                {
                    if (paused)
                    {
                        g.DrawLine(pen, size * 0.40f, size * 0.34f, size * 0.40f, size * 0.66f);
                        g.DrawLine(pen, size * 0.60f, size * 0.34f, size * 0.60f, size * 0.66f);
                    }
                    else
                    {
                        g.DrawLines(pen, new[] { new PointF(size * 0.30f, size * 0.50f), new PointF(size * 0.45f, size * 0.64f), new PointF(size * 0.71f, size * 0.36f) });
                    }
                }
            }
            using (var ms = new MemoryStream())
            {
                bmp.Save(ms, ImageFormat.Png);
                return ms.ToArray();
            }
        }
    }
}
