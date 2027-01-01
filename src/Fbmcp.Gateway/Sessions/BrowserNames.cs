// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Gateway.Sessions;

/// <summary>Names a browser for its user, for example "Firefox, Windows". Nothing else of what the browser says is kept.</summary>
internal static class BrowserNames
{
    // The order counts: most browsers also claim to be one of the later ones.
    private static readonly (string Sign, string Name)[] Browsers =
        [("Edg", "Edge"), ("OPR/", "Opera"), ("SamsungBrowser", "Samsung Internet"), ("Firefox/", "Firefox"), ("FxiOS", "Firefox"), ("CriOS", "Chrome"), ("Chrome/", "Chrome"), ("Safari/", "Safari")];

    private static readonly (string Sign, string Name)[] Systems =
        [("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"), ("Macintosh", "Mac"), ("CrOS", "ChromeOS"), ("Linux", "Linux")];

    public static string Of(string? userAgent) => $"{Find(Browsers, userAgent) ?? "Browser"}, {Find(Systems, userAgent) ?? "other system"}";

    private static string? Find((string Sign, string Name)[] list, string? text) =>
        list.FirstOrDefault(x => text?.Contains(x.Sign, StringComparison.Ordinal) == true).Name;
}
