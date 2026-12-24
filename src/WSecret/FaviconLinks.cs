using System.Net;
using System.Text.RegularExpressions;

namespace WSecret;

/// <summary>Extract a few icon hints from an untrusted, bounded HTML head.
/// No browser, script execution, base override, external resources or SVG.</summary>
internal static class FaviconLinks
{
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;
    private static readonly Regex Link = new(@"<link\s[^>]*>", Options);
    private static readonly Regex Attribute = new("""\s+(?<key>[\w:-]+)\s*=\s*(?:"(?<value>[^"]*)"|'(?<value>[^']*)'|(?<value>[^\s>]+))""", Options);

    internal static void AddCandidates(string html, Uri page, Stack<Uri> probes)
    {
        int end = html.IndexOf("</head", StringComparison.OrdinalIgnoreCase);
        var links = new List<Uri>(3);
        foreach (var tag in Link.EnumerateMatches(html.AsSpan(0, end < 0 ? html.Length : end)))
        {
            if (tag.Length > 2048) continue;
            string? rel = null, href = null;
            foreach (Match attribute in Attribute.Matches(html.Substring(tag.Index, tag.Length)))
            {
                string key = attribute.Groups["key"].Value;
                if (key.Equals("rel", StringComparison.OrdinalIgnoreCase)) rel = attribute.Groups["value"].Value;
                if (key.Equals("href", StringComparison.OrdinalIgnoreCase)) href = attribute.Groups["value"].Value;
            }
            if (rel is null || string.IsNullOrWhiteSpace(href) || !IsIcon(rel)) continue;
            if (!Uri.TryCreate(page, WebUtility.HtmlDecode(href), out Uri? icon)
                || icon.Scheme != Uri.UriSchemeHttps || !icon.IsDefaultPort || icon.UserInfo.Length != 0
                || !icon.IdnHost.Equals(page.IdnHost, StringComparison.OrdinalIgnoreCase)
                || icon.AbsolutePath.EndsWith(".svg", StringComparison.OrdinalIgnoreCase)
                || links.Contains(icon)) continue;
            links.Add(icon);
            if (links.Count == 3) break;
        }
        // A declared icon takes priority over another guessed path. Keep document order.
        for (int i = links.Count - 1; i >= 0; i--) probes.Push(links[i]);
    }

    private static bool IsIcon(string rel)
    {
        foreach (string token in rel.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.Equals("icon", StringComparison.OrdinalIgnoreCase)
                || token.Equals("apple-touch-icon", StringComparison.OrdinalIgnoreCase)
                || token.Equals("apple-touch-icon-precomposed", StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
