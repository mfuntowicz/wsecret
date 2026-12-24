using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace WSecret;

/// <summary>Only the host is taken from a stored URL. Discovery uses public
/// HTTPS resources, never a stored path or a third-party icon lookup.</summary>
internal sealed class FaviconStore(string? cacheDirectory, HttpClient http)
{
    private const int MaxIconBytes = 256 * 1024;
    private const int MaxHeadBytes = 64 * 1024;
    private const int MaxRequests = 8;

    // Verified one-way HTTPS redirect pairs, not a catalog of icon URLs.
    // Never guess a domain from a vault name or trust arbitrary Location hosts.
    private static readonly Dictionary<string, string> RedirectAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["hf.co"] = "huggingface.co",
        ["ibkr.com"] = "interactivebrokers.com",
        ["ibkr.co.uk"] = "interactivebrokers.co.uk",
        ["ibkr.eu"] = "interactivebrokers.eu",
        ["ibkr.ie"] = "interactivebrokers.ie",
        ["account.nvidia.com"] = "nvidia.com",
        ["accounts.nvidia.com"] = "nvidia.com",
        ["protonmail.ch"] = "proton.me",
    };

    internal static bool TryGetHost(string url, out string host)
    {
        host = string.Empty;
        if (string.IsNullOrWhiteSpace(url)) return false;
        string address = url.Trim();
        if (address.AsSpan().ContainsAny('\r', '\n', '\0') || address.Contains('\\')) return false;

        bool bare = !address.Contains("://", StringComparison.Ordinal);
        if (bare) address = "https://" + address;
        if (!Uri.TryCreate(address, UriKind.Absolute, out Uri? uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            return false;

        // Don't reinterpret an email address or an arbitrary word as a site.
        if (bare && (uri.UserInfo.Length != 0 || !uri.Host.Contains('.'))) return false;
        host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        return host.Length != 0;
    }

    // Decoding is part of validation: neither a 200 HTML response nor a
    // corrupt local entry should count as a hit or suppress the next probe.
    internal async Task<T?> LoadAsync<T>(string host, Func<byte[], Task<T?>> decode, CancellationToken token)
        where T : class
    {
        if (token.IsCancellationRequested) return null;
        string? path = cacheDirectory is null ? null : Path.Combine(cacheDirectory,
            Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(host))) + ".bin");
        try
        {
            if (path is not null && await ReadCacheAsync(path, token) is { } cached
                && await decode(cached) is { } hit)
                return hit;

            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(10));
            var probes = new Stack<Uri>();
            var visited = new HashSet<Uri>();
            AddSite(probes, new UriBuilder(Uri.UriSchemeHttps, host).Uri);
            while (!budget.IsCancellationRequested && visited.Count < MaxRequests && probes.TryPop(out Uri? uri))
            {
                if (!visited.Add(uri)) continue;
                byte[]? bytes = await FetchAsync(uri, probes, budget.Token);
                if (bytes is null || token.IsCancellationRequested || await decode(bytes) is not { } image)
                    continue;
                if (path is not null) await WriteCacheAsync(path, bytes, token);
                return image;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        return null;
    }

    private static void AddSite(Stack<Uri> probes, Uri origin)
    {
        // LIFO: the common case still costs one request. Only consult the
        // site's home page if neither conventional icon path works.
        probes.Push(new Uri(origin, "/"));
        probes.Push(new Uri(origin, "/apple-touch-icon.png"));
        probes.Push(new Uri(origin, "/favicon.ico"));
    }

    private static void FollowRedirect(Uri uri, Uri? location, Stack<Uri> probes)
    {
        if (location is null || !Uri.TryCreate(uri, location, out Uri? next)
            || next.Scheme != Uri.UriSchemeHttps || !next.IsDefaultPort || next.UserInfo.Length != 0)
            return;

        if (uri.IdnHost.Equals(next.IdnHost, StringComparison.OrdinalIgnoreCase))
        {
            probes.Push(next);
            return;
        }

        static string WithoutWww(string name) =>
            name.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? name[4..] : name;

        string from = WithoutWww(uri.IdnHost);
        string to = WithoutWww(next.IdnHost);
        if (next.HostNameType != UriHostNameType.Dns || next.IsLoopback || !to.Contains('.')
            || (!from.Equals(to, StringComparison.OrdinalIgnoreCase)
                && !to.Equals(RedirectAliases.GetValueOrDefault(from), StringComparison.OrdinalIgnoreCase)))
            return;

        // A different origin can only be asked for its own public icons.
        // Never forward the old host's chosen path, query or fragment to it.
        probes.Clear();
        AddSite(probes, next);
    }

    private async Task<byte[]?> FetchAsync(Uri uri, Stack<Uri> probes, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var response = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                .ConfigureAwait(false);
            if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
            {
                FollowRedirect(uri, response.Headers.Location, probes);
                return null;
            }
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength == 0) return null;

            // Some login sites serve their HTML shell even for /favicon.ico.
            string? type = response.Content.Headers.ContentType?.MediaType;
            if (string.Equals(type, "text/html", StringComparison.OrdinalIgnoreCase)
                || string.Equals(type, "application/xhtml+xml", StringComparison.OrdinalIgnoreCase))
            {
                await using Stream body = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
                int capacity = (int)Math.Min(response.Content.Headers.ContentLength ?? MaxHeadBytes, MaxHeadBytes);
                byte[] head = new byte[capacity];
                int size = await body.ReadAtLeastAsync(head, capacity, throwOnEndOfStream: false, timeout.Token)
                    .ConfigureAwait(false);
                FaviconLinks.AddCandidates(Encoding.UTF8.GetString(head, 0, size), uri, probes);
                return null;
            }

            // Bound the body after decompression, including chunked responses.
            if (response.Content.Headers.ContentLength > MaxIconBytes) return null;
            await response.Content.LoadIntoBufferAsync(MaxIconBytes, timeout.Token).ConfigureAwait(false);
            byte[] bytes = await response.Content.ReadAsByteArrayAsync(timeout.Token).ConfigureAwait(false);
            return bytes.Length == 0 ? null : bytes;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or UriFormatException)
        {
            return null;
        }
    }

    private static async Task<byte[]?> ReadCacheAsync(string path, CancellationToken token)
    {
        if (!File.Exists(path)) return null;
        try
        {
            await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                bufferSize: 1, useAsync: true);
            long length = file.Length;
            if (length is <= 0 or > MaxIconBytes) return null;
            byte[] bytes = new byte[length];
            await file.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
            return bytes;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static async Task WriteCacheAsync(string path, byte[] bytes, CancellationToken token)
    {
        string temp = path + "." + Path.GetRandomFileName();
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await File.WriteAllBytesAsync(temp, bytes, token).ConfigureAwait(false);
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            // Failure to cache must not prevent display or truncate a good icon.
            try { File.Delete(temp); }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException) { }
        }
    }
}
