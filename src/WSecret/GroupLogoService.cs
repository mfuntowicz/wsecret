using System.Security.Cryptography;
using System.Text;

using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

using Windows.Storage;
using Windows.Storage.Streams;

namespace WSecret;

// ---------------------------------------------------------------------------
// UI-side group logo loader. SECURITY CONTRACT (accepted weakening, user
// decision): this component deliberately receives the stored `url` VALUE from
// the broker via GetUrl and contacts the network to fetch a site icon. Only
// the URL's host component is ever used — scheme is restricted to http/https
// and path, query, fragment and userinfo are discarded before any request —
// and fetched bytes are validated as an image before use. Nothing else from
// the store reaches the network; the URL is never logged or embedded in error
// text, and every failure degrades to "no logo" rather than surfacing details.
// ---------------------------------------------------------------------------

/// <summary>
/// Fetches and caches site icons for URL entries (one logo per group).
/// Must be called from the UI thread; images are created on the calling
/// dispatcher. Never throws: every failure (parse, network, decode, cache)
/// resolves to <c>null</c>.
/// </summary>
internal static class GroupLogoService
{
    /// <summary>Upper bound on any fetched icon body; larger responses are rejected.</summary>
    private const int MaxIconBytes = 256 * 1024;

    /// <summary>Cache subfolder under <see cref="ApplicationData.LocalCacheFolder"/>.</summary>
    private const string CacheFolderName = "group-logos";

    /// <summary>Icon paths probed on the host, in order.</summary>
    private static readonly string[] IconPaths = ["/favicon.ico", "/apple-touch-icon.png"];

    private static readonly HttpClient Http = CreateHttpClient();

    /// <summary>
    /// Loads the site icon for <paramref name="url"/>, consulting the on-disk
    /// cache before the network. Returns <c>null</c> when no valid icon exists.
    /// </summary>
    internal static async Task<ImageSource?> LoadAsync(string url, CancellationToken cancellationToken)
    {
        try
        {
            if (!TryGetHost(url, out string host))
                return null;

            string cachePath = GetCachePath(host);
            byte[]? cached = await TryReadCacheAsync(cachePath, cancellationToken);
            if (cached is not null)
            {
                ImageSource? image = await TryCreateImageAsync(cached);
                if (image is not null)
                    return image;
                TryDeleteCacheFile(cachePath); // stale or corrupt entry: refetch
            }

            foreach (string iconPath in IconPaths)
            {
                if (cancellationToken.IsCancellationRequested)
                    return null;

                byte[]? bytes = await FetchAsync(new Uri("https://" + host + iconPath), cancellationToken);
                if (bytes is null)
                    continue;

                ImageSource? fetched = await TryCreateImageAsync(bytes);
                if (fetched is null)
                    continue;

                await TryWriteCacheAsync(cachePath, bytes, cancellationToken);
                return fetched;
            }

            return null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Accepts absolute http/https URLs and extracts only the host. Path,
    /// query, fragment, userinfo and port are never propagated.
    /// </summary>
    private static bool TryGetHost(string url, out string host)
    {
        host = string.Empty;
        if (string.IsNullOrEmpty(url))
            return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
            return false;
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return false;
        if (string.IsNullOrEmpty(uri.Host))
            return false;
        host = uri.Host;
        return true;
    }

    /// <summary>Cache file for a host: SHA-256 of the lowercase host name.</summary>
    private static string GetCachePath(string host)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(host.ToLowerInvariant()));
        return Path.Combine(
            ApplicationData.Current.LocalCacheFolder.Path,
            CacheFolderName,
            Convert.ToHexString(digest).ToLowerInvariant() + ".bin");
    }

    private static async Task<byte[]?> TryReadCacheAsync(string cachePath, CancellationToken cancellationToken)
    {
        try
        {
            if (!File.Exists(cachePath))
                return null;
            byte[] bytes = await File.ReadAllBytesAsync(cachePath, cancellationToken);
            return bytes.Length is > 0 and <= MaxIconBytes ? bytes : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Best-effort cache write: a validated image is returned even if persistence fails.</summary>
    private static async Task TryWriteCacheAsync(string cachePath, byte[] bytes, CancellationToken cancellationToken)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(cachePath)!);
            await File.WriteAllBytesAsync(cachePath, bytes, cancellationToken);
        }
        catch (Exception)
        {
        }
    }

    private static void TryDeleteCacheFile(string cachePath)
    {
        try
        {
            File.Delete(cachePath);
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Fetches a single icon candidate; rejects non-success, redirects and oversized bodies.</summary>
    private static async Task<byte[]?> FetchAsync(Uri uri, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response =
            await Http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (!response.IsSuccessStatusCode)
            return null;
        if (response.Content.Headers.ContentLength is long declared && declared > MaxIconBytes)
            return null;

        await using Stream body = await response.Content.ReadAsStreamAsync(cancellationToken);
        byte[] buffer = new byte[MaxIconBytes + 1];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await body.ReadAsync(buffer.AsMemory(total, buffer.Length - total), cancellationToken);
            if (read == 0)
                break;
            total += read;
        }
        return total is > 0 and <= MaxIconBytes ? buffer.AsSpan(0, total).ToArray() : null;
    }

    /// <summary>Validates <paramref name="bytes"/> as an image by decoding into a <see cref="BitmapImage"/>.</summary>
    private static async Task<ImageSource?> TryCreateImageAsync(byte[] bytes)
    {
        if (bytes.Length == 0)
            return null;
        try
        {
            using InMemoryRandomAccessStream stream = new();
            DataWriter writer = new(stream.GetOutputStreamAt(0));
            writer.WriteBytes(bytes);
            await writer.StoreAsync();
            writer.DetachStream(); // keep the stream open for decoding
            stream.Seek(0);
            BitmapImage image = new();
            await image.SetSourceAsync(stream);
            return image;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static HttpClient CreateHttpClient()
    {
        HttpClientHandler handler = new()
        {
            AllowAutoRedirect = false,
            UseCookies = false,
        };
        return new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
    }
}
