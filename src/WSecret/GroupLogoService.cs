using System.Net;
using System.Runtime.InteropServices;

using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

using Windows.Graphics.Imaging;
using Windows.Storage;

namespace WSecret;

/// <summary>
/// UI-dispatcher state scoped to one unlocked index. Only GetUrl may expose a
/// value for icons. Never log the address, even on network or decode failure.
/// </summary>
internal sealed class GroupLogoService : IDisposable
{
    private static readonly FaviconStore Store = new(CacheDirectory(), new HttpClient(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.All,
        UseCookies = false,
    }));

    private readonly BrokerClient _broker;
    private readonly CancellationTokenSource _stop;
    private readonly SemaphoreSlim _slots = new(3);
    private readonly ILookup<string, EntryItem>? _urlsByTitle;
    private readonly Dictionary<EntryItem, (Task<LoadedLogo> Load, long RetryAfter)> _loads = new();
    private readonly Dictionary<string, Task<ImageSource?>> _pendingHosts = new(StringComparer.Ordinal);

    // Keep only the normalized hostname (not the stored URL) alongside a
    // completed load. Even a failed download from a different host is a conflict.
    private readonly record struct LoadedLogo(string? Host, ImageSource? Image);

    internal GroupLogoService(BrokerClient broker, List<EntryItem>? index, CancellationToken lifetime)
    {
        _broker = broker;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        // A search can hide both a sibling url field and a conflicting site.
        // Never infer uniqueness from a filtered or truncated list.
        _urlsByTitle = index?.Where(static entry => entry.FieldLabel == "url")
            .ToLookup(static entry => entry.NamePath.Group, StringComparer.OrdinalIgnoreCase);
    }

    internal void PopulateVisible(IReadOnlyList<SecretGroup> groups, int first, int last)
    {
        // Start all direct loads before considering peers, even when the row
        // without a URL appears first. Only visible rows can start a load.
        List<SecretGroup>? recipients = null;
        for (int i = first; i <= last; i++)
        {
            SecretGroup group = groups[i];
            if (group.HasGroupBrand || group.Logo is not null) continue;

            EntryItem? entry = group.UrlEntry;
            if (entry?.FieldPath != "url" && _urlsByTitle is not null)
            {
                foreach (EntryItem candidate in _urlsByTitle[group.Title])
                {
                    if (candidate.NamePath.GroupKey != group.GroupKey || candidate.FieldPath != "url") continue;
                    entry = candidate;
                    break;
                }
            }

            if (entry is not null) _ = PopulateAsync(group, entry);
            else if (_urlsByTitle?.Contains(group.Title) == true) (recipients ??= []).Add(group);
        }

        if (recipients is not null)
            foreach (SecretGroup group in recipients) _ = ReuseAsync(group);
    }

    private async Task ReuseAsync(SecretGroup group)
    {
        CancellationToken token = _stop.Token;
        string? host = null;
        ImageSource? image = null;
        foreach (EntryItem peer in _urlsByTitle![group.Title])
        {
            // Read only existing tasks. An unseen site, an unresolved URL or
            // an own nested URL hidden by search makes borrowing unsafe.
            if (peer.NamePath.GroupKey == group.GroupKey || !_loads.TryGetValue(peer, out var request)) return;
            LoadedLogo result = await request.Load;
            if (token.IsCancellationRequested || result.Host is null
                || (host is not null && host != result.Host)) return;
            host = result.Host;
            image ??= result.Image;
        }
        group.Logo = image;
    }

    private async Task PopulateAsync(SecretGroup group, EntryItem entry)
    {
        CancellationToken token = _stop.Token;
        // Keep successes and share in-flight work, but don't pin a transient
        // failure for the entire unlock. Retry only when the row returns.
        long now = Environment.TickCount64;
        if (!_loads.TryGetValue(entry, out var request)
            || (now >= request.RetryAfter && request.Load.IsCompletedSuccessfully && request.Load.Result.Image is null))
        {
            request = (LoadAsync(entry, token), now + 30_000);
            _loads[entry] = request;
        }
        LoadedLogo result = await request.Load;
        if (!token.IsCancellationRequested) group.Logo = result.Image;
    }

    private async Task<LoadedLogo> LoadAsync(EntryItem entry, CancellationToken token)
    {
        try
        {
            await _slots.WaitAsync(token);
            try
            {
                string? host = await ReadHostAsync(entry, token);
                if (host is null || token.IsCancellationRequested) return default;
                if (_pendingHosts.TryGetValue(host, out var existing)) return new(host, await existing);

                var download = Store.LoadAsync(host, DecodeAsync, token);
                _pendingHosts.Add(host, download);
                try { return new(host, await download); }
                finally { _pendingHosts.Remove(host); }
            }
            finally { _slots.Release(); }
        }
        catch (Exception ex) when (ex is OperationCanceledException or BrokerRequestException
            or IOException or BrokerProtocolException or ObjectDisposedException or UriFormatException)
        {
            return default;
        }
    }

    private async Task<string?> ReadHostAsync(EntryItem entry, CancellationToken token)
    {
        byte[] raw = await _broker.GetUrlAsync(entry.RawName, token);
        try { return FaviconStore.TryGetHost(NameCodec.ToDisplayString(raw), out string host) ? host : null; }
        finally { Array.Clear(raw); }
    }

    private static string? CacheDirectory()
    {
        try { return Path.Combine(ApplicationData.Current.LocalCacheFolder.Path, "group-logos"); }
        catch (Exception ex) when (ex is InvalidOperationException or COMException or UnauthorizedAccessException)
        {
            // An unpackaged desktop launch has no package-local ApplicationData.
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return local.Length == 0 ? null : Path.Combine(local, "WSecret", "group-logos");
        }
    }

    private static async Task<ImageSource?> DecodeAsync(byte[] bytes)
    {
        try
        {
            // Use Windows' image codecs for ICO as well as PNG. Reject tiny
            // compressed files claiming a huge bitmap before allocating pixels.
            using var stream = new MemoryStream(bytes, writable: false).AsRandomAccessStream();
            var decoder = await BitmapDecoder.CreateAsync(stream);
            if (decoder.PixelWidth is 0 or > 1024 || decoder.PixelHeight is 0 or > 1024) return null;
            var transform = new BitmapTransform();
            uint longest = Math.Max(decoder.PixelWidth, decoder.PixelHeight);
            if (longest > 64)
            {
                transform.ScaledWidth = Math.Max(1, decoder.PixelWidth * 64 / longest);
                transform.ScaledHeight = Math.Max(1, decoder.PixelHeight * 64 / longest);
            }
            using var bitmap = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8,
                BitmapAlphaMode.Premultiplied, transform, ExifOrientationMode.IgnoreExifOrientation,
                ColorManagementMode.DoNotColorManage);
            // SoftwareBitmapSource can reread its input on a later surface
            // rebuild. Give XAML its own pixels before disposing the decoder output.
            var image = new WriteableBitmap(bitmap.PixelWidth, bitmap.PixelHeight);
            bitmap.CopyToBuffer(image.PixelBuffer);
            image.Invalidate();
            return image;
        }
        catch (Exception ex) when (ex is COMException or ArgumentException or IOException
            or InvalidOperationException or NotSupportedException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
    }
}
