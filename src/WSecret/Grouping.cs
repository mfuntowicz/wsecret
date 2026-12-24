using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;

namespace WSecret;

// ---------------------------------------------------------------------------
// Grouping and field nomenclature for the Quick Access shell. SECURITY
// CONTRACT: metadata only — raw name bytes, slots, counts, presentation text.
// Secret values, passphrases, TOTP seeds and TOTP digits never enter the CLR;
// they are handled exclusively by the broker process.
//
// PATH NORMALIZATION (shared UI contract): split the raw name on ASCII '/'.
//   1 segment  -> Default/Default/<key>
//   2 segments -> Default/<group>/<key>
//   3+         -> <vault>/<group>/<rest>, field leaf = last segment
// Groups are keyed by the exact raw (vault, group) pair; all text members are
// the injective per-segment escaping from EntryPresentation, so presentation
// collisions cannot merge distinct raw names.
// ---------------------------------------------------------------------------

/// <summary>Field classification of a name's leaf segment.</summary>
internal enum FieldKind : byte
{
    /// <summary>Leaf is not one of the known field kinds.</summary>
    Secret = 0,

    Username = 1,
    Password = 2,
    Url = 3,
    Totp = 4,
    Totp32 = 5,
}

/// <summary>
/// Normalized projection of one raw name (see the path-normalization contract
/// above). Grouping identity is <see cref="GroupKey"/>, built from the exact
/// raw (vault, group) bytes; the text members are escaped presentation only.
/// </summary>
internal readonly record struct NamePathParts(
    string Vault,
    string Group,
    string FieldPath,
    string Leaf,
    FieldKind Kind,
    string GroupKey);

/// <summary>
/// Builds <see cref="SecretGroup"/>s from entry rows and owns the shared path
/// normalization, field-kind and ordering rules. PRESENTATION ONLY: identity
/// remains the exact raw name bytes plus slot — grouping never merges,
/// deduplicates or rewrites entries.
/// </summary>
internal static class GroupBuilder
{
    /// <summary>
    /// Groups entries by exact raw (vault, group) and orders each group's
    /// fields: username, password, url, totp, totp32, then label.
    /// </summary>
    internal static List<SecretGroup> Build(IReadOnlyList<EntryItem> entries)
    {
        var groups = new Dictionary<string, GroupWork>(StringComparer.Ordinal);
        var keys = new List<string>(entries.Count);
        foreach (EntryItem entry in entries)
        {
            NamePathParts path = entry.NamePath;
            if (!groups.TryGetValue(path.GroupKey, out GroupWork? work))
            {
                work = new GroupWork(path.Vault, path.Group);
                groups.Add(path.GroupKey, work);
                keys.Add(path.GroupKey);
            }

            work.Entries.Add(entry);
        }

        var result = new List<SecretGroup>(groups.Count);
        foreach (string key in keys)
        {
            GroupWork work = groups[key];
            work.Entries.Sort(CompareFields);
            result.Add(new SecretGroup(key, work.Vault, work.Group, work.Entries));
        }

        result.Sort(CompareGroups);
        return result;
    }

    // Use the same raw group and vault for identity and icons. Everything
    // below those two components is a field, even when it looks like a brand.
    internal static void SplitName(ReadOnlySpan<byte> name, out ReadOnlySpan<byte> vault,
        out ReadOnlySpan<byte> group, out ReadOnlySpan<byte> fields)
    {
        vault = group = "Default"u8;
        fields = name;
        int first = name.IndexOf((byte)'/');
        if (first < 0) return;

        group = name[..first];
        fields = name[(first + 1)..];
        int second = fields.IndexOf((byte)'/');
        if (second < 0) return;

        vault = group;
        group = fields[..second];
        fields = fields[(second + 1)..];
    }

    /// <summary>Normalizes one raw name per the shared path contract.</summary>
    internal static NamePathParts Normalize(byte[] rawName)
    {
        SplitName(rawName, out var vault, out var group, out var fields);
        int last = fields.LastIndexOf((byte)'/');
        ReadOnlySpan<byte> leaf = fields[(last + 1)..];
        string label = EntryPresentation.EscapeSegment(leaf);
        string fieldPath = label;
        if (last >= 0)
        {
            var rest = new List<string>();
            foreach (Range range in fields[..last].Split((byte)'/'))
                rest.Add(EntryPresentation.EscapeSegment(fields[range]));
            rest.Add(label);
            fieldPath = string.Join("/", rest);
        }

        return new NamePathParts(
            EntryPresentation.EscapeSegment(vault),
            EntryPresentation.EscapeSegment(group),
            fieldPath,
            label,
            Classify(leaf),
            Convert.ToHexString(vault) + "/" + Convert.ToHexString(group));
    }

    /// <summary>Canonical field-kind label ("username", … ; "Secret" otherwise).</summary>
    internal static string KindLabel(FieldKind kind) => kind switch
    {
        FieldKind.Username => "username",
        FieldKind.Password => "password",
        FieldKind.Url => "url",
        FieldKind.Totp => "totp",
        FieldKind.Totp32 => "totp32",
        _ => "Secret",
    };

    /// <summary>Field kinds match the leaf segment case-insensitively.</summary>
    private static FieldKind Classify(ReadOnlySpan<byte> leaf)
    {
        if (MatchesIgnoreCase(leaf, "username"u8))
        {
            return FieldKind.Username;
        }

        if (MatchesIgnoreCase(leaf, "password"u8))
        {
            return FieldKind.Password;
        }

        if (MatchesIgnoreCase(leaf, "url"u8))
        {
            return FieldKind.Url;
        }

        if (MatchesIgnoreCase(leaf, "totp"u8))
        {
            return FieldKind.Totp;
        }

        if (MatchesIgnoreCase(leaf, "totp32"u8))
        {
            return FieldKind.Totp32;
        }

        return FieldKind.Secret;
    }

    /// <summary>ASCII case-insensitive equality (kind names are ASCII).</summary>
    private static bool MatchesIgnoreCase(ReadOnlySpan<byte> value, ReadOnlySpan<byte> lower)
    {
        if (value.Length != lower.Length)
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            byte b = value[i];
            if (b is >= (byte)'A' and <= (byte)'Z')
            {
                b = (byte)(b + 32);
            }

            if (b != lower[i])
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>username, password, url, totp, totp32, then label.</summary>
    private static int CompareFields(EntryItem a, EntryItem b)
    {
        int rank = KindRank(a.NamePath.Kind).CompareTo(KindRank(b.NamePath.Kind));
        if (rank != 0)
        {
            return rank;
        }

        rank = string.CompareOrdinal(a.FieldLabel, b.FieldLabel);
        if (rank != 0)
        {
            return rank;
        }

        rank = string.CompareOrdinal(a.FieldPath, b.FieldPath);
        return rank != 0 ? rank : a.Slot.CompareTo(b.Slot);
    }

    /// <summary>Groups sort by Title ordinal; Breadcrumb and GroupKey break ties.</summary>
    private static int CompareGroups(SecretGroup a, SecretGroup b)
    {
        int rank = string.CompareOrdinal(a.Title, b.Title);
        if (rank != 0)
        {
            return rank;
        }

        rank = string.CompareOrdinal(a.Breadcrumb, b.Breadcrumb);
        return rank != 0 ? rank : string.CompareOrdinal(a.GroupKey, b.GroupKey);
    }

    private static int KindRank(FieldKind kind) => kind switch
    {
        FieldKind.Username => 0,
        FieldKind.Password => 1,
        FieldKind.Url => 2,
        FieldKind.Totp => 3,
        FieldKind.Totp32 => 4,
        _ => 5,
    };

    /// <summary>Group-key accumulator (raw identity + display text + rows).</summary>
    private sealed class GroupWork
    {
        internal GroupWork(string vault, string group)
        {
            Vault = vault;
            Group = group;
        }

        internal string Vault { get; }

        internal string Group { get; }

        internal List<EntryItem> Entries { get; } = new();
    }
}

/// <summary>
/// One group row: the exact raw (vault, group) pairing behind
/// <see cref="GroupKey"/> plus its escaped presentation. Fields are grouped,
/// never merged or deduplicated — every row of <see cref="Entries"/> keeps its
/// own raw name plus slot.
/// </summary>
public sealed class SecretGroup : ObservableObject
{
    /// <summary>Folder-style fallback mark for the logo slot (XAML geometry mini-language).</summary>
    private const string FallbackMarkData =
        "M 3.2 5.6 C 3.2 4.5 4.1 3.6 5.2 3.6 L 9.7 3.6 C 10.5 3.6 11.2 4 11.7 4.6 L 12.8 6 C 13.2 6.5 13.8 6.8 14.5 6.8 " +
        "L 18.8 6.8 C 19.9 6.8 20.8 7.7 20.8 8.8 L 20.8 18.4 C 20.8 19.5 19.9 20.4 18.8 20.4 L 5.2 20.4 C 4.1 20.4 3.2 " +
        "19.5 3.2 18.4 Z";

    private readonly bool _brandMarked;
    private ImageSource? _logo;

    internal SecretGroup(string groupKey, string vault, string group, List<EntryItem> entries)
    {
        GroupKey = groupKey;
        // The synthesized Default vault is already the group name; do not
        // repeat it as a breadcrumb. Named vaults stay visible.
        Breadcrumb = vault == group ? string.Empty : vault;
        Title = group;
        DisplayName = vault + "/" + group;
        Entries = entries;
        EntryCountText = entries.Count == 1 ? "1 field" : entries.Count + " fields";

        bool brandMarked = false;
        foreach (EntryItem entry in entries)
        {
            if (PasswordEntry is null && entry.IsPassword)
            {
                PasswordEntry = entry;
            }

            if (CodeEntry is null && entry.IsCode)
            {
                CodeEntry = entry;
            }

            // GetUrl permits only an exact lowercase leaf. Prefer A/B/url
            // to a nested field such as A/B/other/url.
            if (entry.IsUrl && entry.FieldLabel == "url"
                && (UrlEntry is null || (entry.FieldPath == "url" && UrlEntry.FieldPath != "url")))
            {
                UrlEntry = entry;
            }

            brandMarked |= entry.HasBrandMark;
        }

        _brandMarked = brandMarked;
        // Every member has the same raw group key, including filtered results.
        GroupBuilder.SplitName(entries[0].RawName, out var parent, out var name, out _);
        string? groupGlyph = BrandIcons.FindGlyph(name);
        HasGroupBrand = groupGlyph is not null;
        BrandIconGlyph = groupGlyph ?? BrandIcons.FindGlyph(parent);
    }

    /// <summary>Escaped group segment — the row headline.</summary>
    public string Title { get; }

    /// <summary>Escaped vault segment — the container above the group.</summary>
    public string Breadcrumb { get; }

    /// <summary>Field count: "N fields", singular "1 field".</summary>
    public string EntryCountText { get; }

    /// <summary>Escaped full group path (vault + "/" + group).</summary>
    public string DisplayName { get; }

    /// <summary>Group fields, sorted username, password, url, totp, totp32, then label.</summary>
    public IReadOnlyList<EntryItem> Entries { get; }

    /// <summary>First password field in sort order, for the group quick action.</summary>
    internal EntryItem? PasswordEntry { get; }

    /// <summary>First code field (totp/totp32 kind or code-name heuristic) in sort order.</summary>
    internal EntryItem? CodeEntry { get; }

    /// <summary>Direct url field, or the first eligible nested url.</summary>
    internal EntryItem? UrlEntry { get; }

    /// <summary>Exact raw (vault, group) identity key; stable across refreshes.</summary>
    internal string GroupKey { get; }

    /// <summary>A group match is final; a parent match may yield to a favicon.</summary>
    internal bool HasGroupBrand { get; }

    public string? BrandIconGlyph { get; }

    public bool HasLogo => Logo is not null;

    /// <summary>Whether a packaged brand glyph should replace the fallback.</summary>
    public bool HasBrandIcon => !HasLogo && BrandIconGlyph is not null;

    /// <summary>Whether the original generated fallback icon should be shown.</summary>
    public bool ShowFallbackIcon => !HasLogo && BrandIconGlyph is null;

    /// <summary>
    /// Fetched favicon (GroupLogoService). Null until loaded and on failure —
    /// the UI shows a matched brand glyph, or <see cref="CreateFallbackIcon"/>
    /// when no brand matches.
    /// </summary>
    public ImageSource? Logo
    {
        get => _logo;
        internal set
        {
            if (SetProperty(ref _logo, value))
            {
                // Favicons often have transparent areas. Do not layer a
                // folder or brand glyph behind them.
                OnPropertyChanged(nameof(HasLogo));
                OnPropertyChanged(nameof(HasBrandIcon));
                OnPropertyChanged(nameof(ShowFallbackIcon));
            }
        }
    }

    // A WinUI Geometry has one visual owner (see EntryItem.CreateIcon): convert
    // the path literal on every call instead of sharing one instance.
    public Geometry CreateFallbackIcon() =>
        (Geometry)XamlBindingHelper.ConvertValue(typeof(Geometry), FallbackMarkData);

    /// <summary>
    /// Brand-mark styling for the fallback icon, matching EntryItem.IconStyle:
    /// brand-colored when the group holds brand-marked fields, default otherwise.
    /// </summary>
    public Style? FallbackIconStyle =>
        _brandMarked ? (Style)Application.Current.Resources["BrandResultIcon"] : null;

    public override string ToString() => DisplayName;
}
