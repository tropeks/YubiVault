using System.Globalization;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using NSec.Cryptography;

namespace YubiVault.Core.Updates;

/// <summary>A published release newer than the running app, with the files its signed checksum list covers.</summary>
/// <param name="Version">The release version, from its tag (v1.2.3).</param>
/// <param name="VersionText">The version as written in the file names ("1.2.3").</param>
/// <param name="PageUrl">The release page, for "what's new".</param>
/// <param name="Files">File name → download URL and SHA-256, only for files the signature covers.</param>
public sealed record UpdateRelease(
    Version Version,
    string VersionText,
    string PageUrl,
    IReadOnlyDictionary<string, UpdateFile> Files);

public sealed record UpdateFile(string Name, string Url, byte[] Sha256);

/// <summary>
/// Looks for a newer YubiVault release on GitHub and downloads its files. Every release carries
/// SHA256SUMS.txt and SHA256SUMS.txt.sig, an Ed25519 signature made with the project's release key,
/// whose public half is built into the app. Only files listed in a correctly signed list are offered,
/// and a download is used only if its hash matches. Because the signed file names hold the version
/// (YubiVault-1.2.3-win-x64.exe), renaming an old release's tag cannot pass it off as a newer one.
/// </summary>
public sealed class UpdateChecker
{
    public const string Repository = "tropeks/YubiVault";
    public const string ChecksumsName = "SHA256SUMS.txt";
    public const string SignatureName = "SHA256SUMS.txt.sig";
    public const string MlDsaSignatureName = "SHA256SUMS.txt.mldsa.sig";

    // Public half of the release signing key (Ed25519, raw 32 bytes).
    public const string ReleasePublicKeyBase64 = "S1XX5ffWisX/+JblMxnY0kbfsNJgDj7kLXCcsP5MI2I=";
    static readonly byte[] ReleasePublicKey = Convert.FromBase64String(ReleasePublicKeyBase64);

    // Public half of the post-quantum release key (ML-DSA-65, 1952 bytes), in docs/update-public-key-mldsa.txt.
    // While empty, releases are checked with Ed25519 alone; once set, every update needs both signatures.
    public const string ReleaseMlDsaPublicKeyBase64 = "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";
    static readonly byte[]? ReleaseMlDsaPublicKey =
        ReleaseMlDsaPublicKeyBase64.Length == 0 ? null : Convert.FromBase64String(ReleaseMlDsaPublicKeyBase64);

    const long MaxChecksumsSize = 64 * 1024;
    const long MaxFileSize = 512L * 1024 * 1024;

    readonly HttpClient _http;
    readonly byte[] _publicKey;
    readonly byte[]? _mlDsaPublicKey;
    readonly string _releasesUrl;
    readonly string? _latestUrl;

    public UpdateChecker(HttpClient http)
        : this(http, ReleasePublicKey, $"https://api.github.com/repos/{Repository}/releases?per_page=20", ReleaseMlDsaPublicKey,
            $"https://github.com/{Repository}/releases/latest") { }

    internal UpdateChecker(HttpClient http, byte[] publicKey, string releasesUrl, byte[]? mlDsaPublicKey = null, string? latestUrl = null)
    {
        _http = http;
        _publicKey = publicKey;
        _mlDsaPublicKey = mlDsaPublicKey;
        _releasesUrl = releasesUrl;
        _latestUrl = latestUrl;
    }

    /// <summary>A client with the headers GitHub asks for.</summary>
    public static HttpClient CreateHttpClient()
    {
        var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("YubiVault-Updater");
        return http;
    }

    /// <summary>The newest signed release above <paramref name="current"/>, or null if there is none.</summary>
    /// <exception cref="HttpRequestException">GitHub could not be reached.</exception>
    /// <exception cref="UpdateException">The newest release is not correctly signed.</exception>
    public async Task<UpdateRelease?> FindNewerAsync(Version current, CancellationToken cancellationToken = default)
    {
        // First the latest release's files themselves, which are not subject to the GitHub API's limit of
        // 60 anonymous requests an hour per address: a phone behind a carrier's shared address often
        // finds that limit used up by others, and then never saw an update. The API, which also sees
        // pre-releases, is the fallback when there is no latest release.
        if (_latestUrl is not null)
        {
            try
            {
                return await FindLatestAsync(current, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException e) when (e.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                // No release marked latest (or one without a checksum list): ask the API.
            }
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, _releasesUrl);
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var releases = await response.Content.ReadFromJsonAsync<List<GitHubRelease>>(cancellationToken).ConfigureAwait(false) ?? [];

        // All 0.x releases are marked pre-release on GitHub, so those count too; drafts don't.
        var newest = releases
            .Where(r => !r.Draft)
            .Select(r => (Release: r, Version: TryParseTag(r.TagName, out var v) ? v : null))
            .Where(r => r.Version is not null && r.Version > current)
            .OrderByDescending(r => r.Version)
            .FirstOrDefault();
        if (newest.Version is null)
            return null;

        var assets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var asset in newest.Release.Assets)
            assets.TryAdd(asset.Name, asset.DownloadUrl);
        if (!assets.TryGetValue(ChecksumsName, out var sumsUrl) || !assets.TryGetValue(SignatureName, out var sigUrl))
            throw new UpdateException($"Release {newest.Release.TagName} has no signed checksum list.");
        byte[] sums = await DownloadSmallAsync(sumsUrl, cancellationToken).ConfigureAwait(false);
        byte[] signature = await DownloadSmallAsync(sigUrl, cancellationToken).ConfigureAwait(false);
        if (_mlDsaPublicKey is not null)
        {
            if (!assets.TryGetValue(MlDsaSignatureName, out var mlDsaUrl))
                throw new UpdateException($"Release {newest.Release.TagName} has no post-quantum signature.");
            byte[] mlDsaSignature = await DownloadSmallAsync(mlDsaUrl, cancellationToken).ConfigureAwait(false);
            if (!MlDsaRelease.Verify(_mlDsaPublicKey, sums, mlDsaSignature))
                throw new UpdateException("The release's checksum list is not signed by the YubiVault post-quantum release key.");
        }
        var hashes = VerifyChecksums(sums, signature, _publicKey);

        var files = new Dictionary<string, UpdateFile>(StringComparer.Ordinal);
        foreach (var (name, hash) in hashes)
        {
            if (assets.TryGetValue(name, out var url))
                files[name] = new UpdateFile(name, url, hash);
        }
        string versionText = VersionText(newest.Release.TagName);
        return new UpdateRelease(newest.Version, versionText, newest.Release.HtmlUrl, files);
    }

    /// <summary>
    /// The release GitHub marks as latest, read from its files only (…/releases/latest/download/…).
    /// Its version comes from the file names in the signed checksum list.
    /// </summary>
    async Task<UpdateRelease?> FindLatestAsync(Version current, CancellationToken cancellationToken)
    {
        string download = _latestUrl + "/download/";
        byte[] sums = await DownloadSmallAsync(download + ChecksumsName, cancellationToken).ConfigureAwait(false);
        byte[] signature = await DownloadSmallAsync(download + SignatureName, cancellationToken).ConfigureAwait(false);
        if (_mlDsaPublicKey is not null)
        {
            byte[] mlDsaSignature;
            try
            {
                mlDsaSignature = await DownloadSmallAsync(download + MlDsaSignatureName, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException e) when (e.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                throw new UpdateException("The latest release has no post-quantum signature.");
            }
            if (!MlDsaRelease.Verify(_mlDsaPublicKey, sums, mlDsaSignature))
                throw new UpdateException("The release's checksum list is not signed by the YubiVault post-quantum release key.");
        }
        var hashes = VerifyChecksums(sums, signature, _publicKey);

        // Every versioned file name carries the same version (YubiVault-1.2.3-…, yubivault_1.2.3_…).
        var versions = hashes.Keys
            .Select(n => VersionInName.Match(n))
            .Where(m => m.Success)
            .Select(m => m.Groups[1].Value)
            .Distinct()
            .ToList();
        if (versions.Count != 1 || !TryParseTag(versions[0], out var version))
            throw new UpdateException("The latest release's checksum list does not name one version.");
        if (version <= current)
            return null;
        var files = hashes.ToDictionary(h => h.Key, h => new UpdateFile(h.Key, download + Uri.EscapeDataString(h.Key), h.Value),
            StringComparer.Ordinal);
        return new UpdateRelease(version, versions[0], _latestUrl!, files);
    }

    static readonly System.Text.RegularExpressions.Regex VersionInName =
        new(@"^yubivault[-_](\d+\.\d+\.\d+)[-_]", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>
    /// Downloads <paramref name="file"/> to <paramref name="destination"/> and checks its hash; on a
    /// mismatch nothing is left behind. Progress goes from 0 to 1.
    /// </summary>
    public async Task DownloadAsync(UpdateFile file, string destination, IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        string partial = destination + ".part";
        try
        {
            using (var response = await _http.GetAsync(file.Url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false))
            {
                response.EnsureSuccessStatusCode();
                long? total = response.Content.Headers.ContentLength;
                if (total > MaxFileSize)
                    throw new UpdateException($"{file.Name} is unexpectedly large.");
                using var hash = System.Security.Cryptography.IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
                await using (var target = new FileStream(partial, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    byte[] buffer = new byte[81920];
                    long done = 0;
                    int read;
                    while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        done += read;
                        if (done > MaxFileSize)
                            throw new UpdateException($"{file.Name} is unexpectedly large.");
                        hash.AppendData(buffer, 0, read);
                        await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        if (total > 0)
                            progress?.Report((double)done / total.Value);
                    }
                }
                if (!CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), file.Sha256))
                    throw new UpdateException($"{file.Name} does not match its signed checksum.");
            }
            File.Move(partial, destination, overwrite: true);
        }
        finally
        {
            File.Delete(partial);
        }
    }

    async Task<byte[]> DownloadSmallAsync(string url, CancellationToken cancellationToken)
    {
        using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > MaxChecksumsSize)
            throw new UpdateException("The checksum list is unexpectedly large.");
        byte[] data = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        return data.Length <= MaxChecksumsSize ? data : throw new UpdateException("The checksum list is unexpectedly large.");
    }

    /// <summary>The version as the release workflow writes it in file names: the tag without a leading "v".</summary>
    static string VersionText(string tag) => tag.StartsWith('v') ? tag[1..] : tag;

    /// <summary>"v1.2.3" or "1.2.3" → 1.2.3. Anything else (pre-release suffixes, other tags) is not an update.</summary>
    public static bool TryParseTag(string? tag, out Version version)
    {
        version = new Version();
        if (string.IsNullOrEmpty(tag))
            return false;
        string[] parts = VersionText(tag).Split('.');
        if (parts.Length != 3)
            return false;
        int[] numbers = new int[3];
        for (int i = 0; i < 3; i++)
        {
            if (parts[i].Length is 0 or > 6 || !parts[i].All(char.IsAsciiDigit)
                || (parts[i].Length > 1 && parts[i][0] == '0'))
                return false;
            numbers[i] = int.Parse(parts[i], CultureInfo.InvariantCulture);
        }
        version = new Version(numbers[0], numbers[1], numbers[2]);
        return true;
    }

    /// <summary>
    /// Checks the Ed25519 signature over the checksum list and parses it (sha256sum output:
    /// "hash  name" or "hash *name"). Throws <see cref="UpdateException"/> if anything is off.
    /// </summary>
    internal static IReadOnlyDictionary<string, byte[]> VerifyChecksums(byte[] checksums, byte[] signature, byte[] publicKey)
    {
        var algorithm = SignatureAlgorithm.Ed25519;
        var key = NSec.Cryptography.PublicKey.Import(algorithm, publicKey, KeyBlobFormat.RawPublicKey);
        if (signature.Length != algorithm.SignatureSize || !algorithm.Verify(key, checksums, signature))
            throw new UpdateException("The release's checksum list is not signed by the YubiVault release key.");

        var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string raw in Encoding.UTF8.GetString(checksums).Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.Length == 0)
                continue;
            if (line.Length < 67 || line[64] != ' ' || (line[65] != ' ' && line[65] != '*'))
                throw new UpdateException("The release's checksum list is malformed.");
            byte[] hash;
            try
            {
                hash = Convert.FromHexString(line.AsSpan(0, 64));
            }
            catch (FormatException)
            {
                throw new UpdateException("The release's checksum list is malformed.");
            }
            string name = line[66..];
            if (name.Contains('/') || name.Contains('\\') || !result.TryAdd(name, hash))
                throw new UpdateException("The release's checksum list is malformed.");
        }
        return result;
    }

    sealed class GitHubRelease
    {
        [JsonPropertyName("tag_name")] public string TagName { get; set; } = "";
        [JsonPropertyName("html_url")] public string HtmlUrl { get; set; } = "";
        [JsonPropertyName("draft")] public bool Draft { get; set; }
        [JsonPropertyName("assets")] public List<GitHubAsset> Assets { get; set; } = [];
    }

    sealed class GitHubAsset
    {
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("browser_download_url")] public string DownloadUrl { get; set; } = "";
    }
}

public sealed class UpdateException(string message) : Exception(message);
