using Soenneker.Aws.Signing.V4.Abstract;
using Soenneker.Aws.Signing.V4.Dtos;
using Soenneker.Hashing.Sha256;
using System;
using System.Buffers;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Soenneker.Utils.PooledStringBuilders;

namespace Soenneker.Aws.Signing.V4;

/// <inheritdoc cref="IAwsSignatureV4Signer" />
public sealed class AwsSignatureV4Signer : IAwsSignatureV4Signer
{
    private static readonly Sha256HashingUtil _sha256 = new();

    private const string _algorithm = "AWS4-HMAC-SHA256";
    private const string _requestType = "aws4_request";
    private const string _hostHeader = "host";

    private static readonly TimeSpan _minimumExpiration = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan _maximumExpiration = TimeSpan.FromDays(7);

    public string PresignUrl(AwsSignatureV4PresignRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Endpoint);
        ArgumentNullException.ThrowIfNull(request.Method);
        ArgumentNullException.ThrowIfNull(request.Credentials);
        Validate(request);

        DateTimeOffset signingTime = request.SigningTime?.ToUniversalTime() ?? DateTimeOffset.UtcNow;
        var timestamp = signingTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        ReadOnlySpan<char> date = timestamp.AsSpan(0, 8);
        var scope = $"{date}/{request.Region}/{request.Service}/{_requestType}";
        string host = request.Endpoint.Authority;
        string canonicalUri = UriEncode(request.Path, request.EncodePathSlashes);

        (string? canonicalHeaders, string signedHeaders) = BuildHeaders(host, request.Headers);
        string canonicalQuery = BuildCanonicalQuery(request, scope, timestamp, signedHeaders);
        using var text = new PooledStringBuilder(stackalloc char[512]);
        text.Append(request.Method.Method.ToUpperInvariant());
        text.Append('\n');
        text.Append(canonicalUri);
        text.Append('\n');
        text.Append(canonicalQuery);
        text.Append('\n');
        if (canonicalHeaders is null)
        {
            text.Append("host:");
            text.Append(host);
            text.Append('\n');
        }
        else
            text.Append(canonicalHeaders);
        text.Append('\n');
        text.Append(signedHeaders);
        text.Append('\n');
        text.Append(request.PayloadHash);
        string digest = _sha256.Hash(text.AsSpan());

        text.Clear();
        text.Append(_algorithm);
        text.Append('\n');
        text.Append(timestamp);
        text.Append('\n');
        text.Append(scope);
        text.Append('\n');
        text.Append(digest);
        string signature = CalculateSignature(request.Credentials.SecretAccessKey, date, request.Region,
            request.Service, text.AsSpan());

        return
            $"{request.Endpoint.Scheme}://{host}{canonicalUri}?{canonicalQuery}&X-Amz-Signature={signature}";
    }

    private static void Validate(AwsSignatureV4PresignRequest request)
    {
        if (!request.Endpoint.IsAbsoluteUri || request.Endpoint.Scheme is not ("http" or "https"))
            throw new ArgumentException("The endpoint must be an absolute HTTP or HTTPS URI.", nameof(request));

        if (string.IsNullOrEmpty(request.Path) || request.Path[0] != '/')
            throw new ArgumentException("The path must be an absolute path beginning with '/'.", nameof(request));

        ArgumentException.ThrowIfNullOrWhiteSpace(request.Method.Method);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Region);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Service);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.PayloadHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Credentials.AccessKeyId);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Credentials.SecretAccessKey);

        if (request.Expires < _minimumExpiration || request.Expires > _maximumExpiration)
            throw new ArgumentOutOfRangeException(nameof(request), request.Expires,
                "The expiration must be between one second and seven days.");

        if (request.Headers?.Keys.Any(static key =>
                string.Equals(key, "authorization", StringComparison.OrdinalIgnoreCase)) == true)
            throw new ArgumentException("The Authorization header cannot be included in a presigned URL.",
                nameof(request));

        if (request.QueryParameters is not null)
        {
            foreach ((string key, string value) in request.QueryParameters)
            {
                ArgumentNullException.ThrowIfNull(key);
                ArgumentNullException.ThrowIfNull(value);

                if (key.StartsWith("X-Amz-", StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException("X-Amz-* query parameters are reserved for the signer.",
                        nameof(request));
            }
        }
    }

    private static (string? CanonicalHeaders, string SignedHeaders) BuildHeaders(string host,
        IReadOnlyDictionary<string, string>? headers)
    {
        if (headers is not { Count: > 0 })
            return (null, _hostHeader);

        var values = new SortedList<string, string>(headers.Count + 1, StringComparer.Ordinal)
        {
            [_hostHeader] = host
        };

        foreach ((string name, string value) in headers)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);
            ArgumentNullException.ThrowIfNull(value);

            string normalizedName = name.Trim().ToLowerInvariant();
            string normalizedValue = NormalizeHeaderValue(value);

            if (normalizedName == _hostHeader && !string.Equals(normalizedValue, host, StringComparison.Ordinal))
                throw new ArgumentException("The supplied host header does not match the endpoint.",
                    nameof(headers));

            values[normalizedName] = normalizedValue;
        }

        using var builder = new PooledStringBuilder(stackalloc char[256]);

        for (int i = 0; i < values.Count; i++)
        {
            builder.Append(values.GetKeyAtIndex(i));
            builder.Append(':');
            builder.Append(values.GetValueAtIndex(i));
            builder.Append('\n');
        }

        string canonicalHeaders = builder.ToString();
        builder.Clear();
        builder.Append(values.GetKeyAtIndex(0));

        for (int i = 1; i < values.Count; i++)
        {
            builder.Append(';');
            builder.Append(values.GetKeyAtIndex(i));
        }

        return (canonicalHeaders, builder.ToString());
    }

    private static string NormalizeHeaderValue(string value)
    {
        ReadOnlySpan<char> trimmed = value.AsSpan().Trim();

        // Trimming guarantees the first character is not whitespace.
        for (int i = 1; i < trimmed.Length; i++)
        {
            char ch = trimmed[i];
            if (!char.IsWhiteSpace(ch) || (ch == ' ' && trimmed[i - 1] != ' '))
                continue;

            using var builder = new PooledStringBuilder(stackalloc char[256]);
            builder.Append(trimmed[..i]);
            bool space = trimmed[i - 1] == ' ';

            foreach (char current in trimmed[i..])
            {
                if (char.IsWhiteSpace(current))
                {
                    if (!space)
                        builder.Append(' ');

                    space = true;
                }
                else
                {
                    builder.Append(current);
                    space = false;
                }
            }

            return builder.ToString();
        }

        return trimmed.Length == value.Length ? value : trimmed.ToString();
    }

    private static string BuildCanonicalQuery(AwsSignatureV4PresignRequest request, string scope, string timestamp, string signedHeaders)
    {
        string credential = Uri.EscapeDataString($"{request.Credentials.AccessKeyId}/{scope}");
        string? token = request.Credentials.SessionToken;
        string? encodedToken = string.IsNullOrWhiteSpace(token) ? null : Uri.EscapeDataString(token);
        string encodedHeaders = Uri.EscapeDataString(signedHeaders);
        long expires = (long)request.Expires.TotalSeconds;

        // The standard parameters are already in ordinal order.
        if (request.QueryParameters is not { Count: > 0 } extra)
        {
            const string tokenKey = "&X-Amz-Security-Token=";
            return string.Create(CultureInfo.InvariantCulture,
                $"X-Amz-Algorithm={_algorithm}&X-Amz-Credential={credential}&X-Amz-Date={timestamp}&X-Amz-Expires={expires}{(encodedToken is null ? null : tokenKey)}{encodedToken}&X-Amz-SignedHeaders={encodedHeaders}");
        }

        var parameters = new List<KeyValuePair<string, string>>(extra.Count + (encodedToken is null ? 5 : 6))
        {
            new("X-Amz-Algorithm", _algorithm),
            new("X-Amz-Credential", credential),
            new("X-Amz-Date", timestamp),
            new("X-Amz-Expires", expires.ToString(CultureInfo.InvariantCulture)),
            new("X-Amz-SignedHeaders", encodedHeaders)
        };

        if (encodedToken is not null)
            parameters.Add(new("X-Amz-Security-Token", encodedToken));

        foreach ((string key, string value) in extra)
            parameters.Add(new(Uri.EscapeDataString(key), Uri.EscapeDataString(value)));

        parameters.Sort(static (left, right) =>
        {
            int comparison = StringComparer.Ordinal.Compare(left.Key, right.Key);
            return comparison != 0 ? comparison : StringComparer.Ordinal.Compare(left.Value, right.Value);
        });

        using var builder = new PooledStringBuilder(stackalloc char[256]);

        for (int i = 0; i < parameters.Count; i++)
        {
            if (i != 0)
                builder.Append('&');

            KeyValuePair<string, string> pair = parameters[i];
            builder.Append(pair.Key);
            builder.Append('=');
            builder.Append(pair.Value);
        }

        return builder.ToString();
    }

    private static string UriEncode(string value, bool encodeSlash)
    {
        if (encodeSlash)
            return Uri.EscapeDataString(value);

        // Most object keys need no escaping beyond their path separators.
        if (!value.AsSpan().ContainsAnyExcept(_pathCharacters))
            return value;
        return Uri.EscapeDataString(value).Replace("%2F", "/", StringComparison.Ordinal);
    }

    private static readonly SearchValues<char> _pathCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~/");

    private static string CalculateSignature(string secretAccessKey, ReadOnlySpan<char> date, string region, string service,
        ReadOnlySpan<char> stringToSign)
    {
        int length = checked(4 + Encoding.UTF8.GetByteCount(secretAccessKey));
        byte[]? rented = null;
        Span<byte> root = length <= 256 ? stackalloc byte[length] : (rented = ArrayPool<byte>.Shared.Rent(length)).AsSpan(0, length);
        Span<byte> first = stackalloc byte[SHA256.HashSizeInBytes];
        Span<byte> second = stackalloc byte[SHA256.HashSizeInBytes];
        try
        {
            "AWS4"u8.CopyTo(root);
            Encoding.UTF8.GetBytes(secretAccessKey, root[4..]);
            HmacSha256(root, date, first);
            HmacSha256(first, region, second);
            HmacSha256(second, service, first);
            HMACSHA256.HashData(first, "aws4_request"u8, second);
            HmacSha256(second, stringToSign, first);
            return Convert.ToHexStringLower(first);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(second);
            CryptographicOperations.ZeroMemory(root);
            if (rented != null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static void HmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<char> value, Span<byte> destination)
    {
        int capacity = value.Length <= 170 ? value.Length * 3 : Encoding.UTF8.GetByteCount(value);
        byte[]? rented = null;
        Span<byte> bytes = capacity <= 512 ? stackalloc byte[capacity] : (rented = ArrayPool<byte>.Shared.Rent(capacity));
        try
        {
            int count = Encoding.UTF8.GetBytes(value, bytes);
            HMACSHA256.HashData(key, bytes[..count], destination);
        }
        finally
        {
            if (rented != null) ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }
}
