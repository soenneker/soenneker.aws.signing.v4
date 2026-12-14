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
        var date = signingTime.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        var timestamp = signingTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var scope = $"{date}/{request.Region}/{request.Service}/{_requestType}";
        string host = request.Endpoint.Authority;
        string canonicalUri = UriEncode(request.Path, request.EncodePathSlashes);

        (string canonicalHeaders, string signedHeaders) = BuildHeaders(host, request.Headers);
        List<KeyValuePair<string, string>> query = BuildSigningQuery(request, scope, timestamp, signedHeaders);
        string canonicalQuery = BuildCanonicalQuery(query);
        using var text = new PooledStringBuilder(stackalloc char[512]);
        text.Append(request.Method.Method.ToUpperInvariant());
        text.Append('\n');
        text.Append(canonicalUri);
        text.Append('\n');
        text.Append(canonicalQuery);
        text.Append('\n');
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
            $"{request.Endpoint.Scheme}://{request.Endpoint.Authority}{canonicalUri}?{canonicalQuery}&X-Amz-Signature={signature}";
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

    private static List<KeyValuePair<string, string>> BuildSigningQuery(AwsSignatureV4PresignRequest request,
        string scope, string timestamp, string signedHeaders)
    {
        var result = new List<KeyValuePair<string, string>>((request.QueryParameters?.Count ?? 0) + 6);

        if (request.QueryParameters is not null)
            result.AddRange(request.QueryParameters);
        result.Add(new KeyValuePair<string, string>("X-Amz-Algorithm", _algorithm));
        result.Add(new KeyValuePair<string, string>("X-Amz-Credential", $"{request.Credentials.AccessKeyId}/{scope}"));
        result.Add(new KeyValuePair<string, string>("X-Amz-Date", timestamp));
        result.Add(new KeyValuePair<string, string>("X-Amz-Expires",
            ((long)request.Expires.TotalSeconds).ToString(CultureInfo.InvariantCulture)));
        result.Add(new KeyValuePair<string, string>("X-Amz-SignedHeaders", signedHeaders));

        if (!string.IsNullOrWhiteSpace(request.Credentials.SessionToken))
            result.Add(new KeyValuePair<string, string>("X-Amz-Security-Token", request.Credentials.SessionToken));

        return result;
    }

    private static (string CanonicalHeaders, string SignedHeaders) BuildHeaders(string host,
        IReadOnlyDictionary<string, string>? headers)
    {
        if (headers is not { Count: > 0 })
            return ($"host:{host}\n", _hostHeader);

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

        foreach (KeyValuePair<string, string> pair in values)
        {
            builder.Append(pair.Key);
            builder.Append(':');
            builder.Append(pair.Value);
            builder.Append('\n');
        }

        string canonicalHeaders = builder.ToString();
        string signedHeaders = string.Join(';', values.Keys);
        return (canonicalHeaders, signedHeaders);
    }

    private static string NormalizeHeaderValue(string value) =>
        string.Join(' ', value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static string BuildCanonicalQuery(List<KeyValuePair<string, string>> parameters)
    {
        for (int i = 0; i < parameters.Count; i++)
        {
            KeyValuePair<string, string> pair = parameters[i];
            parameters[i] = new KeyValuePair<string, string>(UriEncode(pair.Key, true), UriEncode(pair.Value, true));
        }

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

    private static string CalculateSignature(string secretAccessKey, string date, string region, string service,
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
