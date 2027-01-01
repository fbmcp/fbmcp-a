// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fbmcp.Auth.Identity;

namespace Fbmcp.Auth.Keys;

/// <summary>The key service cannot be asked, so what is encrypted can neither be read nor written now.</summary>
public sealed class KeysUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// The key service (OpenBao), as one of its accounts. Everything can also be asked without <c>await</c>: a database row is
/// read in code that cannot wait.
/// </summary>
public sealed class KeyStore : IDisposable
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    private readonly KeyStoreOptions _options;
    private readonly TimeProvider _time;
    private readonly HttpClient _http;
    private readonly Lock _lock = new();
    private string? _token;
    private DateTimeOffset _tokenUntil;
    private DateTimeOffset _downUntil;

    public KeyStore(KeyStoreOptions options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _time = time;
        _http = new HttpClient(options.Identity.HandlerTo(ServiceNames.Keys)) { BaseAddress = new Uri(options.Url, "/v1/"), Timeout = Patience };
    }

    /// <summary>What is kept under a name; null: nothing.</summary>
    public Task<string?> ReadAsync(string name, CancellationToken ct = default) => ReadAsync(name, true, ct).AsTask();

    /// <inheritdoc cref="ReadAsync(string, CancellationToken)"/>
    public string? Read(string name) => Finished(ReadAsync(name, false, CancellationToken.None));

    /// <summary>Keeps a value under a name that has none yet.</summary>
    /// <returns>False when it has one, which stays as it is.</returns>
    public async Task<bool> AddAsync(string name, string value, CancellationToken ct = default)
    {
        (HttpStatusCode status, _) = await SendAsync(HttpMethod.Post, Data(name), Body(value, once: true), true, ct).ConfigureAwait(false);
        return status switch
        {
            HttpStatusCode.OK or HttpStatusCode.NoContent => true,
            // The account may add and not change, so a name that is taken is refused in one of two ways.
            HttpStatusCode.Forbidden or HttpStatusCode.BadRequest => false,
            _ => throw Unexpected(status),
        };
    }

    /// <summary>Keeps a value under a name, in place of the one before.</summary>
    public async Task WriteAsync(string name, string value, CancellationToken ct = default) =>
        Done((await SendAsync(HttpMethod.Post, Data(name), Body(value, once: false), true, ct).ConfigureAwait(false)).Status);

    /// <summary>Removes a name and its value for good.</summary>
    public async Task RemoveAsync(string name, CancellationToken ct = default) =>
        Done((await SendAsync(HttpMethod.Delete, $"{_options.Account}/metadata/{name}", null, true, ct).ConfigureAwait(false)).Status);

    /// <summary>
    /// Destroys the value under a name of another place. The name stays taken, so nobody can keep a new value there, and
    /// <see cref="IsDestroyedAsync"/> tells it from one that was lost. Nothing happens when there is none.
    /// </summary>
    public async Task DestroyAsync(string place, string name, CancellationToken ct = default)
    {
        HttpStatusCode status = (await SendAsync(HttpMethod.Post, $"{place}/destroy/{name}", new JsonObject { ["versions"] = new JsonArray(1) }, true, ct).ConfigureAwait(false)).Status;
        if (status != HttpStatusCode.NotFound)
        {
            Done(status);
        }
    }

    /// <summary>Whether the value under a name was destroyed on purpose.</summary>
    public async Task<bool> IsDestroyedAsync(string name, CancellationToken ct = default)
    {
        (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, Data(name), null, true, ct).ConfigureAwait(false);
        return status == HttpStatusCode.NotFound && body.ValueKind == JsonValueKind.Object
            && body.TryGetProperty("data", out JsonElement data) && data.ValueKind == JsonValueKind.Object
            && data.TryGetProperty("metadata", out JsonElement about) && about.TryGetProperty("destroyed", out JsonElement destroyed) && destroyed.ValueKind == JsonValueKind.True;
    }

    /// <summary>All names that are kept, without their values.</summary>
    public async Task<IReadOnlyList<string>> NamesAsync(CancellationToken ct = default)
    {
        (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, $"{_options.Account}/metadata/?list=true", null, true, ct).ConfigureAwait(false);
        return status switch
        {
            HttpStatusCode.OK => [.. body.GetProperty("data").GetProperty("keys").EnumerateArray().Select(k => k.GetString()!)],
            HttpStatusCode.NotFound => [],
            _ => throw Unexpected(status),
        };
    }

    private async ValueTask<string?> ReadAsync(string name, bool wait, CancellationToken ct)
    {
        (HttpStatusCode status, JsonElement body) = await SendAsync(HttpMethod.Get, Data(name), null, wait, ct).ConfigureAwait(false);
        return status switch
        {
            HttpStatusCode.OK => body.GetProperty("data").GetProperty("data").GetProperty("value").GetString(),
            HttpStatusCode.NotFound => null,
            _ => throw Unexpected(status),
        };
    }

    private string Data(string name) => $"{_options.Account}/data/{name}";

    private static JsonObject Body(string value, bool once)
    {
        var body = new JsonObject { ["data"] = new JsonObject { ["value"] = value } };
        if (once)
        {
            body["options"] = new JsonObject { ["cas"] = 0 };
        }
        return body;
    }

    private static void Done(HttpStatusCode status)
    {
        if (status is not (HttpStatusCode.OK or HttpStatusCode.NoContent))
        {
            throw Unexpected(status);
        }
    }

    private static KeysUnavailableException Unexpected(HttpStatusCode status) => new($"The key service refused with {(int)status}.");

    private async ValueTask<(HttpStatusCode Status, JsonElement Body)> SendAsync(
        HttpMethod method, string path, JsonObject? body, bool wait, CancellationToken ct)
    {
        (string token, bool fresh) = await TokenAsync(wait, ct).ConfigureAwait(false);
        (HttpStatusCode Status, JsonElement Body) answer = await AskAsync(method, path, body, token, wait, ct).ConfigureAwait(false);
        if (answer.Status == HttpStatusCode.Forbidden && !fresh)
        {
            // The account may have been made anew. If it was not, the answer is the same again.
            Forget(token);
            (token, _) = await TokenAsync(wait, ct).ConfigureAwait(false);
            answer = await AskAsync(method, path, body, token, wait, ct).ConfigureAwait(false);
        }
        return answer;
    }

    private async ValueTask<(string Token, bool Fresh)> TokenAsync(bool wait, CancellationToken ct)
    {
        lock (_lock)
        {
            if (_token is { } known && _time.GetUtcNow() < _tokenUntil)
            {
                return (known, false);
            }
        }
        (HttpStatusCode status, JsonElement body) = await AskAsync(
            HttpMethod.Post, "auth/cert/login", new JsonObject { ["name"] = _options.Account }, null, wait, ct).ConfigureAwait(false);
        if (status != HttpStatusCode.OK)
        {
            throw new KeysUnavailableException($"The key service does not let {_options.Account} sign in with the certificate of {_options.Identity.Name} ({(int)status}).");
        }
        JsonElement auth = body.GetProperty("auth");
        string token = auth.GetProperty("client_token").GetString()!;
        lock (_lock)
        {
            _token = token;
            _tokenUntil = _time.GetUtcNow().AddSeconds(auth.GetProperty("lease_duration").GetInt32() * 0.8);
        }
        return (token, true);
    }

    private void Forget(string token)
    {
        lock (_lock)
        {
            _token = _token == token ? null : _token;
        }
    }

    private async ValueTask<(HttpStatusCode Status, JsonElement Body)> AskAsync(
        HttpMethod method, string path, JsonObject? body, string? token, bool wait, CancellationToken ct)
    {
        lock (_lock)
        {
            if (_time.GetUtcNow() < _downUntil)
            {
                // Otherwise every request would wait for its own failure.
                throw new KeysUnavailableException("The key service did not answer a moment ago.");
            }
        }
        using var request = new HttpRequestMessage(method, path);
        if (token is not null)
        {
            request.Headers.Add("X-Vault-Token", token);
        }
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }
        try
        {
#pragma warning disable CA1849 // Without waiting where the caller cannot.
            using HttpResponseMessage response = wait ? await _http.SendAsync(request, ct).ConfigureAwait(false) : _http.Send(request, ct);
            if ((int)response.StatusCode >= 500)
            {
                // 503: it is locked.
                throw new HttpRequestException($"It answered {(int)response.StatusCode}.");
            }
            if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.NotFound) || response.Content.Headers.ContentLength == 0)
            {
                return (response.StatusCode, default);
            }
            await using Stream content = wait ? await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false) : response.Content.ReadAsStream(ct);
            using JsonDocument document = wait ? await JsonDocument.ParseAsync(content, cancellationToken: ct).ConfigureAwait(false) : JsonDocument.Parse(content);
#pragma warning restore CA1849
            return (response.StatusCode, document.RootElement.Clone());
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            lock (_lock)
            {
                _downUntil = _time.GetUtcNow().AddSeconds(3);
            }
            throw new KeysUnavailableException("The key service does not answer.", e);
        }
    }

    // Nothing in it waits when it is asked not to, so it has ended when it returns.
    private static T Finished<T>(ValueTask<T> work) =>
        work.IsCompleted ? work.GetAwaiter().GetResult() : throw new InvalidOperationException("The key service was asked in the wrong way.");

    public void Dispose() => _http.Dispose();
}
