// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Fbmcp.Auth.Database;

namespace Fbmcp.Gateway.Own;

/// <summary>
/// The ZIP with a user's data. Each part of each service is in it twice: as a table that opens in a spreadsheet, and as JSON
/// for other programs. It is written while the rows arrive, and stays in memory until it is whole.
/// </summary>
internal sealed partial class Archive : IDisposable
{
    private static readonly UTF8Encoding WithMark = new(encoderShouldEmitUTF8Identifier: true);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerOptions.Web) { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private readonly MemoryStream _bytes = new();
    private readonly ZipArchive _zip;
    private readonly DateTimeOffset _now;
    private readonly List<(string File, int Rows)> _written = [];

    public Archive(DateTimeOffset now) => (_zip, _now) = (new ZipArchive(_bytes, ZipArchiveMode.Create, leaveOpen: true), now);

    /// <param name="folder">The service, in words for people.</param>
    /// <param name="lines">What the service sends: an <see cref="OwnRow"/> on each line.</param>
    public async Task AddAsync(string folder, Stream lines, CancellationToken ct)
    {
        using var reader = new StreamReader(lines);
        Part? part = null;
        try
        {
            while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
            {
                OwnRow row = JsonSerializer.Deserialize<OwnRow>(line, JsonSerializerOptions.Web) ?? throw new JsonException("An empty row.");
                if (part?.Title != row.Part)
                {
                    await EndAsync(part, ct).ConfigureAwait(false);
                    part = new Part(row.Part, $"{folder}/{FileName().Replace(row.Part, "-")}", row.Row);
                    part.Open(_zip, _now);
                }
                await part.AddAsync(row.Row, ct).ConfigureAwait(false);
            }
            await EndAsync(part, ct).ConfigureAwait(false);
            part = null;
        }
        finally
        {
            if (part is not null)
            {
                await part.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>Ends the ZIP and gives its bytes.</summary>
    public async Task<MemoryStream> EndAsync(CancellationToken ct)
    {
        ZipArchiveEntry entry = New("Read me.txt");
        await using (var text = new StreamWriter(await entry.OpenAsync(ct).ConfigureAwait(false), WithMark))
        {
            await text.WriteAsync(string.Create(CultureInfo.InvariantCulture, $"Your data, as it was on {_now.UtcDateTime:d MMMM yyyy 'at' HH:mm} (UTC).\r\n\r\n")).ConfigureAwait(false);
            await text.WriteAsync("Each file is here twice. The one that ends in .csv opens in Excel, Numbers or Google Sheets. The one that ends in .json is for other programs.\r\n").ConfigureAwait(false);
            await text.WriteAsync("These files hold personal details of you and of your guests. Keep them in a safe place.\r\n\r\n").ConfigureAwait(false);
            foreach ((string file, int rows) in _written)
            {
                await text.WriteAsync(string.Create(CultureInfo.InvariantCulture, $"{file}: {rows}\r\n")).ConfigureAwait(false);
            }
        }
        await _zip.DisposeAsync().ConfigureAwait(false);
        _bytes.Position = 0;
        return _bytes;
    }

    private async Task EndAsync(Part? part, CancellationToken ct)
    {
        if (part is null)
        {
            return;
        }
        await using (part.ConfigureAwait(false))
        {
            await part.EndAsync(() => New(part.File + ".csv"), ct).ConfigureAwait(false);
            _written.Add((part.File, part.Rows));
        }
    }

    private ZipArchiveEntry New(string name)
    {
        ZipArchiveEntry entry = _zip.CreateEntry(name, CompressionLevel.Optimal);
        entry.LastWriteTime = _now.UtcDateTime;
        return entry;
    }

    [GeneratedRegex(@"[^\p{L}\p{N} ]")]
    private static partial Regex FileName();

    public void Dispose()
    {
        _zip.Dispose();
        _bytes.Dispose();
    }

    /// <summary>One part. Its JSON goes into the ZIP at once; its table waits compressed, as a ZIP takes one file at a time.</summary>
    private sealed class Part(string title, string file, JsonObject first) : IAsyncDisposable
    {
        private readonly string[] _columns = [.. first.Select(c => c.Key)];
        private readonly MemoryStream _table = new();
        private Stream? _json;
        private StreamWriter? _rows;

        public string Title => title;

        public string File => file;

        public int Rows { get; private set; }

        public void Open(ZipArchive zip, DateTimeOffset now)
        {
            ZipArchiveEntry entry = zip.CreateEntry(file + ".json", CompressionLevel.Optimal);
            entry.LastWriteTime = now.UtcDateTime;
            _json = entry.Open();
            _rows = new StreamWriter(new BrotliStream(_table, CompressionLevel.Fastest, leaveOpen: true), new UTF8Encoding(false));
        }

        public async Task AddAsync(JsonObject row, CancellationToken ct)
        {
            await _json!.WriteAsync(Rows == 0 ? "[\n"u8.ToArray() : ",\n"u8.ToArray(), ct).ConfigureAwait(false);
            await JsonSerializer.SerializeAsync(_json, row, Json, ct).ConfigureAwait(false);
            if (Rows == 0)
            {
                await _rows!.WriteAsync(string.Join(',', _columns.Select(c => Cell(Words(c)))) + "\r\n").ConfigureAwait(false);
            }
            await _rows!.WriteAsync(string.Join(',', _columns.Select(c => Cell(row[c]))) + "\r\n").ConfigureAwait(false);
            Rows++;
        }

        public async Task EndAsync(Func<ZipArchiveEntry> table, CancellationToken ct)
        {
            await _json!.WriteAsync("\n]\n"u8.ToArray(), ct).ConfigureAwait(false);
            await _json.DisposeAsync().ConfigureAwait(false);
            await _rows!.DisposeAsync().ConfigureAwait(false);
            _table.Position = 0;
            await using var packed = new BrotliStream(_table, CompressionMode.Decompress);
            await using Stream to = await table().OpenAsync(ct).ConfigureAwait(false);
            // Without this mark, Excel takes the letters of most languages for something else.
            await to.WriteAsync(WithMark.GetPreamble(), ct).ConfigureAwait(false);
            await packed.CopyToAsync(to, ct).ConfigureAwait(false);
        }

        private static string Cell(JsonNode? value) => value switch
        {
            null => "",
            JsonValue v when v.GetValueKind() == JsonValueKind.String => Cell(v.GetValue<string>()),
            JsonValue v => v.ToJsonString(),
            _ => Cell(value.ToJsonString(Json)),
        };

        private static string Cell(string text)
        {
            // A spreadsheet takes a text that begins like this for a formula and runs it. A guest can choose such a name.
            string safe = text.Length > 0 && "=+-@\t\r".Contains(text[0], StringComparison.Ordinal) ? "'" + text : text;
            return safe.AsSpan().IndexOfAny(",\"\r\n") < 0 ? safe : $"\"{safe.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
        }

        /// <summary>checkInDate becomes Check in date.</summary>
        private static string Words(string column)
        {
            var words = new StringBuilder(column.Length + 8);
            foreach (char c in column)
            {
                words.Append(words.Length == 0 ? char.ToUpperInvariant(c).ToString() : char.IsAsciiLetterUpper(c) ? " " + char.ToLowerInvariant(c) : c.ToString());
            }
            return words.ToString();
        }

        public async ValueTask DisposeAsync()
        {
            if (_json is not null)
            {
                await _json.DisposeAsync().ConfigureAwait(false);
            }
            if (_rows is not null)
            {
                await _rows.DisposeAsync().ConfigureAwait(false);
            }
            await _table.DisposeAsync().ConfigureAwait(false);
        }
    }
}
