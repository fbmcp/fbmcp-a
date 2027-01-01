// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace Fbmcp.Gateway.Requests;

/// <summary>The body is not the one that was signed.</summary>
internal sealed class OtherBodyException() : IOException("The body is not the one that was signed.");

/// <summary>
/// Passes a signed body on piece by piece and checks it on the way. The last whole piece is held back until everything after it
/// has arrived and fits, so whoever reads this never gets a complete body that was not signed.
/// <para>
/// The signed value is the SHA-256 of the SHA-256 values of the pieces, because a browser cannot take the hash of a large file
/// without loading all of it.
/// </para>
/// </summary>
internal sealed class SignedBody(Stream inner, byte[] expected) : Stream
{
    /// <summary>The size of all pieces but the last.</summary>
    public const int PieceSize = 1024 * 1024;

    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private byte[] _current = [];
    private byte[] _next = [];
    private int _at;
    private int _currentLength;
    private int _nextLength;
    private bool _ended;

    /// <summary>Reads the first piece. A body of one piece is then known to be the signed one.</summary>
    public async Task BeginAsync(CancellationToken ct)
    {
        (_current, _currentLength) = await ReadPieceAsync(ct).ConfigureAwait(false);
        await LookAheadAsync(ct).ConfigureAwait(false);
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_at == _currentLength)
        {
            (_current, _currentLength, _at, _nextLength, _next) = (_next, _nextLength, 0, 0, []);
            await LookAheadAsync(cancellationToken).ConfigureAwait(false);
        }
        int count = Math.Min(buffer.Length, _currentLength - _at);
        _current.AsMemory(_at, count).CopyTo(buffer);
        _at += count;
        return count;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    private async Task LookAheadAsync(CancellationToken ct)
    {
        if (!_ended)
        {
            (_next, _nextLength) = await ReadPieceAsync(ct).ConfigureAwait(false);
        }
    }

    private async Task<(byte[] Bytes, int Length)> ReadPieceAsync(CancellationToken ct)
    {
        if (_ended)
        {
            return ([], 0);
        }
        // Most bodies are small, so a piece grows with what arrives.
        byte[] bytes = new byte[4096];
        int length = 0;
        while (length < PieceSize)
        {
            if (length == bytes.Length)
            {
                Array.Resize(ref bytes, Math.Min(PieceSize, bytes.Length * 4));
            }
            int read = await inner.ReadAsync(bytes.AsMemory(length), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }
            length += read;
        }
        if (length > 0)
        {
            _hash.AppendData(SHA256.HashData(bytes.AsSpan(0, length)));
        }
        if (length < PieceSize)
        {
            _ended = true;
            if (!CryptographicOperations.FixedTimeEquals(_hash.GetHashAndReset(), expected))
            {
                throw new OtherBodyException();
            }
        }
        return (bytes, length);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _hash.Dispose();
        }
        base.Dispose(disposing);
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
