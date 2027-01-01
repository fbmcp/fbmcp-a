// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;

namespace Fbmcp.Auth.Database.Tests;

/// <summary>A line to the key service that a test can cut. It passes everything on as it is.</summary>
public sealed class KeyServiceLine : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly Uri _service = new(TestKeys.Settings("houses")["Keys:Url"]!);
    private readonly HashSet<TcpClient> _open = [];
    private bool _cut;

    public KeyServiceLine()
    {
        _listener.Start();
        _ = AcceptAsync();
    }

    public string Url => $"https://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    public void Cut()
    {
        lock (_open)
        {
            _cut = true;
            foreach (TcpClient c in _open)
            {
                c.Close();
            }
            _open.Clear();
        }
    }

    public void Mend()
    {
        lock (_open)
        {
            _cut = false;
        }
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            TcpClient caller;
            try
            {
                caller = await _listener.AcceptTcpClientAsync();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return;
            }
            _ = PassAsync(caller);
        }
    }

    private async Task PassAsync(TcpClient caller)
    {
        using var service = new TcpClient();
        using (caller)
        {
            lock (_open)
            {
                if (_cut)
                {
                    return;
                }
                _open.Add(caller);
                _open.Add(service);
            }
            try
            {
                await service.ConnectAsync(_service.Host, _service.Port);
                await Task.WhenAny(caller.GetStream().CopyToAsync(service.GetStream()), service.GetStream().CopyToAsync(caller.GetStream()));
            }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
            {
                // It was cut.
            }
        }
    }

    public void Dispose()
    {
        _listener.Dispose();
        Cut();
    }
}
