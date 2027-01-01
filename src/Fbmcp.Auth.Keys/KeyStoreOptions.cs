// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Identity;
using Microsoft.Extensions.Configuration;

namespace Fbmcp.Auth.Keys;

/// <summary>How a service reaches the key service. There is no way to run without it.</summary>
/// <param name="Identity">The service's certificate, which signs it in.</param>
/// <param name="Account">The service's account there, which is also the place of its keys.</param>
public sealed record KeyStoreOptions(Uri Url, ServiceIdentity Identity, string Account)
{
    /// <summary>Reads the section <c>Keys</c>: Url and Account. The certificate is in <see cref="ServiceIdentity.FolderSetting"/>.</summary>
    public static KeyStoreOptions Read(IConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        string Needed(string name) => config["Keys:" + name] is { Length: > 0 } value ? value : throw new InvalidOperationException($"Keys:{name} is not set.");
        if (!Uri.TryCreate(Needed("Url"), UriKind.Absolute, out Uri? url) || url.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("Keys:Url must be an https:// address.");
        }
        return new KeyStoreOptions(url, ServiceIdentity.Read(config), Needed("Account"));
    }

    public override string ToString() => $"{Account} at {Url}";
}
