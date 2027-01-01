// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;

namespace Fbmcp.Auth.Identity;

/// <summary>
/// Who this service is, and how it knows the others: its own certificate, and the authority that made the certificates of
/// this installation. No other authority counts, so a certificate of the public internet opens nothing.
/// </summary>
public sealed class ServiceIdentity : IDisposable
{
    /// <summary>The setting with the folder that holds tls.crt, tls.key and ca.crt.</summary>
    public const string FolderSetting = "Service:Certificates";

    private const string ServerUse = "1.3.6.1.5.5.7.3.1", ClientUse = "1.3.6.1.5.5.7.3.2";

    private readonly X509Certificate2 _authority;

    public ServiceIdentity(X509Certificate2 certificate, X509Certificate2 authority)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        Certificate = certificate;
        _authority = authority;
        Name = NameIn(certificate) ?? throw new InvalidOperationException("The certificate of this service names no service.");
    }

    public string Name { get; }

    public X509Certificate2 Certificate { get; }

    // TLS 1.3 alone. macOS, where only developers run a service, has no server for it in .NET.
    internal static SslProtocols Protocols => OperatingSystem.IsMacOS() ? SslProtocols.Tls12 : SslProtocols.Tls13;

    /// <summary>Reads the folder in <see cref="FolderSetting"/>. There is no way to run without it.</summary>
    public static ServiceIdentity Read(IConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        string folder = config[FolderSetting] is { Length: > 0 } f ? f
            : throw new InvalidOperationException($"{FolderSetting} is not set: the folder with this service's certificate.");
        try
        {
            using var pem = X509Certificate2.CreateFromPemFile(Path.Combine(folder, "tls.crt"), Path.Combine(folder, "tls.key"));
            // As read from text, some systems do not accept the key for a connection.
            X509Certificate2 own = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
            return new ServiceIdentity(own, X509CertificateLoader.LoadCertificateFromFile(Path.Combine(folder, "ca.crt")));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            throw new InvalidOperationException($"The certificate of this service cannot be read from {folder} ({e.Message}).", e);
        }
    }

    /// <summary>The one service a certificate names; null when it names none or several.</summary>
    public static string? NameIn(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        string[] names = [.. certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames())];
        return names is [{ Length: > 0 } name] ? name : null;
    }

    /// <summary>Whether it is another service of this installation that calls.</summary>
    public bool IsCaller(X509Certificate2 shown) => IsOurs(shown, ClientUse) && NameIn(shown) is not null;

    /// <summary>Whether it is <paramref name="service"/> that answers.</summary>
    public bool IsServer(X509Certificate2 shown, string service) =>
        IsOurs(shown, ServerUse) && string.Equals(NameIn(shown), service, StringComparison.Ordinal);

    /// <summary>
    /// Connections to one other service. It must prove its name, whatever address it is reached at, and it learns this
    /// service's. An address without https is refused.
    /// </summary>
    public HttpMessageHandler HandlerTo(string service)
    {
        ArgumentException.ThrowIfNullOrEmpty(service);
        return new HttpsOnly(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = ClientOptions(service),
        });
    }

    public SslClientAuthenticationOptions ClientOptions(string service) => new()
    {
        TargetHost = service,
        EnabledSslProtocols = Protocols,
        ClientCertificates = [Certificate],
        LocalCertificateSelectionCallback = (_, _, _, _, _) => Certificate,
        RemoteCertificateValidationCallback = (_, shown, _, _) => shown is X509Certificate2 c && IsServer(c, service),
    };

    private bool IsOurs(X509Certificate2 shown, string use)
    {
        ArgumentNullException.ThrowIfNull(shown);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_authority);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(use));
        return chain.Build(shown);
    }

    public void Dispose()
    {
        Certificate.Dispose();
        _authority.Dispose();
    }

    private sealed class HttpsOnly(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            request.RequestUri?.Scheme == Uri.UriSchemeHttps
                ? base.SendAsync(request, cancellationToken)
                : throw new InvalidOperationException($"Services are asked over https only, not at {request.RequestUri?.GetLeftPart(UriPartial.Authority)}.");
    }
}
