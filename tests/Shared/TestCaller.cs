// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fbmcp.Auth.Identity;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Fbmcp.Auth.Tests;

/// <summary>
/// Which service calls, for tests without a network, where no certificate is shown. A request names it in
/// <see cref="Header"/>; without one it is the service given to <see cref="AddTestCaller"/>.
/// </summary>
public static class TestCaller
{
    public const string Header = "X-Test-Caller";

    /// <summary>What <see cref="Header"/> says for a call out of the same container.</summary>
    public const string Local = "local";

    public static IServiceCollection AddTestCaller(this IServiceCollection services, string caller) => services.AddTestCaller(_ => caller);

    /// <param name="caller">Which service calls a path.</param>
    public static IServiceCollection AddTestCaller(this IServiceCollection services, Func<PathString, string> caller) =>
        services.AddSingleton<IStartupFilter>(new Filter(caller))
            // Without an identity no service starts. This one is known to nobody.
            .AddSingleton(_ => new ServiceIdentity(Certificate("test"), Authority()));

    /// <summary>A certificate that names <paramref name="service"/>, signed by <paramref name="authority"/> or by itself.</summary>
    public static X509Certificate2 Certificate(string service, X509Certificate2? authority = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + service, key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(service);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], true));
        DateTimeOffset from = DateTimeOffset.UtcNow.AddMinutes(-5), to = from.AddDays(1);
        if (authority is null)
        {
            return X509CertificateLoader.LoadPkcs12(request.CreateSelfSigned(from, to).Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
        }
        using X509Certificate2 signed = request.Create(authority, from, to, RandomNumberGenerator.GetBytes(16));
        using X509Certificate2 whole = signed.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(whole.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
    }

    public static X509Certificate2 Authority()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test authority", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(2));
    }

    private sealed class Filter(Func<PathString, string> caller) : IStartupFilter
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, X509Certificate2> _certificates = new();

        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((http, following) =>
            {
                string name = http.Request.Headers[Header].ToString() is { Length: > 0 } said ? said : caller(http.Request.Path);
                http.Request.Headers.Remove(Header);
                http.Connection.ClientCertificate = name == Local ? null : _certificates.GetOrAdd(name, n => Certificate(n));
                return following(http);
            });
            next(app);
        };
    }
}
