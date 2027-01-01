// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;

namespace Fbmcp.Auth.Identity;

/// <summary>
/// Which services may call which paths. The longest path that fits a request decides, and of two rules for one path
/// the later one. A path that is on no list is refused to everyone.
/// </summary>
public sealed class ServiceCallers
{
    private readonly List<(PathString Path, string[] Callers, bool Local)> _rules = [];

    /// <summary>These services may call <paramref name="path"/> and what is below it.</summary>
    public ServiceCallers Allow(string path, params string[] callers)
    {
        _rules.Add((path == "/" ? PathString.Empty : new PathString(path), callers, false));
        return this;
    }

    /// <summary>As <see cref="Allow"/>, and also what runs in the same container, which has no certificate to show.</summary>
    public ServiceCallers AllowLocal(string path, params string[] callers)
    {
        _rules.Add((path == "/" ? PathString.Empty : new PathString(path), callers, true));
        return this;
    }

    /// <param name="caller">The caller's name; null for the same container.</param>
    public bool Allows(PathString path, string? caller)
    {
        (PathString Path, string[] Callers, bool Local)? rule = null;
        foreach ((PathString Path, string[] Callers, bool Local) r in _rules)
        {
            if (path.StartsWithSegments(r.Path, StringComparison.OrdinalIgnoreCase) && (rule is null || r.Path.Value!.Length >= rule.Value.Path.Value!.Length))
            {
                rule = r;
            }
        }
        return rule is { } found && (caller is null ? found.Local : found.Callers.Contains(caller, StringComparer.Ordinal));
    }
}

public static partial class ServiceHosting
{
    private static readonly ConditionalWeakTable<X509Certificate2, string> Names = [];

    /// <summary>
    /// Opens this service to the others at <c>Service:Port</c>, over TLS and only with a certificate of this installation, and
    /// at <c>Service:LocalPort</c> for its own container alone. Every line of its log says which request it belongs to.
    /// </summary>
    public static WebApplicationBuilder AddServiceIdentity(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddServiceIdentity(builder.Configuration);
        builder.Services.AddHostedService<CertificateWatch>();
        // Named, not only configured: the console sets the options of a formatter that nobody named back to its own.
        builder.Logging.AddSimpleConsole(o => o.IncludeScopes = true);
        builder.Logging.Configure(o => o.ActivityTrackingOptions = ActivityTrackingOptions.TraceId);
        builder.WebHost.ConfigureKestrel((context, kestrel) =>
        {
            kestrel.AddServerHeader = false;
            ServiceIdentity identity = kestrel.ApplicationServices.GetRequiredService<ServiceIdentity>();
            kestrel.ListenAnyIP(Port(context.Configuration, "Service:Port"), listen => listen.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = identity.Certificate,
                SslProtocols = ServiceIdentity.Protocols,
                ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                ClientCertificateValidation = (shown, _, _) => identity.IsCaller(shown),
            }));
            kestrel.Listen(IPAddress.Loopback, Port(context.Configuration, "Service:LocalPort"));
        });
        return builder;
    }

    /// <summary>For a program that only calls services.</summary>
    public static IServiceCollection AddServiceIdentity(this IServiceCollection services, IConfiguration config)
    {
        services.TryAddSingleton(_ => ServiceIdentity.Read(config));
        return services;
    }

    /// <summary>The client's calls go to <paramref name="service"/> and to nobody else.</summary>
    public static IHttpClientBuilder ToService(this IHttpClientBuilder client, string service)
    {
        ArgumentNullException.ThrowIfNull(client);
        return client.ConfigurePrimaryHttpMessageHandler(sp => sp.GetRequiredService<ServiceIdentity>().HandlerTo(service));
    }

    /// <summary>The client's calls go to language models: servers of this installation, or somebody else's.</summary>
    public static IHttpClientBuilder ToModelServers(this IHttpClientBuilder client)
    {
        ArgumentNullException.ThrowIfNull(client);
        return client.ConfigurePrimaryHttpMessageHandler(sp => new ModelServers(sp.GetRequiredService<ServiceIdentity>()));
    }

    /// <summary>
    /// Refuses callers that <paramref name="callers"/> does not name. It comes first, so that later steps see the address of
    /// the user and not the one of the proxy or the gateway, whose word alone is taken for it.
    /// </summary>
    public static IApplicationBuilder UseServiceCallers(this WebApplication app, ServiceCallers callers)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(callers);
        ILogger log = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Fbmcp.Auth.Callers");
        return app.Use((http, next) =>
        {
            string? caller = http.ServiceCaller();
            if (!callers.Allows(http.Request.Path, caller))
            {
                Refused(log, caller ?? "the same container", http.Request.Method, http.Request.Path);
                http.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            }
            if (caller is ServiceNames.Proxy or ServiceNames.Gateway
                && http.Request.Headers["X-Forwarded-For"].ToString().Split(',')[^1].Trim() is { Length: > 0 } from
                && IPAddress.TryParse(from, out IPAddress? address))
            {
                http.Connection.RemoteIpAddress = address;
            }
            return next(http);
        });
    }

    /// <summary>The service that sent the request, from its certificate; null for this container itself.</summary>
    public static string? ServiceCaller(this HttpContext http)
    {
        ArgumentNullException.ThrowIfNull(http);
        return http.Connection.ClientCertificate is { } certificate
            ? Names.GetValue(certificate, c => ServiceIdentity.NameIn(c) ?? "")
            : null;
    }

    /// <summary>The one ID of a request in the logs of every service it reaches.</summary>
    public static string RequestId() => Activity.Current?.TraceId.ToString() ?? "";

    private static int Port(IConfiguration config, string setting) =>
        config.GetValue(setting, 0) is > 0 and < 65536 and int port ? port : throw new InvalidOperationException($"{setting} is not set.");

    [LoggerMessage(Level = LogLevel.Warning, Message = "Refused {Caller}: it may not call {Method} {Path}")]
    private static partial void Refused(ILogger log, string caller, string method, string path);
}

/// <summary>Says every day that the certificate is about to end, from a month before.</summary>
internal sealed partial class CertificateWatch(ServiceIdentity identity, TimeProvider time, ILogger<CertificateWatch> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromDays(1), time);
        do
        {
            DateTimeOffset end = identity.Certificate.NotAfter;
            if (end - time.GetUtcNow() < TimeSpan.FromDays(30))
            {
                Ending(log, identity.Name, end);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The certificate of {Service} ends at {End}. Then no other service answers it. Renew it and start this service again.")]
    private static partial void Ending(ILogger log, string service, DateTimeOffset end);
}
