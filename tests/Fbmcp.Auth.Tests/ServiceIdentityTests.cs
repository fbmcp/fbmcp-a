// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fbmcp.Auth.Identity;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;

namespace Fbmcp.Auth.Tests;

/// <summary>Services that know each other by their certificates, over real connections.</summary>
public sealed class ServiceIdentityTests : IAsyncLifetime
{
    private readonly X509Certificate2 _authority = TestCaller.Authority();
    private readonly string _folder = Directory.CreateTempSubdirectory("fbmcp-identity").FullName;
    private readonly int _port = FreePort(), _localPort = FreePort();
    private WebApplication _server = null!;

    public async Task InitializeAsync()
    {
        using X509Certificate2 own = TestCaller.Certificate(ServiceNames.Core, _authority);
        await File.WriteAllTextAsync(Path.Combine(_folder, "tls.crt"), own.ExportCertificatePem());
        // The key is allowed out here only: it was just made for this test.
        using ECDsa key = own.GetECDsaPrivateKey()!;
        await File.WriteAllTextAsync(Path.Combine(_folder, "tls.key"), key.ExportPkcs8PrivateKeyPem());
        await File.WriteAllTextAsync(Path.Combine(_folder, "ca.crt"), _authority.ExportCertificatePem());

        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Configuration[ServiceIdentity.FolderSetting] = _folder;
        builder.Configuration["Service:Port"] = $"{_port}";
        builder.Configuration["Service:LocalPort"] = $"{_localPort}";
        builder.AddServiceIdentity();
        builder.Services.AddSingleton(TimeProvider.System);
        _server = builder.Build();
        _server.UseServiceCallers(new ServiceCallers().Allow("/", ServiceNames.Assist, ServiceNames.Proxy).AllowLocal("/health"));
        _server.MapGet("/{**path}", (HttpContext http) => $"{http.ServiceCaller()} {http.Connection.RemoteIpAddress}");
        await _server.StartAsync();
    }

    public async Task DisposeAsync()
    {
        await _server.DisposeAsync();
        Directory.Delete(_folder, true);
    }

    [Fact]
    public async Task A_service_is_known_by_its_certificate()
    {
        Assert.StartsWith(ServiceNames.Assist, await AskAsync(TestCaller.Certificate(ServiceNames.Assist, _authority), ServiceNames.Core), StringComparison.Ordinal);
        Assert.Equal("Forbidden", await AskAsync(TestCaller.Certificate(ServiceNames.Messages, _authority), ServiceNames.Core));
    }

    [Fact]
    public void Every_line_of_the_log_names_its_request()
    {
        // The console takes over the options of a formatter only when nobody named one.
        Assert.Equal(ConsoleFormatterNames.Simple, _server.Services.GetRequiredService<IOptions<ConsoleLoggerOptions>>().Value.FormatterName);
        Assert.True(_server.Services.GetRequiredService<IOptionsMonitor<SimpleConsoleFormatterOptions>>().CurrentValue.IncludeScopes);
        Assert.Equal(ActivityTrackingOptions.TraceId, _server.Services.GetRequiredService<IOptions<LoggerFactoryOptions>>().Value.ActivityTrackingOptions);
    }

    [Fact]
    public async Task Without_a_certificate_of_the_installation_there_is_no_connection()
    {
        using X509Certificate2 stranger = TestCaller.Certificate(ServiceNames.Assist);
        await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync(stranger, ServiceNames.Core));

        using var open = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true });
        await Assert.ThrowsAsync<HttpRequestException>(() => open.GetStringAsync($"https://127.0.0.1:{_port}/"));
    }

    [Fact]
    public async Task A_service_that_answers_in_the_place_of_another_is_refused()
    {
        using X509Certificate2 caller = TestCaller.Certificate(ServiceNames.Assist, _authority);
        await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync(caller, ServiceNames.Query));
    }

    [Fact]
    public async Task Without_encryption_only_the_same_container_is_heard_and_only_where_it_may_be()
    {
        using var http = new HttpClient();
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"http://127.0.0.1:{_localPort}/health")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync($"http://127.0.0.1:{_localPort}/data")).StatusCode);

        using var identity = new ServiceIdentity(TestCaller.Certificate(ServiceNames.Assist, _authority), _authority);
        using var service = new HttpClient(identity.HandlerTo(ServiceNames.Core));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.GetAsync($"http://127.0.0.1:{_localPort}/health"));
    }

    [Fact]
    public async Task Only_the_proxy_and_the_gateway_say_from_where_a_request_comes()
    {
        Assert.Equal("proxy 203.0.113.9", await AskAsync(TestCaller.Certificate(ServiceNames.Proxy, _authority), ServiceNames.Core, "198.51.100.1, 203.0.113.9"));
        Assert.DoesNotContain("203.0.113.9", await AskAsync(TestCaller.Certificate(ServiceNames.Assist, _authority), ServiceNames.Core, "203.0.113.9"), StringComparison.Ordinal);
    }

    /// <summary>A key for somebody else's model server is sent to it alone, and our own never answer without a certificate.</summary>
    [Fact]
    public async Task A_model_server_of_the_installation_needs_its_certificate_and_another_one_does_not()
    {
        using var identity = new ServiceIdentity(TestCaller.Certificate(ServiceNames.Messages, _authority), X509CertificateLoader.LoadCertificate(_authority.RawData));
        var services = new ServiceCollection();
        services.AddSingleton(identity).AddHttpClient("models").ToModelServers();
        await using ServiceProvider provider = services.BuildServiceProvider();
        using HttpClient http = provider.GetRequiredService<IHttpClientFactory>().CreateClient("models");

        await Assert.ThrowsAsync<InvalidOperationException>(() => http.GetAsync("http://replies-write:8080/v1/models"));
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"http://127.0.0.1:{_localPort}/health")).StatusCode);
        // As a stranger it does not trust the authority of this installation.
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync($"https://127.0.0.1:{_port}/x"));
    }

    [Fact]
    public void The_longest_path_decides_and_what_is_on_no_list_is_refused()
    {
        ServiceCallers callers = new ServiceCallers().Allow("/api", "a", "b").Allow("/api/internal", "c");
        Assert.True(callers.Allows("/api/x", "a"));
        Assert.False(callers.Allows("/api/internal/x", "a"));
        Assert.False(callers.Allows("/API/Internal/x", "a"));
        Assert.True(callers.Allows("/api/internal", "c"));
        Assert.False(callers.Allows("/other", "a"));
        Assert.False(callers.Allows("/apis", "a"));
        Assert.False(callers.Allows("/api/x", null));
    }

    [Fact]
    public void Of_two_rules_for_one_path_the_later_one_counts()
    {
        ServiceCallers callers = new ServiceCallers().Allow("/api", "a").Allow("/api", "b");
        Assert.True(callers.Allows("/api/x", "b"));
        Assert.False(callers.Allows("/api/x", "a"));
    }

    private async Task<string> AskAsync(X509Certificate2 certificate, string service, string? forwardedFor = null)
    {
        using var identity = new ServiceIdentity(certificate, X509CertificateLoader.LoadCertificate(_authority.RawData));
        using var http = new HttpClient(identity.HandlerTo(service));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://127.0.0.1:{_port}/x");
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }
        using HttpResponseMessage response = await http.SendAsync(request);
        return response.IsSuccessStatusCode ? await response.Content.ReadAsStringAsync() : response.StatusCode.ToString();
    }

    private static int FreePort()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
