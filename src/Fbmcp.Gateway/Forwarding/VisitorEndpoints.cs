// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Identity;
using Fbmcp.Gateway.Requests;

namespace Fbmcp.Gateway.Forwarding;

/// <summary>
/// What somebody without a session may ask: the sign-up, and to stop the removal of their second factor. These few forms are
/// passed on to fbmcp-accounts, and nothing of the request but its text.
/// </summary>
internal static class VisitorEndpoints
{
    private const long FormBytes = 8 * 1024;

    public static void Map(WebApplication app)
    {
        if (app.Configuration["Services:Accounts"] is not { Length: > 0 } address)
        {
            return;
        }
        var client = new HttpClient(app.Services.GetRequiredService<ServiceIdentity>().HandlerTo(ServiceNames.Accounts))
        {
            BaseAddress = new Uri(address),
            Timeout = TimeSpan.FromSeconds(10),
        };
        app.Lifetime.ApplicationStopped.Register(client.Dispose);
        Pass("GET", Paths.SignUp, "/public/v1/sign-up");
        Pass("POST", Paths.SignUp, "/public/v1/sign-up");
        Pass("POST", Paths.StopRecovery, "/public/v1/recoveries/stop");
        Pass("POST", Paths.StopDeparture, "/public/v1/departures/stop");

        void Pass(string method, string path, string to) =>
            app.MapMethods(path, [method], http => PassAsync(http, client, to)).WithMetadata(new NeedsNoSession(), new BodyLimit(FormBytes));
    }

    private static async Task PassAsync(HttpContext http, HttpClient client, string to)
    {
        bool read = HttpMethods.IsGet(http.Request.Method);
        // Browsers send no origin when a page reads from its own site.
        if (read ? RequestCheck.IsFromOtherSite(http) : !RequestCheck.IsFromPortal(http, http.RequestServices.GetRequiredService<GatewayOptions>()))
        {
            await http.RefuseAsync(Rules.OtherSite).ConfigureAwait(false);
            return;
        }
        if (!http.RequestServices.GetRequiredService<Limits>().Allows(Limit.SignUpsPerAddress, Limits.AddressOf(http)))
        {
            await http.RefuseAsync(Rules.TooMany).ConfigureAwait(false);
            return;
        }
        using var request = new HttpRequestMessage(new HttpMethod(http.Request.Method), to);
        if (!read)
        {
            using var body = new MemoryStream();
            await http.Request.Body.CopyToAsync(body, http.RequestAborted).ConfigureAwait(false);
            request.Content = new ByteArrayContent(body.ToArray());
            request.Content.Headers.ContentType = new("application/json");
        }
        try
        {
            using HttpResponseMessage response = await client.SendAsync(request, http.RequestAborted).ConfigureAwait(false);
            byte[] answer = await response.Content.ReadAsByteArrayAsync(http.RequestAborted).ConfigureAwait(false);
            http.Response.StatusCode = (int)response.StatusCode;
            // An answer without content, such as 204, may not be written to at all.
            if (answer.Length > 0)
            {
                http.Response.ContentType = response.Content.Headers.ContentType?.ToString();
                await http.Response.Body.WriteAsync(answer, http.RequestAborted).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !http.RequestAborted.IsCancellationRequested))
        {
            await TypedResults.Problem("This does not work at the moment. Try again in a few minutes.", statusCode: StatusCodes.Status502BadGateway).ExecuteAsync(http).ConfigureAwait(false);
        }
    }
}
