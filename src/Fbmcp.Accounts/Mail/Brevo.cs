// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Mail;

namespace Fbmcp.Accounts.Mail;

/// <summary>What became of an email at the provider.</summary>
internal enum Handed
{
    Sent,

    /// <summary>It will never take this one, for example because the address cannot exist.</summary>
    Refused,

    /// <summary>It takes none now: it does not answer, has too much to do, or does not accept the account.</summary>
    Later,
}

/// <summary>Sends an email through Brevo's API. Only this class knows the provider.</summary>
internal sealed partial class Brevo
{
    private readonly HttpClient _http;
    private readonly Uri _address;
    private readonly string _key;
    private readonly MailAddress _from;
    private readonly ILogger<Brevo> _log;

    public Brevo(HttpClient http, IConfiguration config, ILogger<Brevo> log)
    {
        (_http, _log) = (http, log);
        _address = AccountsOptions.Address(config, "Mail:Address");
        _key = AccountsOptions.Needed(config, "Mail:ApiKey");
        _from = MailAddress.TryCreate(AccountsOptions.Needed(config, "Mail:From"), out MailAddress? from)
            ? from
            : throw new InvalidOperationException("Mail:From has to be an address, for example Portal <hello@example.com>.");
    }

    /// <summary>
    /// Removes what the provider kept about an address: the log of the emails, with their text, and the contact. It does so
    /// within a few days. False: it did not answer, or refused.
    /// </summary>
    public async Task<bool> ForgetAsync(string email, CancellationToken ct)
    {
        string who = Uri.EscapeDataString(email);
        return await RemoveAsync(new Uri(_address, "/v3/smtp/log/" + who), ct).ConfigureAwait(false)
            && await RemoveAsync(new Uri(_address, "/v3/contacts/" + who), ct).ConfigureAwait(false);
    }

    private async Task<bool> RemoveAsync(Uri what, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, what);
        request.Headers.Add("api-key", _key);
        try
        {
            using HttpResponseMessage response = await _http.SendAsync(request, ct).ConfigureAwait(false);
            if (response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound)
            {
                return true;
            }
            Refused(_log, (int)response.StatusCode);
            return false;
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            Unreachable(_log, e.Message);
            return false;
        }
    }

    public async Task<Handed> SendAsync(Letter letter, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, _address);
        request.Headers.Add("api-key", _key);
        request.Content = JsonContent.Create(new
        {
            sender = new { name = _from.DisplayName.Length > 0 ? _from.DisplayName : _from.Address, email = _from.Address },
            to = new[] { new { email = letter.To } },
            subject = letter.Subject,
            textContent = letter.Text,
            htmlContent = letter.Html ?? $"<pre style=\"font:inherit;white-space:pre-wrap\">{WebUtility.HtmlEncode(letter.Text)}</pre>",
        });
        // Said beforehand how long it is: not every server takes a text of unknown length.
        await request.Content.LoadIntoBufferAsync(ct).ConfigureAwait(false);
        try
        {
            using HttpResponseMessage response = await _http.SendAsync(request, ct).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return Handed.Sent;
            }
            // Its answer can repeat the address, so only the status goes into the log.
            Refused(_log, (int)response.StatusCode);
            return response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity ? Handed.Refused : Handed.Later;
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            Unreachable(_log, e.Message);
            return Handed.Later;
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The mail provider refused ({Status})")]
    private static partial void Refused(ILogger log, int status);

    [LoggerMessage(Level = LogLevel.Error, Message = "The mail provider does not answer: {Reason}")]
    private static partial void Unreachable(ILogger log, string reason);
}
