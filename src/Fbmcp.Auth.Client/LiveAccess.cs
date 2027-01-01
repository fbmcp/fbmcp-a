// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Microsoft.AspNetCore.Http;

namespace Fbmcp.Auth;

/// <summary>Ends an answer that is still being sent when its user signs out, is removed, or their token ends.</summary>
public static class LiveAccess
{
    private static readonly TimeSpan Every = TimeSpan.FromSeconds(10);

    /// <param name="until">When it ends without asking; null: only the answer counts.</param>
    /// <param name="stillAllowed">Asks again. When it throws, nobody could answer, and the next time decides.</param>
    public static void Watch(HttpContext http, DateTimeOffset? until, Func<CancellationToken, Task<bool>> stillAllowed)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(stillAllowed);
        CancellationToken ended = http.RequestAborted;
        var busy = 0;
        var timer = new Timer(_ => _ = Task.Run(async () =>
        {
            if (ended.IsCancellationRequested || Interlocked.Exchange(ref busy, 1) == 1)
            {
                return;
            }
            try
            {
                if (until <= DateTimeOffset.UtcNow || !await stillAllowed(ended).ConfigureAwait(false))
                {
                    http.Abort();
                }
            }
            catch (Exception e) when (e is AuthServiceException or OperationCanceledException or ObjectDisposedException)
            {
                // The next time decides.
            }
            finally
            {
                Volatile.Write(ref busy, 0);
            }
        }, CancellationToken.None), null, Every, Every);
        http.Response.RegisterForDispose(timer);
    }
}
