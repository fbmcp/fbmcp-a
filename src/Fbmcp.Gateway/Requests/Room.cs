// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Threading.RateLimiting;

namespace Fbmcp.Gateway.Requests;

/// <summary>An endpoint whose answers stay open for long and do little: live updates and the assistant.</summary>
internal sealed class StaysOpen;

/// <summary>
/// How many requests this copy of the gateway works on at the same time. When a service behind it is slow, requests pile up
/// here, and each one takes memory. So the ones too many are told to come back, and the rest are answered. One address gets
/// only a part of the room.
/// </summary>
internal sealed class Room(IConfiguration config) : IDisposable
{
    private readonly Part _requests = new(config, "AtOnce");

    /// <summary>For <see cref="StaysOpen"/>. The endpoint says so, never the request: otherwise anyone could choose the larger room.</summary>
    private readonly Part _streams = new(config, "StreamsAtOnce");

    /// <summary>A place for this request, to be given back at its end. Without one, <paramref name="rule"/> says why.</summary>
    public IDisposable? Enter(HttpContext http, out string rule)
    {
        bool open = http.GetEndpoint()?.Metadata.GetMetadata<StaysOpen>() is not null;
        return (open ? _streams : _requests).Enter(Limits.AddressOf(http), out rule);
    }

    public void Dispose()
    {
        _requests.Dispose();
        _streams.Dispose();
    }

    private sealed class Part(IConfiguration config, string name) : IDisposable
    {
        private readonly ConcurrencyLimiter _all = new(UpTo(config, name));
        private readonly PartitionedRateLimiter<string> _each = EachUpTo(UpTo(config, name + "PerAddress"));

        public Place? Enter(string address, out string rule)
        {
            rule = Rules.TooMany;
            RateLimitLease own = _each.AttemptAcquire(address);
            if (!own.IsAcquired)
            {
                own.Dispose();
                return null;
            }
            rule = Rules.Busy;
            RateLimitLease place = _all.AttemptAcquire();
            if (!place.IsAcquired)
            {
                place.Dispose();
                own.Dispose();
                return null;
            }
            return new Place(own, place);
        }

        public void Dispose()
        {
            _all.Dispose();
            _each.Dispose();
        }

        private static PartitionedRateLimiter<string> EachUpTo(ConcurrencyLimiterOptions options) =>
            PartitionedRateLimiter.Create<string, string>(address => RateLimitPartition.GetConcurrencyLimiter(address, _ => options));

        private static ConcurrencyLimiterOptions UpTo(IConfiguration config, string name) => new()
        {
            PermitLimit = config.GetValue("Limits:" + name, 0) is > 0 and int n ? n : throw new InvalidOperationException($"Limits:{name} is not set."),
            QueueLimit = 0,
        };
    }

    public sealed class Place(RateLimitLease own, RateLimitLease place) : IDisposable
    {
        public void Dispose()
        {
            place.Dispose();
            own.Dispose();
        }
    }
}
