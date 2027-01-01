// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;
using System.Threading.RateLimiting;

namespace Fbmcp.Gateway.Requests;

/// <summary>What is counted.</summary>
internal enum Limit
{
    SignInsPerAddress,

    /// <summary>Pages and forms for visitors without an account.</summary>
    SignUpsPerAddress,
    RequestsPerAddress,
    RequestsPerUser,

    /// <summary>What a user writes: houses, bookings, answers to guests, incidents, roles.</summary>
    ChangesPerUser,

    /// <summary>Questions to the assistant.</summary>
    QuestionsPerUser,
    UploadsPerUser,

    /// <summary>Copies of everything about a user.</summary>
    CopiesPerUser,
}

/// <summary>How many requests one address or one user may send in a minute. Each copy of the gateway counts for itself.</summary>
internal sealed class Limits : IDisposable
{
    private readonly Dictionary<Limit, PartitionedRateLimiter<string>> _limits = [];

    public Limits(IConfiguration config)
    {
        foreach (Limit limit in Enum.GetValues<Limit>())
        {
            int allowed = config.GetValue("Limits:" + limit, 0) is > 0 and int n ? n : throw new InvalidOperationException($"Limits:{limit} is not set.");
            _limits[limit] = PartitionedRateLimiter.Create<string, string>(key => RateLimitPartition.GetSlidingWindowLimiter(key, _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = allowed,
                Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 6,
                QueueLimit = 0,
            }));
        }
    }

    public bool Allows(Limit limit, string who)
    {
        using RateLimitLease lease = _limits[limit].AttemptAcquire(who);
        return lease.IsAcquired;
    }

    /// <summary>One connection of a home or office. With IPv6 it owns a whole block of addresses.</summary>
    public static string AddressOf(HttpContext http)
    {
        IPAddress address = http.Connection.RemoteIpAddress ?? IPAddress.None;
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        return address.AddressFamily == AddressFamily.InterNetworkV6 ? Convert.ToHexString(address.GetAddressBytes().AsSpan(0, 8)) : address.ToString();
    }

    public void Dispose()
    {
        foreach (PartitionedRateLimiter<string> limiter in _limits.Values)
        {
            limiter.Dispose();
        }
    }
}
