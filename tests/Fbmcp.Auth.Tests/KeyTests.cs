// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fbmcp.Auth.Database.Tests;
using Fbmcp.Auth.Identity;
using Fbmcp.Auth.Keys;
using Microsoft.Extensions.Configuration;

namespace Fbmcp.Auth.Tests;

/// <summary>The owners' keys, at the real key service.</summary>
public sealed class KeyTests : IDisposable
{
    private readonly KeyServiceLine _line = new();
    private readonly Clock _clock = new();
    private readonly KeyStore _store;

    public KeyTests() => _store = new KeyStore(Options("houses"), _clock);

    public void Dispose()
    {
        _store.Dispose();
        _line.Dispose();
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static string Someone() => "someone-" + Guid.NewGuid();

    private KeyStoreOptions Options(string account, params (string Name, string? Value)[] other) =>
        KeyStoreOptions.Read(new ConfigurationBuilder().AddInMemoryCollection(TestKeys.Settings(account))
            .AddInMemoryCollection([new("Keys:Url", _line.Url)]).AddInMemoryCollection(other.Select(o => new KeyValuePair<string, string?>(o.Name, o.Value))).Build());

    [Fact]
    public void A_text_opens_only_in_its_place_and_with_its_key()
    {
        string stored = OwnerKey.New();
        OwnerKey key = OwnerKey.Of(stored), other = OwnerKey.Of(OwnerKey.New());
        string text = "Μαρία 🗝 " + new string('x', 5000), closed = key.Seal(text, "bookings.guest_name/1");

        Assert.Equal(text, OwnerKey.Of(stored).Open(closed, "bookings.guest_name/1"));
        Assert.Equal("", key.Open(key.Seal("", "p"), "p"));
        Assert.NotEqual(closed, key.Seal(text, "bookings.guest_name/1"));
        Assert.ThrowsAny<CryptographicException>(() => key.Open(closed, "bookings.guest_name/2"));
        Assert.ThrowsAny<CryptographicException>(() => other.Open(closed, "bookings.guest_name/1"));
        foreach (string broken in (string[])["Maria", "", "e1:", "e1:not base64", "e1:AAAA", closed[..^8], closed[..9] + (closed[9] == 'A' ? 'B' : 'A') + closed[10..]])
        {
            Assert.ThrowsAny<CryptographicException>(() => key.Open(broken, "bookings.guest_name/1"));
        }
    }

    [Fact]
    public void A_fingerprint_is_the_same_only_for_the_same_owner_kind_and_value()
    {
        string stored = OwnerKey.New();
        OwnerKey key = OwnerKey.Of(stored), other = OwnerKey.Of(OwnerKey.New());
        string print = key.Fingerprint("phone", "302105550199");
        Assert.Equal(print, OwnerKey.Of(stored).Fingerprint("phone", "302105550199"));
        Assert.Equal(4, new HashSet<string> { print, other.Fingerprint("phone", "302105550199"), key.Fingerprint("email", "302105550199"), key.Fingerprint("phone", "302105550198") }.Count);
        Assert.Equal(44, print.Length);
        Assert.NotEqual(key.Mark, other.Mark);
    }

    [Fact]
    public async Task Two_copies_that_make_a_key_at_once_get_the_same_one()
    {
        string owner = Someone();
        using var second = new KeyStore(Options("houses"), _clock);
        using OwnerKeys a = new(_store, _clock), b = new(second, _clock);
        Assert.Null(await a.FindAsync(owner));
        OwnerKey[] made = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => (i % 2 == 0 ? a : b).MakeAsync(owner)));
        Assert.Single(made.Select(k => k.Mark).Distinct());
        Assert.Equal(made[0].Mark, b.Find(owner)!.Mark);
        using OwnerKeys later = new(second, _clock);
        // Without waiting too, for code that cannot.
        Assert.Equal(made[0].Mark, later.Find(owner)!.Mark);
        Assert.Null(later.Find(Someone()));
    }

    [Fact]
    public async Task A_key_that_was_used_goes_on_working_for_half_a_day_without_the_service()
    {
        string owner = Someone(), new_ = Someone();
        using OwnerKeys keys = new(_store, _clock), cold = new(_store, _clock);
        string mark = (await keys.MakeAsync(owner)).Mark;
        _line.Cut();
        _clock.Now = _clock.Now.AddMinutes(16);
        Assert.Equal(mark, (await keys.FindAsync(owner))!.Mark);
        Assert.Equal(mark, keys.Find(owner)!.Mark);
        await Assert.ThrowsAsync<KeysUnavailableException>(() => cold.FindAsync(owner).AsTask());
        Assert.Throws<KeysUnavailableException>(() => cold.Find(owner));
        await cold.PrepareAsync(owner);
        await Assert.ThrowsAsync<KeysUnavailableException>(() => keys.MakeAsync(new_));
        _line.Mend();
        _clock.Now = _clock.Now.AddSeconds(4);
        Assert.Equal(mark, (await cold.FindAsync(owner))!.Mark);
    }

    [Fact]
    public async Task Each_account_reaches_only_its_own_place()
    {
        string owner = Someone(), name = "test-" + Guid.NewGuid().ToString("N");
        Assert.True(await _store.AddAsync(name, "one"));
        Assert.False(await _store.AddAsync(name, "two"));
        // Nor may the houses' account change or remove a key.
        await Assert.ThrowsAsync<KeysUnavailableException>(() => _store.WriteAsync(name, "two"));
        await Assert.ThrowsAsync<KeysUnavailableException>(() => _store.RemoveAsync(name));
        Assert.Equal("one", await _store.ReadAsync(name));
        using var messages = new KeyStore(Options("messages"), _clock);
        Assert.Null(await messages.ReadAsync(name));
        // Another service with its own certificate is not let into the houses' account.
        using var stranger = new KeyStore(Options("messages", ("Keys:Account", "houses")), _clock);
        await Assert.ThrowsAsync<KeysUnavailableException>(() => stranger.ReadAsync(owner));

        using var assist = new KeyStore(Options("assist"), _clock);
        await assist.WriteAsync("model", "a-key");
        await assist.WriteAsync("model", "another");
        Assert.Equal("another", await assist.ReadAsync("model"));
        await assist.RemoveAsync("model");
        Assert.Null(await assist.ReadAsync("model"));
    }

    [Fact]
    public async Task The_keys_of_who_left_are_destroyed_and_never_made_again()
    {
        string owner = Someone(), name = OwnerKeys.Name(owner), note = "20270101-" + owner;
        using OwnerKeys keys = new(_store, _clock);
        await keys.MakeAsync(owner);
        using var accounts = new KeyStore(Options("accounts"), _clock);
        // It cannot read what it destroys, nor what it wrote.
        using var spy = new KeyStore(Options("accounts", ("Keys:Account", "houses")), _clock);
        await Assert.ThrowsAsync<KeysUnavailableException>(() => spy.ReadAsync(name));
        Assert.False(await _store.IsDestroyedAsync(name));
        await Assert.ThrowsAsync<KeysUnavailableException>(() => _store.DestroyAsync("houses", name));
        await accounts.DestroyAsync("houses", name);
        await accounts.DestroyAsync("houses", name);
        await accounts.DestroyAsync("messages", name);
        Assert.Null(await _store.ReadAsync(name));
        Assert.True(await _store.IsDestroyedAsync(name));
        Assert.False(await _store.IsDestroyedAsync(OwnerKeys.Name(Someone())));
        Assert.False(await _store.AddAsync(name, "another"));
        Assert.Null(await _store.ReadAsync(name));

        Assert.True(await accounts.AddAsync(note, "left"));
        Assert.False(await accounts.AddAsync(note, "left"));
        Assert.Contains(note, await accounts.NamesAsync());
        await Assert.ThrowsAsync<KeysUnavailableException>(() => _store.NamesAsync());
        await accounts.RemoveAsync(note);
        Assert.DoesNotContain(note, await accounts.NamesAsync());
    }

    [Fact]
    public async Task Only_the_key_service_of_the_same_installation_is_accepted()
    {
        using X509Certificate2 own = TestCaller.Certificate(ServiceNames.Houses, TestCaller.Authority());
        using var identity = new ServiceIdentity(own, TestCaller.Authority());
        using var store = new KeyStore(new KeyStoreOptions(new Uri(_line.Url), identity, "houses"), _clock);
        await Assert.ThrowsAsync<KeysUnavailableException>(() => store.ReadAsync("x"));
    }

    [Theory]
    [InlineData("Keys:Url", null)]
    [InlineData("Keys:Url", "http://keys")]
    [InlineData("Keys:Account", "")]
    [InlineData("Service:Certificates", "")]
    [InlineData("Service:Certificates", "/nowhere")]
    public void Nothing_starts_without_its_settings(string name, string? value) =>
        Assert.Throws<InvalidOperationException>(() => Options("houses", (name, value)));
}
