// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using Fbmcp.Auth.Database;

namespace Fbmcp.Gateway.Tests;

public class DatabaseSessionTests
{
    [Fact]
    public void A_user_acts_for_others_only_where_the_rules_allow_it_and_it_was_said_for_this_user()
    {
        var alone = new DatabaseSession(new RowRules());
        alone.ActAs("anna");
        Assert.Equal(["anna"], alone.Owners);
        Assert.Throws<InvalidOperationException>(() => alone.ActsFor(["both"]));

        // Where the database itself knows it, no program can say something else.
        var known = new DatabaseSession(new RowRules().OwnersTogether("owners_of"));
        known.ActAs("anna");
        Assert.Throws<InvalidOperationException>(() => known.ActsFor(["both"]));

        var together = new DatabaseSession(new RowRules().OwnersTogether());
        Assert.Throws<InvalidOperationException>(() => together.ActsFor(["both"]));
        together.ActAs("anna");
        Assert.Throws<ArgumentException>(() => together.ActsFor(["both,ben"]));
        Assert.Throws<ArgumentException>(() => together.ActsFor([""]));
        Assert.Empty(together.Together);
        together.ActsFor(["both"]);
        Assert.Equal(["both"], together.Together);
    }
}
