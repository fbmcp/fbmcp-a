// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

namespace Fbmcp.Auth.Database;

/// <summary>
/// Marks the records of people who help an owner. What they write belongs to the owner, so it is encrypted with the owner's
/// key and not with that of the user who is signed in. Each record names its owner itself.
/// </summary>
public interface ITeamDatabase;
