# Database Accounts and Row Rules (`Fbmcp.Auth.Database`)

`src/Fbmcp.Auth.Database` is a shared library for the services that keep data in PostgreSQL (`Fbmcp.Gateway`, `Fbmcp.Accounts`, `fbmcp-c` and `fbmcp-crud`). `Fbmcp.Auth` itself has no database and does not use it.

With it the database itself keeps users apart. A query that forgets to ask for the owner returns no other user's rows.

## Accounts

| Account | Setting | Used by |
| --- | --- | --- |
| Users' | `ConnectionStrings:Database` | Requests of signed-in users. The row rules hold for it. |
| Workers' | `ConnectionStrings:Worker` | Background work, and calls that belong to no user or to all. It sees all rows, but may only do with a table what the rules name. |
| Team's (optional) | `ConnectionStrings:Team` | Requests of signed-in users about records of somebody else that were shared with them. It has only the columns and rows that the rules name. |
| Owner | `ConnectionStrings:Migrations` | Only the setup step. |

The service tells the database who the user is (`fbmcp.user`, set whenever a connection is opened). The rules therefore stop a mistake in a query, and not someone who can already run any SQL as the users' account.

## The Setup Step

A program that is started with the only argument `migrate` runs `DatabaseSetup.RunAsync` and ends. It needs `ConnectionStrings:Migrations`, `Database:UserAccount` and `Database:WorkerAccount`, and `Database:TeamAccount` when a rule is for the team's account. It does two things:

1. It applies the migrations, without a time limit.
2. In one transaction it takes back all rights in schema `public`, grants those of the rules, creates the policies, and writes a mark of the rules into the schema's comment.

It can run again at any time. The accounts must exist.

## Rules (`RowRules`)

A service lists every table once:

- `Owned(table, owner, user, worker, sharedRead, sharedChange)`: rows of users. A user gets only rows whose `owner` column holds their id, and can never change that column. `sharedRead` and `sharedChange` are SQL conditions for rows that were shared with them. A connection without a user gets nothing.
- `Common(table, user, worker, columns)`: a table of the whole installation, with the rights of both accounts. `columns` limits what a user may change.
- `Team(table, when, read, add, addWhen, change, changeWhen)`: what the team's account may do with a table. `when` is the SQL condition for the rows, `read` names the columns. `add` and `change` name the columns it may write, each with a condition of its own. A table without this rule is closed to it.
- `Function(signature, user, team)`: a function that runs with the owner's rights. Nobody else may call it unless it is listed.

`OwnersTogether(function)` is for a service where several users own the same rows, under an id that is no user's. The users' rules then compare the `owner` column with a list, `fbmcp.owners`. The list comes from the database function that is named, or, without one, from the program with `DatabaseSession.ActsFor(owners)`.

The setup step fails when a table has no rule, or a rule has no table.

## In a Service

- `AddFbmcpDatabase<TContext>(config, rules, provider)` registers the context. Each scope works either for one user or as the worker, chosen before its first query. A scope for which neither was chosen works for no user and finds no rows of users.
- `UseAuthWithDatabase()` replaces `UseAuthentication()` and `UseAuthorization()` and names the signed-in user to the database.
- `.WorksAcrossUsers()` on an endpoint makes its requests use the workers' account. Such an endpoint checks its caller itself or needs a permission.
- `CreateWorkerScope()` is for background work.
- `Persons/` has what every service needs to hand out a user's own data, to forget a user, and to delete what is old ([own-data-and-deletion.md](./own-data-and-deletion.md)).
- `CheckDatabaseAsync()` stops the start when both accounts are the same, when one is a superuser, owns tables or can become another account, or when the mark in the database is not that of the program's own rules.

`tests/Shared/` holds the test helpers that the services link: `TestDatabase` makes a throwaway database with its three accounts, and `RowRuleChecks` tries every table with a rule as another user and as no user.
