# Own Data and Deleting an Account

Users get a copy of their data and delete their account without asking anybody. `fbmcp-accounts` leads both, and every service with data of users does its own part. Without `Services:Accounts` at the gateway neither exists.

## The Copy

1. `POST /v1/account/data-link` sends an email with a link. It is good for 60 minutes and for this account only. A newer link replaces the one before.
2. The link opens a page of the portal. After the sign-in the page sends the link's secret to `POST /gateway/my-data`.
3. The gateway asks each service with the user's own token: `fbmcp-crud-real-estate`, `fbmcp-messages`, `fbmcp-c`, and `fbmcp-accounts` last, which uses up the link. Each answers row by row (`Fbmcp.Auth.Database/Persons/OwnData.cs`). `People` names the columns with another person's number, for which their email address is written.
4. The browser gets a ZIP. Every part is in it twice, as CSV for spreadsheets and as JSON for programs, and `Read me.txt` lists the files. `fbmcp-accounts` adds the account, the accepted terms, lost second steps, and the log of the sign-ins from Keycloak.

The ZIP stays in the gateway's memory until it is whole and is stored nowhere. If one service does not answer, the user gets `502` and no copy, and the link stays good. `410` means that the link was used, is too old, or is for another account. At most four copies are made at once.

Both calls need the permission `account.manage`, and a sign-in of the last 15 minutes.

## Deleting an Account

`POST /v1/account/deletion` starts it for the user, `POST /v1/departures` for an admin who was asked by a user. An account of staff is refused (`409`). The user gets a warning with a link that stops it without a sign-in. They can also stop it in the portal. After 72 hours `DepartureWork` begins, and from then on nothing stops it.

| Step | What happens |
| --- | --- |
| `Closing` | `fbmcp-a` blocks the account and ends its sessions. The user's id goes on a list in the key service. |
| `Forgetting` | 10 minutes later, when no token is good any more, the gateway, `fbmcp-c` and the houses delete what they have. The houses first leave the booking platforms. |
| `Messages` | `fbmcp-messages` does the same. It comes after the houses, because they still answer its questions until they are done. |
| `Again` | One hour later all of them look once more, for what was still under way. |
| `Keys` | The user's keys are destroyed. What is encrypted in old backups opens no more. |
| `Account` | The account is removed from Keycloak. What `fbmcp-accounts` has about the user is deleted, and the last email goes out. |
| `MailProvider` | 25 hours later the mail provider is told to forget the address. |

Every step can be done again and is saved when it is finished. After a failure it is tried again after 1 minute, then after twice as long each time, up to 30 minutes, without an end. `GET /v1/departures` shows an admin the step and what it waits for.

An ended deletion is kept for a year: the user's id, who started it, when, and how it ended (`done`, `stopped-by-user`, `stopped-by-admin`, `not-for-this-user`). It holds no address. Keycloak's own log of sign-ins still names the user until its entries are 90 days old.

### How a Service Hears of It

No call deletes a person. Each service asks `GET /internal/v1/leavers/next` itself (`LeaversWorker`), and `fbmcp-accounts` holds the question for up to 50 seconds. The certificate decides whose tasks a service gets. The answer says what it still waits for, or nothing when it is done. The houses service also names the ids of shared houses that nobody owns any more (`Ended`). `fbmcp-accounts` destroys their keys with the user's. It takes no id that is a user's.

A service registers an `IForgetsPeople`. It can be asked for the same user at any time, also when nothing is left.

### After a Backup Was Brought Back

An older database still holds the people who left since. The list in the key service is in none of the databases, so it still knows them. Each service reads it when it starts (`/internal/v1/leavers/lately`) and deletes them again. `fbmcp-accounts` also closes and removes an account that is back in Keycloak. An entry stays for `Accounts:BackupDays` and 14 more days: a backup is made in full once a week, and it stays as long as the days after it need it. The last email names the same number of days.

The list holds ids of deleted accounts only. A single guest that an owner deleted is not on it.

## Keeping Periods

`Fbmcp.Auth.Database/Persons/Keeping.cs` runs an `IDeletesOld` of the service once a day. A period is the setting `Keeping:<name>Days`, from 1 to 36500. Another number stops the start. `GET /keeping-periods` tells the portal the numbers that the deletion itself uses.

## The Terms

With `Accounts:SignUp` the service needs the addresses of five pages: `Accounts:TermsUrl`, `PrivacyUrl`, `AgreementUrl`, `SuppliersUrl` and `GuestNoticeUrl`, and `Accounts:TermsVersion`. `GET /v1/account` gives them with the version that the user accepted last. `POST /v1/account/terms` accepts the present one, and `409` means that it changed meanwhile.
