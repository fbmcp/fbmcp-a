# Accounts (`Fbmcp.Accounts`)

`src/Fbmcp.Accounts` lets people make an account of their own, get back into it, get a copy of their data and delete it. It also sends every email about accounts. Only installations that want this run it; without `Services:Accounts` the gateway knows none of its paths.

It has no right at Keycloak. It asks `fbmcp-a` for the few changes it needs, and `fbmcp-a` checks each of them again.

## Paths

| Path | Who may call it | What it does |
| --- | --- | --- |
| `GET /public/v1/sign-up` | `fbmcp-gateway`, for visitors | Whether the sign-up is open, the terms, and a new puzzle |
| `POST /public/v1/sign-up` | `fbmcp-gateway`, for visitors | Takes the form. `202` for every address |
| `POST /public/v1/recoveries/stop` | `fbmcp-gateway`, for visitors | Stops a recovery with the secret of the warning |
| `GET`, `POST /v1/recoveries`, `DELETE /v1/recoveries/{id}` | `fbmcp-gateway`, for users with `users.manage` | Lists, starts and stops recoveries |
| `GET /v1/account`, `POST /v1/account/terms`, `/data-link`, `/data`, `POST`, `DELETE /v1/account/deletion` | `fbmcp-gateway`, for every user | The user's own account: [own-data-and-deletion.md](./own-data-and-deletion.md) |
| `GET`, `POST /v1/departures`, `DELETE /v1/departures/{id}` | `fbmcp-gateway`, for users with `users.manage` | Lists, starts and stops deletions of accounts |
| `POST /public/v1/departures/stop` | `fbmcp-gateway`, for visitors | Stops a deletion with the secret of the warning |
| `GET /internal/v1/leavers/next`, `/lately`, `POST /internal/v1/leavers/{id}` | `fbmcp-gateway`, `fbmcp-c`, `fbmcp-crud-real-estate`, `fbmcp-messages` | Whom the service has to forget, and its answer |
| `POST /internal/v1/mail` | `keycloak` | Takes an email that Keycloak wants to send |
| `POST /internal/v1/mail/invitation` | `fbmcp-crud-real-estate` | Writes and sends an invitation to help with houses, or to own them together |
| `POST /internal/v1/mail/cleanings` | `fbmcp-crud-real-estate` | Tells a user how many of their cleanings are new, moved, cancelled, urgent or tomorrow |
| `GET /health` | The container itself | |

The browser reaches them as `/gateway/sign-up`, `/gateway/recovery/stop`, `/gateway/deletion/stop` and `/gateway/accounts/v1/...`.

## Sign-Up (`SignUps/`)

1. The form holds the address, the second step (`app` or `passkey`), the version of the terms, the solved puzzle, and whether the visitor comes from an invitation (`invited`). An invited account gets the role `member`, every other one `viewer`. A mistake is answered with `400` and the name of the field.
2. The form is stored and answered at once. What follows depends on the address, so it happens afterwards (`SignUpWork`). Neither the answer nor its time tells whether there is an account.
3. For a new address, `fbmcp-a` makes an account without a password and has Keycloak send a link that is good for 24 hours. Behind it Keycloak asks for the second step, the recovery codes and a password. Opening the link confirms the address (`VERIFY_EMAIL`); only a confirmed address can accept an invitation.
4. For an address with an account, its owner gets an email that says so. An account that an admin made is never changed.
5. Whoever began here and did not finish gets a new account and a new link. The former link leads nowhere.

`Cleanup` removes accounts that have no password 7 days after the form. For the others it keeps the user's id, the version of the terms and the time.

### The Puzzle

`Puzzles` signs a random text. The browser looks for a number so that SHA-256 of the text, a full stop and the number begins with enough zero bits: 17, and one more each time the sign-ups of the last hour double above 50, up to 22. A puzzle lasts an hour and counts once, at any copy of the service.

## Emails (`Mail/`)

- `MailQueue` keeps an email encrypted until it is sent. An address gets at most 6 emails of one kind in an hour and 15 in a day. Keycloak is not told when there were too many, because a visitor would learn it too.
- The texts of invitations and of cleanings are written here (`MailTexts`). The houses service sends only a role, a secret and numbers, so nothing an owner typed can get into an email. When an address got too many, it hears `429`.
- `MailSender` hands them to Brevo (`Brevo.cs`). When Brevo does not answer or is too busy, it tries again after 1 minute, then after twice as long each time, up to 30 minutes, for 24 hours. When Brevo refuses the email itself, it is given up and the log says so.
- The logs hold no address and no text of an email.

## Recoveries (`Recoveries/`)

For a user who has neither the second step nor a recovery code:

1. An admin starts it with the user's address. An admin's own account is refused (`409`), and so is a second recovery for the same user.
2. The user gets a warning with a link that stops it. The secret stands behind the `#` of the address, which a browser sends to no server. The database holds only its hash.
3. After 72 hours `RecoveryWork` has `fbmcp-a` remove the second step and the recovery codes, end the sessions, and send a link to set up an authenticator app and new codes.

If the user lets that link run out, an admin can send a new one within 30 days without another wait. Ended recoveries are kept for a year: who started them, when, and how they ended (`done`, `cancelled-by-user`, `cancelled-by-admin`, `not-for-this-user`).

## Database

PostgreSQL, with the accounts and the `migrate` step of [database-row-rules.md](./database-row-rules.md). The users' account opens no table, because no user reads here directly. Addresses and emails are encrypted (AES-256-GCM) with a key made from `Accounts:Key`. An address is found again by a mark that only this key can make.

## Settings

| Setting | What it is |
| --- | --- |
| `Accounts:Key` | 64 hexadecimal digits |
| `Accounts:PortalUrl`, `Accounts:PortalName` | For the links and texts of emails |
| `Accounts:SignUp` | `true` opens the sign-up. It then needs `Accounts:TermsUrl`, `PrivacyUrl`, `AgreementUrl`, `SuppliersUrl`, `GuestNoticeUrl` and `TermsVersion` |
| `Accounts:BackupDays` | How many days backups are kept (`30`). Deleted accounts are remembered for so long and 14 more days |
| `Keys:*` | The key service, where the list of deleted accounts is and where keys are destroyed |
| `Mail:Address`, `Mail:ApiKey`, `Mail:From` | Brevo's API, its key, and the sender |
| `Auth:ServiceUrl` | `fbmcp-a` |
| `ConnectionStrings:Database`, `ConnectionStrings:Worker` | The two database accounts |
| `Service:*` | [service-identity.md](./service-identity.md). Ports `5180` and `5181` |

A missing setting stops the start.

## Tests

`tests/Fbmcp.Accounts.Tests` uses a real PostgreSQL (`FBMCP_GATEWAY_TEST_POSTGRES`) and stand-ins for `fbmcp-a` and Brevo.
