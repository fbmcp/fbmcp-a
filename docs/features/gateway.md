# Gateway (`Fbmcp.Gateway`)

`src/Fbmcp.Gateway` is the portal's only way to the services. It signs users in, keeps their sessions, checks each request and passes it on. What a user may do there is decided by the service, not here.

The browser never gets a token. It holds two things, and a request needs both:

- a cookie, which no script can read and which is sent only to the portal's own address,
- a signing key, which the browser made and does not export.

A copied cookie has no key. A copied request was already used.

## Signing In

1. The portal makes a key pair (ECDSA P-256) and sends the public half to `POST /gateway/session/sign-in`, with the page to open afterwards. The gateway remembers both for 10 minutes and sets a cookie for this attempt.
2. The browser goes to Keycloak. The gateway uses the authorization code flow with PKCE, `state` and `nonce`.
3. Keycloak sends the browser back to `/gateway/session/callback`. The attempt counts once, and only in the browser that began it. The gateway redeems the code with its certificate and starts the session with the key of step 1. A session gets a key at no other moment.
4. The browser gets the cookie `__Host-fbmcp-session` (`HttpOnly`, `Secure`, `SameSite=Strict`), which ends when the browser closes.

`again: true` in step 1 makes Keycloak ask for the password and the second step also when the user is signed in there. The new session takes the place of the former one of the same sign-in.

## Visitors

Four calls need no session: `GET` and `POST /gateway/sign-up`, `POST /gateway/recovery/stop` and `POST /gateway/deletion/stop`. The gateway passes only their text on to `fbmcp-accounts` ([accounts.md](./accounts.md)). They must come from the portal's own pages, hold at most 8 KB, and share the limit `SignUpsPerAddress`. Without `Services:Accounts` these paths do not exist.

## What Each Request Shows

| Header | Content |
| --- | --- |
| `X-Fbmcp-Signature` | The signature of the lines below |
| `X-Fbmcp-Body` | SHA-256 of the body |
| `X-Fbmcp-Time` | The time in milliseconds |
| `X-Fbmcp-Number` | 16 random bytes, used once |

The browser signs `fbmcp-request-1`, the method, the address with its query, the hash of the body, the time and the number, each on its own line. The three byte values are base64url.

The body is compared with its hash while it is read. If it does not fit, the service never gets the end of it.

## Refusals

A refused request has the reason in `X-Fbmcp-Refused`, and the log has it too:

| Reason | Status | Meaning |
| --- | --- | --- |
| `signed-out` | `401` | There is no session, or none any more |
| `signature` | `401` | The session's key did not sign this request |
| `clock` | `401` | The time is more than 60 seconds off. `X-Fbmcp-Time` has the right one |
| `repeated` | `401` | The number was used before, at any copy of the gateway |
| `other-site` | `403` | Another website sent it |
| `too-many` | `429` | A limit was reached |
| `busy` | `503` | This copy of the gateway already works on as many requests as it may |
| `confirm` | `403` | The service wants a sign-in of the last 15 minutes for this change ([auth-client-sdk.md](./auth-client-sdk.md)) |

## Passing On

| Path | Service | Only below | Audience of the token | Largest body |
| --- | --- | --- | --- | --- |
| `/gateway/core/` | `fbmcp-c` | `/api/v1/` | `fbmcp-c` | 32 MB, a file 512 MB |
| `/gateway/auth/` | `fbmcp-a` | `/v1/` | `fbmcp-a` | 1 MB |
| `/gateway/assist/` | `fbmcp-assist` | `/v1/` | `fbmcp-assist` | 1 MB |
| `/gateway/houses/` | `fbmcp-crud-real-estate` | `/api/` | `fbmcp-crud` | 1 MB |
| `/gateway/incidents/` | `fbmcp-crud-monitoring` | `/api/` | `fbmcp-crud` | 1 MB |
| `/gateway/messages/` | `fbmcp-messages` | `/api/` | `fbmcp-crud` | 1 MB |
| `/gateway/accounts/` | `fbmcp-accounts` | `/v1/` | `fbmcp-a` | 1 MB |

- The sign-in's own token is good for `fbmcp-a` alone. The gateway exchanges it for one that is good for the service in question.
- Only a short list of headers goes to a service, so a browser cannot claim an address or a token.
- Every answer has headers that keep a browser from showing it as a page of the portal, and is never stored.

## A Copy of the User's Data

`POST /gateway/my-data` puts the copy together ([own-data-and-deletion.md](./own-data-and-deletion.md)). A user may ask for it `CopiesPerUser` times a minute.

## Sessions

- `GET /gateway/session` tells whose session it is. `GET /gateway/session/all` lists the user's sessions with browser and time.
- `DELETE /gateway/session/{id}` ends one, and `POST /gateway/session/sign-out` the current one. The gateway ends it at Keycloak first. If that fails, the session stays and the user sees an error.
- Keycloak is asked with every request whether the session still counts. A user who was disabled or removed is refused at the next request.
- An answer that is still being sent, such as live updates, is checked every 10 seconds and cut when the session has ended.
- The gateway renews tokens itself. Keycloak decides how long a session lasts.

## Database

The gateway keeps `sessions`, `sign_in_attempts` and `used_numbers` in PostgreSQL, so several copies of it know the same sessions. What has ended is deleted every minute.

The database holds only a hash of the cookie. The tokens are encrypted (AES-256-GCM) with a key made from the cookie, which is stored nowhere. A copy of the database opens no session.

It uses the accounts, the row rules and the `migrate` step of [database-row-rules.md](./database-row-rules.md).

## Limits

The first ones are numbers of requests per minute. Every copy of the gateway counts for itself, so two copies allow up to twice as many.

| Setting | Default | Counts |
| --- | --- | --- |
| `Limits:SignInsPerAddress` | 30 | Sign-ins that an address begins |
| `Limits:SignUpsPerAddress` | 20 | Calls of visitors from an address |
| `Limits:RequestsPerAddress` | 6000 | All requests of an address |
| `Limits:RequestsPerUser` | 1200 | All requests of a user |
| `Limits:ChangesPerUser` | 120 | What a user writes in houses, messages, incidents and roles |
| `Limits:QuestionsPerUser` | 30 | Questions to the assistant |
| `Limits:UploadsPerUser` | 20 | Uploaded files |
| `Limits:AtOnce`, `AtOncePerAddress` | 400, 50 | Requests in work at the same time, in all and of one address |
| `Limits:StreamsAtOnce`, `StreamsAtOncePerAddress` | 2000, 100 | The same for live updates (`/gateway/core/api/v1/stream/`) and answers of the assistant (`/gateway/assist/v1/chat`) |

The last four keep the memory small when a service behind the gateway is slow. What does not fit is refused at once. All services share this room, so one slow service can make requests to the others wait too. The address decides which room a request takes, never its headers.

For IPv6, an address is a `/64` block.

## Settings

| Setting | What it is |
| --- | --- |
| `Portal:Url` | The portal's public `https://` address, without a path |
| `Keycloak:Authority` | The realm's public address |
| `Keycloak:MetadataAddress`, `Keycloak:TokenEndpoint` | The same realm inside the installation |
| `Keycloak:ClientId` | `fbmcp-gateway` |
| `Auth:ServiceUrl` | `fbmcp-a` |
| `Services:Core`, `Assist`, `Houses`, `Incidents`, `Messages`, `Accounts` | The addresses of the services. An empty one is not there |
| `ConnectionStrings:Database`, `ConnectionStrings:Worker` | The two database accounts |
| `Service:*` | [service-identity.md](./service-identity.md). Ports `5170` and `5171` |

Only the proxy may call the gateway.

## Tests

`tests/Fbmcp.Gateway.Tests` uses a real PostgreSQL (`FBMCP_GATEWAY_TEST_POSTGRES`) and stand-ins for Keycloak and the services.
