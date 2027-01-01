# Service Identity (`Fbmcp.Auth.Identity`)

`src/Fbmcp.Auth.Identity` is a shared library. With it a service proves who it is with a certificate, and knows who calls it by theirs. `fbmcp-docker` makes the certificates (`scripts/service-certificates.sh`). There is no way to run a service without one.

## Settings

| Setting | What it is |
| --- | --- |
| `Service:Certificates` | The folder with `tls.crt`, `tls.key` and `ca.crt` |
| `Service:Port` | The port for other services: TLS only, and only with a certificate of this installation |
| `Service:LocalPort` | A port on `127.0.0.1` without TLS, for the service's own container: the healthcheck, and the agent beside `fbmcp-c` |

A missing setting stops the start.

## Who Is Believed

- `ca.crt` alone decides which certificates count. A certificate from the public internet opens nothing.
- The name in the certificate says who the service is. A certificate with no name or several is refused.
- Connections use TLS 1.3. On macOS, where only developers run a service, .NET has no server for it, so they use TLS 1.2.
- `ToService(name)` makes an `HttpClient` that talks to that service only. A server that shows another name is refused, whatever its address. An address without `https://` is refused, and no redirect is followed.
- `ToModelServers()` is for language models. A server of this installation must prove its name and is shown the certificate. Any other server is checked with the public authorities and never sees it.

## Who May Call What

`UseServiceCallers` comes first in a service and holds its list:

```csharp
app.UseServiceCallers(new ServiceCallers()
    .AllowLocal("/health")
    .Allow("/v1", ServiceNames.Gateway));
```

- The longest path that fits decides. Of two rules for one path, the later one counts.
- A path on no list is refused to everyone. The answer is `403`, and the log names the caller and the path.
- `AllowLocal` also lets the service's own container in.
- The address of the user (`X-Forwarded-For`) is taken only from the proxy and the gateway.

`ServiceCaller()` gives the caller's name to an endpoint.

## One ID per Request

A refusal is logged with the rule behind it: the service that is not on the list of a path, or the permission that a user lacks (`RefusalLog` in `Fbmcp.Auth.Client`). Each log line holds the trace ID of its request. The services pass it on, so one ID finds a request in the logs of every service it reached. The gateway also returns it to the browser as `X-Request-Id`.

From 30 days before its certificate ends, a service writes an error to its log every day. It reads the certificate only when it starts.

## Tests

`tests/Fbmcp.Auth.Tests/ServiceIdentityTests.cs` uses real connections and certificates.
