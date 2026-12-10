# streamable-proxy

[![Go version](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev)
[![Build](https://github.com/schiz0x00/streamable-proxy/actions/workflows/build.yml/badge.svg)](https://github.com/schiz0x00/streamable-proxy/actions/workflows/build.yml)
[![License](https://img.shields.io/github/license/schiz0x00/streamable-proxy)](LICENSE)
[![Release](https://img.shields.io/github/v/release/schiz0x00/streamable-proxy)](https://github.com/schiz0x00/streamable-proxy/releases)

Stateless streaming media proxy. Fetches an image or video URL and streams it back — no cache, no storage, no processing. Formerly `image-proxy`; `/image` behavior is unchanged.

## Endpoints

- `GET /image?url=https://example.com/image.png` — proxies the image
- `GET /video?url=https://example.com/movie.mp4` — proxies the video, with HTTP Range (seek) support; `HEAD` returns headers only
- `OPTIONS /image`, `OPTIONS /video` — CORS preflight
- `GET /health` — returns `200 OK`

## Run

```sh
go run .                          # local, listens on :8080
docker build -t streamable-proxy .  # or in Docker
docker run -p 8080:8080 streamable-proxy
```

Prebuilt images are published to GitHub Container Registry:

```sh
docker run -p 8080:8080 \
  -e ALLOWED_HOSTS=sephora.com,vertbaudet.fr,firebasestorage.googleapis.com \
  ghcr.io/schiz0x00/streamable-proxy:latest
```

## Releases

Pushing a `v*` or `V*` tag builds static binaries for linux and darwin on amd64 and arm64, and attaches them plus `checksums.txt` to a GitHub release.

Container images are published to `ghcr.io/schiz0x00/streamable-proxy` with these tags:

| Trigger | Tags |
|---|---|
| Push to `main` | `latest`, `sha-<short>` |
| Release tag (e.g. `v1.2.3`) | `1.2.3`, `sha-<short>` |
| Manual run (`workflow_dispatch`) | `sha-<short>` (plus `latest` when run on `main`) |

Pin a version tag in production; `latest` follows `main`. Pull requests build the image to check it but never publish it.

## Behavior

- Streams the origin response directly; never buffers the full file.
- Responses capped at 50 MB (images) / 2 GiB streamed (video).
- Only `http`/`https` URLs accepted.
- Origin status code is passed through; origin timeout → 504, other origin failures → 502.
- CORS: `Access-Control-Allow-Origin: *` on all responses.
- Origin requests carry a full Chrome-on-Windows user agent by default (bare `Mozilla/5.0` strings are blocked with 403 by several CDNs); override via `ORIGIN_USER_AGENT`.
- Two origin-specific URL normalizations are on by default, each narrowly scoped to the host it repairs:
  - `www.vertbaudet.fr/fstrz/r/s/media.vertbaudet.fr/...` is rewritten to `media.vertbaudet.fr/...` (the Frisbii proxy in front of the former answers 403; the direct CDN streams fine).
  - `firebasestorage.googleapis.com` object URLs without `alt=media` get it appended (the storage API refuses them otherwise).
  Disable either with `REWRITE_VERTBAUDET_FSTRZ=false` / `ENSURE_FIREBASE_ALT_MEDIA=false`. Rewrites are applied before allowlist and SSRF checks, which then validate the final target.

### Video specifics

- **Seeking works.** A single `Range` header is validated, canonicalized (rebuilt from the parsed integers — client bytes are never forwarded verbatim), and passed to the origin, including across redirects. `206 Partial Content` and `416` responses pass through with `Content-Range`; `Accept-Ranges: bytes` is advertised when the origin doesn't send it. Malformed or multi-range requests are rejected with `400` before an origin connection is opened.
- **`If-Range` resumption.** A sane `If-Range` value (ETag or HTTP date, ≤256 bytes, no control characters) is forwarded alongside a validated `Range`, and origin `ETag`/`Last-Modified` are passed back, so players can resume a seek only when the file hasn't changed. Insane `If-Range` values are dropped, not fatal.
- **Formats.** Any `video/*` origin type streams as-is (mp4, webm, quicktime/mov, x-matroska/mkv, mpeg, 3gpp, ogg, …). Anything else is replaced with `video/mp4` — see Content-Type enforcement below.
- **Size.** The cap applies to the bytes actually streamed (the origin response's `Content-Length`), so a `Range` slice of a file larger than 2 GiB is fine as long as the slice itself fits.
- **Not in scope: HLS/DASH manifests.** Segmented-stream playlists (`.m3u8`, `.mpd`) reference their segments as separate URLs, which a stateless pass-through proxy cannot rewrite. Use the direct progressive-download file URL (or an individual segment URL) instead.

## Security

- **Origin allowlist**: `ALLOWED_HOSTS` takes a comma-separated list of hostnames; subdomains of each entry are included, and redirect targets are checked too. Unset, any public host may be fetched — which makes the deployment an open relay for traffic laundering, so set it in production. See [Recommended `ALLOWED_HOSTS`](#recommended-allowed_hosts).
- **SSRF protection**: Private, loopback, link-local, CGNAT, and benchmark IP ranges are blocked. Hostnames resolving to those ranges are also blocked. Bare local hostnames (`localhost`, `*.local`, `*.internal`) are denied.
- **Redirect validation**: Follows at most 5 redirects; rejects redirects to private IPs or non-http(s) schemes.
- **Rate limiting**: 20 requests/second per client IP (burst 40). Returns 429 when exceeded. Behind a reverse proxy, set `TRUSTED_PROXY_HOPS` to the number of proxies in front of the server so buckets are keyed on the real client instead of collapsing into one. `X-Forwarded-For` is ignored unless that count is set, since clients can forge it.
- **Content-Type enforcement**: Non-image content types from the origin on `/image` are replaced with `image/jpeg`; non-video types on `/video` are replaced with `video/mp4`. The family check is case-insensitive, as MIME types are.
- **Load shedding**: at most 256 concurrent image fetches and 64 concurrent video streams (503 with `Retry-After` beyond that), in *separate* pools — long-lived video streams cannot starve image requests and vice versa. 64 connections per origin host, and a 100,000-entry ceiling on the rate-limiter table. `/health` stays outside the concurrency limits.
- **Long-stream guards (video)**: a stream may run for hours, so the server's absolute 60s write timeout is replaced for video with a sliding per-write deadline — a client that stops reading stalls a write and is disconnected, freeing its slot. Symmetrically, if the origin produces no byte for 60s the fetch is cancelled, so a trickling origin cannot hold a stream slot indefinitely.
- **Header passthrough is allowlisted**: on `/video` only `Content-Range`, `Accept-Ranges`, `ETag`, and `Last-Modified` are forwarded from the origin. Nothing else crosses, and the rest of the origin's headers are dropped as before.
- **CORS for players**: preflight permits the `Range`/`If-Range` request headers, and `Content-Length`, `Content-Range`, `Accept-Ranges`, `ETag`, and `Last-Modified` are exposed to cross-origin JavaScript — fetch-based players (media elements don't preflight, but `fetch` does) can seek from any origin.
- **Error sanitization**: Internal error details are logged server-side only; generic status text is returned to clients.
- **Log redaction**: Query parameters are stripped from URLs before logging.
- **Security headers**: `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Referrer-Policy: no-referrer` on every response, including `/health` and errors. The CSP matters for `image/svg+xml`, which passes the content-type check but can run script when opened directly.
- **Server hardening**: Write timeout (60s; sliding per-write for video, above), header read timeout (5s), max header size (16 KB).

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `ALLOWED_HOSTS` | unset (any public host) | Comma-separated hostname allowlist; subdomains are included |
| `TRUSTED_PROXY_HOPS` | `0` | Number of reverse proxies in front; enables `X-Forwarded-For` parsing |
| `ORIGIN_USER_AGENT` | full Chrome on Windows 11 UA | User-Agent sent to origins; some CDNs 403 a bare `Mozilla/5.0` |
| `ORIGIN_ACCEPT` | `image/*,*/*;q=0.8` | Accept header sent to origins |
| `ORIGIN_REFERER` | unset (no `Referer` sent) | Referer header sent to origins; set it only for origins that require one (hotlink protection) |
| `REWRITE_VERTBAUDET_FSTRZ` | `true` | Rewrite `www.vertbaudet.fr/fstrz/r/s/media.vertbaudet.fr/...` → `media.vertbaudet.fr/...` |
| `ENSURE_FIREBASE_ALT_MEDIA` | `true` | Append `alt=media` to `firebasestorage.googleapis.com` object URLs missing it |

### Recommended `ALLOWED_HOSTS`

List the registrable domains you actually proxy from, not individual CDN hostnames: each entry also matches its subdomains, so `vertbaudet.fr` covers both `www.vertbaudet.fr` and `media.vertbaudet.fr`. A baseline that covers the origins this proxy has built-in handling for:

```sh
ALLOWED_HOSTS=sephora.com,vertbaudet.fr,firebasestorage.googleapis.com
```

Add your own origins to that list. Keep entries narrow:

- Don't add shared hosting or cloud-storage parents such as `googleapis.com`, `amazonaws.com`, `cloudfront.net`, or `blob.core.windows.net`. Anyone can host content under those, so allowing the parent re-opens the relay. Use the specific bucket or service hostname instead, as with `firebasestorage.googleapis.com` above.
- Don't add public suffixes like `com` or `co.uk`; they match every site under them.
- Redirect targets are checked against the same list, so include the CDN an origin redirects to.

Some origins (e.g. `www.primark.com`, `www.converse.com` images, `owp.klarna.com`, `www.ilacabak.com`) answer 403 from datacenter IPs regardless of headers; those need an IP-allowlisted or residential egress rather than a header change.

Bandwidth note for video: the proxy saves nothing, so every streamed byte costs egress on this deployment's bill, and a stream holds its slot until it ends, stalls out, or is cancelled. `ALLOWED_HOSTS` matters even more with `/video` enabled, and the 64-stream video pool is the backstop when it isn't set.

## Development

```sh
make test      # go test -race
make lint      # golangci-lint (config in .golangci.yml)
make vet fmt   # go vet / go fmt
make coverage  # writes coverage.html
make build     # local binary
```

`make lint` needs [golangci-lint](https://golangci-lint.run) v2; the config uses the v2 schema and will not load under v1.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and feature requests welcome via [issues](https://github.com/schiz0x00/streamable-proxy/issues).

## License

MIT — see [LICENSE](LICENSE).
