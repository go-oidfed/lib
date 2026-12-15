## go-oidfed/lib 0.16.0

### Features

- **Post-quantum composite signatures follow `draft-ietf-jose-pq-composite-sigs-07`
  and RFC 10073** (`compsig` v4.1.0, `jwx` v4.7.2). Added
  `ML-DSA-65-ES384`; dropped the deprecated `ML-DSA-65-Ed25519` and
  `ML-DSA-87-Ed448` from supported/generated/parsed algorithms.
- **Composite private keys are exported in the draft-07 private-key format**
  (`MarshalDraftBinary`). PEM parsing still accepts the legacy raw-scalar
  encoding.

### Breaking changes

- Composite signatures produced by earlier releases no longer verify by
  default, and signatures from this release do not verify under earlier
  `compsig` versions. Re-sign issued artifacts or opt in to legacy
  verification with `compsig.SetLegacyBase64URLVerification(true)` while old
  tokens remain in circulation.

### Dependencies

- `github.com/jwx-go/compsig/v4` 4.0.6 → 4.1.0
- `github.com/lestrrat-go/jwx/v4` 4.6.0 → 4.7.2
- `github.com/lestrrat-go/dsig` 1.4.0 → 1.5.0 (indirect)
- `github.com/coreos/go-oidc/v3` 3.21.0 → 3.22.0
- `github.com/go-jose/go-jose/v4` 4.1.6 → 4.1.8 (indirect)
- `github.com/lithammer/fuzzysearch` 1.1.8 → 1.1.9
- `github.com/redis/go-redis/v9` 9.24.0 → 9.24.1
- `golang.org/x/text` 0.44.0 → 0.45.0

## go-oidfed/lib 0.15.0

### Features

- **`SimpleEntityCollector` gains a shared worker pool, an entity cap, and a
  context** (#222). Previously each `collect` call — including the nested one
  `processSubordinate` started for every subordinate with a
  `federation_list_endpoint` — created a fresh pool of up to 128 workers, so an
  intermediate federation could have 128 workers **per level** and control how
  many requests were sent at once, and a walk ran forever with no cap and no
  way to stop. Now:
  - one pool is shared across the whole tree (`MaxWorkers`, zero value keeps
    128; a pool of 1 is safe — no nested collection waits for a slot its parent
    holds), and subordinates walk their own subtree on the shared result
    instead of via a nested `collect`, so a subordinate's entity configuration
    is fetched once instead of twice;
  - `MaxEntities` caps the number of unique entities returned; subordinates
    past the cap are neither fetched nor walked, and `OnEntityLimit` fires
    exactly once with the configured limit when an entity is dropped;
  - `Ctx` bounds the whole collection: once it is done no further request is
    started and `CollectEntities` returns a 503 `TemporarilyUnavailable` error
    response instead of a partial result. All zero values preserve previous
    behavior.
- **`SimpleEntityCollector` reports list endpoint errors** (#217). A new
  `OnListError func(authority string, err error)` hook is called, in addition
  to the existing log line, for every error reading an authority's
  `federation_list_endpoint` or a subordinate's
  `federation_collection_endpoint`. Refusals arrive as `*ListRefusedError`
  (`Authority`, `Status`): an HTTP 401 or 403, or (`Status` 0, no request
  sent) a `federation_list_endpoint_auth_methods` without `none` that the
  configured client authentication cannot satisfy. A caller can now tell a
  federation that does not publish its member list from one that has none. A
  nil hook changes nothing.

- **RFC 10070 conformance for client-authentication JWTs**.
  `RequestObjectProducer.ClientAssertion` now sets the protected header
  `typ: client-authentication+jwt` (RFC 10070 §5), and
  `FederationLeaf.CodeExchange` mints the OIDC token-endpoint client assertion
  with `aud` set to the authorization server's issuer identifier instead of
  the token endpoint URL (RFC 10070 §4). `aud` must be the issuer identifier,
  never an endpoint URL; an `OIDCErrorResponse` is returned when OP metadata
  lacks an issuer. Federation-endpoint client auth (OIDF 1.1 §8.8) was already
  conformant and is unchanged.

### Enhancements

- **`internal/http` shared client: response body limit, dial control, and
  same-origin redirect policy** (#221). Every entity fetch dials whatever the
  entity identifier's host resolves to, follows redirects wherever they lead,
  and reads the answer into memory, so a hostile federation could point the
  client at loopback, private or link-local addresses (e.g.
  169.254.169.254) or serve arbitrarily large bodies.
  - Response bodies are now capped by default at 4 MiB; a larger body fails
    with `resty.ErrResponseBodyTooLarge` instead of being read into memory.
    `oidfed.SetResponseBodyLimit` changes the cap (a non-positive value
    disables it).
  - New root API `oidfed.SetDialControl(func(network, address string, c
    syscall.RawConn) error)` installs a `net.Dialer.Control`-style hook that
    sees the resolved address of every outbound connection (DNS rebinding
    included) and can refuse it; a refused connection is not retried. `nil`,
    the default, changes nothing.
  - GET redirects now stay on the original host and port — except an http to
    https upgrade, which may change the port — never downgrade https to http,
    and stop after a hop limit (default 10, `oidfed.SetMaxRedirects`). A
    redirect to another host or port is refused and not retried. POST
    redirects continue to be refused (#211).
    
### Bugfixes

- **A list endpoint error without an OpenID Federation error body is no
  longer read as an empty list** (#218). A plain-text or HTML 401/403 (a
  reverse proxy or gateway in front of a private list endpoint) or a 5xx from
  a proxy made the authority look as if it had no subordinates. Any non-2xx
  answer is now an error: `*ListRefusedError` for 401 and 403, otherwise
  `list endpoint of <entity> answered HTTP <status>`.
- **Cached trust chains are tied to the trust anchors' keys** (#216). The
  `trust_tree_chains` cache key covered the trust anchors' entity IDs but not
  their JWKS, so a chain verified with one key set was returned without
  verification for a trust anchor that now has other keys (a re-pin, a
  `TAJWKSRefresher` rotation, or another caller with different keys for the
  same entity ID). The key now includes each trust anchor's key thumbprints.
- **`TAJWKSRefresher`: a failed initial poll of a trust anchor is no longer
  fatal** (#214). `Start` and `Add` (and so `Update`) returned `initial poll
  failed for TA …` and never started that trust anchor's polling goroutine;
  `Start` also stopped at the first such trust anchor, leaving the refresher
  half-started. The failure is now logged as a warning, the trust anchor keeps
  its current JWKS, and polling retries in the background after the initial
  backoff (1 s, doubling up to 5 min). `Start` still fails when a trust anchor
  has no JWKS and there is no storage to seed one.
- **`TrustResolver`: the background cache-grace refresh used an inverted
  condition and was unbounded** (#223).
  - The grace refresh is now triggered by the **elapsed** fraction of a cached
    statement's lifetime (as `ResolverCacheLifetimeElapsedGraceFactor`
    documents), not the remaining fraction. Previously a short-lived statement
    was refetched on every cache hit while most of its lifetime remained, and
    a long-lived one was never refetched near expiry.
  - At most one background refresh runs per statement at a time: concurrent
    cache hits on the same statement are deduplicated instead of each starting
    an unbounded, detached fetch.
- **`internal/http`: POST requests are neither redirected nor retried** (#211).
  An authenticated federation request (OpenID Federation 1.1 §8.8) is a POST
  carrying the client assertion in its form body.
  - A redirect answer to a POST is now returned as an error. Following a 307
    or 308 resent the body, assertion included, to whatever host the redirect
    named.
  - A POST is not retried after a network error. A retry resent the same
    assertion `jti`, which a compliant endpoint refuses as a replay, hiding
    the original error.
  GET requests keep their redirect and retry behaviour.
- **Client authentication at federation endpoints: the assertion's `aud` is
  now the called entity's Entity Identifier** (OpenID Federation 1.1 §8.8,
  #210). It was the endpoint URL, which a compliant endpoint must reject.
  - fetch: the issuer whose fetch endpoint is called;
  - list: the authority whose list endpoint is called;
  - trust mark: the trust mark issuer;
  - resolve: the trust anchor whose resolve endpoint is called.
    `SimpleRemoteMetadataResolver` has a new `EntityID` field for this, which
    `SmartRemoteMetadataResolver` sets. A `SimpleRemoteMetadataResolver`
    without `EntityID` still uses `ResolveEndpoint` as the audience.

## go-oidfed/lib 0.14.0

### Features

- **`ParallelMetadataResolver`** races multiple `MetadataResolver`s concurrently
  (capped at 8 in-flight). It waits up to a configurable deadline (default 15s)
  for any candidate; after the first success it keeps waiting for a configurable
  grace period (default 1s) and returns the best result — the trust chain with
  the fewest statements, earliest arrival winning ties — so a valid fast path is
  never delayed by a slow dead one, and a slightly later "better" chain is still
  preferred. When every candidate fails, the last error is returned. A candidate
  still running when the race stops (grace/deadline) is not merely abandoned but
  canceled — its request context is cancelled, so its in-flight HTTP request
  aborts immediately instead of lingering up to its own (15s) timeout.
- **`ResolveRequest.Context`** (never serialized) lets callers bound and cancel a
  resolution; `TrustResolver.Ctx` does the same when constructing the resolver
  directly. Cancellation is threaded through the HTTP layer via the new
  `GetEntityConfigurationCtx`/`FetchEntityStatementCtx` and `internal/http`
  `GetCtx`/`PostCtx`; both the unauthenticated GET and the authenticated
  `private_key_jwt` POST against a remote resolve endpoint also honor
  `ResolveRequest.Context`, so a canceled caller aborts the attempt instead
  of waiting out the remote.
- **`ResolveResponsePayload.ValidUntil`** exposes the lifetime of a resolve
  result: the trust chain's earliest statement expiry for local resolution, the
  resolve response's `exp` claim for remote resolution. Not serialized.

### Enhancements

- **`internal/http` + `SmartRemoteMetadataResolver`: slow or dead resolve
  endpoints no longer dominate resolution.** Previously a
  single unresponsive resolve endpoint could burn 3x20s (Resty retried every
  error, including timeouts) before the resolver could try the next endpoint or
  fall back to local resolution. Now:
  - **Faster, split timeouts.** The shared HTTP client (resolve endpoints, entity
    configurations, statement fetches) uses a 15s per-attempt budget instead of
    20s, plus transport timeouts: 3s dial, 5s TLS handshake, 5s response headers.
    A resolve endpoint that never answers the headers fails at ~5s, not 20s.
  - **No timeout retries.** A retry condition replaces Resty's default
    (retry-on-any-error): only network-level errors that did _not_ time out
    (connection refused/reset, DNS) are retried. A timeout ends the attempt — the
    next endpoint, trust anchor, or the local fallback takes over instead of
    repeating the same 15s wait.
  - **`SmartRemoteMetadataResolver` now resolves all trust anchors concurrently**
    with the same deadline/grace semantics instead of sequentially.
- **`FederationLeaf.ResolveOPMetadata` caches its result** for half of the
  resolve result's remaining lifetime (previously the `op_metadata` cache was
  read but never written, so every call hit the resolver again). Zero or expired
  lifetimes are not cached.
- **`TrustResolver`: the local trust tree build is now bounded and parallel.**
  (`TrustResolver` is used by `LocalMetadataResolver` to resolve trust chains
  without a remote resolve endpoint.) It previously walked the whole tree
  depth-first and sequentially: a single slow or unreachable authority delayed
  every sibling, the full tree was always explored even after a valid chain was
  found, and the total time was the sum of per-node costs with no upper bound.
  Now:
  - **Parallel tree build.** `trustTree.resolveAuthorities` resolves all authority
    hints of an entity concurrently (capped at 8 in-flight fetches shared across
    the whole build). A dead or slow branch cannot block a fast valid one.
  - **Bounded total time.** The whole build runs under a context with a default
    deadline (15s) composed over the caller's context when one is provided. On
    expiry all in-flight fetches are canceled.
  - **Stop-on-success with grace.** The first complete root-to-anchor path
    that is actually usable starts a grace window (default 1s); when it
    elapses, the build cancels the remaining branches instead of always
    walking the whole tree. A path is usable only if its signatures verify
    against the configured trust anchors **and** its metadata resolves — so a
    completed-but-invalid path (bad signature or unsupported metadata policy)
    does not prematurely cut off still-running branches that could yield a
    valid chain.
  - **Single-pass hint modes.** `TrustResolver` builds the tree once (against
    all configured trust anchors) and narrows the resulting chains by the
    `trust_anchor_hints` mode (`require`/`prefer`) afterwards as a pure
    in-memory filter. The fetched set is identical regardless of the mode —
    the build explores every authority hint of the starting entity either way —
    so the old "build for require, rebuild for ignore" double pass rebuilt and
    re-verified the same tree a second time when the require pass found nothing.
- **`LocalMetadataResolver` returns exported sentinel errors** for its failure
  stages, so callers can branch on the cause with `errors.Is` instead of
  matching error strings: `ErrNoTrustChainFound` (no signature-valid path to a
  configured trust anchor) and `ErrNoTrustChainWithValidMetadata` (paths exist
  but none pass metadata policy evaluation).

### Bugfixes

- **`FederationLeaf.ResolveOPMetadata`: resolving a result without metadata no
  longer panics.** It previously dereferenced the result of a successful
  resolve whose `Metadata` or `OpenIDProvider` was nil, causing a nil pointer
  dereference (or a nil result with no error). It now checks for the missing
  metadata and returns an explicit error (`no trust chain with valid metadata
  found`) instead.
- **`cache.cacheWrapper`: the in-memory cache is now concurrency-safe.**
  gocache's `Get` mutates its internal LRU list while holding only a read lock,
  so two concurrent reads can race. Access in `cacheWrapper` is now serialized —
  the parallel resolvers reach the cache from many goroutines.

### Dependencies

- **Dropped the `gofiber/fiber` dependency entirely.** The library used Fiber
  only for HTTP status/header constants (`fiber.StatusInternalServerError`,
  `fiber.StatusNotFound`, `fiber.HeaderContentType`). These now come from the
  standard library: `net/http.StatusInternalServerError` / `net/http.StatusNotFound`
  (`discovery.go`, `periodic_entity_collector.go`) and the new
  `oidfedconst.HeaderContentType` constant (= `"Content-Type"`, `explicit.go`) —
  the stdlib has no named constant for that header.

## go-oidfed/lib 0.13.3

### Fixes

- **Subordinate JWKS refresher no longer verifies Entity Configurations with expired keys.**
  `SubordinateJWKSRefresher.pollAndMaybeUpdate` previously verified the fetched Entity Configuration's signature
  against the entire stored JWKS, including keys whose `exp` had already passed. An expired key must never be used
  to verify an Entity Configuration, and consuming code (e.g. LightHouse's `federation_jwks_update_trigger_endpoint`)
  relies on the refresher enforcing that contract. Now:
  - The EC signature is verified against only the **non-expired** stored keys (`JWKS.WithoutExpired`).
  - If every stored key has expired, the EC is **rejected** (`all known keys are expired`) rather than being
    accepted unauthenticated — the subordinate must publish its new key (or signed JWK Set) signed with an old key
    that is still valid before the old key expires.
  - The existing requirement that the EC have a valid future `exp` is unchanged (an expired EC is already rejected).
  - The fetched EC must now be **self-issued for the polled subordinate**: if its `iss` or `sub` claims do not equal
    the subordinate's entity ID, the EC is rejected (`EC issuer/subject do not match expected entity id`).

## go-oidfed/lib 0.13.2

### Enhancements

- **A KID must uniquely identify a key in a JWKS.** Previously, two keys claiming the same `kid` could be stored and published together in an Entity Configuration's `jwks`, producing an invalid configuration. Now:
  - `public.FilesystemPublicKeyStorage.Add` returns a new `public.DuplicateKIDError` when the key's KID is already present (it previously silently did nothing). `AddAll` also returns this error — and is now atomic, adding none of the batch — when an entry collides with an existing KID or two batch entries share a KID.
  - `public.PublicKeyEntryList.JWKS()` never emits two keys with the same KID: if a list (e.g. from a partially-loaded or externally-seeded source) contains duplicate-KID entries, it publishes a single deterministic winner — earliest `nbf`, then earliest `iat`, then first in list.
  - Migrations (`NewFilesystemPublicKeyStorageFromLegacy`, `NewFilesystemPublicKeyStorageFromStorage`) refuse sources carrying duplicate `kid` claims instead of silently last-write-wins.

## go-oidfed/lib 0.13.1

### Fixes

- Fixed a panic in `Metadata.ApplyPolicy` (and the resolver path `TrustChain.Metadata`) when a metadata policy
  covers an Entity Type the module has no Go struct for (custom entity types). Metadata for such a type lives in
  `Metadata.Extra` as a `map[string]any`; the policy is now applied per metadata parameter by key (with `default`/`value` operators able to establish previously-absent parameters), instead of `reflect.Value.Elem` panicking on the map. The input metadata is not mutated.

## go-oidfed/lib 0.13.0

### Enhancements

- Entity Collection: when an Entity publishes a `federation_collection_endpoint`, the `SimpleEntityCollector` now 
  delegates enumeration of that Entity's entire subtree to the endpoint instead of recursively descending its 
  `federation_list_endpoint` level by level. Records returned by the remote are enriched by fetching the leaf Entity 
  Configuration, filling in **only the parts that are missing** (`entity_types`, `entity_infos`, and/or requested 
  `trust_marks`), so the fast-path output stays consistent with the classic traversal's default output (it reports 
  `entity_types` and `entity_infos` by default) and with `query`/`info_claims`/`entity_claims` requests. If the remote
  call fails or returns nothing, the collector falls back to the classic recursive list traversal. Enabled by default; 
  construct via `NewSimpleEntityCollector()` and opt out by setting `DisableSubordinateCollectionEndpoints: true`.


### Breaking Changes

- **Entity Collection Endpoint updated to draft 01.** The response claim `ui_infos` was renamed to `entity_infos` and the request parameter `ui_claims` to `info_claims`, per the draft 01 changelog. Go identifiers follow: `CollectedEntity.UIInfos` → `CollectedEntity.EntityInfos`, `UIInfo` → `EntityTypeInfo`, and the `UIClaims` field of `apimodel.EntityCollectionRequest` → `InfoClaims`. The `locale` (language tag filtering) request-parameter wire name is now `locale` per draft 01 (previously `language_tag`); the filtering helpers were already present and are otherwise unchanged.
- `FederationEntityMetadata` gains first-class fields, which are no longer available in `Extra`:
  - `FederationCollectionEndpoint` (`json:"federation_collection_endpoint"`).
  - `FederationCollectionEndpointAuthMethods` (`json:"federation_collection_endpoint_auth_methods"`).
  - `FederationExtendedListEndpoint` (`json:"federation_extended_list_endpoint"`).
  - `FederationExtendedListEndpointAuthMethods` (`json:"federation_extended_list_endpoint_auth_methods"`).

### Dependencies

- Bump golang.org/x/text from 0.42.0 to 0.43.0.
- Bump github.com/redis/go-redis/v9 from 9.22.0 to 9.23.0.

## go-oidfed/lib 0.12.0

The required go version is now 1.27.

### Features

- **Automatic `private_key_jwt` client authentication on federation endpoints.** An entity that advertises `private_key_jwt` in an endpoint's `*_auth_methods` (fetch, list, resolve, trust-mark) is now called with an authenticated form-encoded POST: the request params plus `client_assertion_type` + `client_assertion` (audience = endpoint URL). When the field is absent (or no producer is set), behavior is unchanged (unauthenticated GET).
  - New setter `SetDefaultClientAuth(*RequestObjectProducer)` and package var `DefaultClientAuth` enable auto-auth for the fetch/list/trust-mark endpoints (`FetchEntityStatement`, entity collection list fetching, and external trust-mark refresh).
  - `SimpleRemoteMetadataResolver` gains `ClientAuth *RequestObjectProducer` (non-nil → always POST + client assertion), optional `Headers`, and `AlgsFromEC func() []string` for reading acceptable signing algorithms from the target's Entity Configuration. `RemoteResolverClientAuth` (`ROProducer` + `Force`) applies only to `SmartRemoteMetadataResolver`.
  - `SmartRemoteMetadataResolver` gains `ClientAuth *RemoteResolverClientAuth` and, when set, authenticates to each trust anchor's resolve endpoint exactly when the anchor's EC advertises `private_key_jwt` in `federation_resolve_endpoint_auth_methods` (or always with `Force: true`).

### Breaking Changes

- **ML-DSA keys now use Go's native `crypto/mldsa`.** The `github.com/jwx-go/mldsa/v4` and `filippo.io/mldsa` extension imports are gone; all ML-DSA key types are `crypto/mldsa` and algorithms come from `jwa` (`jwa.MLDSA44/65/87()`). ML-DSA signing/verification and PKCS#8 PEM handling are unchanged in behavior.
- **ML-DSA PEM export now writes the interoperable (RFC 9935) seed-only encoding** via `crypto/x509` instead of the legacy OCTET-STRING-wrapped seed form. This matches what OpenSSL and Go's stdlib emit. Parsing still accepts both the new and the legacy encoding, so previously exported keys keep loading.

### Migration

- New `jwx.ConvertMLDSAPEM([]byte) ([]byte, error)` re-encodes a PEM ML-DSA private key from the legacy encoding to the new interoperable one; `jwx.ConvertMLDSAPrivateKeyAsPem(*mldsa.PrivateKey)` is the object-level variant. Existing legacy keys continue to load without conversion; run the converter when you want PEM files to match OpenSSL/stdlib output. New helpers `jwx.ParseMLDSAPrivateKeyFromPEM` and `jwx.ExportMLDSAPrivateKeyAsPem` are also exported.

## go-oidfed/lib 0.11.4

### Enhancements

- Allow customization of user-agent header. Set "go-oidfed" as default.

## go-oidfed/lib 0.11.3

### Enhancements

- **`PeriodicEntityCollector`**: Replaced the `sync.RWMutex` cache mutex with a `sync.Mutex` and now support **unpaginated collection** (`PagingLimit` / `req.Limit` can be `0`, returning all matching entities without paging).

### Refactoring

- Made `omitempty` the standard across **all** `Metadata` struct fields. 
  While it was previously not used for mandatory metadata fields, those 
  fields are now also omitted when serialized; since they are always optional 
  when used in a superior's subordinate statement.

### Dependencies

- `github.com/coreos/go-oidc/v3` 3.20.0 → 3.21.0
- `github.com/lestrrat-go/jwx/v4` 4.4.0 → 4.5.0
- `golang.org/x/oauth2` 0.36.0 → 0.37.0
- `golang.org/x/text` 0.41.0 → 0.42.0
- `golang.org/x/crypto` 0.55.0 → 0.56.0 (indirect)

## go-oidfed/lib 0.11.2

### Dependencies

- `github.com/cloudflare/circl` 1.6.4 → 1.6.5
- `github.com/gofiber/fiber/v2` 2.52.14 → 2.52.15
- `github.com/jwx-go/compsig/v4` 4.0.4 → 4.0.5
- `github.com/jwx-go/ed448/v4` 4.0.4 → 4.0.5
- `github.com/jwx-go/mldsa/v4` 4.0.4 → 4.0.5
- `github.com/lestrrat-go/jwx/v4` 4.2.0 → 4.4.0
- `github.com/redis/go-redis/v9` 9.21.0 → 9.22.0
- `github.com/stretchr/testify` 1.11.1 → 1.12.1
- `golang.org/x/text` 0.40.0 → 0.41.0
- `github.com/lestrrat-go/dsig` 1.3.0 → 1.4.0 (indirect)
- `golang.org/x/crypto` 0.54.0 → 0.55.0 (indirect)

### Documentation

- Clarified the `IssueTrustMarkOptions.SubjectClaims` comment: subject claims override the spec's Extra claims.

## go-oidfed/lib 0.11.1

### Dependencies

- `github.com/eclipse-keypont/crypto11` 1.6.5 → 1.6.8
- `golang.org/x/crypto` moved from a direct to an indirect dependency.

### Refactoring

- Modernized the codebase to use Go 1.26 stdlib features (`go fix`):

## go-oidfed/lib 0.11.0

### Breaking Changes

- **Go 1.26 is now required** (`go.mod` bumped from `go 1.25.8` to `go 1.26.0`); the build now uses the `jsonv2` experiment.
- **jwx upgraded from v3 → v4** (`github.com/lestrrat-go/jwx/v4`). All internal call sites and public re-exports moved to v4; the v3 module is no longer imported.
- **Logging switched from `logrus` → `zerolog`** (`github.com/rs/zerolog`). `logrus` is now only an indirect dependency. The `internal` package helpers (`WithError`, etc.) were replaced with zerolog-style calls (`internal.Logger().Error().Err(err).Msg(...)`). New helpers: `internal.SetLevel`, `internal.SetOutput`, `internal.Logger()`.
- **KMS signer type changed from `crypto.Signer` to `jwx.SigningKey`** throughout the public API (`RequestObjectProducer.signPayload`, KMS interfaces, etc.). `jwx.SigningKey` is a small interface (`Public() crypto.PublicKey`) satisfied by stdlib private keys and by an internal wrapper for composite-signature keys.
- `SimpleEntityCollector.collect` now takes `...*TrustAnchor` instead of `...TrustAnchor` (`discovery.go`).
- **`crypto11` dependency relocated**: `github.com/ThalesGroup/crypto11` → `github.com/eclipse-keypont/crypto11 v1.6.5` (used by the PKCS#11 KMS).

### Features

#### Cryptography / Signing Algorithms

- New signing algorithms supported in `jwx`:
  - `EdDSAEd25519` (explicit) and `EdDSAEd448` (via `github.com/jwx-go/ed448/v4`), with PEM encoding/decoding (`jwx/ed448_pem.go`).
  - `ES256K` (secp256k1) via `github.com/jwx-go/es256k/v4`, with PEM support (`jwx/secp256k1_pem.go`).
  - Post-quantum **ML-DSA** algorithms `MLDSA44`, `MLDSA65`, `MLDSA87` via `github.com/jwx-go/mldsa/v4` (`filippo.io/mldsa`), with PEM support (`jwx/mldsa_pem.go`).
  - **Composite (hybrid) ML-DSA signatures** via `github.com/jwx-go/compsig/v4`: `MLDSA44ES256`, `MLDSA65ES256`, `MLDSA87ES384`, `MLDSA44Ed25519`, `MLDSA65Ed25519`, `MLDSA87Ed448` (`jwx/compsig_pem.go`, `jwx/signingkey.go`).
- New `jwx.SupportedAlgs()` / `SupportedAlgsStrings()` and a curated **`DefaultAlgs()` / `DefaultAlgsStrings()`** list (`jwx/algs.go`).

#### JWKS Handling

- `jwx.JWKS.WithoutExpired(now)` returns a filtered JWKS containing only non-expired keys (`jwx/jwks.go`).
- `jwx.MergeJWKS(primary, secondary)` merges two JWKS, deduplicating by KID with `primary` winning (`jwx/jwks.go`).
- New `SignedJWKS` type and `ParseSignedJWKS` for the `application/jwk-set+jwt` (typ `jwk-set+jwt`) format from OpenID Federation §5.2.1, including structural validation (typ, kid, `keys`, `iss`, `sub`, unique kids) and `Verify(keys)` (`signed_jwks.go`).
- New `JWKStorage` interface and `FileJWKStorage` filesystem implementation for persisting per-entity JWKS, with `RegisterEntityJWKSFile` symlink support (`jwk_storage.go`).
- Helpers `ExtractKIDs` and `HasJWKSChanged` for diffing JWKS by KID (`jwks_diff.go`).

#### Trust Anchor / Subordinate JWKS Refreshing

- New `TAJWKSRefresher` (`ta_jwks_refresher.go`): polls trust anchors for JWKS changes and updates them automatically. Concurrency-safe; supports dynamic `Add`/`Remove`/`Update` of trust anchors, per-TA backoff, and seeding JWKS from storage. Configurable via `TAJWKSRefresherConfig` and `TrustAnchor.KeyPollInterval` / `EnableJWKSUpdate`.
- `TrustAnchor` is now thread-safe (`atomic.Pointer[jwx.JWKS]` via `JWKS()` / `SetJWKS()`), with custom YAML (un)marshaling that accepts both legacy inline `jwks` and `jwks_file` (`trustanchor.go`).
- New `SubordinateJWKSRefresher` (`subordinate_jwks_refresher.go`): periodically polls the Entity Configuration of enabled subordinates and updates their stored JWKS when the EC's `jwks` changes. Configurable poll interval, exponential backoff with `SubMinPollInterval` floor, and a `SubordinateJWKSRefreshStorage` interface.

#### Key Rotation Hooks (KMS)

- New `kms.KeyRotationHook` and `kms.KeyRotationEvent` types, fired concurrently (each in its own goroutine, panic-recovered, errors logged) after a key is generated/rotated (`jwx/keymanagement/kms/hooks.go`).
- `KeyRotationConfig.Hooks` field registers hooks on the KMS; `KMSConfig.EntityID` is propagated into events.
- Multiple hook implementations:
  - **`CmdHook`** (`key_rotation_hook_cmd.go`): spawns an external command and pipes the new JWKS JSON to its stdin.
  - **`HTTPHook`** (`key_rotation_hook_http.go`): POSTs to a URL with configurable body mode (`none`, `entity_id`, `jwks`, `signed_jwks`) and optional `private_key_jwt` client auth via `HTTPHookClientAuth` + `RequestObjectProducer`. URL can be static or resolved dynamically per invocation via `URLFunc`.
  - **`TriggerUpdateHook`** and **`JWKSUpdateHook`** (`key_rotation_hook_endpoints.go`): convenience wrappers that resolve the target's `federation_jwks_update_trigger_endpoint` / `federation_jwks_update_endpoint` (and auth requirement / signing algs) from its Entity Configuration on each rotation.
- New `oidfedconst` constants for the federation entity metadata Extra keys: `FederationJWKSUpdateEndpoint`, `FederationJWKSUpdateTriggerEndpoint`, `FederationJWKSUpdateTriggerEndpointAuthMethods`, plus `AuthMethodPrivateKeyJWT` and `OAuthClientAssertionJWTBearer`.

#### KMS / Key Management

- **Key announcement lead time** is now configurable via `KeyRotationConfig.KeyAnnouncementLeadTime` and `KeyAnnouncementLeadTimeECMultiplier`; resolved by `KeyAnnouncementLeadTimeDuration()` with sensible defaults (max(5×EC lifetime, 24h)) and clamping to EC lifetime (`kms.go`).
- Scheduled algorithm changes: new `ChangeAlgsAt` / `ChangeDefaultAlgorithmAt` KMS methods, `PendingAlgChange` / `PendingDefaultChange` / `ScheduledState` types, and `KMSStateStorer` interface for persisting scheduled changes across restarts.

#### Metadata Policy

- New **`except` policy operator** (`PolicyOperatorExcept`, `policyoperators.go`) with merge/apply semantics and `MayCombineWith` wiring across all existing operators.
- New policy verifiers in `policyverifiers.go` validating `except` interactions: `policyVerifyValueNotInExcept`, `policyVerifyAddNotInExcept`, `policyVerifySupersetOfNotInExcept`.
- New reflection utilities in `internal/utils/slices.go`: `ReflectDifference`, `ReflectDisjoint` (plus existing union/intersect/subset helpers used by the new operator).

### Dependency Updates

- `github.com/coreos/go-oidc/v3` 3.18.0 → 3.20.0
- `github.com/gofiber/fiber/v2` 2.52.13 → 2.52.14
- `github.com/redis/go-redis/v9` 9.20.1 → 9.21.0
- `golang.org/x/crypto` 0.53.0 → 0.54.0
- `golang.org/x/text` 0.38.0 → 0.40.0
- `golang.org/x/net` 0.55.0 → 0.56.0 (indirect)
- `golang.org/x/sys` 0.46.0 → 0.47.0 (indirect)
- `github.com/zachmann/go-utils` bumped
- `github.com/lestrrat-go/dsig` 1.2.1 → 1.3.0; added `github.com/lestrrat-go/dsig-circl-ed448`
- New direct deps: `filippo.io/mldsa`, `github.com/cloudflare/circl`, `github.com/decred/dcrd/dcrec/secp256k1/v4`, `github.com/jwx-go/compsig/v4`, `github.com/jwx-go/ed448/v4`, `github.com/jwx-go/es256k/v4`, `github.com/jwx-go/mldsa/v4`, `github.com/rs/zerolog`
- Removed direct dep on `github.com/sirupsen/logrus` (now indirect).

### Tests

Substantial new test coverage added: `jwk_storage_test.go`, `policyoperators_test.go`, `policyverifiers_test.go`, `subordinate_jwks_refresher_test.go`, `ta_jwks_refresher_test.go`, `key_rotation_hook_{cmd,endpoints,http}_test.go`, `kms/hooks_test.go`, `internal/utils/slices_test.go`, plus major expansions of `jwx/jwx_test.go`, `kms/pem_storage_test.go`, and `trustresolver_test.go`.

## go-oidfed/lib 0.10.12

### Features
- Add `*_auth_methods` to FederationEntityMetadata
- Add `endpoint_auth_signing_alg_values_supported`
- Add constant for auth method `private_key_jwt`
- Define constant for client assertion

### Bug Fixes
- Fix possible panic in trust resolver if resolved entity does not have metadata
- Fix sub-optimal process in KMSs: If the public key storage contained keys that do not have a corresponding private key (e.g. because KMS was switched) the KMS would create new keys but was not able to use them because another key (that does not have a private key) was selected from the public key storage

### Dependencies
- Bump github.com/redis/go-redis/v9 from 9.20.0 to 9.20.1

## go-oidfed/lib 0.10.11

- Refactored the KMS package: extracted `PEMStorageKMS` from `FilesystemKMS` with pluggable `PEMStorer` and `KMSStateStorer` interfaces
- Fixed a nil pointer dereference in `shortenExpirationUntilFuture` that occurred when a key had no expiration
- Fixed a bug where errors from `x509.MarshalECPrivateKey` / `x509.MarshalPKCS8PrivateKey` were silently discarded
- Bumped golang.org/x/crypto from v0.52.0 to v0.53.0
- Bumped golang.org/x/text from v0.37.0 to v0.38.0
- Bumped github.com/redis/go-redis/v9 from v9.19.0 to v9.20.0

## go-oidfed/lib 0.10.10

- Added the `oauth_authorization_server` entity type constant
- Fixed a bug that prevented correct unmarshalling of metadata policies if there was a custom entity type
- Bumped github.com/ThalesGroup/crypto11 from v1.6.0 to v1.6.1
- Bumped golang.org/x/crypto from v0.51.0 to v0.52.0

## go-oidfed/lib 0.10.9

- Fix/essential metadata policy with arrays

## go-oidfed/lib 0.10.8

- Add explicit support for RP Metadata Choices in RelyingPartyMetadata

## go-oidfed/lib 0.10.7

- Bump golang.org/x/text from 0.36.0 to 0.37.0
- Bump golang.org/x/crypto from 0.50.0 to 0.51.0
- Add options to `StaticFederationEntity` and `DynamicFederationEntity` to make it optional and configurable to copy informational metadata claims to `federation_entity`. Previous and still default behavior is to copy informational metadata claims for other entity types to `federation_entity` if the claims are not yet defined on `federation_entity` and it is the same for all entity types that define the claim.

## go-oidfed/lib 0.10.6

- Bump github.com/lestrrat-go/jwx/v3 from 3.1.0 to 3.1.1
- Fixed a bug in the trust chain caching that would produce outdated resolve responses when the Trust Anchor's Entity Configuration would have the minimal expiration in the chain.

## go-oidfed/lib 0.10.5

- Fixed a bug with applying metadata policies on `scope`.

## go-oidfed/lib 0.10.4

- [Entity Collection] Rename language_tags to language_tag
- Bump github.com/redis/go-redis/v9 from 9.18.0 to 9.19.0
- Bump github.com/gofiber/fiber/v2 from 2.52.12 to 2.52.13

## go-oidfed/lib 0.10.3

### Spec Alignments (Breaking Changes, if you depend on those)
- **Entity Collection:** Renamed the returned entities field from `federation_entities` to `entities` to align with the Entity Collection specification.
- **Entity Collection:** Renamed the pagination pointer fields to `from`/`next` to align with the updated Entity Collection specification

### Dependencies
- **jwx:** Bumped `github.com/lestrrat-go/jwx/v3` from `3.0.13` to `3.1.0`.

## go-oidfed/lib 0.10.2

- Bump golang.org/x/text from 0.35.0 to 0.36.0
- Bump golang.org/x/crypto from 0.49.0 to 0.50.0
- Bump github.com/coreos/go-oidc/v3 from 3.17.0 to 3.18.0
- Bump github.com/ThalesGroup/crypto11 from 1.2.6 to 1.6.0

## go-oidfed/lib 0.10.0

### Breaking Changes

- New Key Management System: Complete rewrite of the key management subsystem. The old keystorage.go, privateKeyStorage.go, privateKeyStorageSingleAlg.go, and publicKeyStorage.go have been removed and replaced with a new modular architecture under jwx/keymanagement/ with separate kms/ and public/ packages. Legacy support is available via dedicated migration helpers.
- Logging: Replaced logrus with an internal logger across all modules. Log call sites have been updated for consistency.
- FederationEntity refactor: Introduced Static and Dynamic FederationEntity interfaces, changing how federation entities are configured and collected.
- Trust Mark refactor: TrustMarkIssuer now requires a TrustMarkSpecProvider instead of static configuration. A thread-safe in-memory implementation is provided.

### Features

- TrustAnchorHints support: Add support for trust_anchor_hints in federation entity configuration and processing.
- Dynamic TrustMarkSpecProvider: Introduce a TrustMarkSpecProvider interface with a thread-safe in-memory implementation, allowing dynamic trust mark specification management.
- Atomic trust mark refresh: Implement atomic trust mark refresh with rate limiting and exponential backoff.
- Improved expiration logic: Refine entity configuration expiration to factor in trust marks and JWKS expiration timestamps.
- Key management enhancements:
  - Add support for scheduling algorithm and default algorithm changes with future-dated keys.
  - Add dynamic configuration update methods for KMS.
  - Add JSON struct tags to KeyRotationConfig for serialization support.
  - Add support for additional crypto11 configuration options (SlotNumber, MaxSessions, UserType, LoginNotSupported, PoolWaitTimeout).
  - Introduce NotFoundError for clearer error handling in public key storage operations.
  - Update Unixtime handling to use pointers for nullable fields and improve SQL compatibility.
- Entity collection: Include organization_name, organization_uri, and contacts in entity collection (fixes #135).
- Constants: Add constants for trust mark status response content type and JWT type.

### Other

- Remove edugain-pilot example setup.
- Update go-utils dependency.

### Dependency Updates

- Bump github.com/go-jose/go-jose/v4 from 4.1.3 to 4.1.4 (#153)
- Bump golang.org/x/oauth2 from 0.35.0 to 0.36.0 (#150)
- Bump golang.org/x/text from 0.34.0 to 0.35.0 (#151)
- Bump golang.org/x/crypto from 0.48.0 to 0.49.0 (#152)

## go-oidfed/lib 0.9.1

- Bumped various dependencies

## go-oidfed/lib 0.9.0

- Added `trust_anchor_hints` to entity configuration
- `trust_chain` and `peer_trust_chain` header parameters are now used in explicit registration and can be used in automatic registration.
- Added option to disable cache (for testing!)
- Added option to set a max lifetime for cache entries.
- Bumped several dependencies

## go-oidfed/lib 0.8.4

- Bump github.com/gofiber/fiber/v2 from 2.52.9 to 2.52.10
- Bump github.com/redis/go-redis/v9 from 9.16.0 to 9.17.0
- Bump golang.org/x/crypto from 0.44.0 to 0.45.0

## go-oidfed/lib 0.8.3

### Enhancements
- Improved logging

### Bug Fixes
- Fixed a bug in the TrustResolver that could prevent caching
- Improved parsing of resolve responses

### Dependencies
- Bump golang.org/x/oauth2 0.32.0 → 0.33.0
- Bump golang.org/x/crypto 0.43.0 → 0.44.0

## go-oidfed/lib 0.8.2

- Replace tideland.dev/go/slices

## go-oidfed/lib 0.8.1

- Changed the parameter order in FederationLeaf.GetExplicitRegistrationOIDCRP so that context.Context is the first parameter.

## go-oidfed/lib 0.8.0

- Updated various dependencies
- Fixed some metadata claim names
- Added support for explicit client registration
- Added periodic collection support for entity collection
- Added pagination support for entity collection
- Added proactive resolver mode
- Resolver and Entity Collector can be limited which trust anchors are allowed to be used

## go-oidfed/lib 0.7.1

- Resolving Metadata now also applies metadata from the direct superior not only metadata policies
- Fixes to the trust chain signature verification:
  - Fixed a bug where trust chains would still be considered valid, even though the signature of the leaf entity configuration failed
  - Fixed signature verification for single entity trust chains.

## go-oidfed/lib 0.7.0

### Entity Collection
- Update request to latest draft
- Fix trust marks claims request parameter
- Added multi language support
- Fixed handling of string slices

### Metadata

- Fixed implementation of FindEntityMetadata
- Copy informational metadata to federation entity if
  - not set in federation entity
  - set in other entity type(s) and if set in multiple they do not conflict

### Other
- Code Refactoring
- Updated dependencies

## go-oidfed/lib 0.6.0

- Bump github.com/redis/go-redis/v9 from 9.10.0 to 9.11.0
- Bump golang.org/x/crypto from 0.39.0 to 0.40.0
- Bump github.com/lestrrat-go/jwx/v3 from 3.0.7 to 3.0.8
- Feat/support key rotation
- Bump github.com/lestrrat-go/jwx/v3 from 3.0.8 to 3.0.9

## go-oidfed/lib 0.5.0

### Renamed to go-oidfed/lib

- The repo was moved to the go-oidfed organization
- The go module was renamed to go-oidfed/lib
  - This needs a manual update if you used the previous module.
- A major restructuring was done. As part of this some content moved to other repos. See the Readme.md for an overview.

### Spec Changes
- Renamed `trust_mark_id` to `trust_mark_type`

### Other Changes
- Allow resolver cache grace period to be set externally
- Extend that mechanism to include a elapsed lifetime factor

## go-oidfed/lib 0.4.0

### Heads up
This is the last release under zachmann/go-oidfed. The repo will shortly be restructured and transferred to the `go-oidfed` organization. The restructuring will also split the repo and contain other breaking restructuring. Also configuration of RP / TA will break with the next release.

### General

- Updated dependencies
- Removed `iss` parameter from fetch entity statement request, since it was removed some time ago in the spec
- Fixed metadata policies for `scope` potentially failing
- Allow arbitrary extra metadata (for other entity types); thanks to @tgeoghegan for this
- (Partly) adapt to draft 43: Add new ui related metadata claims
  - Renaming of `trust_mark_id` to `trust_mark_type` is not yet done

### Example TA

- Improvements to the entity collection endpoint
- Updating entity collection endpoint to new draft

## go-oidfed/lib 0.3.1

### General

- Updated dependencies
- Added `resource_name` to PR metadata
- Fixed problems with cached metadata
- Fixed jwt verification if multiple keys are in a jwks but no `alg` given
- Fixed an error message
- Resolve can now resolve single EC trust chains, i.e. it can now resolve itself
- Fixed some problems with the resolver

### Example TA

- Added config option to enable debug log
- First (outdated) implementation of an entity collection endpoint

### Example RP

- Added some styling to the html
- Allow RP to use new entity collection endpoint

## go-oidfed/lib 0.3.0

This release mainly updates the lib to the latest spec.

This includes some changes to the metadata policies. The test vectors on https://connect2id.com/blog/metadata-policy-test-vectors-openid-federation are passing with the updated implementation.

Custom metadata policy operator would need to be updated.

Some smaller changes include:
- Updating dependencies
- Allow `logo_uri` config option for the example TA and RP
- Allow `client_name` config option for the example RP
- Allow self-issued trust marks in the trust mark refresher.

## go-oidfed/lib 0.2.1

- Increases the go-set dependency version to fix builds on some architectures

## go-oidfed/lib 0.2.0

A lot of new features have been added and most of the spec should be implemented.

We also implemented a federation entity that can be used to build trust anchors, intermediates, and trust mark issuers.
The examples contain an example RP as well as configurable federation entity.

Here is an overview of what is supported:

- Issuing OpenID Configuration
- Trust Chain Building
- Trust Chain Verification
- Use Constraints
- Applying Metadata Policies
- Support for Custom Metadata Policy Operators
- Filter Trust Chains
- Configure Trust Anchors
- Set Authority Hints
- Use a resolve endpoint for resolving
- Resolve Endpoint
- IA Fetch Endpoint
- IA Listing Endpoint
- Trust Mark Endpoint
- Trust Marked Entities Endpoint
- Trust Mark Status Endpoint
- Trust Mark Owner Delegation
- Trust Mark JWT Verification including Delegation
- JWT Type Verification
- Automatic Client Registration
- Authorization Code Flow with Automatic Client Registration using oidc key from jwks
- Automatic enrollment of Entities using configurable checks
- Request Enrollment
- Automatic issuance of Trustmarks using configurable checks
- Request to become entitled for a Trust Mark
- Automatically refresh trust marks in Entity Configuration

## go-oidfed/lib 0.1.0

This is the first release of go-oidcfed, a (WIP) implementation of [OpenID Connect Federation](https://openid.bitbucket.io/connect/openid-connect-federation-1_0.html) in the go language with the goal to enable go applications to make use of OIDC federations.

The implementation mainly focuses on the Relying Party side, but can also be utilized for other entity types. The [examples](https://github.com/zachmann/go-oidcfed/tree/master/examples) directory contains example implementations for a [Relying Party](https://github.com/zachmann/go-oidcfed/tree/master/examples/rp) and an [Intermediate Authority / Trust Anchor](https://github.com/zachmann/go-oidcfed/tree/master/examples/ta). Those serve as examples, they are by no means production ready, but can serve as a good starting point on how the oidcfed library can be used to implement such entities.

The library is not considered stable and some features might be missing. We encourage everybody to give feedback on things that are missing, not working, or weird, also suggestions for improvements and of course we are open for pull requests.
