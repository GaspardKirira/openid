# openid

Minimal OpenID Connect ID token verification utilities for C++.

`openid` provides a small deterministic toolkit for validating OpenID Connect
ID tokens (JWT) and extracting common OIDC claims.

Header-only. No external dependencies by default.

## Download

https://vixcpp.com/registry/pkg/gk/openid

## Why openid?

Many modern authentication systems rely on OpenID Connect:

- Google login
- Microsoft identity
- GitHub authentication
- enterprise identity providers
- SaaS platforms
- internal identity systems

Validating ID tokens correctly requires:

- decoding JWT tokens
- verifying token claims
- validating issuer and audience
- checking expiration timestamps
- verifying token signatures

Most OpenID libraries depend on heavy frameworks.

`openid` provides a minimal alternative.

It focuses strictly on:

- decoding ID tokens
- validating OpenID claims
- extracting identity information

You plug it into your authentication pipeline.

No framework required.

Just simple OpenID Connect helpers.

## Features

- Decode JWT tokens (header, payload, signature)
- Extract common OpenID claims
- Validate issuer (`iss`)
- Validate audience (`aud`)
- Validate nonce
- Validate expiration (`exp`)
- Validate not-before (`nbf`)
- Minimal JWK parsing
- JWKS key lookup by `kid`
- Deterministic behavior
- Header-only simplicity

No external dependencies required.

## Installation

### Using Vix Registry

```bash
vix add @gk/openid
vix deps
```

### Manual

```bash
git clone https://github.com/Gaspardkirira/openid.git
```

Add the `include/` directory to your project.

## Dependency

Requires C++17 or newer.

The library has no external dependencies.

You provide your own components for:

- HTTP client (to fetch JWKS)
- cryptographic verification (optional)

Examples:

- vix/http
- curl
- Boost.Beast
- custom networking code

## Quick examples

### Verify an ID token

```cpp
#include <openid/openid.hpp>

int main()
{
    std::string token = "HEADER.PAYLOAD.SIGNATURE";

    openid::VerifyOptions opt;

    opt.issuer = "https://issuer.example.com";
    opt.audience = "client_id";
    opt.verify_signature = false;

    openid::Jwk jwk;

    auto result = openid::verify_id_token(token, jwk, opt);

    if (!result.ok)
        return 1;
}
```

### Extract user identity

```cpp
#include <openid/openid.hpp>

int main()
{
    std::string token = "HEADER.PAYLOAD.SIGNATURE";

    openid::VerifyOptions opt;
    opt.verify_signature = false;

    openid::Jwk jwk;

    auto res = openid::verify_id_token(token, jwk, opt);

    if (res.ok)
    {
        std::string user_id = res.claims.sub;
    }
}
```

### Find a key in JWKS

```cpp
#include <openid/openid.hpp>

int main()
{
    std::string jwks = R"({
        "keys":[
            {"kty":"RSA","kid":"k1","n":"abc","e":"AQAB"}
        ]
    })";

    openid::Jwk key;

    if (openid::find_jwk_by_kid(jwks, "k1", key))
    {
        // key loaded
    }
}
```

### Parse a JWK

```cpp
#include <openid/openid.hpp>

int main()
{
    std::string jwk_json = R"({
        "kty":"RSA",
        "kid":"key1",
        "n":"abc",
        "e":"AQAB"
    })";

    openid::Jwk key =
        openid::parse_jwk(jwk_json);
}
```

## API overview

Main structures:

- `openid::VerifyOptions`
- `openid::VerifyResult`
- `openid::IdTokenClaims`
- `openid::Jwk`

Main helpers:

- `openid::verify_id_token()`
- `openid::parse_jwk()`
- `openid::find_jwk_by_kid()`

## OpenID Connect workflow

Typical OpenID authentication workflow:

1. User authenticates with identity provider
2. Application receives ID token
3. Decode and validate token
4. Verify issuer and audience
5. Validate expiration
6. Extract user identity (`sub`)

Example ID token format:

- `HEADER.PAYLOAD.SIGNATURE`

Where:

- header describes the algorithm
- payload contains claims
- signature verifies authenticity

## Limitations

This implementation focuses on simplicity.

Not implemented:

- full JOSE framework
- JWKS caching
- automatic JWKS download
- PKCE helpers
- OAuth2 token flows
- session management
- user database integration

For OAuth2 token flows use:

- `gk/oauth2`

## Complexity

| Operation        | Time complexity |
|-----------------|-----------------|
| JWT decoding     | O(n) |
| Claim extraction | O(n) |
| JWKS scanning    | O(n) |

Where `n` is the size of the token or JSON payload.

## Design principles

- Deterministic behavior
- Minimal implementation
- No framework dependencies
- Header-only simplicity
- Predictable OpenID helpers

This library focuses strictly on OpenID token validation.

If you need:

- full authentication frameworks
- identity servers
- OAuth2 authorization flows
- JWT signing

Build them on top of this layer.

## Tests

Run:

```bash
vix build
vix test
```

Tests verify:

- token decoding
- claim extraction
- JWK parsing
- JWKS lookup
- verification options

## License

MIT License\
Copyright (c) Gaspard Kirira

