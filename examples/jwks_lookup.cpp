#include <iostream>
#include <string>

#include <openid/openid.hpp>

/*
  Example: extracting a JWK from a JWKS payload using the key id (kid).
*/

int main()
{
  const std::string jwks = R"({
    "keys":[
      {"kty":"RSA","kid":"key1","n":"abc","e":"AQAB"},
      {"kty":"RSA","kid":"key2","n":"xyz","e":"AQAB"}
    ]
  })";

  openid::Jwk key{};

  if (!openid::find_jwk_by_kid(jwks, "key2", key))
  {
    std::cout << "Key not found\n";
    return 1;
  }

  std::cout << "Found key\n";
  std::cout << "kid: " << key.kid << "\n";
  std::cout << "kty: " << key.kty << "\n";
}
