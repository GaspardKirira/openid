#include <iostream>
#include <string>

#include <openid/openid.hpp>

/*
  Example: minimal verification of an OpenID Connect ID token.

  Signature verification is disabled here because we do not
  have a crypto backend in this example.
*/

int main()
{
  // Fake JWT (header.payload.signature)
  const std::string header = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0";
  const std::string payload =
      "eyJpc3MiOiJodHRwczovL2lzc3VlciIsInN1YiI6InVzZXIxIiwiYXVkIjoiY2xpZW50IiwiZXhwIjo5OTk5OTk5OTk5fQ";
  const std::string sig = "AA";

  const std::string token = header + "." + payload + "." + sig;

  openid::VerifyOptions opt{};
  opt.verify_signature = false;
  opt.issuer = "https://issuer";
  opt.audience = "client";

  openid::Jwk jwk{};

  auto res = openid::verify_id_token(token, jwk, opt);

  if (!res.ok)
  {
    std::cout << "Verification failed: " << res.error << "\n";
    return 1;
  }

  std::cout << "Token valid\n";
  std::cout << "subject: " << res.claims.sub << "\n";
  std::cout << "issuer : " << res.claims.iss << "\n";
}
