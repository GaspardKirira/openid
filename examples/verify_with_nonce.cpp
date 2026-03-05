#include <iostream>
#include <string>

#include <openid/openid.hpp>

/*
  Example: verifying a token that contains a nonce claim.
*/

int main()
{
  const std::string header = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0";

  const std::string payload =
      "eyJpc3MiOiJodHRwczovL2lzc3VlciIsInN1YiI6InUxIiwiYXVkIjoiY2xpZW50IiwiZXhwIjo5OTk5OTk5OTk5LCJub25jZSI6ImFiYyJ9";

  const std::string sig = "AA";

  const std::string token = header + "." + payload + "." + sig;

  openid::VerifyOptions opt{};
  opt.verify_signature = false;
  opt.issuer = "https://issuer";
  opt.audience = "client";
  opt.nonce = "abc";

  openid::Jwk jwk{};

  auto r = openid::verify_id_token(token, jwk, opt);

  if (!r.ok)
  {
    std::cout << "Verification failed: " << r.error << "\n";
    return 1;
  }

  std::cout << "Token verified\n";
  std::cout << "nonce: " << r.claims.nonce << "\n";
}
