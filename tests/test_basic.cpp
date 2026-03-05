#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>

#include <openid/openid.hpp>

static void test_parse_jwk_basic()
{
  const std::string jwk_json = R"({
    "kty":"RSA",
    "kid":"test-kid",
    "use":"sig",
    "alg":"RS256",
    "n":"abc",
    "e":"AQAB"
  })";

  openid::Jwk k = openid::parse_jwk(jwk_json);

  assert(k.kty == "RSA");
  assert(k.kid == "test-kid");
  assert(k.use == "sig");
  assert(k.alg == "RS256");
  assert(k.n == "abc");
  assert(k.e == "AQAB");
}

static void test_find_jwk_by_kid_basic()
{
  const std::string jwks = R"({
    "keys":[
      {"kty":"RSA","kid":"k1","n":"n1","e":"AQAB"},
      {"kty":"RSA","kid":"k2","n":"n2","e":"AQAB"},
      {"kty":"EC","kid":"k3","crv":"P-256","x":"x3","y":"y3"}
    ]
  })";

  openid::Jwk out{};
  const bool ok = openid::find_jwk_by_kid(jwks, "k2", out);

  assert(ok);
  assert(out.kid == "k2");
  assert(out.kty == "RSA");
  assert(out.n == "n2");
  assert(out.e == "AQAB");
}

static void test_verify_id_token_rejects_bad_format()
{
  openid::VerifyOptions opt{};
  opt.verify_signature = false;

  openid::Jwk jwk{};

  const auto r = openid::verify_id_token("not-a-jwt", jwk, opt);
  assert(!r.ok);
  assert(!r.error.empty());
}

static void test_verify_id_token_claims_success_no_sig()
{
  // Create a fake JWT:
  // header: {"alg":"RS256","kid":"k1"}
  // payload: {"iss":"https://issuer","sub":"u1","aud":"client","exp":9999999999}
  //
  // We disable signature verification for unit testing deterministic claim checks.

  const std::string header_b64u = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0";
  const std::string payload_b64u = "eyJpc3MiOiJodHRwczovL2lzc3VlciIsInN1YiI6InUxIiwiYXVkIjoiY2xpZW50IiwiZXhwIjo5OTk5OTk5OTk5fQ";
  const std::string sig_b64u = "AA"; // dummy (won't be verified)

  const std::string jwt = header_b64u + "." + payload_b64u + "." + sig_b64u;

  openid::VerifyOptions opt{};
  opt.verify_signature = false;
  opt.issuer = "https://issuer";
  opt.audience = "client";
  opt.now = 1700000000; // fixed time
  opt.leeway = 60;

  openid::Jwk jwk{};

  const auto r = openid::verify_id_token(jwt, jwk, opt);
  assert(r.ok);
  assert(r.claims.iss == "https://issuer");
  assert(r.claims.sub == "u1");
  assert(r.claims.exp == 9999999999LL);
}

static void test_verify_id_token_expired()
{
  const std::string header_b64u = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0";
  const std::string payload_b64u = "eyJpc3MiOiJodHRwczovL2lzc3VlciIsInN1YiI6InUxIiwiYXVkIjoiY2xpZW50IiwiZXhwIjoxNjAwMDAwMDAwfQ";
  const std::string sig_b64u = "AA";

  const std::string jwt = header_b64u + "." + payload_b64u + "." + sig_b64u;

  openid::VerifyOptions opt{};
  opt.verify_signature = false;
  opt.issuer = "https://issuer";
  opt.audience = "client";
  opt.now = 1700000000; // after exp
  opt.leeway = 0;

  openid::Jwk jwk{};

  const auto r = openid::verify_id_token(jwt, jwk, opt);
  assert(!r.ok);
  assert(r.error.find("expired") != std::string::npos);
}

static void test_verify_id_token_aud_mismatch()
{
  const std::string header_b64u = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0";
  const std::string payload_b64u = "eyJpc3MiOiJodHRwczovL2lzc3VlciIsInN1YiI6InUxIiwiYXVkIjoib3RoZXIiLCJleHAiOjk5OTk5OTk5OTl9";
  const std::string sig_b64u = "AA";

  const std::string jwt = header_b64u + "." + payload_b64u + "." + sig_b64u;

  openid::VerifyOptions opt{};
  opt.verify_signature = false;
  opt.issuer = "https://issuer";
  opt.audience = "client";
  opt.now = 1700000000;
  opt.leeway = 60;

  openid::Jwk jwk{};

  const auto r = openid::verify_id_token(jwt, jwk, opt);
  assert(!r.ok);
  assert(r.error.find("audience") != std::string::npos);
}

static void test_verify_id_token_nonce()
{
  // header: {"alg":"RS256","kid":"k1"}
  // payload includes nonce
  const std::string header_b64u = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0";
  const std::string payload_b64u = "eyJpc3MiOiJodHRwczovL2lzc3VlciIsInN1YiI6InUxIiwiYXVkIjoiY2xpZW50IiwiZXhwIjo5OTk5OTk5OTk5LCJub25jZSI6Im4xIn0";
  const std::string sig_b64u = "AA";

  const std::string jwt = header_b64u + "." + payload_b64u + "." + sig_b64u;

  openid::VerifyOptions opt{};
  opt.verify_signature = false;
  opt.issuer = "https://issuer";
  opt.audience = "client";
  opt.nonce = "n1";
  opt.now = 1700000000;
  opt.leeway = 60;

  openid::Jwk jwk{};

  const auto r = openid::verify_id_token(jwt, jwk, opt);
  assert(r.ok);
  assert(r.claims.nonce == "n1");
}

int main()
{
  test_parse_jwk_basic();
  test_find_jwk_by_kid_basic();

  test_verify_id_token_rejects_bad_format();
  test_verify_id_token_claims_success_no_sig();
  test_verify_id_token_expired();
  test_verify_id_token_aud_mismatch();
  test_verify_id_token_nonce();

  std::cout << "[openid] all tests passed\n";
  return 0;
}
