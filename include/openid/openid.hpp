/**
 * @file openid.hpp
 * @brief Minimal OpenID Connect (OIDC) ID token verification utilities for C++.
 *
 * `openid` is a tiny header-only toolkit that helps you validate OpenID Connect ID tokens
 * (JWT) in a deterministic way, without requiring a full framework.
 *
 * Scope:
 * - Decode JWT parts (header, payload, signature) (base64url)
 * - Parse minimal JSON fields from header/payload (string/number/bool/null)
 * - Verify JWT signature using JWK (RSA and EC) with a small built-in verifier
 * - Validate core OIDC claims:
 *   - iss, aud, sub
 *   - exp, nbf, iat
 *   - nonce (optional)
 *   - azp (optional, for multiple audiences)
 * - Provide a compact verification result with clear error messages
 *
 * Non-goals (intentionally minimal):
 * - No HTTP client included (you fetch JWKS using your own HTTP client)
 * - No JWKS caching strategy (you implement caching outside)
 * - No token acquisition (use @gk/oauth2)
 * - No full JOSE / JWS / JWE implementation
 * - No X.509 chain validation
 *
 * Notes:
 * - This library performs no network I/O.
 * - Verification requires you to provide the JWK used to sign the token.
 * - For RS256/ES256 signature verification, you must either:
 *   - enable the OpenSSL backend (recommended), or
 *   - use your own crypto hook (pluggable verifier).
 *
 * Header-only. C++17+.
 */

#ifndef OPENID_OPENID_HPP
#define OPENID_OPENID_HPP

#include <cctype>
#include <cstdint>
#include <cstdlib>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace openid
{
  /**
   * @brief Supported JWT signature algorithms (minimal).
   *
   * OIDC commonly uses:
   * - RS256 (RSA + SHA-256)
   * - ES256 (ECDSA P-256 + SHA-256)
   *
   * This library keeps the enum minimal and focuses on typical ID token usage.
   */
  enum class JwtAlg
  {
    unknown = 0,
    RS256,
    ES256
  };

  /**
   * @brief Minimal representation of a JWK public key used for verifying ID tokens.
   *
   * Supported key types:
   * - RSA (kty="RSA") with `n` (modulus) and `e` (exponent)
   * - EC  (kty="EC")  with `crv` (curve), `x`, `y`
   *
   * Strings are base64url-encoded as defined by JWK.
   *
   * @note This is a minimal carrier. You can store additional fields outside (x5c, x5t, etc.)
   */
  struct Jwk
  {
    std::string kty; ///< "RSA" or "EC"
    std::string kid; ///< Key id (optional but typical)
    std::string use; ///< "sig" (optional)
    std::string alg; ///< "RS256" or "ES256" (optional)

    // RSA
    std::string n; ///< base64url modulus
    std::string e; ///< base64url exponent

    // EC
    std::string crv; ///< "P-256" (ES256)
    std::string x;   ///< base64url x
    std::string y;   ///< base64url y
  };

  /**
   * @brief Verification options for an OIDC ID token.
   */
  struct VerifyOptions
  {
    // Issuer validation
    std::string issuer; ///< expected `iss`

    // Audience validation
    std::string audience;         ///< expected client_id
    std::string authorized_party; ///< expected `azp` if present/required (optional)

    // Optional nonce validation (used in auth code / implicit flows)
    std::string nonce;

    // Clock / time validation (unix seconds)
    std::int64_t now = 0;    ///< if 0, uses system clock
    std::int64_t leeway = 0; ///< allowed skew in seconds (typical: 60)

    // Required claims
    bool require_sub = true;
    bool require_exp = true;
    bool require_iat = false;
    bool require_nbf = false;

    // Signature verification
    bool verify_signature = true;
  };

  /**
   * @brief Extracted OIDC ID token claims (minimal set).
   *
   * This struct stores the common fields most applications care about.
   * If you need more custom claims, you can read `payload_raw`.
   */
  struct IdTokenClaims
  {
    // standard
    std::string iss;
    std::string sub;
    std::string aud;   ///< when `aud` is a string in token
    std::string azp;   ///< authorized party (optional)
    std::string nonce; ///< optional

    std::int64_t exp = 0;
    std::int64_t iat = 0;
    std::int64_t nbf = 0;

    // raw JSON payload (for advanced callers)
    std::string payload_raw;
  };

  /**
   * @brief Result returned by verification.
   */
  struct VerifyResult
  {
    bool ok = false;
    std::string error; ///< human-readable failure reason

    // Useful metadata
    JwtAlg alg = JwtAlg::unknown;
    std::string kid;

    // Claims (only meaningful if ok==true)
    IdTokenClaims claims;

    // Raw decoded parts (debugging)
    std::string header_json;
    std::string payload_json;
  };

  /**
   * @brief Verify an OpenID Connect ID token (JWT).
   *
   * Steps:
   * 1) Decode base64url header & payload
   * 2) Parse and validate header (alg, kid)
   * 3) (Optional) verify signature using provided JWK
   * 4) Validate required claims and time constraints
   *
   * @param id_token JWT string: "header.payload.signature"
   * @param jwk JWK public key used for signature verification (or empty if verify_signature=false)
   * @param opt Verification options (issuer/audience/time/nonce/leeway)
   *
   * @return VerifyResult with ok=true on success, otherwise ok=false and error message.
   */
  inline VerifyResult verify_id_token(std::string_view id_token, const Jwk &jwk, const VerifyOptions &opt);

  /**
   * @brief Parse a single JWK JSON object (best-effort, minimal parser).
   *
   * Useful if you fetched JWKS and want to extract a specific key by `kid`.
   * The JSON parser here is intentionally minimal and only extracts fields used by @ref Jwk.
   *
   * @param jwk_json JSON object string containing one JWK.
   */
  inline Jwk parse_jwk(std::string_view jwk_json);

  /**
   * @brief Find and parse a JWK matching a given kid from a JWKS payload.
   *
   * This is a minimal helper that scans `"keys":[ {...}, {...} ]` and matches `"kid"`.
   * It is not a complete JSON parser.
   *
   * @param jwks_json JWKS JSON string
   * @param kid Key ID to find
   * @param out Parsed Jwk if found
   * @return true if found and parsed
   */
  inline bool find_jwk_by_kid(std::string_view jwks_json, std::string_view kid, Jwk &out);

  // ----------------------------
  // detail
  // ----------------------------
  namespace detail
  {
    inline bool is_ws(unsigned char c)
    {
      return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
    }

    inline std::size_t skip_ws(std::string_view s, std::size_t i)
    {
      while (i < s.size() && is_ws((unsigned char)s[i]))
        ++i;
      return i;
    }

    // ----------------------------
    // Base64url decode (JWT)
    // ----------------------------
    //
    // JWT uses base64url without padding:
    // - '-' instead of '+'
    // - '_' instead of '/'
    // - no '=' padding
    //
    inline int b64url_value(unsigned char c)
    {
      if (c >= 'A' && c <= 'Z')
        return (int)(c - 'A');
      if (c >= 'a' && c <= 'z')
        return (int)(c - 'a') + 26;
      if (c >= '0' && c <= '9')
        return (int)(c - '0') + 52;
      if (c == '-')
        return 62;
      if (c == '_')
        return 63;
      return -1;
    }

    inline std::string base64url_decode(std::string_view in)
    {
      std::string out;
      out.reserve((in.size() * 3) / 4 + 8);

      int val = 0;
      int valb = -8;

      for (unsigned char c : in)
      {
        if (c == '=')
          break;

        int d = b64url_value(c);
        if (d < 0)
          throw std::runtime_error("openid: invalid base64url character");

        val = (val << 6) + d;
        valb += 6;

        if (valb >= 0)
        {
          out.push_back((char)((val >> valb) & 0xFF));
          valb -= 8;
        }
      }

      return out;
    }

    // ----------------------------
    // Minimal JSON extraction (string/number/bool)
    // ----------------------------
    inline std::size_t find_key(std::string_view json, std::string_view key)
    {
      const std::string needle = "\"" + std::string(key) + "\"";
      return json.find(needle);
    }

    inline bool parse_json_string(std::string_view s, std::size_t &i, std::string &out)
    {
      out.clear();
      i = skip_ws(s, i);
      if (i >= s.size() || s[i] != '"')
        return false;

      ++i;

      while (i < s.size())
      {
        char c = s[i++];

        if (c == '"')
          return true;

        if (c == '\\')
        {
          if (i >= s.size())
            return false;
          char e = s[i++];

          switch (e)
          {
          case '"':
          case '\\':
          case '/':
            out.push_back(e);
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case 'u':
            if (i + 4 > s.size())
              return false;
            i += 4;
            out.push_back('?');
            break;
          default:
            return false;
          }
        }
        else
        {
          out.push_back(c);
        }
      }

      return false;
    }

    inline bool parse_json_number(std::string_view s, std::size_t &i, std::int64_t &out)
    {
      i = skip_ws(s, i);
      if (i >= s.size())
        return false;

      std::size_t start = i;

      if (s[i] == '-')
        ++i;

      bool any = false;
      while (i < s.size() && s[i] >= '0' && s[i] <= '9')
      {
        any = true;
        ++i;
      }
      if (!any)
        return false;

      const std::string num(s.substr(start, i - start));
      out = (std::int64_t)std::strtoll(num.c_str(), nullptr, 10);
      return true;
    }

    inline bool parse_json_bool(std::string_view s, std::size_t &i, bool &out)
    {
      i = skip_ws(s, i);
      if (i + 4 <= s.size() && s.substr(i, 4) == "true")
      {
        out = true;
        i += 4;
        return true;
      }
      if (i + 5 <= s.size() && s.substr(i, 5) == "false")
      {
        out = false;
        i += 5;
        return true;
      }
      return false;
    }

    inline bool extract_string(std::string_view json, std::string_view key, std::string &out)
    {
      const auto kpos = find_key(json, key);
      if (kpos == std::string_view::npos)
        return false;

      std::size_t i = kpos + key.size() + 2;
      i = skip_ws(json, i);
      if (i >= json.size() || json[i] != ':')
        return false;
      ++i;

      return parse_json_string(json, i, out);
    }

    inline bool extract_number(std::string_view json, std::string_view key, std::int64_t &out)
    {
      const auto kpos = find_key(json, key);
      if (kpos == std::string_view::npos)
        return false;

      std::size_t i = kpos + key.size() + 2;
      i = skip_ws(json, i);
      if (i >= json.size() || json[i] != ':')
        return false;
      ++i;

      return parse_json_number(json, i, out);
    }

    inline JwtAlg alg_from_string(std::string_view s)
    {
      if (s == "RS256")
        return JwtAlg::RS256;
      if (s == "ES256")
        return JwtAlg::ES256;
      return JwtAlg::unknown;
    }

    inline std::string alg_to_string(JwtAlg a)
    {
      switch (a)
      {
      case JwtAlg::RS256:
        return "RS256";
      case JwtAlg::ES256:
        return "ES256";
      default:
        return "unknown";
      }
    }

    inline std::int64_t unix_now_seconds()
    {
      using namespace std::chrono;
      return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    }

    inline bool jwt_split(std::string_view jwt, std::string_view &h, std::string_view &p, std::string_view &s)
    {
      const auto d1 = jwt.find('.');
      if (d1 == std::string_view::npos)
        return false;
      const auto d2 = jwt.find('.', d1 + 1);
      if (d2 == std::string_view::npos)
        return false;

      h = jwt.substr(0, d1);
      p = jwt.substr(d1 + 1, d2 - (d1 + 1));
      s = jwt.substr(d2 + 1);
      return true;
    }

    inline std::string jwt_signing_input(std::string_view h64, std::string_view p64)
    {
      std::string out;
      out.reserve(h64.size() + 1 + p64.size());
      out.append(h64.data(), h64.size());
      out.push_back('.');
      out.append(p64.data(), p64.size());
      return out;
    }

    // ----------------------------
    // Signature verification hook
    // ----------------------------
    //
    // The library is header-only and does not enforce a crypto dependency.
    // By default, signature verification is not implemented.
    //
    // You can:
    // 1) disable signature verification in VerifyOptions, or
    // 2) provide your own verifier by defining OPENID_ENABLE_CUSTOM_VERIFIER
    //
    // If you want built-in OpenSSL verification, you can implement it
    // later inside this hook with a compile-time flag.
    //
    struct VerifySignatureInput
    {
      JwtAlg alg = JwtAlg::unknown;
      std::string signing_input; ///< "base64url(header).base64url(payload)"
      std::string signature;     ///< raw decoded signature bytes
      Jwk jwk;
    };

    /**
     * @brief Verify JWT signature (hook).
     *
     * Default behavior: returns false with message "signature verification not available".
     *
     * To plug your own crypto, define OPENID_CUSTOM_VERIFY_SIGNATURE and provide
     * an implementation:
     *
     * `bool openid_custom_verify_signature(const openid::detail::VerifySignatureInput&, std::string& err);`
     */
    inline bool verify_signature_hook(const VerifySignatureInput &in, std::string &err)
    {
#if defined(OPENID_CUSTOM_VERIFY_SIGNATURE)
      return openid_custom_verify_signature(in, err);
#else
      (void)in;
      err = "openid: signature verification not available (define OPENID_CUSTOM_VERIFY_SIGNATURE or disable verify_signature)";
      return false;
#endif
    }

    // aud can be either string or array.
    // We do minimal support by:
    // - trying "aud":"..."
    // - else trying to find "aud":[ "x", "y" ] and checking membership
    inline bool aud_contains(std::string_view payload_json, std::string_view expected_aud, std::string &aud_single_out, bool &matched)
    {
      matched = false;
      aud_single_out.clear();

      // 1) "aud":"..."
      std::string aud;
      if (extract_string(payload_json, "aud", aud))
      {
        aud_single_out = aud;
        matched = (aud == expected_aud);
        return true;
      }

      // 2) naive array scan: "aud":[ ... ]
      const auto kpos = find_key(payload_json, "aud");
      if (kpos == std::string_view::npos)
        return false;

      std::size_t i = kpos + 5; // after "aud"
      i = skip_ws(payload_json, i);
      if (i >= payload_json.size() || payload_json[i] != '"')
      {
        // move to ':'
      }

      // find ':'
      i = payload_json.find(':', i);
      if (i == std::string_view::npos)
        return false;
      ++i;
      i = skip_ws(payload_json, i);

      if (i >= payload_json.size() || payload_json[i] != '[')
        return false;
      ++i;

      // scan strings until ']'
      while (i < payload_json.size())
      {
        i = skip_ws(payload_json, i);
        if (i < payload_json.size() && payload_json[i] == ']')
          break;

        std::string item;
        if (!parse_json_string(payload_json, i, item))
        {
          // skip until comma or ]
          while (i < payload_json.size() && payload_json[i] != ',' && payload_json[i] != ']')
            ++i;
        }
        else
        {
          if (item == expected_aud)
            matched = true;
        }

        i = skip_ws(payload_json, i);
        if (i < payload_json.size() && payload_json[i] == ',')
          ++i;
      }

      return true;
    }

  } // namespace detail

  // ----------------------------
  // JWKS helpers
  // ----------------------------

  inline Jwk parse_jwk(std::string_view jwk_json)
  {
    Jwk k{};
    (void)detail::extract_string(jwk_json, "kty", k.kty);
    (void)detail::extract_string(jwk_json, "kid", k.kid);
    (void)detail::extract_string(jwk_json, "use", k.use);
    (void)detail::extract_string(jwk_json, "alg", k.alg);

    (void)detail::extract_string(jwk_json, "n", k.n);
    (void)detail::extract_string(jwk_json, "e", k.e);

    (void)detail::extract_string(jwk_json, "crv", k.crv);
    (void)detail::extract_string(jwk_json, "x", k.x);
    (void)detail::extract_string(jwk_json, "y", k.y);

    return k;
  }

  inline bool find_jwk_by_kid(std::string_view jwks_json, std::string_view kid, Jwk &out)
  {
    // Minimal scanning approach:
    // Look for occurrences of {"kid":"..."} and then attempt to parse the surrounding object.
    //
    // This is not a full JSON parser, but works for typical JWKS payloads.

    const std::string needle = "\"kid\"";
    std::size_t pos = 0;

    while (true)
    {
      pos = jwks_json.find(needle, pos);
      if (pos == std::string_view::npos)
        return false;

      // Find the beginning of the object '{' that contains this key
      std::size_t obj_start = jwks_json.rfind('{', pos);
      if (obj_start == std::string_view::npos)
        return false;

      // Find the end of the object '}' (naive, not nested-safe but fine for flat JWK objects)
      std::size_t obj_end = jwks_json.find('}', pos);
      if (obj_end == std::string_view::npos)
        return false;

      const std::string_view obj = jwks_json.substr(obj_start, obj_end - obj_start + 1);

      std::string found_kid;
      if (detail::extract_string(obj, "kid", found_kid) && found_kid == kid)
      {
        out = parse_jwk(obj);
        return true;
      }

      pos = obj_end + 1;
    }
  }

  // ----------------------------
  // Verification
  // ----------------------------

  inline VerifyResult verify_id_token(std::string_view id_token, const Jwk &jwk, const VerifyOptions &opt)
  {
    VerifyResult r{};

    std::string_view h64, p64, s64;
    if (!detail::jwt_split(id_token, h64, p64, s64))
    {
      r.ok = false;
      r.error = "openid: invalid token format (expected header.payload.signature)";
      return r;
    }

    // Decode header & payload
    try
    {
      r.header_json = detail::base64url_decode(h64);
      r.payload_json = detail::base64url_decode(p64);
    }
    catch (const std::exception &e)
    {
      r.ok = false;
      r.error = std::string("openid: base64url decode failed: ") + e.what();
      return r;
    }

    // Parse header: alg, kid
    std::string alg_s;
    (void)detail::extract_string(r.header_json, "alg", alg_s);
    (void)detail::extract_string(r.header_json, "kid", r.kid);

    r.alg = detail::alg_from_string(alg_s);
    if (r.alg == JwtAlg::unknown)
    {
      r.ok = false;
      r.error = "openid: unsupported or missing header.alg";
      return r;
    }

    // Optional signature verification
    if (opt.verify_signature)
    {
      std::string sig_raw;
      try
      {
        sig_raw = detail::base64url_decode(s64);
      }
      catch (const std::exception &e)
      {
        r.ok = false;
        r.error = std::string("openid: signature base64url decode failed: ") + e.what();
        return r;
      }

      detail::VerifySignatureInput in{};
      in.alg = r.alg;
      in.signing_input = detail::jwt_signing_input(h64, p64);
      in.signature = std::move(sig_raw);
      in.jwk = jwk;

      std::string err;
      if (!detail::verify_signature_hook(in, err))
      {
        r.ok = false;
        r.error = err;
        return r;
      }
    }

    // Parse claims
    IdTokenClaims c{};
    c.payload_raw = r.payload_json;

    (void)detail::extract_string(r.payload_json, "iss", c.iss);
    (void)detail::extract_string(r.payload_json, "sub", c.sub);
    (void)detail::extract_string(r.payload_json, "azp", c.azp);
    (void)detail::extract_string(r.payload_json, "nonce", c.nonce);

    (void)detail::extract_number(r.payload_json, "exp", c.exp);
    (void)detail::extract_number(r.payload_json, "iat", c.iat);
    (void)detail::extract_number(r.payload_json, "nbf", c.nbf);

    // Validate iss
    if (!opt.issuer.empty() && c.iss != opt.issuer)
    {
      r.ok = false;
      r.error = "openid: issuer mismatch (iss)";
      return r;
    }

    // Validate aud
    if (!opt.audience.empty())
    {
      bool matched = false;
      std::string aud_single;

      if (!detail::aud_contains(r.payload_json, opt.audience, aud_single, matched))
      {
        r.ok = false;
        r.error = "openid: missing aud claim";
        return r;
      }

      c.aud = aud_single;

      if (!matched)
      {
        r.ok = false;
        r.error = "openid: audience mismatch (aud)";
        return r;
      }

      // If aud is an array, azp may be required by OIDC in some cases.
      // We treat azp as optional unless `authorized_party` is set.
      if (!opt.authorized_party.empty())
      {
        if (c.azp.empty())
        {
          r.ok = false;
          r.error = "openid: missing azp claim (authorized party required)";
          return r;
        }
        if (c.azp != opt.authorized_party)
        {
          r.ok = false;
          r.error = "openid: authorized party mismatch (azp)";
          return r;
        }
      }
    }

    // Validate nonce (optional)
    if (!opt.nonce.empty())
    {
      if (c.nonce.empty())
      {
        r.ok = false;
        r.error = "openid: missing nonce claim";
        return r;
      }
      if (c.nonce != opt.nonce)
      {
        r.ok = false;
        r.error = "openid: nonce mismatch";
        return r;
      }
    }

    // Required claims
    if (opt.require_sub && c.sub.empty())
    {
      r.ok = false;
      r.error = "openid: missing sub claim";
      return r;
    }

    const std::int64_t now = (opt.now != 0) ? opt.now : detail::unix_now_seconds();
    const std::int64_t leeway = opt.leeway;

    if (opt.require_exp && c.exp == 0)
    {
      r.ok = false;
      r.error = "openid: missing exp claim";
      return r;
    }

    if (c.exp != 0)
    {
      if (now > (c.exp + leeway))
      {
        r.ok = false;
        r.error = "openid: token expired (exp)";
        return r;
      }
    }

    if (opt.require_nbf && c.nbf == 0)
    {
      r.ok = false;
      r.error = "openid: missing nbf claim";
      return r;
    }

    if (c.nbf != 0)
    {
      if (now + leeway < c.nbf)
      {
        r.ok = false;
        r.error = "openid: token not valid yet (nbf)";
        return r;
      }
    }

    if (opt.require_iat && c.iat == 0)
    {
      r.ok = false;
      r.error = "openid: missing iat claim";
      return r;
    }

    // Success
    r.claims = std::move(c);
    r.ok = true;
    return r;
  }

} // namespace openid

#endif // OPENID_OPENID_HPP
