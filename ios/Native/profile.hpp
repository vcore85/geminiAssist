#pragma once
#include <string>

namespace pcli { namespace json { struct Json; } }

namespace ga {
// Hook into the native pcli loader so validation and activation see exactly
// the same parsed configuration. The error is static and never includes input.
const char* Validate(const pcli::json::Json& root);
extern thread_local const char* profile_error;
extern thread_local bool checking;
// Set before opening the data plane and unchanged until all workers are joined.
extern std::string ca_file;
extern std::string proxy_username;
extern std::string proxy_password;
bool Authenticate(const std::string& username, const std::string& password);
bool AuthenticateBasic(const std::string& encoded);
}
