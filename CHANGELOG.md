# Changelog

## 2.0.1

- Resolve digest algorithms and lengths during configuration.

## 2.0.0

### Breaking changes

- Rename `ngx_http_auth_hash_module` to `ngx_http_secure_link_hash_module`, including the dynamic module filename, directives and variables. Replace `auth_hash` with `secure_link_hash` in existing configurations.
- Reject malformed or empty configured time bounds and unsupported variable-length digests.

### Fixes

- Restore configuration inheritance when built without `ngx_expr_module`.
- Validate Base64 and Base64URL lengths and padding before decoding into the digest buffer.
- Compare binary tokens using the supplied token bytes and check the computed digest length.
- Reject invalid millisecond suffixes and date suffixes, terminate date input, and avoid overflow in time range checks.
- Reject unknown or duplicate time parameters and invalid timezone offsets.
- Reevaluate verification when its input changes during a request.
