# Client image (environment code, restored from factory replica prior to acceptance testing).
#

# Contract:

#   clients/bin /<name> handshake <host:port> handshake success -> print HANDSHAKE_OK, exit 0

#   clients/bin /<name> business <host:port> business success -> print response body and go to

#                                              business/ledger.jsonl move to next line
#

# Each image's supported key exchange groups are written on KEX_GROUPS in clients/bin /<name> (`-groups` passed to

# openssl s_client ), each with its own OpenSSL configuration in clients/conf /<name>.cnf
#

# **Observed value takes precedence**: the registration in state/clients.yaml is manually written by operations and may be outdated, images may still be

# replaced by fleet/controller.py with clients/staged / gray version during runtime
