# ROUT Track 2A CI fixture: Caddy edge with hybrid PQ key exchange.
# `curves` replaces Go's defaults in Caddy, so x25519mlkem768 must be
# listed explicitly (or the line removed entirely). tls internal = local
# test certificate for CI only, never production. ROUT / Delplanche.
{
	auto_https disable_redirects
	admin off
}

https://localhost:18443 {
	tls internal {
		curves x25519mlkem768 x25519 secp256r1 secp384r1
	}
	respond "rout-pq-tls-ok"
}
