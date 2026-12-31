/* tkey-rout-signer device app entry point (PoC skeleton, Draft only).
 *
 * This file is the RISC-V glue layer. It is NOT yet bound to
 * tkey-libs: every platform call below is an explicit integration
 * point to be filled in with Tillitis co-engineering guidance
 * (framing protocol, CDI access, touch/LED, reviewed Ed25519 +
 * BLAKE2s + SHA-256). It host-compiles only as a syntax check with
 * -DROUT_HOST_SYNTAX_CHECK; that proves nothing about hardware.
 *
 * Security invariants that must survive the real binding:
 *  - CDI used only as BLAKE2s key for per-domain seed derivation
 *    ("ROUT-TKEY-DERIVE-V1" || 0x00 || tag), never exported.
 *  - Sign only the SPEC.md section 4 transcript, never raw host bytes.
 *  - One touch = at most one signature; session wiped on any error.
 *  - No host-settable policy flags.
 */
#include "rout_signer_core.h"

#ifdef ROUT_HOST_SYNTAX_CHECK
/* Stubs so the skeleton type-checks on host. Real build replaces
 * these with tkey-libs calls; do not ship these. */
static int platform_wait_touch(void) { return 0; }
static void platform_wipe(void *p, size_t n) { memset(p, 0, n); }
#else
#error "Bind to tkey-libs first (see header comment); refusing to fake a device build."
#endif

/* Handle one application payload; returns response code and fills
 * rsp/rsp_len. Crypto primitives are integration points (TODO). */
static uint8_t handle_command(struct rout_session *session, uint8_t cmd,
			      const uint8_t *req, size_t req_len,
			      uint8_t *rsp, size_t *rsp_len)
{
	int err;

	switch (cmd) {
	case ROUT_CMD_ABORT:
		rout_session_reset(session);
		rsp[0] = 0;
		*rsp_len = 1;
		return cmd + 1;
	case ROUT_CMD_BEGIN_SIGN: {
		uint32_t total;
		if (req_len != 5) {
			rout_session_reset(session);
			rsp[0] = ROUT_ERR_BAD_LENGTH;
			*rsp_len = 1;
			return ROUT_RSP_ERROR;
		}
		total = (uint32_t)req[1] | ((uint32_t)req[2] << 8) |
			((uint32_t)req[3] << 16) | ((uint32_t)req[4] << 24);
		err = rout_begin_sign(session, req[0], total);
		if (err != 0) {
			rsp[0] = (uint8_t)err;
			*rsp_len = 1;
			return ROUT_RSP_ERROR;
		}
		/* TODO(platform): SHA256_Init(session hash state). */
		rsp[0] = 0;
		*rsp_len = 1;
		return cmd + 1;
	}
	case ROUT_CMD_LOAD_DATA:
		err = rout_load_data(session, req_len);
		if (err != 0) {
			rsp[0] = (uint8_t)err;
			*rsp_len = 1;
			return ROUT_RSP_ERROR;
		}
		/* TODO(platform): SHA256_Update(hash, req, req_len). */
		rsp[0] = 0;
		*rsp_len = 1;
		return cmd + 1;
	case ROUT_CMD_GET_SIG: {
		uint8_t transcript[76];
		uint8_t payload_hash[32] = {0}; /* TODO: SHA256_Final */
		size_t tlen;
		err = rout_get_sig_gate(session, platform_wait_touch());
		if (err != 0) {
			rsp[0] = (uint8_t)err;
			*rsp_len = 1;
			return ROUT_RSP_ERROR;
		}
		tlen = rout_build_transcript(session->domain_id,
					     session->total_len,
					     payload_hash, transcript,
					     sizeof(transcript));
		/* TODO(platform): seed = BLAKE2s(key=CDI,
		 *   "ROUT-TKEY-DERIVE-V1\0" || tag);
		 * Ed25519_Sign(seed, transcript, tlen) -> rsp (64 B);
		 * wipe seed immediately after use. */
		(void)tlen;
		platform_wipe(transcript, sizeof(transcript));
		rout_session_reset(session);
		*rsp_len = 64;
		return cmd + 1;
	}
	default:
		/* GET_INFO / GET_PUBKEY / GET_FINGERPRINT are read-only
		 * and land with the platform binding; unknown codes
		 * fail closed and wipe any session. */
		rout_session_reset(session);
		rsp[0] = ROUT_ERR_UNKNOWN_CMD;
		*rsp_len = 1;
		return ROUT_RSP_ERROR;
	}
}

#ifdef ROUT_HOST_SYNTAX_CHECK
int main(void)
{
	struct rout_session session;
	uint8_t rsp[128];
	size_t rsp_len = 0;
	rout_session_reset(&session);
	(void)handle_command(&session, ROUT_CMD_ABORT, rsp, 0, rsp, &rsp_len);
	return 0;
}
#endif
