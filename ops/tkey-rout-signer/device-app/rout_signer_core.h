/* tkey-rout-signer device-app core (PoC v0, Draft only).
 *
 * Platform-independent protocol core: domain table, transcript
 * construction and the signing state machine from SPEC.md.
 * Deliberately free of TKey/tkey-libs headers so it host-compiles
 * for review; the RISC-V glue (framing protocol, touch, LED, CDI
 * access, Ed25519/BLAKE2s/SHA-256 primitives) is injected through
 * the function pointers in struct rout_signer_io.
 *
 * NOT production: no constant-time claim, primitives not yet bound
 * to a reviewed implementation, not built for hardware yet.
 */
#ifndef ROUT_SIGNER_CORE_H
#define ROUT_SIGNER_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ROUT_MAX_PAYLOAD 1048576u
#define ROUT_CHUNK_MAX 127u

enum rout_domain {
	ROUT_DOMAIN_ROUTMF03 = 0x01,
	ROUT_DOMAIN_TUF = 0x02,
	ROUT_DOMAIN_POLICY = 0x03,
};

enum rout_cmd {
	ROUT_CMD_GET_INFO = 0x01,
	ROUT_CMD_GET_PUBKEY = 0x03,
	ROUT_CMD_BEGIN_SIGN = 0x05,
	ROUT_CMD_LOAD_DATA = 0x07,
	ROUT_CMD_GET_SIG = 0x09,
	ROUT_CMD_ABORT = 0x0b,
	ROUT_CMD_GET_FINGERPRINT = 0x0d,
	ROUT_RSP_ERROR = 0xff,
};

enum rout_err {
	ROUT_ERR_UNKNOWN_CMD = 1,
	ROUT_ERR_BAD_DOMAIN = 2,
	ROUT_ERR_BAD_LENGTH = 3,
	ROUT_ERR_BAD_STATE = 4,
	ROUT_ERR_NO_TOUCH = 5,
	ROUT_ERR_OVERSIZE = 6,
};

static const char *rout_domain_tag(uint8_t domain_id)
{
	switch (domain_id) {
	case ROUT_DOMAIN_ROUTMF03:
		return "ROUTMF03";
	case ROUT_DOMAIN_TUF:
		return "ROUT-TUF-ROOT-V1";
	case ROUT_DOMAIN_POLICY:
		return "ROUT-POLICY-V2";
	default:
		return NULL;
	}
}

/* Build the canonical signing transcript (SPEC.md section 4).
 * out must hold 18 + 1 + 16 + 1 + 8 + 32 = 76 bytes worst case.
 * Returns transcript length, or 0 for an unknown domain. */
static size_t rout_build_transcript(uint8_t domain_id, uint32_t payload_len,
				    const uint8_t payload_sha256[32],
				    uint8_t *out, size_t out_cap)
{
	static const char prefix[] = "ROUT-TKEY-SIGN-V1";
	const char *tag = rout_domain_tag(domain_id);
	size_t pos = 0, tag_len;
	int i;

	if (tag == NULL)
		return 0;
	tag_len = strlen(tag);
	if (out_cap < (sizeof(prefix) - 1) + 1 + tag_len + 1 + 8 + 32)
		return 0;
	memcpy(out + pos, prefix, sizeof(prefix) - 1);
	pos += sizeof(prefix) - 1;
	out[pos++] = 0;
	memcpy(out + pos, tag, tag_len);
	pos += tag_len;
	out[pos++] = 0;
	for (i = 7; i >= 0; i--) /* u64be length */
		out[pos++] = (uint8_t)(((uint64_t)payload_len >> (8 * i)) & 0xff);
	memcpy(out + pos, payload_sha256, 32);
	pos += 32;
	return pos;
}

enum rout_state { ROUT_IDLE, ROUT_RECEIVING, ROUT_READY };

struct rout_session {
	enum rout_state state;
	uint8_t domain_id;
	uint32_t total_len;
	uint32_t received;
	/* SHA-256 state lives in the platform layer; core tracks only
	 * lengths/state so session confusion is testable on host. */
};

static void rout_session_reset(struct rout_session *s)
{
	memset(s, 0, sizeof(*s));
	s->state = ROUT_IDLE;
}

/* Validate BEGIN_SIGN. Returns 0 on success, else enum rout_err.
 * On any error the session is reset (fail closed). */
static int rout_begin_sign(struct rout_session *s, uint8_t domain_id,
			   uint32_t total_len)
{
	if (s->state != ROUT_IDLE) {
		rout_session_reset(s);
		return ROUT_ERR_BAD_STATE;
	}
	if (rout_domain_tag(domain_id) == NULL) {
		rout_session_reset(s);
		return ROUT_ERR_BAD_DOMAIN;
	}
	if (total_len == 0 || total_len > ROUT_MAX_PAYLOAD) {
		rout_session_reset(s);
		return ROUT_ERR_BAD_LENGTH;
	}
	s->state = ROUT_RECEIVING;
	s->domain_id = domain_id;
	s->total_len = total_len;
	s->received = 0;
	return 0;
}

/* Validate one LOAD_DATA chunk before hashing it. */
static int rout_load_data(struct rout_session *s, size_t chunk_len)
{
	if (s->state != ROUT_RECEIVING) {
		rout_session_reset(s);
		return ROUT_ERR_BAD_STATE;
	}
	if (chunk_len == 0 || chunk_len > ROUT_CHUNK_MAX) {
		rout_session_reset(s);
		return ROUT_ERR_BAD_LENGTH;
	}
	if (chunk_len > s->total_len - s->received) {
		rout_session_reset(s);
		return ROUT_ERR_OVERSIZE;
	}
	s->received += (uint32_t)chunk_len;
	if (s->received == s->total_len)
		s->state = ROUT_READY;
	return 0;
}

/* Gate for GET_SIG: READY state and a fresh physical touch are both
 * mandatory. Caller wipes the session after signing exactly once,
 * and also on any error returned here. */
static int rout_get_sig_gate(struct rout_session *s, int touch_present)
{
	if (s->state != ROUT_READY) {
		rout_session_reset(s);
		return ROUT_ERR_BAD_STATE;
	}
	if (!touch_present) {
		rout_session_reset(s);
		return ROUT_ERR_NO_TOUCH;
	}
	return 0;
}

#endif /* ROUT_SIGNER_CORE_H */
