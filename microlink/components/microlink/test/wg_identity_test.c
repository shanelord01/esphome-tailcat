/*
 * Host test for the second local identity in wireguard_lwip (esphome-tailcat).
 * Runs real Noise IK handshakes, cookie replies and a data packet with the reference crypto,
 * against both identities of one responder device, and checks every cross-identity case
 * is refused. Build and run from microlink/components/microlink:
 *
 *   W=components/wireguard_lwip/src; cc -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter \
 *     -Wno-unterminated-string-initialization -Wno-sign-compare \
 *     -Itest/wg_stubs -I$W test/wg_identity_test.c $W/wireguard.c $W/crypto.c \
 *     $W/crypto/refc/blake2s.c $W/crypto/refc/chacha20.c $W/crypto/refc/chacha20poly1305.c \
 *     $W/crypto/refc/poly1305-donna.c $W/crypto/refc/x25519.c -o /tmp/wgid && /tmp/wgid
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wireguard.h"
#include "crypto.h"

/* Platform hooks (wireguard-platform.h) */
static uint32_t now_ms = 1000;
static uint64_t tai = 1;
static bool under_load = false;
uint32_t wireguard_sys_now(void) { return now_ms; }
void wireguard_random_bytes(void *bytes, size_t size) { arc4random_buf(bytes, size); }
void wireguard_tai64n_now(uint8_t *out) {
	uint64_t t = tai++;
	for (int i = 7; i >= 0; i--) { out[i] = (uint8_t)t; t >>= 8; }
	memset(out + 8, 0, 4);
}
void wireguard_set_tai64n_base_seconds(uint64_t s) { (void)s; }
bool wireguard_is_under_load(void) { return under_load; }

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void keypair(uint8_t priv[32], uint8_t pub[32]) {
	wireguard_random_bytes(priv, 32);
	priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
	static const uint8_t base[32] = {9};
	x25519(pub, priv, base, 1);
}

#define MAC1_INIT_LEN (sizeof(struct message_handshake_initiation) - 2 * WIREGUARD_COOKIE_LEN)
#define MAC1_RESP_LEN (sizeof(struct message_handshake_response) - 2 * WIREGUARD_COOKIE_LEN)

/* Which identity of dev does mac1 of msg match? -1 = none, 2 = both (must never happen). */
static int match_identity(struct wireguard_device *dev, const void *msg, size_t len, const uint8_t *mac1) {
	int found = -1;
	for (uint8_t id = 0; id < WIREGUARD_MAX_IDENTITIES; id++) {
		if (wireguard_check_mac1(dev, id, (const uint8_t *)msg, len, mac1)) found = (found == -1) ? id : 2;
	}
	return found;
}

/* Full handshake: ini (initiator device, its peer entry for resp) -> resp. Returns resp's peer or NULL. */
static struct wireguard_peer *handshake(struct wireguard_device *ini, struct wireguard_peer *ini_peer,
                                        struct wireguard_device *resp, int expect_identity) {
	struct message_handshake_initiation init;
	struct message_handshake_response rsp;
	if (!wireguard_create_handshake_initiation(ini, ini_peer, &init)) return NULL;
	int id = match_identity(resp, &init, MAC1_INIT_LEN, init.mac1);
	CHECK(id == expect_identity);
	if (id < 0 || id > 1) return NULL;
	struct wireguard_peer *rp = wireguard_process_initiation_message(resp, (uint8_t)id, &init);
	if (!rp) return NULL;
	CHECK(wireguard_create_handshake_response(resp, rp, &rsp));
	/* The response mac1 is keyed from the initiator's key: check it as wireguardif does, on the
	 * identity of the initiator's peer entry. */
	CHECK(wireguard_check_mac1(ini, ini_peer->identity, (const uint8_t *)&rsp, MAC1_RESP_LEN, rsp.mac1));
	CHECK(wireguard_process_handshake_response(ini, ini_peer, &rsp));
	wireguard_start_session(ini_peer, true);
	wireguard_start_session(rp, false);
	/* Data both ways with the derived keys */
	uint8_t pt[32] = "tailcat and tailscale, one port", ct[48], out[32];
	wireguard_aead_encrypt(ct, pt, sizeof(pt), NULL, 0, ini_peer->curr_keypair.sending_counter,
	                       ini_peer->curr_keypair.sending_key);
	/* A responder keeps the new keys as 'next' until the first packet confirms them (5.4.5) */
	struct wireguard_keypair *kp = rp->curr_keypair.valid ? &rp->curr_keypair : &rp->next_keypair;
	CHECK(kp->valid);
	CHECK(wireguard_decrypt_packet(out, ct, sizeof(ct), 0, kp));
	CHECK(memcmp(out, pt, sizeof(pt)) == 0);
	now_ms += 1000; /* clear the per-peer initiation rate limit */
	return rp;
}

int main(void) {
	wireguard_init();
	static struct wireguard_device R, A, B, C;
	uint8_t r0[32], r0p[32], r1[32], r1p[32], a[32], ap[32], b[32], bp[32], c[32], cp[32];
	uint8_t psk[32];
	keypair(r0, r0p); keypair(r1, r1p); keypair(a, ap); keypair(b, bp); keypair(c, cp);
	wireguard_random_bytes(psk, 32);

	CHECK(wireguard_device_init(&R, r0));
	CHECK(wireguard_device_init(&A, a));
	CHECK(wireguard_device_init(&B, b));
	CHECK(wireguard_device_init(&C, c));

	/* Identity 1 not configured yet: nothing may use it */
	CHECK(!wireguard_identity_valid(&R, 1));
	CHECK(!wireguard_peer_init(&R, peer_alloc(&R), bp, psk, 1));
	CHECK(!wireguard_check_mac1(&R, 1, (const uint8_t *)"x", 1, (const uint8_t *)"0123456789abcdef"));
	CHECK(!wireguard_identity_valid(&R, 2));

	/* Refused: the device key again (mac1 would match both) */
	CHECK(!wireguard_device_set_identity(&R, r0));
	CHECK(!R.second.valid);
	CHECK(wireguard_device_set_identity(&R, r1));
	CHECK(wireguard_identity_valid(&R, 1));
	CHECK(memcmp(R.second.public_key, r1p, 32) == 0);

	/* R: A on identity 0 (tailnet style, no PSK), B on identity 1 with a PSK (Tailcat style),
	 * C's key bound to identity 1 although C addresses identity 0. */
	struct wireguard_peer *Ra = peer_alloc(&R); CHECK(wireguard_peer_init(&R, Ra, ap, NULL, 0));
	struct wireguard_peer *Rb = peer_alloc(&R); CHECK(wireguard_peer_init(&R, Rb, bp, psk, 1));
	struct wireguard_peer *Rc = peer_alloc(&R); CHECK(wireguard_peer_init(&R, Rc, cp, NULL, 1));
	CHECK(Ra->identity == 0 && Rb->identity == 1 && Rc->identity == 1);

	/* Changing identity 1 under live peers is refused */
	uint8_t r2[32], r2p[32]; keypair(r2, r2p);
	CHECK(!wireguard_device_set_identity(&R, r2));
	CHECK(memcmp(R.second.public_key, r1p, 32) == 0);

	/* Initiators: A knows R by its device key, B by identity 1, C by the device key */
	struct wireguard_peer *Ar = peer_alloc(&A); CHECK(wireguard_peer_init(&A, Ar, r0p, NULL, 0));
	struct wireguard_peer *Br = peer_alloc(&B); CHECK(wireguard_peer_init(&B, Br, r1p, psk, 0));
	struct wireguard_peer *Cr = peer_alloc(&C); CHECK(wireguard_peer_init(&C, Cr, r0p, NULL, 0));

	/* 1. Handshake on identity 0 */
	CHECK(handshake(&A, Ar, &R, 0) == Ra);
	/* 2. Handshake on identity 1, with PSK */
	CHECK(handshake(&B, Br, &R, 1) == Rb);

	/* 3. C addresses identity 0, but R binds C's key to identity 1: refused, because R's
	 * precomputed DH for C is on the identity-1 key and the timestamp does not decrypt */
	{
		struct message_handshake_initiation init;
		CHECK(wireguard_create_handshake_initiation(&C, Cr, &init));
		CHECK(match_identity(&R, &init, MAC1_INIT_LEN, init.mac1) == 0);
		CHECK(wireguard_process_initiation_message(&R, 0, &init) == NULL);
		/* Forcing the other identity fails too: DH with the wrong static key */
		CHECK(wireguard_process_initiation_message(&R, 1, &init) == NULL);
		now_ms += 1000;
	}
	/* 4. B's initiation forced through identity 0 is refused (mac1 does not match it either) */
	{
		struct message_handshake_initiation init;
		CHECK(wireguard_create_handshake_initiation(&B, Br, &init));
		CHECK(!wireguard_check_mac1(&R, 0, (const uint8_t *)&init, MAC1_INIT_LEN, init.mac1));
		CHECK(wireguard_process_initiation_message(&R, 0, &init) == NULL);
		CHECK(wireguard_process_initiation_message(&R, 1, &init) == Rb);
		now_ms += 1000;
	}
	/* 5. An initiation to an unknown key matches no identity */
	{
		static struct wireguard_device X;
		uint8_t x[32], xp[32], z[32], zp[32]; keypair(x, xp); keypair(z, zp);
		CHECK(wireguard_device_init(&X, x));
		struct wireguard_peer *Xz = peer_alloc(&X); CHECK(wireguard_peer_init(&X, Xz, zp, NULL, 0));
		struct message_handshake_initiation init;
		CHECK(wireguard_create_handshake_initiation(&X, Xz, &init));
		CHECK(match_identity(&R, &init, MAC1_INIT_LEN, init.mac1) == -1);
	}
	/* 6. R initiates to B on identity 1: B sees R's identity-1 key, and the response mac1 is
	 * keyed from R's identity-1 key (so wireguardif checks it on peer->identity). */
	{
		struct wireguard_peer *Bset = Br; /* B's entry for R */
		struct message_handshake_initiation init;
		struct message_handshake_response rsp;
		CHECK(wireguard_create_handshake_initiation(&R, Rb, &init));
		CHECK(match_identity(&B, &init, MAC1_INIT_LEN, init.mac1) == 0);
		CHECK(wireguard_process_initiation_message(&B, 0, &init) == Bset);
		CHECK(wireguard_create_handshake_response(&B, Bset, &rsp));
		CHECK(wireguard_check_mac1(&R, 1, (const uint8_t *)&rsp, MAC1_RESP_LEN, rsp.mac1));
		CHECK(!wireguard_check_mac1(&R, 0, (const uint8_t *)&rsp, MAC1_RESP_LEN, rsp.mac1));
		CHECK(wireguard_process_handshake_response(&R, Rb, &rsp));
		now_ms += 1000;
	}
	/* 7. Cookie reply under load: B can open one made with identity 1, not with identity 0 */
	{
		struct message_handshake_initiation init;
		struct message_cookie_reply cr;
		CHECK(wireguard_create_handshake_initiation(&B, Br, &init));
		/* wireguardif records the mac1 it sent; the cookie is bound to it */
		memcpy(Br->handshake_mac1, init.mac1, WIREGUARD_COOKIE_LEN);
		Br->handshake_mac1_valid = true;
		uint8_t src[6] = {192, 168, 1, 2, 0xca, 0x6c};
		wireguard_create_cookie_reply(&R, 0, &cr, init.mac1, init.sender, src, sizeof(src));
		CHECK(cr.type == MESSAGE_COOKIE_REPLY);
		CHECK(!wireguard_process_cookie_message(&B, Br, &cr));
		CHECK(Br->handshake_mac1_valid); /* a failed decrypt must not consume it */
		wireguard_create_cookie_reply(&R, 1, &cr, init.mac1, init.sender, src, sizeof(src));
		CHECK(wireguard_process_cookie_message(&B, Br, &cr));
		/* B's next initiation carries mac2 from that cookie: valid from the same source
		 * address only (the cookie secret is the device's, shared by both identities). */
		{
			struct message_handshake_initiation init2;
			const size_t mac2_len = sizeof(init2) - WIREGUARD_COOKIE_LEN;
			CHECK(wireguard_create_handshake_initiation(&B, Br, &init2));
			CHECK(wireguard_check_mac2(&R, (const uint8_t *)&init2, mac2_len, src, sizeof(src), init2.mac2));
			uint8_t other[6] = {192, 168, 1, 3, 0xca, 0x6c};
			CHECK(!wireguard_check_mac2(&R, (const uint8_t *)&init2, mac2_len, other, sizeof(other), init2.mac2));
			now_ms += 1000;
		}
		/* unconfigured identity: nothing to send */
		static struct wireguard_device Q; uint8_t q[32], qp[32]; keypair(q, qp);
		CHECK(wireguard_device_init(&Q, q));
		wireguard_create_cookie_reply(&Q, 1, &cr, init.mac1, init.sender, src, sizeof(src));
		CHECK(cr.type == 0);
	}

	/* 8. A (bound to identity 0) forged towards identity 1: mac1 says identity 0, and forcing
	 * identity 1 fails (A is not an identity-1 peer, and the DH is against the wrong key). */
	{
		struct message_handshake_initiation init;
		CHECK(wireguard_create_handshake_initiation(&A, Ar, &init));
		CHECK(!wireguard_check_mac1(&R, 1, (const uint8_t *)&init, MAC1_INIT_LEN, init.mac1));
		CHECK(wireguard_process_initiation_message(&R, 1, &init) == NULL);
		now_ms += 1000;
	}
	/* 9. set_identity on a device that was never initialised */
	{
		static struct wireguard_device Z;   /* zeroed: valid false */
		CHECK(!wireguard_device_set_identity(&Z, r2));
		CHECK(!Z.second.valid);
	}
	printf(fails ? "%d FAILED\n" : "all passed\n", fails);
	return fails ? 1 : 0;
}
