/**
 * @file ml_key_renew.h
 * @brief esphome-tailcat: replaces an expired node key (see ml_key_renew.c)
 */
#pragma once

#include "microlink_internal.h"

/* Call first in a registration. False: don't register now. Either a new key is saved and the
 * instance has to be restarted first, or the candidate could not be saved. */
bool ml_key_renew_before_register(microlink_t *ml);

/* The node key to register with: the candidate while there is one, else the current key. */
const uint8_t *ml_key_renew_priv(const microlink_t *ml);
const uint8_t *ml_key_renew_pub(const microlink_t *ml);

/* The payload and flags of the answer's HEADERS frame: notes the first digit of the HTTP status. */
void ml_key_renew_headers(microlink_t *ml, const uint8_t *p, size_t len, uint8_t flags);

/* The control plane answered NodeKeyExpired. True: a new key is ready for the next attempt.
 * False: it was the answer to a new key, which is dropped. */
bool ml_key_renew_expired(microlink_t *ml);

/* The control plane refused the registration: back to the old key. */
void ml_key_renew_refused(microlink_t *ml);

/* No usable answer. A 4xx status counts as a refusal, otherwise the candidate is sent again.
 * True: refused. */
bool ml_key_renew_unclear(microlink_t *ml);

/* The answer had no error and no login URL. If it shows that the control plane took the candidate
 * (authorized, or waiting for approval with a 2xx status), saves it and asks for a restart.
 * True: refused. */
bool ml_key_renew_answer(microlink_t *ml, bool authorized, bool unauthorized);

/* How long to wait before the next connection: longer, once, after a refused new key. */
uint32_t ml_key_renew_backoff(microlink_t *ml, uint32_t backoff_ms);

/* While connected: true if the expiry date has passed by the clock (Unix time), so the node has to
 * register again. At most once an hour. */
bool ml_key_renew_due(microlink_t *ml, int64_t now_s, uint64_t now_ms);

/* A map shows the current key as valid: a saved candidate is no longer wanted. */
void ml_key_renew_settled(microlink_t *ml);

/* Wipe the candidate from memory. */
void ml_key_renew_drop(microlink_t *ml);
