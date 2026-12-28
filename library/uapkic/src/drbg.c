/*
 * Copyright 2026 The UAPKI Project Authors.
 * 
 * Redistribution and use in source and binary forms, with or without 
 * modification, are permitted provided that the following conditions are 
 * met:
 * 
 * 1. Redistributions of source code must retain the above copyright 
 * notice, this list of conditions and the following disclaimer.
 * 
 * 2. Redistributions in binary form must reproduce the above copyright 
 * notice, this list of conditions and the following disclaimer in the 
 * documentation and/or other materials provided with the distribution.
 * 
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS 
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED 
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A 
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT 
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED 
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR 
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF 
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING 
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS 
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#define FILE_MARKER "uapkic/drbg.c"

#include <string.h>
#include <stdlib.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include "drbg.h"
#include "drbg-internal.h"
#include "self-test-internal.h"
#include "pthread-internal.h"
#include "entropy-internal.h"
#include "macros-internal.h"
#include "byte-array-internal.h"

#include "hmac.h"

typedef struct {
	ByteArray* key;
	ByteArray* v;
	HmacCtx* hmac_ctx;
	size_t reseed_counter;
#ifndef _WIN32
	pid_t pid;                  //  process that instantiated or reseeded the state, see fork()
#endif
} DrbgCtx;

//  The only instance: used by all library code. The self-test works with its own state
static DrbgCtx drbg_global;
static pthread_mutex_t drbg_mutex = PTHREAD_MUTEX_INITIALIZER;

//  Reseed interval (number of generate requests), SP 800-90A allows up to 2^48
#define DRBG_RESEED_INTERVAL    1000000
//  Max bytes per generate request: 2^19 bits (SP 800-90A Rev. 1, Table 2)
#define DRBG_MAX_REQUEST_LEN    (1 << 16)

static const uint8_t _separator0 = 0x00;
static const uint8_t _separator1 = 0x01;

static const ByteArray separator0 = { (uint8_t*)&_separator0, sizeof(_separator0) };
static const ByteArray separator1 = { (uint8_t*)&_separator1, sizeof(_separator1) };

//  Functions with DrbgCtx do not lock drbg_mutex, the caller holds it

static void drbg_uninstantiate(DrbgCtx* ctx)
{
	hmac_free(ctx->hmac_ctx);
	ctx->hmac_ctx = NULL;
	ba_free_private(ctx->key);
	ctx->key = NULL;
	ba_free_private(ctx->v);
	ctx->v = NULL;
	ctx->reseed_counter = 0;
}

static bool drbg_is_instantiated(const DrbgCtx* ctx)
{
	return (ctx->key != NULL) && (ctx->v != NULL) && (ctx->hmac_ctx != NULL);
}

static int drbg_update(DrbgCtx* ctx, const ByteArray *provided_data)
{
	int ret = RET_OK;
	ByteArray* tmp = NULL;

	DO(hmac_init(ctx->hmac_ctx, ctx->key));
	DO(hmac_update(ctx->hmac_ctx, ctx->v));
	DO(hmac_update(ctx->hmac_ctx, &separator0));

	if (provided_data != NULL) {
		DO(hmac_update(ctx->hmac_ctx, provided_data));
	}

	DO(hmac_final(ctx->hmac_ctx, &tmp));
	ba_free_private(ctx->key);
	ctx->key = tmp;
	tmp = NULL;

	DO(hmac_init(ctx->hmac_ctx, ctx->key));
	DO(hmac_update(ctx->hmac_ctx, ctx->v));
	DO(hmac_final(ctx->hmac_ctx, &tmp));
	ba_free_private(ctx->v);
	ctx->v = tmp;
	tmp = NULL;

	if (provided_data == NULL) {
		goto cleanup;
	}

	DO(hmac_init(ctx->hmac_ctx, ctx->key));
	DO(hmac_update(ctx->hmac_ctx, ctx->v));
	DO(hmac_update(ctx->hmac_ctx, &separator1));
	DO(hmac_update(ctx->hmac_ctx, provided_data));

	DO(hmac_final(ctx->hmac_ctx, &tmp));
	ba_free_private(ctx->key);
	ctx->key = tmp;
	tmp = NULL;

	DO(hmac_init(ctx->hmac_ctx, ctx->key));
	DO(hmac_update(ctx->hmac_ctx, ctx->v));
	DO(hmac_final(ctx->hmac_ctx, &tmp));
	ba_free_private(ctx->v);
	ctx->v = tmp;
	tmp = NULL;

cleanup:
	return ret;
}

//  Instantiate with the given entropy. Fixed entropy is used only by the self-test, so not exported
static int drbg_instantiate(DrbgCtx* ctx, const ByteArray *entropy)
{
	int ret = RET_OK;

	drbg_uninstantiate(ctx);

	CHECK_NOT_NULL(ctx->hmac_ctx = hmac_alloc(HASH_ALG_SHA512));
	CHECK_NOT_NULL(ctx->key = ba_alloc_by_len(64));
	CHECK_NOT_NULL(ctx->v = ba_alloc_by_len(64));

	memset(ctx->key->buf, 0x00, ctx->key->len);
	memset(ctx->v->buf, 0x01, ctx->v->len);

	DO(drbg_update(ctx, entropy));
	ctx->reseed_counter = 1;
#ifndef _WIN32
	ctx->pid = getpid();
#endif

cleanup:
	if (ret != RET_OK) {
		drbg_uninstantiate(ctx);
	}
	return ret;
}

static int drbg_instantiate_from_entropy_source(DrbgCtx* ctx)
{
	int ret = RET_OK;
	ByteArray *entropy = NULL;

	DO(entropy_get(&entropy));

	DO(drbg_instantiate(ctx, entropy));

cleanup:
	ba_free_private(entropy);
	return ret;
}

static int drbg_reseed_internal(DrbgCtx* ctx, const ByteArray* seed_material)
{
	int ret = RET_OK;

	DO(drbg_update(ctx, seed_material));

	ctx->reseed_counter = 1;

cleanup:
	return ret;
}

//  SP 800-90A Rev. 1, 10.1.2.4: seed_material = entropy_input || additional_input
static int drbg_reseed_from_entropy_source(DrbgCtx* ctx, const ByteArray* additional_input)
{
	int ret = RET_OK;
	ByteArray* entropy = NULL;
	ByteArray* seed_material = NULL;

	DO(entropy_get(&entropy));
	if (additional_input != NULL) {
		CHECK_NOT_NULL(seed_material = ba_join(entropy, additional_input));
	}
	DO(drbg_reseed_internal(ctx, (seed_material != NULL) ? seed_material : entropy));
#ifndef _WIN32
	ctx->pid = getpid();
#endif

cleanup:
	ba_free_private(seed_material);
	ba_free_private(entropy);
	return ret;
}

//  One generate request, outlen <= DRBG_MAX_REQUEST_LEN
static int drbg_generate(DrbgCtx* ctx, uint8_t* bufptr, size_t outlen)
{
	int ret = RET_OK;
	size_t current_len;
	ByteArray* tmp = NULL;

	if (!drbg_is_instantiated(ctx)) {
		DO(drbg_instantiate_from_entropy_source(ctx));
	}

	if (ctx->reseed_counter > DRBG_RESEED_INTERVAL) {
		DO(drbg_reseed_from_entropy_source(ctx, NULL));
	}
#ifndef _WIN32
	else if (ctx->pid != getpid()) {
		//  Child after fork() has a copy of the parent state: reseed, otherwise both produce the same output
		DO(drbg_reseed_from_entropy_source(ctx, NULL));
	}
#endif

	ctx->reseed_counter++;

	while (outlen > 0) {
		DO(hmac_init(ctx->hmac_ctx, ctx->key));
		DO(hmac_update(ctx->hmac_ctx, ctx->v));
		DO(hmac_final(ctx->hmac_ctx, &tmp));
		ba_free_private(ctx->v);
		ctx->v = tmp;
		tmp = NULL;

		current_len = (ctx->v->len > outlen) ? outlen : ctx->v->len;
		memcpy(bufptr, ctx->v->buf, current_len);

		bufptr += current_len;
		outlen -= current_len;
	}

	DO(drbg_update(ctx, NULL));

cleanup:
	return ret;
}

int drbg_init(void)
{
	int ret = RET_OK;

	DO(self_test_require(SELF_TEST_ID_DRBG));

	pthread_mutex_lock(&drbg_mutex);
	ret = drbg_instantiate_from_entropy_source(&drbg_global);
	pthread_mutex_unlock(&drbg_mutex);

cleanup:
	return ret;
}

//  Wipes and releases the state; it is instantiated again on the next use
void drbg_deinit(void)
{
	pthread_mutex_lock(&drbg_mutex);
	drbg_uninstantiate(&drbg_global);
	pthread_mutex_unlock(&drbg_mutex);
}

int drbg_random(ByteArray* random)
{
	int ret = RET_OK;
	size_t off, len;

	CHECK_PARAM(random != NULL);
	DO(self_test_require(SELF_TEST_ID_DRBG));

	pthread_mutex_lock(&drbg_mutex);
	for (off = 0; (off < random->len) && (ret == RET_OK); off += len) {
		len = random->len - off;
		if (len > DRBG_MAX_REQUEST_LEN) {
			len = DRBG_MAX_REQUEST_LEN;
		}
		ret = drbg_generate(&drbg_global, random->buf + off, len);
	}
	pthread_mutex_unlock(&drbg_mutex);

cleanup:
	return ret;
}

int drbg_reseed(const ByteArray* additional_input)
{
	int ret = RET_OK;

	DO(self_test_require(SELF_TEST_ID_DRBG));

	pthread_mutex_lock(&drbg_mutex);
	if (!drbg_is_instantiated(&drbg_global)) {
		ret = drbg_instantiate_from_entropy_source(&drbg_global);
	}
	if (ret == RET_OK) {
		ret = drbg_reseed_from_entropy_source(&drbg_global, additional_input);
	}
	pthread_mutex_unlock(&drbg_mutex);

cleanup:
	return ret;
}

#include "self-test/drbg.inc"
