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
 
#define FILE_MARKER "uapkic/uapkic.c"

#include "uapkic.h"
#include "drbg-internal.h"
#include "ec-internal.h"
#include "stacktrace.h"
#include "self-test-internal.h"
#include "macros-internal.h"


static int initialized = 0;

int uapkic_init(const char** version, uint32_t* self_test_status)
{
	int ret = RET_OK;

	if (version) {
		*version = uapkic_version();
	}

	if (self_test_status) {
		*self_test_status = uapkic_self_test();
	}

	/* Стан помилки самотестування: ініціалізації немає, також без self_test_status */
	if (uapkic_self_test_failed()) {
		SET_ERROR(RET_SELF_TEST_FAIL);
	}

	if (initialized == 0) {
		DO(drbg_init());
		initialized = 1;
	}

cleanup:
	return ret;
}

void uapkic_deinit(void)
{
	drbg_deinit();
	self_test_reset();
	ec_params_free_default();
	stacktrace_finalize();
	initialized = 0;
}

const char* uapkic_version(void)
{
	return UAPKIC_VERSION_STRING;
}

void uapkic_free(void* ptr)
{
	if (ptr != NULL) {
		free(ptr);
	}
}
