/*
 * Copyright (c) 2026, The UAPKI Project Authors.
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

#define FILE_MARKER "uapki/api/library-self-test.cpp"

#include "api-json-internal.h"
#include "parson-helper.h"
#include "uapkic.h"


//  SELF_TEST: runs the self-tests of all the algorithms ("run" is true, the default) or only
//  reports their state. An algorithm that was not tested explicitly is tested before its first use.
int uapki_self_test (UapkiNS::Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    (void)context;
    int ret = RET_OK;
    const bool run = ParsonHelper::jsonObjectGetBoolean(joParams, "run", true);
    const size_t count = uapkic_self_test_count();
    JSON_Array* ja_algorithms = nullptr;
    bool passed = true;

    if (run) {
        (void)uapkic_self_test();
    }

    DO_JSON(json_object_set_value(joResult, "algorithms", json_value_init_array()));
    ja_algorithms = json_object_get_array(joResult, "algorithms");
    for (size_t i = 0; i < count; i++) {
        const char* name = nullptr;
        const int state = uapkic_self_test_state(i, &name);
        DO_JSON(json_array_append_value(ja_algorithms, json_value_init_object()));
        JSON_Object* jo_algorithm = json_array_get_object(ja_algorithms, i);
        DO_JSON(json_object_set_string(jo_algorithm, "name", name));
        DO_JSON(json_object_set_string(jo_algorithm, "state",
            (state == UAPKIC_SELF_TEST_PASSED) ? "PASSED" : (state == UAPKIC_SELF_TEST_FAILED) ? "FAILED" : "NOT_RUN"));
        passed = passed && (state == UAPKIC_SELF_TEST_PASSED);
        if (state == UAPKIC_SELF_TEST_FAILED) {
            ret = RET_SELF_TEST_FAIL;
        }
    }
    DO_JSON(json_object_set_boolean(joResult, "passed", passed ? 1 : 0));

cleanup:
    return ret;
}
