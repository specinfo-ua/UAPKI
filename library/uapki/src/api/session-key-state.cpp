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

#include "api-json-internal.h"
#include "parson-helper.h"


using namespace std;
using namespace UapkiNS;


//  KEY_STATE: what the selected key needs right now to do its operation. A key that is confirmed by the button of
//  the token ("presence" in KEYS and SELECT_KEY) signs only while the button is pressed; an application asks here
//  before signing and while it waits for the user. A key that needs nothing, and a storage that has no such
//  state, are always ready
int uapki_session_key_state (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    (void)joParams;
    int ret = RET_OK;
    ParsonHelper json;
    string s_keystate;

    CmStorageProxy* storage = context.openedStorage();
    if (!storage) return RET_UAPKI_STORAGE_NOT_OPEN;

    ret = storage->keyGetState(s_keystate);
    if (ret == RET_UAPKI_NOT_SUPPORTED) {
        DO_JSON(json_object_set_string(joResult, "presence", "NONE"));
        DO_JSON(json_object_set_boolean(joResult, "ready", 1));
        return RET_OK;
    }
    if (ret != RET_OK) return ret;

    if (!json.parse(s_keystate.c_str())) {
        SET_ERROR(RET_UAPKI_INVALID_JSON_FORMAT);
    }
    DO_JSON(json_object_set_string(joResult, "presence", json.getString("presence") ? json.getString("presence") : "NONE"));
    if (json.hasValue("buttonPressed", JSONBoolean)) {
        DO_JSON(json_object_set_boolean(joResult, "buttonPressed", json.getBoolean("buttonPressed", false) ? 1 : 0));
    }
    DO_JSON(json_object_set_boolean(joResult, "ready", json.getBoolean("ready", true) ? 1 : 0));

cleanup:
    return ret;
}
