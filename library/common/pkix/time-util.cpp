/*
 * Copyright (c) 2021, The UAPKI Project Authors.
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

#define FILE_MARKER "common/pkix/time-util.cpp"

#include "time-util.h"
#include "asn1-utils.h"
#include "macros-internal.h"
#include "uapki-errors.h"
#include "uapki-ns.h"
#ifdef _WIN32
 #include <windows.h>
#else
 #include <unistd.h>
#endif


using namespace std;


static const size_t STIME_FORMAT_INDECES[14] = { 0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18 };


static bool check_valid_ftime (
        const string& fTime
)
{
    return (
        (fTime.length() == 19) &&
        (fTime[4] == '-') &&
        (fTime[7] == '-') &&
        ((fTime[10] == ' ') || (fTime[10] == 'T')) &&
        (fTime[13] == ':') &&
        (fTime[16] == ':')
    );
}

static int two_digits_to_int (
        const char* s
)
{
    return (s[0] - 0x30) * 10 + (s[1] - 0x30);
}   //  two_digits_to_int


namespace TimeUtil {


int ftimeToMtime (
        const string& fTime,
        uint64_t& msTime
)
{
    if (!check_valid_ftime(fTime)) {
        return RET_UAPKI_INVALID_PARAMETER;
    }

    ::tm tm_data;
    tm_data.tm_year = two_digits_to_int(&fTime[0]) * 100;
    tm_data.tm_year += two_digits_to_int(&fTime[2]) - 1900;
    tm_data.tm_mon = two_digits_to_int(&fTime[5]) - 1;
    tm_data.tm_mday = two_digits_to_int(&fTime[8]);
    tm_data.tm_hour = two_digits_to_int(&fTime[11]);
    tm_data.tm_min = two_digits_to_int(&fTime[14]);
    tm_data.tm_sec = two_digits_to_int(&fTime[17]);
    msTime = asn_tm2msec(&tm_data, 0);

    //  A time that does not exist (2030-02-31) becomes another one
    string s_time = fTime;
    s_time[10] = ' ';
    return (mtimeToFtime(msTime) == s_time) ? RET_OK : RET_UAPKI_INVALID_PARAMETER;
}

int ftimeToStime (
        const string& fTime,
        string& sTime
)
{
    if (!check_valid_ftime(fTime)) {
        return RET_UAPKI_INVALID_PARAMETER;
    }

    sTime.resize(14);
    for (size_t i = 0; i < 14; i++) {
        sTime[i] = fTime[STIME_FORMAT_INDECES[i]];
    }
    return RET_OK;
}

string mtimeToFtime (
        const uint64_t msTime,
        const bool isLocal
)
{
    string rv_ftime;
    ::tm tm_data;
    if (asn_msecToTm(&tm_data, msTime, isLocal)) {
        rv_ftime = tmToFtime(tm_data);
    }
    return rv_ftime;
}

uint64_t mtimeNow (void)
{
    return time(nullptr) * 1000;
}

string stimeToFtime (
        const char* sTime
)
{
    string rv_stime;
    if (sTime && (strlen(sTime) > 0)) {
        rv_stime = "YYYY-MM-DD hh:mm:ss";
        for (size_t i = 0; i < 14; i++) {
            rv_stime[STIME_FORMAT_INDECES[i]] = sTime[i];
        }

    }
    return rv_stime;
}

int stimeToMtime (
        const string& sTime,
        uint64_t& msTime
)
{
    if (sTime.length() != 14) return RET_UAPKI_INVALID_PARAMETER;

    ::tm tm_data;
    tm_data.tm_year = two_digits_to_int(&sTime[0]) * 100;
    tm_data.tm_year += two_digits_to_int(&sTime[2]) - 1900;
    tm_data.tm_mon = two_digits_to_int(&sTime[4]) - 1;
    tm_data.tm_mday = two_digits_to_int(&sTime[6]);
    tm_data.tm_hour = two_digits_to_int(&sTime[8]);
    tm_data.tm_min = two_digits_to_int(&sTime[10]);
    tm_data.tm_sec = two_digits_to_int(&sTime[12]);
    msTime = asn_tm2msec(&tm_data, 0);
    return RET_OK;
}

string tmToFtime (
        const ::tm& tmData
)
{
    string rv_ftime;
    rv_ftime.resize(24);
    strftime((char*)rv_ftime.data(), 23, "%Y-%m-%d %H:%M:%S", &tmData);
    rv_ftime.resize(19);
    return rv_ftime;
}

int xsdToMtime (
        const string& xsdTime,
        uint64_t& msTime
)
{
    static const char* FORMAT = "dddd-dd-ddTdd:dd:dd";
    static const size_t LEN = 19;
    if (xsdTime.size() < LEN) return RET_UAPKI_INVALID_PARAMETER;
    for (size_t i = 0; i < LEN; i++) {
        const bool is_digit = (xsdTime[i] >= '0') && (xsdTime[i] <= '9');
        if ((FORMAT[i] == 'd') ? !is_digit : (xsdTime[i] != FORMAT[i])) return RET_UAPKI_INVALID_PARAMETER;
    }
    int64_t y = two_digits_to_int(&xsdTime[0]) * 100 + two_digits_to_int(&xsdTime[2]);
    const int64_t mo = two_digits_to_int(&xsdTime[5]), d = two_digits_to_int(&xsdTime[8]);
    const int64_t h = two_digits_to_int(&xsdTime[11]), mi = two_digits_to_int(&xsdTime[14]), s = two_digits_to_int(&xsdTime[17]);
    if ((y < 1970) || (mo < 1) || (mo > 12) || (d < 1) || (h > 23) || (mi > 59) || (s > 59)) return RET_UAPKI_INVALID_PARAMETER;
    static const int64_t DAYS[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    const bool is_leap = ((y % 4) == 0) && (((y % 100) != 0) || ((y % 400) == 0));
    if (d > DAYS[mo - 1] + (((mo == 2) && is_leap) ? 1 : 0)) return RET_UAPKI_INVALID_PARAMETER;

    //  A fraction of a second is dropped
    size_t pos = LEN;
    if ((pos < xsdTime.size()) && (xsdTime[pos] == '.')) {
        const size_t end = xsdTime.find_first_not_of("0123456789", pos + 1);
        if (end == pos + 1) return RET_UAPKI_INVALID_PARAMETER;
        pos = (end == string::npos) ? xsdTime.size() : end;
    }
    int64_t offset = 0;
    const string zone = xsdTime.substr(pos);
    if (!zone.empty() && (zone != "Z")) {
        if (
            (zone.size() != 6) || ((zone[0] != '+') && (zone[0] != '-')) || (zone[3] != ':') ||
            (string("1234567890").find(zone[1]) == string::npos) || (string("1234567890").find(zone[2]) == string::npos) ||
            (string("1234567890").find(zone[4]) == string::npos) || (string("1234567890").find(zone[5]) == string::npos)
        ) return RET_UAPKI_INVALID_PARAMETER;
        offset = (int64_t)(two_digits_to_int(&zone[1]) * 60 + two_digits_to_int(&zone[4])) * 60;
        if (zone[0] == '-') offset = -offset;
    }

    //  Days from 1970-01-01 (the civil calendar)
    y -= (mo <= 2) ? 1 : 0;
    const int64_t era = y / 400;
    const int64_t yoe = y - era * 400;
    const int64_t doy = (153 * (mo + ((mo > 2) ? -3 : 9)) + 2) / 5 + d - 1;
    const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = era * 146097 + doe - 719468;
    const int64_t seconds = ((days * 24 + h) * 60 + mi) * 60 + s - offset;
    if (seconds < 0) return RET_UAPKI_INVALID_PARAMETER;
    msTime = (uint64_t)seconds * 1000;
    return RET_OK;
}

string mtimeToXsd (
        const uint64_t msTime
)
{
    string rv = mtimeToFtime(msTime);
    if (rv.size() > 10) rv[10] = 'T';
    return rv + "Z";
}

void msSleep (
        const uint32_t ms
)
{
#ifdef _WIN32
    Sleep(ms);
#else
    usleep(ms * 1000);
#endif
}


}   //  end namespace TimeUtil
