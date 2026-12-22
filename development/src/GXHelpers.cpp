// --------------------------------------------------------------------------
// Gurux Ltd
//
// Copyright (c) Gurux Ltd.
//
// This file is part of Gurux Device Framework.
//
// Commit: $Format:%H$
// Date:   $Format:%cI$
//
// This software is available under either of the following licenses:
//
// 1. GNU General Public License, version 2 only (GPL-2.0-only).
//    See the LICENSE file included with this distribution.
//
// 2. A commercial license granted by Gurux Ltd under a separate written
//    agreement. Use under this option requires a valid commercial license
//    and is governed by the terms of that agreement.
//
// If you have not obtained a commercial license from Gurux Ltd,
// use of this software is governed by GPL-2.0-only.
//
// Commercial licensing: https://www.gurux.fi/
//
// SPDX-License-Identifier: GPL-2.0-only OR LicenseRef-Gurux-Commercial
// --------------------------------------------------------------------------

#include <fstream>
#include <algorithm>
#include <functional>

#if defined(_WIN32) || defined(_WIN64)//Windows
#include <direct.h>
#endif
#if defined(__linux__)
#include <sys/stat.h>
#endif

#include "../include/GXDate.h"
#include "../include/GXTime.h"
#include "../include/GXHelpers.h"
#include "../include/GXDLMSTranslatorStructure.h"
#include "../include/GXDLMSClient.h"

/**
    * Get array from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * index
    *            starting index.
    * Returns  CGXDLMSVariant array.
    */
static int GetArray(CGXDLMSSettings* settings, CGXByteBuffer& buff, CGXDataInfo& info, int index, CGXDLMSVariant& value)
{
    int ret;
    unsigned long cnt = 0;
    CGXDataInfo info2;
    CGXDLMSVariant tmp;
    if (info.GetCount() == 0)
    {
        if ((ret = GXHelpers::GetObjectCount(buff, cnt)) != 0)
        {
            return ret;
        }
        info.SetCount(cnt);
        value.Arr.reserve(cnt);
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((unsigned long)info.GetCount(), 2, tmp);
        info.GetXml()->AppendStartTag(DATA_TYPE_OFFSET | info.GetType(), "Qty", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    int size = buff.GetSize() - buff.GetPosition();
    if (info.GetCount() != 0 && size < 1)
    {
        info.SetComplete(false);
        return 0;
    }
    int startIndex = index;
    value.vt = DLMS_DATA_TYPE_ARRAY;
    // Position where last row was found. Cache uses this info.
    int pos = info.GetIndex();
    for (; pos != info.GetCount(); ++pos)
    {
        info2.Clear();
        info2.SetDepth(info.GetDepth() + 1);
        tmp.Clear();
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        info2.SetXml(info.GetXml());
#endif //DLMS_IGNORE_XML_TRANSLATOR
        if ((ret = GXHelpers::GetData(settings, buff, info2, tmp)) != 0)
        {
            return ret;
        }
        if (!info2.IsComplete())
        {
            buff.SetPosition(startIndex);
            info.SetComplete(false);
            break;
        }
        else
        {
            if (info2.GetCount() == info2.GetIndex())
            {
                startIndex = buff.GetPosition();
                value.Arr.push_back(tmp);
            }
        }
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        info.GetXml()->AppendEndTag(DATA_TYPE_OFFSET + info.GetType());
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    info.SetIndex(pos);
    return 0;
}

/**
    * Get time from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  Parsed time.
    */
static int GetTime(CGXByteBuffer& buff,
    CGXDataInfo& info,
    CGXDLMSVariant& value)
{
    int ms, ret;
    unsigned char hour, minute, second, ch;
    if (buff.GetSize() - buff.GetPosition() < 4)
    {
        // If there is not enough data available.
        info.SetComplete(false);
        return 0;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    std::string str;
    if (info.GetXml() != NULL)
    {
        str = buff.ToHexString(buff.GetPosition(), 4, false);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR

    // Get time.
    if ((ret = buff.GetUInt8(&hour)) != 0)
    {
        return ret;
    }
    if ((ret = buff.GetUInt8(&minute)) != 0)
    {
        return ret;
    }
    if ((ret = buff.GetUInt8(&second)) != 0)
    {
        return ret;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch != 0xFF)
    {
        ms = 10 * ch;
    }
    else
    {
        ms = -1;
    }
    CGXTime dt(hour, minute, second, ms);
    value = dt;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        info.GetXml()->AppendComment(dt.ToString());
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get date from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  Parsed date.
    */
static int GetDate(CGXByteBuffer& buff,
    CGXDataInfo& info,
    CGXDLMSVariant& value)
{
    unsigned short year;
    int ret;
    unsigned char ch, month, day;
    if (buff.GetSize() - buff.GetPosition() < 5)
    {
        // If there is not enough data available.
        info.SetComplete(false);
        return 0;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    std::string str;
    if (info.GetXml() != NULL)
    {
        str = buff.ToHexString(buff.GetPosition(), 5, false);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    // Get year.
    if ((ret = buff.GetUInt16(&year)) != 0)
    {
        return ret;
    }
    // Get month
    if ((ret = buff.GetUInt8(&month)) != 0)
    {
        return ret;
    }
    int extra = DATE_TIME_EXTRA_INFO_NONE;
    if (month == 0xFE)
    {
        //Daylight savings begin.
        month = 1;
        extra |= DATE_TIME_EXTRA_INFO_DST_BEGIN;
    }
    else if (month == 0xFD)
    {
        // Daylight savings end.
        month = 1;
        extra |= DATE_TIME_EXTRA_INFO_DST_END;
    }
    // Get day
    if ((ret = buff.GetUInt8(&day)) != 0)
    {
        return ret;
    }
    if (day == 0xFD)
    {
        // 2nd last day of month.
        day = 1;
        extra |= DATE_TIME_EXTRA_INFO_LAST_DAY2;
    }
    else if (day == 0xFE)
    {
        //Last day of month
        day = 1;
        extra |= DATE_TIME_EXTRA_INFO_LAST_DAY;
    }
    CGXDate dt(year, month, day);
    dt.SetExtra((DATE_TIME_EXTRA_INFO)(extra));
    // Skip week day
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    if (ch == 0xFF)
    {
        dt.SetSkip((DATETIME_SKIPS)(dt.GetSkip() | DATETIME_SKIPS_DAYOFWEEK));
    }
    value = dt;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        info.GetXml()->AppendComment(dt.ToString());
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
* Get date and time from DLMS data.
*
* buff
*            Received DLMS data.
* info
*            Data info.
* Returns  Parsed date and time.
*/
static int GetDateTime(CGXDLMSSettings* settings,
    CGXByteBuffer& buff,
    CGXDataInfo& info,
    CGXDLMSVariant& value)
{
    DATETIME_SKIPS skip = DATETIME_SKIPS_NONE;
    struct tm tm = {};
    unsigned short year;
    short deviation;
    int ret, ms, status;
    unsigned char ch;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 12)
    {
        info.SetComplete(false);
        return 0;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    std::string str;
    if (info.GetXml() != NULL)
    {
        str = buff.ToHexString(buff.GetPosition(), 12, false);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    // Get year.
    if ((ret = buff.GetUInt16(&year)) != 0)
    {
        return ret;
    }
    tm.tm_year = year;
    // Get month
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    tm.tm_mon = ch;
    // Get day
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    tm.tm_mday = ch;
    // Skip week day
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    tm.tm_wday = ch;
    // Get time.
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    tm.tm_hour = ch;
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    tm.tm_min = ch;
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    tm.tm_sec = ch;
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    ms = ch;
    if (ms != 0xFF)
    {
        ms *= 10;
    }
    else
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_MS);
        ms = 0;
    }
    if ((ret = buff.GetInt16(&deviation)) != 0)
    {
        return ret;
    }
    //0x8000 == -32768
    if (settings != NULL && settings->GetUseUtc2NormalTime() && deviation != -32768)
    {
        deviation = -deviation;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    status = ch;
    CGXDateTime dt;
    if (status == 0xFF)
    {
        status = 0;
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_STATUS);
    }
    if (settings != NULL)
    {
        dt.SetUseUtc2NormalTime(settings->GetUseUtc2NormalTime());
    }
    dt.SetStatus((DLMS_CLOCK_STATUS)status);
    if (year < 1 || year == 0xFFFF)
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_YEAR);
        tm.tm_year = 0;
    }
    else
    {
        tm.tm_year -= 1900;
    }
    if (tm.tm_wday < 0 || tm.tm_wday > 7)
    {
        tm.tm_wday = 0;
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_DAYOFWEEK);
    }
    if (tm.tm_mon == 0xFE)
    {
        //Daylight savings begin.
        tm.tm_mon = 0;
        dt.SetExtra((DATE_TIME_EXTRA_INFO)(dt.GetExtra() | DATE_TIME_EXTRA_INFO_DST_BEGIN));
    }
    else if (tm.tm_mon == 0xFD)
    {
        // Daylight savings end.
        tm.tm_mon = 0;
        dt.SetExtra((DATE_TIME_EXTRA_INFO)(dt.GetExtra() | DATE_TIME_EXTRA_INFO_DST_END));
    }
    else if (tm.tm_mon < 1 || tm.tm_mon > 12)
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_MONTH);
        tm.tm_mon = 0;
    }
    else
    {
        tm.tm_mon -= 1;
    }
    if (tm.tm_mday == 0xFD)
    {
        // 2nd last day of month.
        tm.tm_mday = 1;
        dt.SetExtra((DATE_TIME_EXTRA_INFO)(dt.GetExtra() | DATE_TIME_EXTRA_INFO_LAST_DAY2));
    }
    else if (tm.tm_mday == 0xFE)
    {
        //Last day of month
        tm.tm_mday = 1;
        dt.SetExtra((DATE_TIME_EXTRA_INFO)(dt.GetExtra() | DATE_TIME_EXTRA_INFO_LAST_DAY));
    }
    else if (tm.tm_mday < 1 || tm.tm_mday > 31)
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_DAY);
        tm.tm_mday = 1;
    }
    if (tm.tm_hour < 0 || tm.tm_hour > 24)
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_HOUR);
        tm.tm_hour = 0;
    }
    if (tm.tm_min < 0 || tm.tm_min > 60)
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_MINUTE);
        tm.tm_min = 0;
    }
    if (tm.tm_sec < 0 || tm.tm_sec > 60)
    {
        skip = (DATETIME_SKIPS)(skip | DATETIME_SKIPS_SECOND);
        tm.tm_sec = 0;
    }
    // If ms is Zero it's skipped.
    if (ms < 1 || ms > 1000)
    {
        ms = 0;
    }
    tm.tm_isdst = (status & DLMS_CLOCK_STATUS_DAYLIGHT_SAVE_ACTIVE) != 0;
    dt.SetValue(tm);
    dt.SetDeviation(deviation);
    dt.SetSkip(skip);
    value = dt;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        info.GetXml()->AppendComment(dt.ToString());
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
* Get double value from DLMS data.
*
* buff
*            Received DLMS data.
* info
*            Data info.
* Returns  Parsed double value.
*/
static int GetDouble(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 8)
    {
        info.SetComplete(false);
        return 0;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    std::string str;
    if (info.GetXml() != NULL)
    {
        str = buff.ToHexString(buff.GetPosition(), 8, false);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    value.vt = DLMS_DATA_TYPE_FLOAT64;
    int ret = buff.GetDouble(&value.dblVal);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        if (info.GetXml()->GetComments())
        {
            info.GetXml()->AppendComment(value.ToString());
        }
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return ret;
}

/**
    * Get float value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  Parsed float value.
    */
static int GetFloat(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 4)
    {
        info.SetComplete(false);
        return 0;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    std::string str;
    if (info.GetXml() != NULL)
    {
        str = buff.ToHexString(buff.GetPosition(), 4, false);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    value.vt = DLMS_DATA_TYPE_FLOAT32;
    int ret = buff.GetFloat(&value.fltVal);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        if (info.GetXml()->GetComments())
        {
            info.GetXml()->AppendComment(value.ToString());
        }
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return ret;
}

/**
    * Get enumeration value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed enumeration value.
    */
static int GetEnum(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    unsigned char ch;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 1)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    value = ch;
    value.vt = DLMS_DATA_TYPE_ENUM;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((long)ch, 2, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get UInt64 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed UInt64 value.
    */
static int GetUInt64(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    GXUInt64 val;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 8)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt64(&val)) != 0)
    {
        return ret;
    }
    value = val;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex(val, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get Int64 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed Int64 value.
    */
static int GetInt64(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    GXInt64 val;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 8)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetInt64(&val)) != 0)
    {
        return ret;
    }
    value = val;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex(val, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get UInt16 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed UInt16 value.
    */
static int GetUInt16(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    unsigned short val;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 2)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt16(&val)) != 0)
    {
        return ret;
    }
    value = val;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((long)val, 4, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get UInt8 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed UInt8 value.
    */
static int GetUInt8(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    unsigned char val;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 1)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt8(&val)) != 0)
    {
        return ret;
    }
    value = val;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((long)val, 2, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get Int16 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed Int16 value.
    */
static int GetInt16(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    short val;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 2)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetInt16(&val)) != 0)
    {
        return ret;
    }
    value = val;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((long)val, 4, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get Int8 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed Int8 value.
    */
static int GetInt8(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    char val;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 1)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt8((unsigned char*)&val)) != 0)
    {
        return ret;
    }
    value = val;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((long)val, 2, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
* Get BCD value from DLMS data.
*
* buff
*            Received DLMS data.
* info
*            Data info.
* Returns  parsed BCD value.
*/
static int GetBcd(CGXByteBuffer& buff, CGXDataInfo& info, bool /*knownType*/, CGXDLMSVariant& value)
{
    unsigned char ch;
    // If there is not enough data available.
    if (buff.GetUInt8(&ch) != 0)
    {
        info.SetComplete(false);
        return 0;
    }
    value = ch;
    value.vt = DLMS_DATA_TYPE_BINARY_CODED_DESIMAL;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string tmp;
        info.GetXml()->IntegerToHex((long)ch, 2, tmp);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", tmp);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

int GXHelpers::GetObjectCount(CGXByteBuffer& data,
    unsigned long& count)
{
    int ret;
    unsigned char cnt;
    if ((ret = data.GetUInt8(&cnt)) != 0)
    {
        return ret;
    }
    if (cnt > 0x80)
    {
        if (cnt == 0x81)
        {
            if ((ret = data.GetUInt8(&cnt)) != 0)
            {
                return ret;
            }
            count = cnt;
            return DLMS_ERROR_CODE_OK;
        }
        else if (cnt == 0x82)
        {
            unsigned short tmp;
            if ((ret = data.GetUInt16(&tmp)) != 0)
            {
                return ret;
            }
            count = tmp;
            return DLMS_ERROR_CODE_OK;
        }
        else if (cnt == 0x84)
        {
            unsigned long tmp;
            if ((ret = data.GetUInt32(&tmp)) != 0)
            {
                return ret;
            }
            count = tmp;
            return DLMS_ERROR_CODE_OK;
        }
        else
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
    }
    count = cnt;
    return DLMS_ERROR_CODE_OK;
}

unsigned char GXHelpers::GetObjectCountSizeInBytes(unsigned long count)
{
    if (count < 0x80)
    {
        return 1;
    }
    else if (count < 0x100)
    {
        return 2;
    }
    else if (count < 0x10000)
    {
        return 3;
    }
    else
    {
        return 5;
    }
}

int GXHelpers::SetObjectCount(unsigned long count, CGXByteBuffer& buff)
{
    if (count < 0x80)
    {
        return buff.SetUInt8((unsigned char)count);
    }
    if (count < 0x100)
    {
        buff.SetUInt8(0x81);
        return buff.SetUInt8((unsigned char)count);
    }
    if (count < 0x10000)
    {
        buff.SetUInt8(0x82);
        return buff.SetUInt16((unsigned short)count);
    }
    buff.SetUInt8(0x84);
    return buff.SetUInt32(count);
}

std::vector< std::string > GXHelpers::Split(
    std::string& s,
    char separator)
{
    std::vector< std::string > items;
    int last = 0;
    int pos = -1;
    while ((pos = (int)s.find(separator, pos + 1)) != -1)
    {
        std::string str;
        str.append(s, last, pos - last);
        items.push_back(str);
        last = pos + 1;
    }
    int len = (int)s.length();
    if (last == 0 || last != len)
    {
        std::string str;
        str.append(s, last, pos);
        items.push_back(str);
    }
    return items;
}

std::vector< std::string > GXHelpers::Split(
    std::string& s,
    std::string separators,
    bool ignoreEmpty)
{
    std::vector< std::string > items;
    int last = 0;
    int pos = -1;
    while ((pos = (int)s.find_first_of(separators, pos + 1)) != -1)
    {
        if (!ignoreEmpty || pos - last != 0)
        {
            std::string str;
            str.append(s, last, pos - last);
            items.push_back(str);
        }
        last = pos + 1;
    }
    int len = (int)s.length();
    if (!ignoreEmpty || len - last != 0)
    {
        std::string str;
        str.append(s, last, len - last);
        items.push_back(str);
    }
    return items;
}

void GXHelpers::Replace(std::string& str, std::string oldString, std::string newString)
{
    int index;
    int len = (int)oldString.length();
    while ((index = (int)str.rfind(oldString)) != -1)
    {
        str.replace(index, len, newString);
    }
}

bool GXHelpers::EndsWith(const std::string& value, const std::string& ending)
{
    if (ending.size() > value.size())
    {
        return false;
    }
    return std::equal(ending.rbegin(), ending.rend(), value.rbegin());
}

static bool IsNotSpace(unsigned char ch)
{
    return !std::isspace(ch);
}

std::string& GXHelpers::ltrim(std::string& s)
{
    s.erase(s.begin(),
        std::find_if(s.begin(), s.end(), IsNotSpace));
    return s;
}

std::string& GXHelpers::rtrim(std::string& s)
{
    s.erase(std::find_if(s.rbegin(), s.rend(), IsNotSpace).base(), s.end());
    return s;
}

std::string& GXHelpers::Trim(std::string& s)
{
    return ltrim(rtrim(s));
}

std::string GXHelpers::BytesToHex(const unsigned char* pBytes, int count)
{
    return BytesToHex(pBytes, count, ' ');
}

std::string GXHelpers::BytesToHex(const unsigned char* pBytes, int count, char addSpaces)
{
    const char hexArray[] = { '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F' };
    std::string hexChars(addSpaces ? 3 * count : 2 * count, 0);
    int tmp;
    int index = 0;
    for (int pos = 0; pos != count; ++pos)
    {
        tmp = pBytes[pos] & 0xFF;
        hexChars[index++] = hexArray[tmp >> 4];
        hexChars[index++] = hexArray[tmp & 0x0F];
        if (addSpaces)
        {
            hexChars[index++] = ' ';
        }
    }
    //Remove last separator.
    if (addSpaces && count != 0)
    {
        hexChars.resize(hexChars.size() - 1);
    }
    return hexChars;
}
/**
* Get UTF string value from DLMS data.
*
* buff
*            Received DLMS data.
* info
*            Data info.
* Returns  parsed UTF string value.
*/
static int GetUtfString(CGXByteBuffer& buff, CGXDataInfo& info, bool knownType, CGXDLMSVariant& value)
{
    int ret;
    unsigned long len = 0;
    char* tmp;
    if (knownType)
    {
        len = buff.GetSize();
    }
    else
    {
        if ((ret = GXHelpers::GetObjectCount(buff, len)) != 0)
        {
            return ret;
        }
        // If there is not enough data available.
        if (buff.GetSize() - buff.GetPosition() < len)
        {
            info.SetComplete(false);
            return 0;
        }
    }
    if (len > 0)
    {
        tmp = new char[len];
        buff.Get((unsigned char*)tmp, len);
        value.vt = DLMS_DATA_TYPE_STRING_UTF8;
        value.strVal.append(tmp, len);
        delete[] tmp;
    }
    else
    {
        value = "";
    }
    value.vt = DLMS_DATA_TYPE_STRING_UTF8;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string text = info.GetXml()->GetShowStringAsHex() ?
            GXHelpers::BytesToHex((const unsigned char*)value.strVal.data(), (int)value.strVal.size(), false) : value.strVal;
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", text);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get octect string value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed octet string value.
    */
static int GetOctetString(CGXByteBuffer& buff, CGXDataInfo& info, bool knownType, CGXDLMSVariant& value)
{
    int ret;
    unsigned long len = 0;
    if (knownType)
    {
        len = buff.GetSize();
    }
    else
    {
        if ((ret = GXHelpers::GetObjectCount(buff, len)) != 0)
        {
            return ret;
        }
        // If there is not enough data available.
        if (buff.GetSize() - buff.GetPosition() < len)
        {
            info.SetComplete(false);
            return 0;
        }
    }
    value.size = (unsigned short)len;
    if (len == 0)
    {
        value.byteArr = NULL;
    }
    else
    {
        value.byteArr = (unsigned char*)malloc(len);
        if ((ret = buff.Get(value.byteArr, len)) != 0)
        {
            return ret;
        }
    }
    value.vt = DLMS_DATA_TYPE_OCTET_STRING;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string str;
        if (info.GetXml()->GetComments() && value.GetSize() != 0)
        {
            // This might be logical name.
            if (value.GetSize() == 6 && value.byteArr[5] == 0xFF)
            {
                std::string ln;
                GXHelpers::GetLogicalName(value.byteArr, ln);
                info.GetXml()->AppendComment(ln);
            }
            else
            {
                bool isString = true;
                //Try to move octect string to DateTime, Date or time.
                if (value.GetSize() == 12 || value.GetSize() == 5 || value.GetSize() == 4)
                {
                    DLMS_DATA_TYPE type = DLMS_DATA_TYPE_NONE;
                    if (value.GetSize() == 12)
                    {
                        type = DLMS_DATA_TYPE_DATETIME;
                    }
                    else if (value.GetSize() == 5)
                    {
                        type = DLMS_DATA_TYPE_DATE;
                    }
                    else if (value.GetSize() == 4)
                    {
                        type = DLMS_DATA_TYPE_TIME;
                    }
                    if (type != DLMS_DATA_TYPE_NONE)
                    {
                        CGXDLMSVariant tmp;
                        if (CGXDLMSClient::ChangeType(value, type, tmp) == 0)
                        {
                            info.GetXml()->AppendComment(tmp.dateTime.ToString());
                            isString = false;
                        }
                    }
                }
                if (isString)
                {
                    isString = CGXByteBuffer::IsAsciiString(value.byteArr, value.GetSize());
                }
                if (isString)
                {
                    str.append((char*)value.byteArr, value.GetSize());
                    info.GetXml()->AppendComment(str);
                }
            }
        }
        str = GXHelpers::BytesToHex(value.byteArr, value.GetSize(), false);
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get string value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed string value.
    */
static int GetString(CGXByteBuffer& buff, CGXDataInfo& info, bool knownType, CGXDLMSVariant& value)
{
    int ret;
    unsigned long len = 0;
    char* tmp;
    if (knownType)
    {
        len = buff.GetSize();
    }
    else
    {
        if ((ret = GXHelpers::GetObjectCount(buff, len)) != 0)
        {
            return ret;
        }
        // If there is not enough data available.
        if (buff.GetSize() - buff.GetPosition() < len)
        {
            info.SetComplete(false);
            return 0;
        }
    }
    if (len > 0)
    {
        tmp = new char[len + 1];
        if (tmp == NULL)
        {
            return DLMS_ERROR_CODE_OUTOFMEMORY;
        }
        tmp[len] = '\0';
        if ((ret = buff.Get((unsigned char*)tmp, len)) != 0)
        {
            delete[] tmp;
            return ret;
        }
        // A DLMS visible string has an explicit length and can contain NUL bytes.
        value.vt = DLMS_DATA_TYPE_STRING;
        value.strVal.assign(tmp, len);
        delete[] tmp;
    }
    else
    {
        value = "";
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string text = info.GetXml()->GetShowStringAsHex() ?
            GXHelpers::BytesToHex((const unsigned char*)value.strVal.data(), (int)value.strVal.size(), false) : value.strVal;
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", text);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}

/**
    * Get UInt32 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed UInt32 value.
    */
static int GetUInt32(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 4)
    {
        info.SetComplete(false);
        return 0;
    }
    value.vt = DLMS_DATA_TYPE_UINT32;
    int ret = buff.GetUInt32(&value.ulVal);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (ret == 0 && info.GetXml() != NULL)
    {
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", value);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return ret;
}

/**
    * Get Int32 value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed Int32 value.
    */
static int GetInt32(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 4)
    {
        info.SetComplete(false);
        return 0;
    }
    value.vt = DLMS_DATA_TYPE_INT32;
    int ret = buff.GetInt32(&value.lVal);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (ret == 0 && info.GetXml() != NULL)
    {
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", value);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return ret;
}


//Reserved for internal use.
void GXHelpers::ToBitString(CGXByteBuffer& sb, unsigned char value, int count)
{
    if (count > 0)
    {
        if (count > 8)
        {
            count = 8;
        }
        for (int pos = 7; pos != 8 - count - 1; --pos)
        {
            if ((value & (1 << pos)) != 0)
            {
                sb.SetInt8('1');
            }
            else
            {
                sb.SetInt8('0');
            }
        }
    }
}

/**
* Get bit string value from DLMS data.
*
* buff : Received DLMS data.
* info : Data info.
* Returns parsed bit string value.
*/
static int GetBitString(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    unsigned long cnt = 0;
    int ret;
    unsigned char ch;
    if ((ret = GXHelpers::GetObjectCount(buff, cnt)) != 0)
    {
        return ret;
    }
    double t = cnt;
    t /= 8;
    if (cnt % 8 != 0)
    {
        ++t;
    }
    unsigned int byteCnt = (unsigned int)t;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < byteCnt)
    {
        info.SetComplete(false);
        return 0;
    }

    CGXByteBuffer bb;
    while (cnt > 0)
    {
        if ((ret = buff.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        GXHelpers::ToBitString(bb, ch, cnt);
        if (cnt < 8)
        {
            break;
        }
        cnt -= 8;
    }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string str = bb.ToString();
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()),
            "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    value = bb.ToString();
    value.vt = DLMS_DATA_TYPE_BIT_STRING;
    return 0;
}

/**
    * Get bool value from DLMS data.
    *
    * buff
    *            Received DLMS data.
    * info
    *            Data info.
    * Returns  parsed bool value.
    */
static int GetBool(CGXByteBuffer& buff, CGXDataInfo& info, CGXDLMSVariant& value)
{
    int ret;
    unsigned char ch;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 1)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    value.vt = DLMS_DATA_TYPE_BOOLEAN;
    value.boolVal = ch != 0;
#ifndef DLMS_IGNORE_XML_TRANSLATOR
    if (info.GetXml() != NULL)
    {
        std::string str = value.boolVal != 0 ? "true" : "false";
        info.GetXml()->AppendLine(info.GetXml()->GetDataType(info.GetType()), "", str);
    }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    return 0;
}


int GXHelpers::GetCompactArrayItem(
    CGXDLMSSettings* settings,
    CGXByteBuffer& buff,
    std::vector< CGXDLMSVariant>& dt,
    std::vector< CGXDLMSVariant>& list,
    int /*len*/)
{
    int ret;
    CGXDLMSVariant tmp;
    tmp.vt = DLMS_DATA_TYPE_ARRAY;
    for (std::vector< CGXDLMSVariant>::iterator it = dt.begin(); it != dt.end(); ++it)
    {
        if (it->vt == DLMS_DATA_TYPE_ARRAY || it->vt == DLMS_DATA_TYPE_STRUCTURE)
        {
            if ((ret = GetCompactArrayItem(settings, buff, it->Arr, tmp.Arr, 1)) != 0)
            {
                return ret;
            }
        }
        else
        {
            if ((ret = GetCompactArrayItem(settings, buff, (DLMS_DATA_TYPE)it->bVal, tmp.Arr, 1)) != 0)
            {
                return ret;
            }
        }
    }
    list.push_back(tmp);
    return 0;
}

int GXHelpers::GetCompactArrayItem(
    CGXDLMSSettings* settings,
    CGXByteBuffer& buff,
    DLMS_DATA_TYPE dt,
    std::vector< CGXDLMSVariant>& list,
    int len)
{
    int ret;
    CGXDataInfo tmp;
    tmp.SetType(dt);
    unsigned long start = buff.GetPosition();
    CGXDLMSVariant value;
    if (dt == DLMS_DATA_TYPE_STRING)
    {
        while (buff.GetPosition() - start < (unsigned long)len)
        {
            value.Clear();
            tmp.Clear();
            tmp.SetType(dt);
            if ((ret = GetString(buff, tmp, false, value)) != 0)
            {
                return ret;
            }
            list.push_back(value);
            if (!tmp.IsComplete())
            {
                break;
            }
        }
    }
    else if (dt == DLMS_DATA_TYPE_OCTET_STRING)
    {
        while (buff.GetPosition() - start < (unsigned long)len)
        {
            value.Clear();
            tmp.Clear();
            tmp.SetType(dt);
            if ((ret = GetOctetString(buff, tmp, false, value)) != 0)
            {
                return ret;
            }
            list.push_back(value);
            if (!tmp.IsComplete())
            {
                break;
            }
        }
    }
    else
    {
        while (buff.GetPosition() - start < (unsigned long)len)
        {
            tmp.Clear();
            tmp.SetType(dt);
            CGXDLMSVariant value;
            if ((ret = GetData(settings, buff, tmp, value)) != 0)
            {
                return ret;
            }
            list.push_back(value);
            if (!tmp.IsComplete())
            {
                break;
            }
        }
    }
    return 0;
}

int GXHelpers::GetDataTypes(
    CGXByteBuffer& buff,
    std::vector<CGXDLMSVariant>& cols,
    int len, int depth)
{
    if (depth > 64)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    int ret;
    unsigned char ch;
    unsigned short cnt;
    DLMS_DATA_TYPE dt;
    for (int pos = 0; pos != len; ++pos)
    {
        if ((ret = buff.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        dt = (DLMS_DATA_TYPE)ch;
        if (dt == DLMS_DATA_TYPE_ARRAY)
        {
            if ((ret = buff.GetUInt16(&cnt)) != 0)
            {
                return ret;
            }
            std::vector<CGXDLMSVariant> tmp;
            CGXDLMSVariant tmp2;
            tmp2.vt = DLMS_DATA_TYPE_ARRAY;
            if ((ret = GetDataTypes(buff, tmp, 1, depth + 1)) != 0)
            {
                return ret;
            }
            for (int i = 0; i != cnt; ++i) {
                tmp2.Arr.push_back(tmp[0]);
            }
            cols.push_back(tmp2);
        }
        else if (dt == DLMS_DATA_TYPE_STRUCTURE)
        {
            CGXDLMSVariant tmp;
            if ((ret = buff.GetUInt8(&ch)) != 0)
            {
                return ret;
            }
            tmp.vt = DLMS_DATA_TYPE_STRUCTURE;
            if ((ret = GetDataTypes(buff, tmp.Arr, ch, depth + 1)) != 0)
            {
                return ret;
            }
            cols.push_back(tmp);
        }
        else
        {
            if (dt == DLMS_DATA_TYPE_COMPACT_ARRAY)
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            cols.push_back(dt);
        }
    }
    return 0;
}

int GXHelpers::AppendDataTypeAsXml(
    std::vector<CGXDLMSVariant>& cols,
    CGXDataInfo info)
{
    std::string val;
    for (std::vector<CGXDLMSVariant>::iterator it = cols.begin(); it != cols.end(); ++it)
    {
        if (it->vt == DLMS_DATA_TYPE_ARRAY)
        {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            info.GetXml()->AppendStartTag(DATA_TYPE_OFFSET + DLMS_DATA_TYPE_ARRAY, "", val);
#endif //DLMS_IGNORE_XML_TRANSLATOR
            AppendDataTypeAsXml(it->Arr, info);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            info.GetXml()->AppendEndTag(DATA_TYPE_OFFSET + DLMS_DATA_TYPE_ARRAY);
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
        else if (it->vt == DLMS_DATA_TYPE_STRUCTURE)
        {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            info.GetXml()->AppendStartTag(DATA_TYPE_OFFSET + DLMS_DATA_TYPE_STRUCTURE, "", val);
#endif //DLMS_IGNORE_XML_TRANSLATOR
            AppendDataTypeAsXml(it->Arr, info);
#ifndef DLMS_IGNORE_XML_TRANSLATOR
            info.GetXml()->AppendEndTag(DATA_TYPE_OFFSET + DLMS_DATA_TYPE_STRUCTURE);
#endif //DLMS_IGNORE_XML_TRANSLATOR
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        else
        {
            info.GetXml()->AppendEmptyTag(info.GetXml()->GetDataType((DLMS_DATA_TYPE)it->bVal));
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    }
    return 0;
}

int GXHelpers::GetCompactArray(
    CGXDLMSSettings* settings,
    CGXByteBuffer& buff,
    CGXDataInfo& info,
    CGXDLMSVariant& value)
{
    std::string str;
    int ret;
    unsigned char ch;
    unsigned long len;
    // If there is not enough data available.
    if (buff.GetSize() - buff.GetPosition() < 2)
    {
        info.SetComplete(false);
        return 0;
    }
    if ((ret = buff.GetUInt8(&ch)) != 0)
    {
        return ret;
    }
    DLMS_DATA_TYPE dt = (DLMS_DATA_TYPE)ch;
    if (info.GetDepth() >= 64 || dt == DLMS_DATA_TYPE_ARRAY || dt == DLMS_DATA_TYPE_COMPACT_ARRAY)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if ((ret = GXHelpers::GetObjectCount(buff, len)) != 0)
    {
        return ret;
    }

    if (dt == DLMS_DATA_TYPE_STRUCTURE)
    {
        // Get data types.
        std::vector<CGXDLMSVariant> cols;
        if ((ret = GetDataTypes(buff, cols, len, info.GetDepth() + 2)) != 0)
        {
            return ret;
        }
        if ((ret = GXHelpers::GetObjectCount(buff, len)) != 0)
        {
            return ret;
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (info.GetXml() != NULL)
        {
            info.GetXml()->AppendStartTag(info.GetXml()->GetDataType(DLMS_DATA_TYPE_COMPACT_ARRAY));
            info.GetXml()->AppendStartTag(DLMS_TRANSLATOR_TAGS_CONTENTS_DESCRIPTION);
            AppendDataTypeAsXml(cols, info);
            info.GetXml()->AppendEndTag(DLMS_TRANSLATOR_TAGS_CONTENTS_DESCRIPTION);
            if (info.GetXml()->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
            {
                info.GetXml()->AppendStartTag2(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS, true);
                str = buff.ToHexString(buff.GetPosition(), buff.Available(), true);
                info.GetXml()->Append(str);
                info.GetXml()->AppendEndTag(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS, true);
                str = info.GetXml()->GetDataType(DLMS_DATA_TYPE_COMPACT_ARRAY);
                info.GetXml()->AppendEndTag(str);
            }
            else
            {
                info.GetXml()->AppendStartTag(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS);
            }
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR

        value.vt = DLMS_DATA_TYPE_ARRAY;
        int start = buff.GetPosition();
        while (buff.GetPosition() - start < len)
        {
            CGXDLMSVariant row;
            row.vt = DLMS_DATA_TYPE_ARRAY;
            for (unsigned long pos = 0; pos != (unsigned long)cols.size(); ++pos)
            {
                CGXDLMSVariant& tmp = cols.at(pos);
                if (tmp.vt == DLMS_DATA_TYPE_STRUCTURE)
                {
                    if ((ret = GetCompactArrayItem(settings, buff, tmp.Arr, row.Arr, 1)) != 0)
                    {
                        return ret;
                    }
                }
                else if (tmp.vt == DLMS_DATA_TYPE_ARRAY)
                {
                    std::vector<CGXDLMSVariant> tmp2;
                    if ((ret = GetCompactArrayItem(settings, buff, tmp.Arr, tmp2, 1)) != 0)
                    {
                        return ret;
                    }
                    row.Arr.insert(row.Arr.end(), tmp2.at(0).Arr.begin(), tmp2.at(0).Arr.end());
                }
                else
                {
                    if ((ret = GetCompactArrayItem(settings, buff, (DLMS_DATA_TYPE)tmp.cVal, row.Arr, 1)) != 0)
                    {
                        return ret;
                    }
                }
                if (buff.GetPosition() == buff.GetSize())
                {
                    break;
                }
            }
            // If all columns are read.
            if (row.Arr.size() >= cols.size())
            {
                value.Arr.push_back(row);
            }
            else
            {
                break;
            }
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (info.GetXml() != NULL && info.GetXml()->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            for (std::vector<CGXDLMSVariant>::iterator row = value.Arr.begin(); row != value.Arr.end(); ++row)
            {
                std::ostringstream sb;
                for (std::vector<CGXDLMSVariant>::iterator it = row->Arr.begin(); it != row->Arr.end(); ++it)
                {
                    if (it->vt == DLMS_DATA_TYPE_OCTET_STRING)
                    {
                        sb << GXHelpers::BytesToHex(it->byteArr, it->GetSize());
                    }
                    else if (it->vt == DLMS_DATA_TYPE_ARRAY ||
                        it->vt == DLMS_DATA_TYPE_STRUCTURE)
                    {
                        for (std::vector<CGXDLMSVariant>::iterator it2 = it->Arr.begin(); it2 != it->Arr.end(); ++it2)
                        {
                            if (it2->vt == DLMS_DATA_TYPE_OCTET_STRING)
                            {
                                sb << GXHelpers::BytesToHex(it2->byteArr, it2->GetSize());
                            }
                            else
                            {
                                sb << it2->ToString();
                            }
                            if (it2 + 1 != it->Arr.end())
                            {
                                sb << ';';
                            }
                        }
                    }
                    else
                    {
                        sb << it->ToString();
                    }
                    if (it + 1 != row->Arr.end())
                    {
                        sb << ';';
                    }
                }
                info.GetXml()->AppendLine(sb.str());
            }
        }
        if (info.GetXml() != NULL && info.GetXml()->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            info.GetXml()->AppendEndTag(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS);
            str = info.GetXml()->GetDataType(DLMS_DATA_TYPE_COMPACT_ARRAY);
            info.GetXml()->AppendEndTag(str);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        return 0;
    }
    else
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (info.GetXml() != NULL)
        {
            info.GetXml()->AppendStartTag(info.GetXml()->GetDataType(DLMS_DATA_TYPE_COMPACT_ARRAY));
            info.GetXml()->AppendStartTag(DLMS_TRANSLATOR_TAGS_CONTENTS_DESCRIPTION);
            info.GetXml()->AppendEmptyTag(info.GetXml()->GetDataType(dt));
            info.GetXml()->AppendEndTag(DLMS_TRANSLATOR_TAGS_CONTENTS_DESCRIPTION);
            info.GetXml()->AppendStartTag2(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS, true);
            if (info.GetXml()->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_STANDARD_XML)
            {
                str = buff.ToHexString(buff.GetPosition(), buff.Available(), false);
                info.GetXml()->Append(str);
                info.GetXml()->AppendEndTag(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS, true);
                str = info.GetXml()->GetDataType(DLMS_DATA_TYPE_COMPACT_ARRAY);
                info.GetXml()->AppendEndTag(str);
            }
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        value.vt = DLMS_DATA_TYPE_ARRAY;
        if ((ret = GetCompactArrayItem(settings, buff, dt, value.Arr, len)) != 0)
        {
            return ret;
        }
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (info.GetXml() != NULL && info.GetXml()->GetOutputType() == DLMS_TRANSLATOR_OUTPUT_TYPE_SIMPLE_XML)
        {
            std::string separator = ";";
            for (std::vector<CGXDLMSVariant>::iterator it = value.Arr.begin(); it != value.Arr.end(); ++it)
            {
                str = it->ToString();
                info.GetXml()->Append(str);
                info.GetXml()->Append(separator);
            }
            if (value.Arr.size() != 0)
            {
                info.GetXml()->SetXmlLength(info.GetXml()->GetXmlLength() - 1);
            }
            info.GetXml()->AppendEndTag(DLMS_TRANSLATOR_TAGS_ARRAY_CONTENTS, true);
            str = info.GetXml()->GetDataType(DLMS_DATA_TYPE_COMPACT_ARRAY);
            info.GetXml()->AppendEndTag(str);
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
    }
    return 0;
}

int GXHelpers::GetData(
    CGXDLMSSettings* settings,
    CGXByteBuffer& data,
    CGXDataInfo& info,
    CGXDLMSVariant& value)
{
    int ret;
    unsigned char ch;
    int startIndex = data.GetPosition();
    value.Clear();
    if (data.GetPosition() == data.GetSize())
    {
        info.SetComplete(false);
        return 0;
    }
    info.SetComplete(true);
    bool knownType = info.GetType() != DLMS_DATA_TYPE_NONE;
    // Get data type if it is unknown.
    if (!knownType)
    {
        if ((ret = data.GetUInt8(&ch)) != 0)
        {
            return ret;
        }
        info.SetType((DLMS_DATA_TYPE)ch);
    }
    if (info.GetType() == DLMS_DATA_TYPE_NONE)
    {
#ifndef DLMS_IGNORE_XML_TRANSLATOR
        if (info.GetXml() != NULL)
        {
            info.GetXml()->AppendLine("<" + info.GetXml()->GetDataType(info.GetType()) + " />");
        }
#endif //DLMS_IGNORE_XML_TRANSLATOR
        return 0;
    }
    if (data.GetPosition() == data.GetSize())
    {
        info.SetComplete(false);
        return 0;
    }
    switch (info.GetType())
    {
    case DLMS_DATA_TYPE_ARRAY:
    case DLMS_DATA_TYPE_STRUCTURE:
        if (info.GetDepth() >= 64)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        ret = GetArray(settings, data, info, startIndex, value);
        value.vt = info.GetType();
        break;
    case DLMS_DATA_TYPE_BOOLEAN:
        ret = GetBool(data, info, value);
        break;
    case DLMS_DATA_TYPE_BIT_STRING:
        ret = GetBitString(data, info, value);
        break;
    case DLMS_DATA_TYPE_DELTA_INT32:
    case DLMS_DATA_TYPE_INT32:
        ret = GetInt32(data, info, value);
        break;
    case DLMS_DATA_TYPE_DELTA_UINT32:
    case DLMS_DATA_TYPE_UINT32:
        ret = GetUInt32(data, info, value);
        break;
    case DLMS_DATA_TYPE_STRING:
        ret = GetString(data, info, knownType, value);
        break;
    case DLMS_DATA_TYPE_STRING_UTF8:
        ret = GetUtfString(data, info, knownType, value);
        break;
    case DLMS_DATA_TYPE_OCTET_STRING:
        ret = GetOctetString(data, info, knownType, value);
        break;
    case DLMS_DATA_TYPE_BINARY_CODED_DESIMAL:
        ret = GetBcd(data, info, knownType, value);
        break;
    case DLMS_DATA_TYPE_DELTA_INT8:
    case DLMS_DATA_TYPE_INT8:
        ret = GetInt8(data, info, value);
        break;
    case DLMS_DATA_TYPE_DELTA_INT16:
    case DLMS_DATA_TYPE_INT16:
        ret = GetInt16(data, info, value);
        break;
    case DLMS_DATA_TYPE_DELTA_UINT8:
    case DLMS_DATA_TYPE_UINT8:
        ret = GetUInt8(data, info, value);
        break;
    case DLMS_DATA_TYPE_DELTA_UINT16:
    case DLMS_DATA_TYPE_UINT16:
        ret = GetUInt16(data, info, value);
        break;
    case DLMS_DATA_TYPE_COMPACT_ARRAY:
        ret = GetCompactArray(settings, data, info, value);
        break;
    case DLMS_DATA_TYPE_INT64:
        ret = GetInt64(data, info, value);
        break;
    case DLMS_DATA_TYPE_UINT64:
        ret = GetUInt64(data, info, value);
        break;
    case DLMS_DATA_TYPE_ENUM:
        ret = GetEnum(data, info, value);
        break;
    case DLMS_DATA_TYPE_FLOAT32:
        ret = GetFloat(data, info, value);
        break;
    case DLMS_DATA_TYPE_FLOAT64:
        ret = GetDouble(data, info, value);
        break;
    case DLMS_DATA_TYPE_DATETIME:
        ret = GetDateTime(settings, data, info, value);
        break;
    case DLMS_DATA_TYPE_DATE:
        ret = GetDate(data, info, value);
        break;
    case DLMS_DATA_TYPE_TIME:
        ret = GetTime(data, info, value);
        break;
    default:
        // Unknown wire datatypes are malformed input, not a programmer assertion.
        ret = DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    // Preserve the wire delta datatype after decoding its integer representation.
    if (ret == 0 && info.IsComplete() && info.GetType() >= DLMS_DATA_TYPE_DELTA_INT8 && info.GetType() <= DLMS_DATA_TYPE_DELTA_UINT32)
    {
        value.vt = info.GetType();
    }
    return ret;
}

/**
    * Convert time to DLMS bytes.
    *
    * buff
    *            Byte buffer where data is write.
    * value
    *            Added value.
    */
static int SetTime(CGXDLMSSettings* settings, CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    DATETIME_SKIPS skip = value.dateTime.GetSkip();
    struct tm dt = value.dateTime.GetValue();
    if (settings->GetDateTimeSkips() != DATETIME_SKIPS_NONE)
    {
        skip = (DATETIME_SKIPS)(skip | settings->GetDateTimeSkips());
    }
    // Add time.
    if ((skip & DATETIME_SKIPS_HOUR) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(dt.tm_hour);
    }
    if ((skip & DATETIME_SKIPS_MINUTE) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(dt.tm_min);
    }
    if ((skip & DATETIME_SKIPS_SECOND) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(dt.tm_sec);
    }
    if ((skip & DATETIME_SKIPS_MS) != 0)
    {
        // Hundredths of second is not used.
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(0);
    }
    return 0;
}

/**
* Convert date to DLMS bytes.
*
* buff
*            Byte buffer where data is write.
* value
*            Added value.
*/
static int SetDate(CGXDLMSSettings* settings, CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    struct tm dt = value.dateTime.GetValue();
    DATETIME_SKIPS skip = value.dateTime.GetSkip();
    if (settings->GetDateTimeSkips() != DATETIME_SKIPS_NONE)
    {
        skip = (DATETIME_SKIPS)(skip | settings->GetDateTimeSkips());
    }
    // Add year.
    if ((skip & DATETIME_SKIPS_YEAR) != 0)
    {
        buff.SetUInt16(0xFFFF);
    }
    else
    {
        buff.SetUInt16(1900 + dt.tm_year);
    }
    // Add month
    if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_DST_BEGIN) != 0)
    {
        buff.SetUInt8(0xFE);
    }
    else if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_DST_END) != 0)
    {
        buff.SetUInt8(0xFD);
    }
    else if ((skip & DATETIME_SKIPS_MONTH) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(dt.tm_mon + 1);
    }
    // Add day
    if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_LAST_DAY) != 0)
    {
        buff.SetUInt8(0xFE);
    }
    else if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_LAST_DAY2) != 0)
    {
        buff.SetUInt8(0xFD);
    }
    else if ((skip & DATETIME_SKIPS_DAY) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(dt.tm_mday);
    }
    //Add week day
    if ((skip & DATETIME_SKIPS_DAYOFWEEK) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        int val = dt.tm_wday;
        //If Sunday.
        if (val == 0)
        {
            val = 8;
        }
        buff.SetUInt8(val - 1);
    }
    return 0;
}

/**
* Convert date time to DLMS bytes.
*
* buff
*            Byte buffer where data is write.
* value
*            Added value.
*/
static int SetDateTime(CGXDLMSSettings* settings, CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    //Add year.
    unsigned short year = 0xFFFF;
    struct tm dt = value.dateTime.GetValue();
    DATETIME_SKIPS skip = value.dateTime.GetSkip();
    if (settings->GetDateTimeSkips() != DATETIME_SKIPS_NONE)
    {
        skip = (DATETIME_SKIPS)(skip | settings->GetDateTimeSkips());
    }
    if (dt.tm_year != -1 && (skip & DATETIME_SKIPS_YEAR) == 0)
    {
        year = 1900 + dt.tm_year;
    }
    buff.SetUInt16(year);
    //Add month
    if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_DST_BEGIN) != 0)
    {
        buff.SetUInt8(0xFE);
    }
    else if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_DST_END) != 0)
    {
        buff.SetUInt8(0xFD);
    }
    else if (dt.tm_mon != -1 && (skip & DATETIME_SKIPS_MONTH) == 0)
    {
        buff.SetUInt8(dt.tm_mon + 1);
    }
    else
    {
        buff.SetUInt8(0xFF);
    }
    //Add day
    if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_LAST_DAY) != 0)
    {
        buff.SetUInt8(0xFE);
    }
    else if ((value.dateTime.GetExtra() & DATE_TIME_EXTRA_INFO_LAST_DAY2) != 0)
    {
        buff.SetUInt8(0xFD);
    }
    else if (dt.tm_mday != -1 && (skip & DATETIME_SKIPS_DAY) == 0)
    {
        buff.SetUInt8(dt.tm_mday);
    }
    else
    {
        buff.SetUInt8(0xFF);
    }
    //Add week day
    if ((skip & DATETIME_SKIPS_DAYOFWEEK) != 0)
    {
        buff.SetUInt8(0xFF);
    }
    else
    {
        int val = dt.tm_wday;
        //If Sunday.
        if (val == 0)
        {
            val = 7;
        }
        buff.SetUInt8(val);
    }
    //Add Hours
    if (dt.tm_hour != -1 && (skip & DATETIME_SKIPS_HOUR) == 0)
    {
        buff.SetUInt8(dt.tm_hour);
    }
    else
    {
        buff.SetUInt8(0xFF);
    }
    //Add Minutes
    if (dt.tm_min != -1 && (skip & DATETIME_SKIPS_MINUTE) == 0)
    {
        buff.SetUInt8(dt.tm_min);
    }
    else
    {
        buff.SetUInt8(0xFF);
    }
    //Add seconds.
    if (dt.tm_sec != -1 && (skip & DATETIME_SKIPS_SECOND) == 0)
    {
        buff.SetUInt8(dt.tm_sec);
    }
    else
    {
        buff.SetUInt8(0xFF);
    }
    //Add ms.
    if ((skip & DATETIME_SKIPS_MS) != 0)
    {
        // Hundredths of second is not used.
        buff.SetUInt8(0xFF);
    }
    else
    {
        buff.SetUInt8(0);
    }
    // devitation not used.
    if ((skip & DATETIME_SKIPS_DEVITATION) != 0)
    {
        buff.SetUInt16(0x8000);
    }
    else
    {
        // Add devitation.
        if (settings != NULL && settings->GetUseUtc2NormalTime())
        {
            buff.SetUInt16(-value.dateTime.GetDeviation());
        }
        else
        {
            buff.SetUInt16(value.dateTime.GetDeviation());
        }
    }
    // Add clock_status
    if ((skip & DATETIME_SKIPS_STATUS) != 0)
    {
        // Status is not used.
        buff.SetUInt8(0xFF);
    }
    else if (dt.tm_isdst)
    {
        buff.SetUInt8(value.dateTime.GetStatus() | DLMS_CLOCK_STATUS_DAYLIGHT_SAVE_ACTIVE);
    }
    else
    {
        buff.SetUInt8(value.dateTime.GetStatus());
    }
    return 0;
}

/**
* Convert BCD to DLMS bytes.
*
* buff
*            Byte buffer where data is write.
* value
*            Added value.
*/
static int SetBcd(CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    // Standard supports only size of byte.
    buff.SetUInt8(value.bVal);
    return 0;
}

/**
    * Convert Array to DLMS bytes.
    *
    * buff
    *            Byte buffer where data is write.
    * value
    *            Added value.
    */
static int SetArray(CGXDLMSSettings* settings, CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    int ret;
    GXHelpers::SetObjectCount((unsigned long)value.Arr.size(), buff);
    for (std::vector<CGXDLMSVariant>::iterator it = value.Arr.begin(); it != value.Arr.end(); ++it)
    {
        if ((ret = GXHelpers::SetData(settings, buff, it->vt, *it)) != 0)
        {
            return ret;
        }
    }
    return 0;
}

/**
    * Convert Octetstring to DLMS bytes.
    *
    * buff
    *            Byte buffer where data is write.
    * value
    *            Added value.
    */
static int SetOctetString(CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    if (value.vt == DLMS_DATA_TYPE_STRING)
    {
        CGXByteBuffer bb;
        GXHelpers::HexToBytes(value.strVal, bb);
        GXHelpers::SetObjectCount(bb.GetSize(), buff);
        buff.Set(bb.GetData(), bb.GetSize());
    }
    else if (value.vt == DLMS_DATA_TYPE_OCTET_STRING)
    {
        GXHelpers::SetObjectCount(value.size, buff);
        buff.Set(value.byteArr, value.size);
    }
    else if (value.vt == DLMS_DATA_TYPE_NONE)
    {
        GXHelpers::SetObjectCount(0, buff);
    }
    else
    {
        // Invalid data type.
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return 0;
}

/**
* Convert UTC string to DLMS bytes.
*
* buff
*            Byte buffer where data is write.
* value
*            Added value.
*/
static int SetUtfString(CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    if (value.vt != DLMS_DATA_TYPE_NONE)
    {
        GXHelpers::SetObjectCount((unsigned long)value.strVal.size(), buff);
        buff.AddString(value.strVal.c_str());
    }
    else
    {
        buff.SetUInt8(0);
    }
    return 0;
}

void GXHelpers::GetLogicalName(unsigned char* buff, std::string& ln)
{
    int dataSize;
    char tmp[25];
    //If Script Action target is not set it is NULL
    if (buff == NULL)
    {
        ln.clear();
        ln.append("0.0.0.0.0.0");
    }
    else
    {
#if _MSC_VER > 1000
        dataSize = sprintf_s(tmp, 25, "%d.%d.%d.%d.%d.%d", buff[0], buff[1], buff[2], buff[3], buff[4], buff[5]) + 1;
#else
        dataSize = sprintf(tmp, "%d.%d.%d.%d.%d.%d", buff[0], buff[1], buff[2], buff[3], buff[4], buff[5]) + 1;
#endif
        if (dataSize > 25)
        {
            assert(0);
        }
        ln.clear();
        ln.append(tmp, dataSize - 1);
    }
}

void GXHelpers::GetLogicalName(CGXByteBuffer& buff, std::string& ln)
{
    unsigned char tmp[6];
    buff.Get(tmp, 6);
    GetLogicalName(tmp, ln);
}


int GXHelpers::SetLogicalName(const char* name, CGXDLMSVariant& value)
{
    unsigned char ln[6] = { 0 };
    int ret = 0;
    if (name != NULL && *name != '\0')
    {
        ret = SetLogicalName(name, ln);
    }
    if (ret == 0)
    {
        value.Clear();
        value.Add(ln, 6);
    }
    return ret;
}

int GXHelpers::SetLogicalName(const char* name, unsigned char ln[6])
{
    int ret;
    unsigned int v1, v2, v3, v4, v5, v6;
#if _MSC_VER > 1000
    ret = sscanf_s(name, "%u.%u.%u.%u.%u.%u", &v1, &v2, &v3, &v4, &v5, &v6);
#else
    ret = sscanf(name, "%u.%u.%u.%u.%u.%u", &v1, &v2, &v3, &v4, &v5, &v6);
#endif
    if (ret != 6)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    ln[0] = (unsigned char)v1;
    ln[1] = (unsigned char)v2;
    ln[2] = (unsigned char)v3;
    ln[3] = (unsigned char)v4;
    ln[4] = (unsigned char)v5;
    ln[5] = (unsigned char)v6;
    return DLMS_ERROR_CODE_OK;
}

/**
* Convert ASCII string to DLMS bytes.
*
* buff
*            Byte buffer where data is write.
* value
*            Added value.
*/
static int SetString(CGXByteBuffer& buff, CGXDLMSVariant& value)
{
    if (value.vt != DLMS_DATA_TYPE_NONE)
    {
        GXHelpers::SetObjectCount((unsigned long)value.strVal.size(), buff);
        buff.AddString(value.strVal.c_str());
    }
    else
    {
        buff.SetUInt8(0);
    }
    return 0;
}

int GXHelpers::SetBitString(CGXByteBuffer& buff, CGXDLMSVariant& value, bool addCount)
{
    unsigned char val = 0;
    int index = 7;
    if (value.vt == DLMS_DATA_TYPE_STRING || value.vt == DLMS_DATA_TYPE_BIT_STRING)
    {
        if (addCount)
        {
            GXHelpers::SetObjectCount((unsigned long)value.strVal.size(), buff);
        }
        for (std::string::iterator it = value.strVal.begin(); it != value.strVal.end(); ++it)
        {
            if (*it == '1')
            {
                val |= (1 << index);
            }
            else if (*it != '0')
            {
                return DLMS_ERROR_CODE_INVALID_PARAMETER;
            }
            --index;
            if (index == -1)
            {
                index = 7;
                buff.SetUInt8(val);
                val = 0;
            }
        }
        if (index != 7)
        {
            buff.SetUInt8(val);
        }
    }
    else if (value.vt == DLMS_DATA_TYPE_OCTET_STRING)
    {
        GXHelpers::SetObjectCount(8 * value.size, buff);
        buff.Set(value.byteArr, value.size);
    }
    else if (value.vt == DLMS_DATA_TYPE_NONE)
    {
        buff.SetUInt8(0);
    }
    else if (value.vt == DLMS_DATA_TYPE_UINT8)
    {
        SetObjectCount(8, buff);
        buff.SetUInt8(value.cVal);
    }
    else
    {
        //BitString must give as string.
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return DLMS_ERROR_CODE_OK;
}

int GXHelpers::SetData2(CGXDLMSSettings* settings, CGXByteBuffer& buff, DLMS_DATA_TYPE type, CGXDLMSVariant value)
{
    return SetData(settings, buff, type, value);
}

int GXHelpers::SetData(CGXDLMSSettings* settings, CGXByteBuffer& buff, DLMS_DATA_TYPE type, CGXDLMSVariant& value)
{
    if ((type == DLMS_DATA_TYPE_ARRAY || type == DLMS_DATA_TYPE_STRUCTURE)
        && value.vt == DLMS_DATA_TYPE_OCTET_STRING)
    {
        // If byte array is added do not add type.
        buff.Set(value.byteArr, value.size);
        return 0;
    }
    else
    {
        buff.SetUInt8(type);
    }
    if (type == DLMS_DATA_TYPE_NONE)
    {
        return 0;
    }
    switch (type)
    {
    case DLMS_DATA_TYPE_BOOLEAN:
        buff.SetUInt8(value.boolVal != 0);
        break;
    case DLMS_DATA_TYPE_DELTA_INT8:
    case DLMS_DATA_TYPE_INT8:
    case DLMS_DATA_TYPE_DELTA_UINT8:
    case DLMS_DATA_TYPE_UINT8:
    case DLMS_DATA_TYPE_ENUM:
        buff.SetUInt8(value.bVal);
        break;
    case DLMS_DATA_TYPE_DELTA_INT16:
    case DLMS_DATA_TYPE_INT16:
    case DLMS_DATA_TYPE_DELTA_UINT16:
    case DLMS_DATA_TYPE_UINT16:
        buff.SetUInt16(value.iVal);
        break;
    case DLMS_DATA_TYPE_DELTA_INT32:
    case DLMS_DATA_TYPE_INT32:
    case DLMS_DATA_TYPE_DELTA_UINT32:
    case DLMS_DATA_TYPE_UINT32:
        buff.SetUInt32(value.lVal);
        break;
    case DLMS_DATA_TYPE_INT64:
    case DLMS_DATA_TYPE_UINT64:
        buff.SetUInt64(value.llVal);
        break;
    case DLMS_DATA_TYPE_FLOAT32:
        buff.SetFloat(value.fltVal);
        break;
    case DLMS_DATA_TYPE_FLOAT64:
        buff.SetDouble(value.dblVal);
        break;
    case DLMS_DATA_TYPE_BIT_STRING:
        return SetBitString(buff, value, true);
        break;
    case DLMS_DATA_TYPE_STRING:
        return SetString(buff, value);
        break;
    case DLMS_DATA_TYPE_STRING_UTF8:
        return SetUtfString(buff, value);
        break;
    case DLMS_DATA_TYPE_OCTET_STRING:
        if (value.vt == DLMS_DATA_TYPE_DATE)
        {
            // Add size
            buff.SetUInt8(5);
            SetDate(settings, buff, value);
        }
        else if (value.vt == DLMS_DATA_TYPE_TIME)
        {
            // Add size
            buff.SetUInt8(4);
            SetTime(settings, buff, value);
        }
        else if (value.vt == DLMS_DATA_TYPE_DATETIME)
        {
            // Date an calendar are always written as date time.
            buff.SetUInt8(12);
            SetDateTime(settings, buff, value);
        }
        else
        {
            return SetOctetString(buff, value);
        }
        break;
    case DLMS_DATA_TYPE_ARRAY:
    case DLMS_DATA_TYPE_STRUCTURE:
        return SetArray(settings, buff, value);
        break;
    case DLMS_DATA_TYPE_BINARY_CODED_DESIMAL:
        return SetBcd(buff, value);
        break;
    case DLMS_DATA_TYPE_COMPACT_ARRAY:
        assert(0);
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
        break;
    case DLMS_DATA_TYPE_DATETIME:
        return SetDateTime(settings, buff, value);
        break;
    case DLMS_DATA_TYPE_DATE:
        return SetDate(settings, buff, value);
        break;
    case DLMS_DATA_TYPE_TIME:
        return SetTime(settings, buff, value);
        break;
    default:
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return 0;
}

unsigned char GXHelpers::GetValue(char c)
{
    unsigned char value;
    if (c > '9')
    {
        if (c > 'Z')
        {
            value = (c - 'a' + 10);
        }
        else
        {
            value = (c - 'A' + 10);
        }
    }
    else
    {
        value = (c - '0');
    }
    return value;
}

void GXHelpers::HexToBytes(std::string& value, CGXByteBuffer& buffer)
{
    buffer.Clear();
    buffer.Capacity((unsigned long)(value.length() / 2));
    int lastValue = -1;
    int index = 0;
    for (std::string::iterator ch = value.begin(); ch != value.end(); ++ch)
    {
        if (*ch >= '0' && *ch < 'g')
        {
            if (lastValue == -1)
            {
                lastValue = GetValue(*ch);
            }
            else if (lastValue != -1)
            {
                buffer.SetUInt8(lastValue << 4 | GetValue(*ch));
                lastValue = -1;
                ++index;
            }
        }
        else if (lastValue != -1)
        {
            buffer.SetUInt8(GetValue(*ch));
            lastValue = -1;
            ++index;
        }
    }
}

void GXHelpers::Write(char* fileName, char* pData, int len)
{
    if (len != 0 && pData != NULL)
    {
        std::ofstream trace;
        trace.open(fileName, std::ios::out | std::ios::app);
        trace.write(pData, len);
        trace.close();
    }
}

void GXHelpers::Write(std::string fileName, std::string data)
{
    if (data.size() != 0)
    {
        std::ofstream trace;
        trace.open(fileName.c_str(), std::ios::out | std::ios::app);
        trace.write(&data[0], data.size());
        trace.close();
    }
}

bool GXHelpers::GetBits(unsigned char& tmp, unsigned char BitMask)
{
    return (tmp & BitMask) != 0;
}

bool GXHelpers::StringCompare(const char* c1, const char* c2)
{
    return strcmp(c1, c2) == 0;
}

int GXHelpers::GetDataTypeSize(DLMS_DATA_TYPE type)
{
    int size = -1;
    switch (type)
    {
    case DLMS_DATA_TYPE_BINARY_CODED_DESIMAL:
        size = 1;
        break;
    case DLMS_DATA_TYPE_BOOLEAN:
        size = 1;
        break;
    case DLMS_DATA_TYPE_DATE:
        size = 5;
        break;
    case DLMS_DATA_TYPE_DATETIME:
        size = 12;
        break;
    case DLMS_DATA_TYPE_ENUM:
        size = 1;
        break;
    case DLMS_DATA_TYPE_FLOAT32:
        size = 4;
        break;
    case DLMS_DATA_TYPE_FLOAT64:
        size = 8;
        break;
    case DLMS_DATA_TYPE_DELTA_INT16:
    case DLMS_DATA_TYPE_INT16:
        size = 2;
        break;
    case DLMS_DATA_TYPE_DELTA_INT32:
    case DLMS_DATA_TYPE_INT32:
        size = 4;
        break;
    case DLMS_DATA_TYPE_INT64:
        size = 8;
        break;
    case DLMS_DATA_TYPE_DELTA_INT8:
    case DLMS_DATA_TYPE_INT8:
        size = 1;
        break;
    case DLMS_DATA_TYPE_NONE:
        size = 0;
        break;
    case DLMS_DATA_TYPE_TIME:
        size = 4;
        break;
    case DLMS_DATA_TYPE_DELTA_UINT16:
    case DLMS_DATA_TYPE_UINT16:
        size = 2;
        break;
    case DLMS_DATA_TYPE_DELTA_UINT32:
    case DLMS_DATA_TYPE_UINT32:
        size = 4;
        break;
    case DLMS_DATA_TYPE_UINT64:
        size = 8;
        break;
    case DLMS_DATA_TYPE_DELTA_UINT8:
    case DLMS_DATA_TYPE_UINT8:
        size = 1;
        break;
    default:
        break;
    }
    return size;
}

std::string GXHelpers::GeneralizedTime(struct tm* date)
{
    char tmp[20];
#if _MSC_VER > 1000
    sprintf_s(tmp, 20, "%.4d%.2d%.2d%.2d%.2d%.2dZ", date->tm_year, date->tm_mon, date->tm_mday, date->tm_hour, date->tm_min, date->tm_sec);
#else
    sprintf(tmp, "%.4d%.2d%.2d%.2d%.2d%.2dZ", date->tm_year, date->tm_mon, date->tm_mday, date->tm_hour, date->tm_min, date->tm_sec);
#endif
    return tmp;
}

std::string GXHelpers::IntToString(int value)
{
    char buff[20];
#if _MSC_VER > 1000
    sprintf_s(buff, 20, "%d", value);
#else
    sprintf(buff, "%d", value);
#endif
    return buff;
}

void GXHelpers::Join(std::string separator, std::vector< std::string >& list, std::string& res)
{
    bool empty = true;
    for (std::vector< std::string >::iterator it = list.begin(); it != list.end(); ++it)
    {
        if (!empty)
        {
            res.append(separator);
        }
        empty = false;
        res.append(*it);
    }
}

unsigned char GXHelpers::SwapBits(unsigned char value)
{
    unsigned char ret = 0, pos;
    for (pos = 0; pos != 8; ++pos)
    {
        ret = (unsigned char)((ret << 1) | (value & 0x01));
        value = (unsigned char)(value >> 1);
    }
    return ret;
}

#if defined(_WIN32) || defined(_WIN64) || defined(__linux__)
int GXHelpers::Load(std::string& path,
    std::string& value)
{
#if defined(_WIN32) || defined(_WIN64)//Windows
    FILE* f = NULL;
    if (fopen_s(&f, path.c_str(), "r") != 0)
    {
        return errno;
    }
#else
    FILE* f = fopen(path.c_str(), "r");
    if (f == NULL)
    {
        return errno;
    }
#endif
    char buffer[256];
    while (!feof(f))
    {
        char* s = fgets(buffer, sizeof(buffer), f);
        if (s == NULL)
        {
            break;
        }
        value.append(s);
    }
    fclose(f);
    return 0;
}

int GXHelpers::Save(std::string& path,
    std::string& value)
{
    std::ofstream out(path.c_str());
    out << value;
    out.close();
    return 0;
}

#ifndef DLMS_IGNORE_DIRECTORY
int GXHelpers::CreateDir(std::string& path)
{
    return CreateDir(path.c_str());
}

int GXHelpers::CreateDir(const char* path)
{
#if defined(_WIN32) || defined(_WIN64)//Windows
    return _mkdir(path);
#else
    return mkdir(path, 0777);
#endif
}

bool GXHelpers::DirectoryExists(std::string& path)
{
    return DirectoryExists(path.c_str());
}

bool GXHelpers::DirectoryExists(const char* path)
{
    struct stat sb;
    if (stat(path, &sb) == 0)
    {
        return true;
    }
    return false;
}

#endif //DLMS_IGNORE_DIRECTORY
#endif //defined(_WIN32) || defined(_WIN64) || defined(__linux__)
