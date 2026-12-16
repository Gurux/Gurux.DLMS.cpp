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

#include "../include/GXDLMSTariffPlan.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_TARIFF_PLAN

CGXDLMSInterval::CGXDLMSInterval() :
    m_StartHour(0),
    m_IntervalTariff(0),
    m_UseInterval(false)
{
}

unsigned char CGXDLMSInterval::GetStartHour() const
{
    return m_StartHour;
}

void CGXDLMSInterval::SetStartHour(unsigned char value)
{
    m_StartHour = value;
}

unsigned char CGXDLMSInterval::GetIntervalTariff() const
{
    return m_IntervalTariff;
}

void CGXDLMSInterval::SetIntervalTariff(unsigned char value)
{
    m_IntervalTariff = value;
}

bool CGXDLMSInterval::GetUseInterval() const
{
    return m_UseInterval;
}

void CGXDLMSInterval::SetUseInterval(bool value)
{
    m_UseInterval = value;
}

CGXBandDescriptor::CGXBandDescriptor() :
    m_DayOfMonth(0),
    m_Month(0)
{
}

unsigned char CGXBandDescriptor::GetDayOfMonth() const
{
    return m_DayOfMonth;
}

void CGXBandDescriptor::SetDayOfMonth(unsigned char value)
{
    m_DayOfMonth = value;
}

unsigned char CGXBandDescriptor::GetMonth() const
{
    return m_Month;
}

void CGXBandDescriptor::SetMonth(unsigned char value)
{
    m_Month = value;
}

const CGXBandDescriptor::Intervals& CGXBandDescriptor::GetWorkingDayIntervals() const
{
    return m_WorkingDayIntervals;
}

CGXBandDescriptor::Intervals& CGXBandDescriptor::GetWorkingDayIntervals()
{
    return m_WorkingDayIntervals;
}

void CGXBandDescriptor::SetWorkingDayIntervals(const Intervals& value)
{
    for (size_t pos = 0; pos != 5; ++pos)
    {
        m_WorkingDayIntervals[pos] = value[pos];
    }
}

const CGXBandDescriptor::Intervals& CGXBandDescriptor::GetSaturdayIntervals() const
{
    return m_SaturdayIntervals;
}

CGXBandDescriptor::Intervals& CGXBandDescriptor::GetSaturdayIntervals()
{
    return m_SaturdayIntervals;
}

void CGXBandDescriptor::SetSaturdayIntervals(const Intervals& value)
{
    for (size_t pos = 0; pos != 5; ++pos)
    {
        m_SaturdayIntervals[pos] = value[pos];
    }
}

const CGXBandDescriptor::Intervals& CGXBandDescriptor::GetHolidayIntervals() const
{
    return m_HolidayIntervals;
}

CGXBandDescriptor::Intervals& CGXBandDescriptor::GetHolidayIntervals()
{
    return m_HolidayIntervals;
}

void CGXBandDescriptor::SetHolidayIntervals(const Intervals& value)
{
    for (size_t pos = 0; pos != 5; ++pos)
    {
        m_HolidayIntervals[pos] = value[pos];
    }
}

CGXTariffPlan::CGXTariffPlan() :
    m_DefaultTariffBand(0),
    m_WeeklyActivation(CGXBitString::ToBitString(DLMS_WEEKLY_ACTIVATION_NONE, 16))
{
}

unsigned char CGXTariffPlan::GetDefaultTariffBand() const
{
    return m_DefaultTariffBand;
}

void CGXTariffPlan::SetDefaultTariffBand(unsigned char value)
{
    m_DefaultTariffBand = value;
}

const CGXBandDescriptor& CGXTariffPlan::GetWinterSeason() const
{
    return m_WinterSeason;
}

CGXBandDescriptor& CGXTariffPlan::GetWinterSeason()
{
    return m_WinterSeason;
}

void CGXTariffPlan::SetWinterSeason(const CGXBandDescriptor& value)
{
    m_WinterSeason = value;
}

const CGXBandDescriptor& CGXTariffPlan::GetSummerSeason() const
{
    return m_SummerSeason;
}

CGXBandDescriptor& CGXTariffPlan::GetSummerSeason()
{
    return m_SummerSeason;
}

void CGXTariffPlan::SetSummerSeason(const CGXBandDescriptor& value)
{
    m_SummerSeason = value;
}

const CGXBitString& CGXTariffPlan::GetWeeklyActivation() const
{
    return m_WeeklyActivation;
}

void CGXTariffPlan::SetWeeklyActivation(const CGXBitString& value)
{
    m_WeeklyActivation = value;
}

const std::vector<unsigned short>& CGXTariffPlan::GetSpecialDays() const
{
    return m_SpecialDays;
}

std::vector<unsigned short>& CGXTariffPlan::GetSpecialDays()
{
    return m_SpecialDays;
}

void CGXTariffPlan::SetSpecialDays(const std::vector<unsigned short>& value)
{
    m_SpecialDays = value;
}

CGXTariffActivationTime::CGXTariffActivationTime() :
    m_Hour(0),
    m_Minute(0),
    m_Second(0),
    m_Hundredths(0),
    m_Year(1),
    m_Month(1),
    m_Day(1),
    m_DayOfWeek(1)
{
}

unsigned char CGXTariffActivationTime::GetHour() const
{
    return m_Hour;
}

void CGXTariffActivationTime::SetHour(unsigned char value)
{
    m_Hour = value;
}

unsigned char CGXTariffActivationTime::GetMinute() const
{
    return m_Minute;
}

void CGXTariffActivationTime::SetMinute(unsigned char value)
{
    m_Minute = value;
}

unsigned char CGXTariffActivationTime::GetSecond() const
{
    return m_Second;
}

void CGXTariffActivationTime::SetSecond(unsigned char value)
{
    m_Second = value;
}

unsigned char CGXTariffActivationTime::GetHundredths() const
{
    return m_Hundredths;
}

void CGXTariffActivationTime::SetHundredths(unsigned char value)
{
    m_Hundredths = value;
}

unsigned short CGXTariffActivationTime::GetYear() const
{
    return m_Year;
}

void CGXTariffActivationTime::SetYear(unsigned short value)
{
    m_Year = value;
}

unsigned char CGXTariffActivationTime::GetMonth() const
{
    return m_Month;
}

void CGXTariffActivationTime::SetMonth(unsigned char value)
{
    m_Month = value;
}

unsigned char CGXTariffActivationTime::GetDay() const
{
    return m_Day;
}

void CGXTariffActivationTime::SetDay(unsigned char value)
{
    m_Day = value;
}

unsigned char CGXTariffActivationTime::GetDayOfWeek() const
{
    return m_DayOfWeek;
}

void CGXTariffActivationTime::SetDayOfWeek(unsigned char value)
{
    m_DayOfWeek = value;
}

static bool ValidSeason(const CGXBandDescriptor& season)
{
    const CGXDLMSInterval* intervals[] = {
        season.GetWorkingDayIntervals(), season.GetSaturdayIntervals(), season.GetHolidayIntervals()
    };
    for (size_t day = 0; day != 3; ++day)
    {
        for (size_t pos = 0; pos != 5; ++pos)
        {
            const CGXDLMSInterval& interval = intervals[day][pos];
            if (interval.GetStartHour() > 23 || interval.GetIntervalTariff() > 3)
            {
                return false;
            }
        }
    }
    return true;
}

bool CGXTariffPlan::IsValid() const
{
    const std::string& bits = m_WeeklyActivation.ToString();
    return bits.size() == 16 && bits.find_first_not_of("01") == std::string::npos &&
        ValidSeason(m_WinterSeason) && ValidSeason(m_SummerSeason);
}

static void EncodeIntervals(const CGXDLMSInterval (&intervals)[5], CGXDLMSVariant& value)
{
    value.vt = DLMS_DATA_TYPE_ARRAY;
    for (size_t pos = 0; pos != 5; ++pos)
    {
        const CGXDLMSInterval& interval = intervals[pos];
        value.Arr.push_back((unsigned char)(interval.GetStartHour() |
            (interval.GetIntervalTariff() << 5) | (interval.GetUseInterval() ? 0x80 : 0)));
    }
}

static void EncodeSeason(const CGXBandDescriptor& season, CGXDLMSVariant& value)
{
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(5);
    value.Arr[0] = season.GetDayOfMonth();
    value.Arr[1] = season.GetMonth();
    EncodeIntervals(season.GetWorkingDayIntervals(), value.Arr[2]);
    EncodeIntervals(season.GetSaturdayIntervals(), value.Arr[3]);
    EncodeIntervals(season.GetHolidayIntervals(), value.Arr[4]);
}

static int ToVariant(const CGXTariffPlan& data, CGXDLMSVariant& value)
{
    if (!data.IsValid())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(4);
    value.Arr[0] = data.GetDefaultTariffBand();
    CGXDLMSVariant& seasons = value.Arr[1];
    seasons.vt = DLMS_DATA_TYPE_ARRAY;
    seasons.Arr.resize(2);
    EncodeSeason(data.GetWinterSeason(), seasons.Arr[0]);
    EncodeSeason(data.GetSummerSeason(), seasons.Arr[1]);
    value.Arr[2].vt = DLMS_DATA_TYPE_BIT_STRING;
    value.Arr[2].strVal = data.GetWeeklyActivation().ToString();
    value.Arr[3].vt = DLMS_DATA_TYPE_ARRAY;
    for (size_t pos = 0; pos != data.GetSpecialDays().size(); ++pos)
    {
        value.Arr[3].Arr.push_back(data.GetSpecialDays()[pos]);
    }
    return 0;
}

int CGXDLMSTariffPlan::ReadIntervals(const CGXDLMSVariant& value, CGXDLMSInterval (&intervals)[5])
{
    if (value.vt != DLMS_DATA_TYPE_ARRAY || value.Arr.size() != 5)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    for (size_t pos = 0; pos != 5; ++pos)
    {
        CGXDLMSVariant packed;
        int ret = Normalize(value.Arr[pos], DLMS_DATA_TYPE_UINT8, packed);
        if (ret != 0 || (packed.bVal & 0x1F) > 23)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        intervals[pos].SetStartHour(packed.bVal & 0x1F);
        intervals[pos].SetIntervalTariff((packed.bVal >> 5) & 3);
        intervals[pos].SetUseInterval((packed.bVal & 0x80) != 0);
    }
    return 0;
}

int CGXDLMSTariffPlan::ReadSeason(const CGXDLMSVariant& value, CGXBandDescriptor& season)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_ARRAY,
        DLMS_DATA_TYPE_ARRAY, DLMS_DATA_TYPE_ARRAY
    };
    std::vector<CGXDLMSVariant> fields;
    int ret;
    if ((ret = GetFields(value, types, 5, fields)) != 0 ||
        (ret = ReadIntervals(fields[2], season.GetWorkingDayIntervals())) != 0 ||
        (ret = ReadIntervals(fields[3], season.GetSaturdayIntervals())) != 0 ||
        (ret = ReadIntervals(fields[4], season.GetHolidayIntervals())) != 0)
    {
        return ret;
    }
    season.SetDayOfMonth(fields[0].bVal);
    season.SetMonth(fields[1].bVal);
    return 0;
}

int CGXDLMSTariffPlan::Assign(CGXTariffPlan& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_ARRAY, DLMS_DATA_TYPE_BIT_STRING, DLMS_DATA_TYPE_ARRAY
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, 4, fields);
    if (ret != 0 || fields[1].Arr.size() != 2 || fields[2].strVal.size() != 16 ||
        fields[2].strVal.find_first_not_of("01") != std::string::npos)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    CGXTariffPlan plan;
    plan.SetDefaultTariffBand(fields[0].bVal);
    if ((ret = ReadSeason(fields[1].Arr[0], plan.GetWinterSeason())) != 0 ||
        (ret = ReadSeason(fields[1].Arr[1], plan.GetSummerSeason())) != 0)
    {
        return ret;
    }
    plan.SetWeeklyActivation(CGXBitString(fields[2].strVal));
    for (size_t pos = 0; pos != fields[3].Arr.size(); ++pos)
    {
        CGXDLMSVariant day;
        if ((ret = Normalize(fields[3].Arr[pos], DLMS_DATA_TYPE_UINT16, day)) != 0)
        {
            return ret;
        }
        plan.GetSpecialDays().push_back(day.uiVal);
    }
    data = plan;
    return 0;
}

static int ToVariant(const CGXTariffActivationTime& data, CGXDLMSVariant& value)
{
    const unsigned char time[] = { data.GetHour(), data.GetMinute(), data.GetSecond(), data.GetHundredths() };
    const unsigned char date[] = { (unsigned char)(data.GetYear() >> 8), (unsigned char)data.GetYear(), data.GetMonth(), data.GetDay(), data.GetDayOfWeek() };
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(2);
    value.Arr[0].Add(time, sizeof(time));
    value.Arr[1].Add(date, sizeof(date));
    return 0;
}

int CGXDLMSTariffPlan::Assign(CGXTariffActivationTime& data, const CGXDLMSVariant& value)
{
    if (value.vt != DLMS_DATA_TYPE_STRUCTURE || value.Arr.size() != 2 ||
        value.Arr[0].vt != DLMS_DATA_TYPE_OCTET_STRING || value.Arr[0].size != 4 ||
        value.Arr[1].vt != DLMS_DATA_TYPE_OCTET_STRING || value.Arr[1].size != 5)
    {
        return DLMS_ERROR_CODE_UNMATCH_TYPE;
    }
    const unsigned char* time = value.Arr[0].byteArr;
    const unsigned char* date = value.Arr[1].byteArr;
    data.SetHour(time[0]);
    data.SetMinute(time[1]);
    data.SetSecond(time[2]);
    data.SetHundredths(time[3]);
    data.SetYear((unsigned short)((date[0] << 8) | date[1]));
    data.SetMonth(date[2]);
    data.SetDay(date[3]);
    data.SetDayOfWeek(date[4]);
    return 0;
}

CGXDLMSTariffPlan::CGXDLMSTariffPlan() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_TARIFF_PLAN)
{
    GXHelpers::SetLogicalName("0.0.94.39.21.101", m_LN);
    Initialize();
}

CGXDLMSTariffPlan::CGXDLMSTariffPlan(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_TARIFF_PLAN, ln, 0)
{
    Initialize();
}

CGXDLMSTariffPlan::CGXDLMSTariffPlan(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_TARIFF_PLAN, ln, sn)
{
    Initialize();
}

void CGXDLMSTariffPlan::Initialize()
{
    m_Version = 0;
    m_Enabled = (bool)0;
}

std::string& CGXDLMSTariffPlan::GetCalendarName()
{
    return m_CalendarName;
}

int CGXDLMSTariffPlan::SetCalendarName(const std::string& value)
{
    if (value.size() > 65535)
    {
        return DLMS_ERROR_CODE_OUTOFMEMORY;
    }
    m_CalendarName = value;
    return 0;
}

bool CGXDLMSTariffPlan::GetEnabled()
{
    return m_Enabled;
}

void CGXDLMSTariffPlan::SetEnabled(bool value)
{
    m_Enabled = value;
}

CGXTariffPlan& CGXDLMSTariffPlan::GetPlan()
{
    return m_Plan;
}

int CGXDLMSTariffPlan::SetPlan(const CGXTariffPlan& value)
{
    if (!value.IsValid())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    m_Plan = value;
    return 0;
}

int CGXDLMSTariffPlan::SetPlan(const CGXDLMSVariant& value)
{
    return Assign(m_Plan, value);
}

CGXTariffActivationTime& CGXDLMSTariffPlan::GetActivationTime()
{
    return m_ActivationTime;
}

int CGXDLMSTariffPlan::SetActivationTime(const CGXTariffActivationTime& value)
{
    m_ActivationTime = value;
    return 0;
}

int CGXDLMSTariffPlan::SetActivationTime(const CGXDLMSVariant& value)
{
    return Assign(m_ActivationTime, value);
}

int CGXDLMSTariffPlan::GetAttributeCount()
{
    return 5;
}

int CGXDLMSTariffPlan::GetMethodCount()
{
    return 0;
}

int CGXDLMSTariffPlan::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (index < 1 || index > GetAttributeCount())
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    switch (index)
    {
    case 1:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 2:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSTariffPlan::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
{
    if (all || IsLogicalNameEmpty(m_LN))
    {
        attributes.push_back(1);
    }
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        if (all || CanRead(index))
        {
            attributes.push_back(index);
        }
    }
}

int CGXDLMSTariffPlan::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    DLMS_DATA_TYPE type;
    int ret = GetDataType(e.GetIndex(), type);
    if (ret != 0)
    {
        return ret;
    }
    CGXDLMSVariant value;
    switch (e.GetIndex())
    {
    case 1:
        ret = GetLogicalName(this, value);
        break;
    case 2:
        if (m_CalendarName.size() > 65535)
        {
            return DLMS_ERROR_CODE_OUTOFMEMORY;
        }
        value.Add((const unsigned char*)m_CalendarName.c_str(), (int)m_CalendarName.size());
        break;
    case 3:
        value = m_Enabled;
        break;
    case 4:
        ret = ToVariant(m_Plan, value);
        break;
    case 5:
        ret = ToVariant(m_ActivationTime, value);
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSTariffPlan::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    DLMS_DATA_TYPE type;
    int ret = GetDataType(e.GetIndex(), type);
    if (ret != 0)
    {
        return ret;
    }
    if (e.GetIndex() == 1)
    {
        return SetLogicalName(this, e.GetValue());
    }
    CGXDLMSVariant value;
    ret = Normalize(e.GetValue(), type, value);
    if (ret != 0)
    {
        return ret;
    }
    switch (e.GetIndex())
    {
    case 2:
        m_CalendarName.clear();
        if (value.GetSize() != 0)
        {
            m_CalendarName.assign((const char*)value.byteArr, value.GetSize());
        }
        break;
    case 3:
        m_Enabled = (bool)value.boolVal;
        break;
    case 4:
        return SetPlan(value);
    case 5:
        return SetActivationTime(value);
    }
    return 0;
}

void CGXDLMSTariffPlan::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string logicalName;
    GetLogicalName(logicalName);
    values.push_back(logicalName);
    CGXDLMSSettings settings(false);
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
        if (index == 2)
        {
            values.push_back(m_CalendarName);
            continue;
        }
        CGXDLMSVariant value;
        if (CGXDLMSObject::ReadAttribute(settings, this, index, value) == 0)
        {
            values.push_back(value.ToString());
        }
        else
        {
            values.push_back(std::string());
        }
    }
}

int CGXDLMSTariffPlan::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_TARIFF_PLAN
