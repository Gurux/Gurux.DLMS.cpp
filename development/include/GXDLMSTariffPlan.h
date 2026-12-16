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

#ifndef GXDLMSTARIFFPLAN_H
#define GXDLMSTARIFFPLAN_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXBitString.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_TARIFF_PLAN

/** One interval in a recurring daily schedule (UNI/TS 11291-11-2, Table I.3). */
class CGXDLMSInterval
{
    unsigned char m_StartHour;
    unsigned char m_IntervalTariff;
    bool m_UseInterval;

public:
    CGXDLMSInterval();

    unsigned char GetStartHour() const;
    void SetStartHour(unsigned char value);

    unsigned char GetIntervalTariff() const;
    void SetIntervalTariff(unsigned char value);

    bool GetUseInterval() const;
    void SetUseInterval(bool value);
};

/** Seasonal schedule with five intervals for each day category. */
class CGXBandDescriptor
{
public:
    typedef CGXDLMSInterval Intervals[5];

private:
    unsigned char m_DayOfMonth;
    unsigned char m_Month;
    Intervals m_WorkingDayIntervals;
    Intervals m_SaturdayIntervals;
    Intervals m_HolidayIntervals;

public:
    CGXBandDescriptor();

    unsigned char GetDayOfMonth() const;
    void SetDayOfMonth(unsigned char value);

    unsigned char GetMonth() const;
    void SetMonth(unsigned char value);

    const Intervals& GetWorkingDayIntervals() const;
    Intervals& GetWorkingDayIntervals();
    void SetWorkingDayIntervals(const Intervals& value);

    const Intervals& GetSaturdayIntervals() const;
    Intervals& GetSaturdayIntervals();
    void SetSaturdayIntervals(const Intervals& value);

    const Intervals& GetHolidayIntervals() const;
    Intervals& GetHolidayIntervals();
    void SetHolidayIntervals(const Intervals& value);
};

/** Attribute 4. WeeklyActivation contains the 16 holiday bits in DLMS order. */
class CGXTariffPlan
{
    unsigned char m_DefaultTariffBand;
    CGXBandDescriptor m_WinterSeason;
    CGXBandDescriptor m_SummerSeason;
    CGXBitString m_WeeklyActivation;
    std::vector<unsigned short> m_SpecialDays;

public:
    CGXTariffPlan();

    unsigned char GetDefaultTariffBand() const;
    void SetDefaultTariffBand(unsigned char value);

    const CGXBandDescriptor& GetWinterSeason() const;
    CGXBandDescriptor& GetWinterSeason();
    void SetWinterSeason(const CGXBandDescriptor& value);

    const CGXBandDescriptor& GetSummerSeason() const;
    CGXBandDescriptor& GetSummerSeason();
    void SetSummerSeason(const CGXBandDescriptor& value);

    const CGXBitString& GetWeeklyActivation() const;
    void SetWeeklyActivation(const CGXBitString& value);

    const std::vector<unsigned short>& GetSpecialDays() const;
    std::vector<unsigned short>& GetSpecialDays();
    void SetSpecialDays(const std::vector<unsigned short>& value);

    bool IsValid() const;
};

/** Attribute 5 keeps the local time and date octets, including unspecified fields.
 *  No time-zone conversion or calendar normalization is performed. */
class CGXTariffActivationTime
{
    unsigned char m_Hour;
    unsigned char m_Minute;
    unsigned char m_Second;
    unsigned char m_Hundredths;
    unsigned short m_Year;
    unsigned char m_Month;
    unsigned char m_Day;
    unsigned char m_DayOfWeek;

public:
    CGXTariffActivationTime();

    unsigned char GetHour() const;
    void SetHour(unsigned char value);

    unsigned char GetMinute() const;
    void SetMinute(unsigned char value);

    unsigned char GetSecond() const;
    void SetSecond(unsigned char value);

    unsigned char GetHundredths() const;
    void SetHundredths(unsigned char value);

    unsigned short GetYear() const;
    void SetYear(unsigned short value);

    unsigned char GetMonth() const;
    void SetMonth(unsigned char value);

    unsigned char GetDay() const;
    void SetDay(unsigned char value);

    unsigned char GetDayOfWeek() const;
    void SetDayOfWeek(unsigned char value);
};

/**
 * @brief COSEM interface class 8192: TariffPlan.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSTariffPlan : public CGXDLMSObject
{
    static int ReadIntervals(const CGXDLMSVariant& value, CGXDLMSInterval (&intervals)[5]);
    static int ReadSeason(const CGXDLMSVariant& value, CGXBandDescriptor& season);
    static int Assign(CGXTariffPlan& data, const CGXDLMSVariant& value);
    static int Assign(CGXTariffActivationTime& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM OCTET_STRING value for CalendarName. */
    std::string m_CalendarName;
    /** COSEM BOOLEAN value for Enabled. */
    bool m_Enabled;
    /** COSEM STRUCTURE value for Plan. */
    CGXTariffPlan m_Plan;
    /** COSEM STRUCTURE value for ActivationTime. */
    CGXTariffActivationTime m_ActivationTime;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSTariffPlan();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSTariffPlan(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSTariffPlan(std::string ln, unsigned short sn);

    /** @brief Returns CalendarName (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetCalendarName();
    /** @brief Updates CalendarName.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCalendarName(const std::string& value);

    /** @brief Returns Enabled (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetEnabled();
    /** @brief Updates Enabled.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetEnabled(bool value);

    /** @brief Returns Plan (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXTariffPlan& GetPlan();
    /** @brief Updates Plan.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetPlan(const CGXDLMSVariant& value);
    /** Copy the typed Plan without constructing a protocol value. */
    int SetPlan(const CGXTariffPlan& value);

    /** @brief Returns ActivationTime (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXTariffActivationTime& GetActivationTime();
    /** @brief Updates ActivationTime.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetActivationTime(const CGXDLMSVariant& value);
    /** Copy the typed ActivationTime without constructing a protocol value. */
    int SetActivationTime(const CGXTariffActivationTime& value);

    /** @brief Number of attributes in the selected version. */
    int GetAttributeCount();
    /** @brief Number of methods in the selected version. */
    int GetMethodCount();
    /** @brief Replaces values with the attribute values in protocol order. */
    void GetValues(std::vector<std::string>& values);
    /** @brief Appends all attributes, or only readable attributes when all is false. */
    void GetAttributeIndexToRead(bool all, std::vector<int>& attributes);
    /** @brief Returns the wire type; rejects unsupported attribute indices. */
    int GetDataType(int index, DLMS_DATA_TYPE& type);
    /** @brief Reads an attribute; composite values are returned as encoded A-XDR. */
    int GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Updates a decoded attribute after checking its protocol type. */
    int SetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Executes a supported COSEM action; reports access errors in e. */
    int Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
};

#endif //DLMS_IGNORE_TARIFF_PLAN
#endif //GXDLMSTARIFFPLAN_H
