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
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_TARIFF_PLAN

/**
 * @brief COSEM interface class 8192: TariffPlan.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSTariffPlan : public CGXDLMSObject
{
    void Initialize();
    /** COSEM OCTET_STRING value for CalendarName. */
    std::string m_CalendarName;
    /** COSEM BOOLEAN value for Enabled. */
    bool m_Enabled;
    /** COSEM STRUCTURE value for Plan. */
    CGXDLMSVariant m_Plan;
    /** COSEM STRUCTURE value for ActivationTime. */
    CGXDLMSVariant m_ActivationTime;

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
    CGXDLMSVariant& GetPlan();
    /** @brief Updates Plan.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetPlan(const CGXDLMSVariant& value);

    /** @brief Returns ActivationTime (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSVariant& GetActivationTime();
    /** @brief Updates ActivationTime.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetActivationTime(const CGXDLMSVariant& value);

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
