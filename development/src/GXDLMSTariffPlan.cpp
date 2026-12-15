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
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_TARIFF_PLAN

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
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0900", value);
    if (ret == 0)
    {
        m_CalendarName.clear();
        if (value.GetSize() != 0)
        {
            m_CalendarName.assign((const char*)value.byteArr, value.GetSize());
        }
    }
    m_Enabled = (bool)0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("02041100010202051100110001051100110011001100110001051100110011001100110001051100110011001100110002051100110001051100110011001100110001051100110011001100110001051100110011001100110004000100", value);
    if (ret == 0)
    {
        m_Plan = value;
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("020209040000000009050001010101", value);
    if (ret == 0)
    {
        m_ActivationTime = value;
    }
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

CGXDLMSVariant& CGXDLMSTariffPlan::GetPlan()
{
    return m_Plan;
}

int CGXDLMSTariffPlan::SetPlan(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_Plan, normalized);
    if (ret == 0)
    {
        m_Plan = normalized;
    }
    return ret;
}

CGXDLMSVariant& CGXDLMSTariffPlan::GetActivationTime()
{
    return m_ActivationTime;
}

int CGXDLMSTariffPlan::SetActivationTime(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ActivationTime, normalized);
    if (ret == 0)
    {
        m_ActivationTime = normalized;
    }
    return ret;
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
        value = m_Plan;
        break;
    case 5:
        value = m_ActivationTime;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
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
    ret = CGXDLMSCosemCodec::Normalize(e.GetValue(), type, value);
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
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_Plan, value)) != 0)
        {
            return ret;
        }
        m_Plan = value;
        break;
    case 5:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_ActivationTime, value)) != 0)
        {
            return ret;
        }
        m_ActivationTime = value;
        break;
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
        if (CGXDLMSCosemCodec::ReadAttribute(settings, this, index, value) == 0)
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
