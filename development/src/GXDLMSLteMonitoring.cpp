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

#include "../include/GXDLMSLteMonitoring.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_LTE_MONITORING

CGXDLMSLteMonitoring::CGXDLMSLteMonitoring() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LTE_MONITORING)
{
    GXHelpers::SetLogicalName("0.0.25.11.0.255", m_LN);
    Initialize();
}

CGXDLMSLteMonitoring::CGXDLMSLteMonitoring(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LTE_MONITORING, ln, 0)
{
    Initialize();
}

CGXDLMSLteMonitoring::CGXDLMSLteMonitoring(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_LTE_MONITORING, ln, sn)
{
    Initialize();
}

void CGXDLMSLteMonitoring::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 1;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0209120000120000060000000012000006000000001200000F000F000F00", value);
    if (ret == 0)
    {
        m_NetworkParameters = value;
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("02040F000F000F001600", value);
    if (ret == 0)
    {
        m_QualityOfService = value;
    }
}

CGXDLMSVariant& CGXDLMSLteMonitoring::GetNetworkParameters()
{
    return m_NetworkParameters;
}

int CGXDLMSLteMonitoring::SetNetworkParameters(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_NetworkParameters, normalized);
    if (ret == 0)
    {
        m_NetworkParameters = normalized;
    }
    return ret;
}

CGXDLMSVariant& CGXDLMSLteMonitoring::GetQualityOfService()
{
    return m_QualityOfService;
}

int CGXDLMSLteMonitoring::SetQualityOfService(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_QualityOfService, normalized);
    if (ret == 0)
    {
        m_QualityOfService = normalized;
    }
    return ret;
}

int CGXDLMSLteMonitoring::GetAttributeCount()
{
    switch (m_Version)
    {
    case 0:
    {
        return 2;
    }
    case 1:
    default:
    {
        return 3;
    }
    }
}

int CGXDLMSLteMonitoring::GetMethodCount()
{
    return 0;
}

int CGXDLMSLteMonitoring::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSLteMonitoring::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSLteMonitoring::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (m_Version == 0 && e.GetIndex() == 2)
    {
        if (m_NetworkParameters.Arr.size() != 9 || m_QualityOfService.Arr.size() != 4)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        CGXDLMSVariant legacy;
        legacy.vt = DLMS_DATA_TYPE_STRUCTURE;
        legacy.Arr.push_back(m_NetworkParameters.Arr[0]);
        legacy.Arr.push_back(m_NetworkParameters.Arr[1]);
        legacy.Arr.push_back(CGXDLMSVariant((unsigned char)m_QualityOfService.Arr[0].ToInteger()));
        legacy.Arr.push_back(CGXDLMSVariant((unsigned char)m_QualityOfService.Arr[1].ToInteger()));
        legacy.Arr.push_back(m_NetworkParameters.Arr[7]);
        return CGXDLMSCosemCodec::ReturnValue(settings, e, DLMS_DATA_TYPE_STRUCTURE, legacy);
    }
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
        value = m_NetworkParameters;
        break;
    case 3:
        value = m_QualityOfService;
        break;
    }
    if (ret != 0)
{
    return ret;
}
return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSLteMonitoring::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (m_Version == 0 && e.GetIndex() == 2)
    {
        if (e.GetValue().vt != DLMS_DATA_TYPE_STRUCTURE || e.GetValue().Arr.size() != 5)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        m_NetworkParameters.Arr[0] = e.GetValue().Arr[0];
        m_NetworkParameters.Arr[1] = e.GetValue().Arr[1];
        m_QualityOfService.Arr[0] = (char)e.GetValue().Arr[2].ToInteger();
        m_QualityOfService.Arr[1] = (char)e.GetValue().Arr[3].ToInteger();
        // Keep the legacy fifth field in the same slot used by GetValue.
        m_NetworkParameters.Arr[7] = e.GetValue().Arr[4];
        return 0;
    }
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
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_NetworkParameters, value)) != 0)
        {
            return ret;
        }
        m_NetworkParameters = value;
        break;
    case 3:
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_QualityOfService, value)) != 0)
        {
            return ret;
        }
        m_QualityOfService = value;
        break;
    }
    return 0;
}

void CGXDLMSLteMonitoring::GetValues(std::vector<std::string>& values)
{
    values.clear();
    std::string logicalName;
    GetLogicalName(logicalName);
    values.push_back(logicalName);
    CGXDLMSSettings settings(false);
    for (int index = 2; index <= GetAttributeCount(); ++index)
    {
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

int CGXDLMSLteMonitoring::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_LTE_MONITORING
