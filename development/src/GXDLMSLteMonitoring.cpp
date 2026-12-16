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
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_LTE_MONITORING

CGXLteNetworkParameters::CGXLteNetworkParameters() :
    m_T3402(0),
    m_T3412(0),
    m_T3412ext2(0),
    m_T3324(0),
    m_TeDRX(0),
    m_TPTW(0),
    m_QRxlevMin(0),
    m_QRxlevMinCE(0),
    m_QRxLevMinCE1(0)
{
}

unsigned short CGXLteNetworkParameters::GetT3402() const
{
    return m_T3402;
}

void CGXLteNetworkParameters::SetT3402(unsigned short value)
{
    m_T3402 = value;
}

unsigned short CGXLteNetworkParameters::GetT3412() const
{
    return m_T3412;
}

void CGXLteNetworkParameters::SetT3412(unsigned short value)
{
    m_T3412 = value;
}

unsigned int CGXLteNetworkParameters::GetT3412ext2() const
{
    return m_T3412ext2;
}

void CGXLteNetworkParameters::SetT3412ext2(unsigned int value)
{
    m_T3412ext2 = value;
}

unsigned short CGXLteNetworkParameters::GetT3324() const
{
    return m_T3324;
}

void CGXLteNetworkParameters::SetT3324(unsigned short value)
{
    m_T3324 = value;
}

unsigned int CGXLteNetworkParameters::GetTeDRX() const
{
    return m_TeDRX;
}

void CGXLteNetworkParameters::SetTeDRX(unsigned int value)
{
    m_TeDRX = value;
}

unsigned short CGXLteNetworkParameters::GetTPTW() const
{
    return m_TPTW;
}

void CGXLteNetworkParameters::SetTPTW(unsigned short value)
{
    m_TPTW = value;
}

signed char CGXLteNetworkParameters::GetQRxlevMin() const
{
    return m_QRxlevMin;
}

void CGXLteNetworkParameters::SetQRxlevMin(signed char value)
{
    m_QRxlevMin = value;
}

signed char CGXLteNetworkParameters::GetQRxlevMinCE() const
{
    return m_QRxlevMinCE;
}

void CGXLteNetworkParameters::SetQRxlevMinCE(signed char value)
{
    m_QRxlevMinCE = value;
}

signed char CGXLteNetworkParameters::GetQRxLevMinCE1() const
{
    return m_QRxLevMinCE1;
}

void CGXLteNetworkParameters::SetQRxLevMinCE1(signed char value)
{
    m_QRxLevMinCE1 = value;
}

CGXLteQualityOfService::CGXLteQualityOfService() :
    m_SignalQuality(0),
    m_SignalLevel(0),
    m_SignalToNoiseRatio(0),
    m_CoverageEnhancement(0)
{
}

signed char CGXLteQualityOfService::GetSignalQuality() const
{
    return m_SignalQuality;
}

void CGXLteQualityOfService::SetSignalQuality(signed char value)
{
    m_SignalQuality = value;
}

signed char CGXLteQualityOfService::GetSignalLevel() const
{
    return m_SignalLevel;
}

void CGXLteQualityOfService::SetSignalLevel(signed char value)
{
    m_SignalLevel = value;
}

signed char CGXLteQualityOfService::GetSignalToNoiseRatio() const
{
    return m_SignalToNoiseRatio;
}

void CGXLteQualityOfService::SetSignalToNoiseRatio(signed char value)
{
    m_SignalToNoiseRatio = value;
}

unsigned char CGXLteQualityOfService::GetCoverageEnhancement() const
{
    return m_CoverageEnhancement;
}

void CGXLteQualityOfService::SetCoverageEnhancement(unsigned char value)
{
    m_CoverageEnhancement = value;
}

static int ToVariant(const CGXLteNetworkParameters& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(9);
    value.Arr[0] = data.GetT3402();
    value.Arr[1] = data.GetT3412();
    value.Arr[2] = data.GetT3412ext2();
    value.Arr[3] = data.GetT3324();
    value.Arr[4] = data.GetTeDRX();
    value.Arr[5] = data.GetTPTW();
    value.Arr[6] = (char)data.GetQRxlevMin();
    value.Arr[7] = (char)data.GetQRxlevMinCE();
    value.Arr[8] = (char)data.GetQRxLevMinCE1();
    return 0;
}

int CGXDLMSLteMonitoring::Assign(CGXLteNetworkParameters& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT32,
        DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT16,
        DLMS_DATA_TYPE_INT8, DLMS_DATA_TYPE_INT8, DLMS_DATA_TYPE_INT8
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetT3402(fields[0].uiVal);
    data.SetT3412(fields[1].uiVal);
    data.SetT3412ext2((unsigned int)fields[2].ulVal);
    data.SetT3324(fields[3].uiVal);
    data.SetTeDRX((unsigned int)fields[4].ulVal);
    data.SetTPTW(fields[5].uiVal);
    data.SetQRxlevMin(fields[6].cVal);
    data.SetQRxlevMinCE(fields[7].cVal);
    data.SetQRxLevMinCE1(fields[8].cVal);
    return 0;
}

static int ToVariant(const CGXLteQualityOfService& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(4);
    value.Arr[0] = (char)data.GetSignalQuality();
    value.Arr[1] = (char)data.GetSignalLevel();
    value.Arr[2] = (char)data.GetSignalToNoiseRatio();
    value.Arr[3].vt = DLMS_DATA_TYPE_ENUM;
    value.Arr[3].bVal = data.GetCoverageEnhancement();
    return 0;
}

int CGXDLMSLteMonitoring::Assign(CGXLteQualityOfService& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_INT8, DLMS_DATA_TYPE_INT8, DLMS_DATA_TYPE_INT8,
        DLMS_DATA_TYPE_ENUM
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetSignalQuality(fields[0].cVal);
    data.SetSignalLevel(fields[1].cVal);
    data.SetSignalToNoiseRatio(fields[2].cVal);
    data.SetCoverageEnhancement(fields[3].bVal);
    return 0;
}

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
    m_Version = 1;
}

CGXLteNetworkParameters& CGXDLMSLteMonitoring::GetNetworkParameters()
{
    return m_NetworkParameters;
}

int CGXDLMSLteMonitoring::SetNetworkParameters(const CGXLteNetworkParameters& value)
{
    m_NetworkParameters = value;
    return 0;
}

int CGXDLMSLteMonitoring::SetNetworkParameters(const CGXDLMSVariant& value)
{
    return Assign(m_NetworkParameters, value);
}

CGXLteQualityOfService& CGXDLMSLteMonitoring::GetQualityOfService()
{
    return m_QualityOfService;
}

int CGXDLMSLteMonitoring::SetQualityOfService(const CGXLteQualityOfService& value)
{
    m_QualityOfService = value;
    return 0;
}

int CGXDLMSLteMonitoring::SetQualityOfService(const CGXDLMSVariant& value)
{
    return Assign(m_QualityOfService, value);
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
        CGXDLMSVariant legacy;
        legacy.vt = DLMS_DATA_TYPE_STRUCTURE;
        legacy.Arr.push_back(m_NetworkParameters.GetT3402());
        legacy.Arr.push_back(m_NetworkParameters.GetT3412());
        legacy.Arr.push_back((unsigned char)m_QualityOfService.GetSignalQuality());
        legacy.Arr.push_back((unsigned char)m_QualityOfService.GetSignalLevel());
        legacy.Arr.push_back((char)m_NetworkParameters.GetQRxlevMinCE());
        return e.SetTypedValue(settings, DLMS_DATA_TYPE_STRUCTURE, legacy);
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
        ret = ToVariant(m_NetworkParameters, value);
        break;
    case 3:
        ret = ToVariant(m_QualityOfService, value);
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSLteMonitoring::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (m_Version == 0 && e.GetIndex() == 2)
    {
        static const DLMS_DATA_TYPE types[] = {
            DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT8,
            DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_INT8
        };
        std::vector<CGXDLMSVariant> fields;
        int ret = GetFields(e.GetValue(), types, 5, fields);
        if (ret != 0)
        {
            return ret;
        }
        m_NetworkParameters.SetT3402(fields[0].uiVal);
        m_NetworkParameters.SetT3412(fields[1].uiVal);
        m_QualityOfService.SetSignalQuality((signed char)fields[2].bVal);
        m_QualityOfService.SetSignalLevel((signed char)fields[3].bVal);
        m_NetworkParameters.SetQRxlevMinCE(fields[4].cVal);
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
    ret = Normalize(e.GetValue(), type, value);
    if (ret != 0)
    {
        return ret;
    }
    switch (e.GetIndex())
    {
    case 2:
        return SetNetworkParameters(value);
    case 3:
        return SetQualityOfService(value);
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

int CGXDLMSLteMonitoring::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_LTE_MONITORING
