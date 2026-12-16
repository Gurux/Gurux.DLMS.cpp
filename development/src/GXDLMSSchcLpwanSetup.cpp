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

#include "../include/GXDLMSSchcLpwanSetup.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_SCHC_LPWAN_SETUP

CGXSchcFragmentationParameters::CGXSchcFragmentationParameters() :
    m_RuleIdScheme(0),
    m_MaximumPacketSize(0),
    m_PaddingLayer2WordSize(0),
    m_PaddingBitsValue(0),
    m_DelayAfterTransmission(0),
    m_InterleavedPacketTransmission(false),
    m_WindowSize(0)
{
}

unsigned char CGXSchcFragmentationParameters::GetRuleIdScheme() const
{
    return m_RuleIdScheme;
}

void CGXSchcFragmentationParameters::SetRuleIdScheme(unsigned char value)
{
    m_RuleIdScheme = value;
}

unsigned short CGXSchcFragmentationParameters::GetMaximumPacketSize() const
{
    return m_MaximumPacketSize;
}

void CGXSchcFragmentationParameters::SetMaximumPacketSize(unsigned short value)
{
    m_MaximumPacketSize = value;
}

unsigned char CGXSchcFragmentationParameters::GetPaddingLayer2WordSize() const
{
    return m_PaddingLayer2WordSize;
}

void CGXSchcFragmentationParameters::SetPaddingLayer2WordSize(unsigned char value)
{
    m_PaddingLayer2WordSize = value;
}

unsigned char CGXSchcFragmentationParameters::GetPaddingBitsValue() const
{
    return m_PaddingBitsValue;
}

void CGXSchcFragmentationParameters::SetPaddingBitsValue(unsigned char value)
{
    m_PaddingBitsValue = value;
}

unsigned short CGXSchcFragmentationParameters::GetDelayAfterTransmission() const
{
    return m_DelayAfterTransmission;
}

void CGXSchcFragmentationParameters::SetDelayAfterTransmission(unsigned short value)
{
    m_DelayAfterTransmission = value;
}

bool CGXSchcFragmentationParameters::GetInterleavedPacketTransmission() const
{
    return m_InterleavedPacketTransmission;
}

void CGXSchcFragmentationParameters::SetInterleavedPacketTransmission(bool value)
{
    m_InterleavedPacketTransmission = value;
}

unsigned char CGXSchcFragmentationParameters::GetWindowSize() const
{
    return m_WindowSize;
}

void CGXSchcFragmentationParameters::SetWindowSize(unsigned char value)
{
    m_WindowSize = value;
}

const std::vector<CGXDLMSVariant>& CGXSchcFragmentationParameters::GetRuleParameters() const
{
    return m_RuleParameters;
}

std::vector<CGXDLMSVariant>& CGXSchcFragmentationParameters::GetRuleParameters()
{
    return m_RuleParameters;
}

void CGXSchcFragmentationParameters::SetRuleParameters(const std::vector<CGXDLMSVariant>& value)
{
    m_RuleParameters = value;
}

static int ToVariant(const CGXSchcFragmentationParameters& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(8);
    value.Arr[0].vt = DLMS_DATA_TYPE_ENUM;
    value.Arr[0].bVal = data.GetRuleIdScheme();
    value.Arr[1] = data.GetMaximumPacketSize();
    value.Arr[2] = data.GetPaddingLayer2WordSize();
    value.Arr[3] = data.GetPaddingBitsValue();
    value.Arr[4] = data.GetDelayAfterTransmission();
    value.Arr[5] = data.GetInterleavedPacketTransmission();
    value.Arr[6] = data.GetWindowSize();
    value.Arr[7].vt = DLMS_DATA_TYPE_ARRAY;
    value.Arr[7].Arr = data.GetRuleParameters();
    return 0;
}

int CGXDLMSSchcLpwanSetup::Assign(CGXSchcFragmentationParameters& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_ENUM, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_UINT8,
        DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_UINT16, DLMS_DATA_TYPE_BOOLEAN,
        DLMS_DATA_TYPE_UINT8, DLMS_DATA_TYPE_ARRAY
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetRuleIdScheme(fields[0].bVal);
    data.SetMaximumPacketSize(fields[1].uiVal);
    data.SetPaddingLayer2WordSize(fields[2].bVal);
    data.SetPaddingBitsValue(fields[3].bVal);
    data.SetDelayAfterTransmission(fields[4].uiVal);
    data.SetInterleavedPacketTransmission(fields[5].boolVal);
    data.SetWindowSize(fields[6].bVal);
    data.GetRuleParameters().swap(fields[7].Arr);
    return 0;
}

CGXDLMSSchcLpwanSetup::CGXDLMSSchcLpwanSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SCHC_LPWAN_SETUP)
{
    GXHelpers::SetLogicalName("0.0.25.12.0.255", m_LN);
    Initialize();
}

CGXDLMSSchcLpwanSetup::CGXDLMSSchcLpwanSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SCHC_LPWAN_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSSchcLpwanSetup::CGXDLMSSchcLpwanSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SCHC_LPWAN_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSSchcLpwanSetup::Initialize()
{
    m_Version = 0;
    m_LpwanReference = "0.0.0.0.0.0";
    m_CompressionDecompressionRules.clear();
}

std::string& CGXDLMSSchcLpwanSetup::GetLpwanReference()
{
    return m_LpwanReference;
}

int CGXDLMSSchcLpwanSetup::SetLpwanReference(const std::string& value)
{
    unsigned char logicalName[6];
    int ret = GXHelpers::SetLogicalName(value.c_str(), logicalName);
    if (ret == 0)
    {
        m_LpwanReference = value;
    }
    return ret;
}

std::vector<CGXDLMSVariant>& CGXDLMSSchcLpwanSetup::GetCompressionDecompressionRules()
{
    return m_CompressionDecompressionRules;
}

int CGXDLMSSchcLpwanSetup::SetCompressionDecompressionRules(const std::vector<CGXDLMSVariant>& value)
{
    m_CompressionDecompressionRules = value;
    return 0;
}

CGXSchcFragmentationParameters& CGXDLMSSchcLpwanSetup::GetFragmentationReassemblyParameters()
{
    return m_FragmentationReassemblyParameters;
}

int CGXDLMSSchcLpwanSetup::SetFragmentationReassemblyParameters(const CGXSchcFragmentationParameters& value)
{
    m_FragmentationReassemblyParameters = value;
    return 0;
}

int CGXDLMSSchcLpwanSetup::SetFragmentationReassemblyParameters(const CGXDLMSVariant& value)
{
    return Assign(m_FragmentationReassemblyParameters, value);
}

int CGXDLMSSchcLpwanSetup::GetAttributeCount()
{
    return 4;
}

int CGXDLMSSchcLpwanSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSSchcLpwanSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSSchcLpwanSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSSchcLpwanSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        {
            unsigned char logicalName[6];
            ret = GXHelpers::SetLogicalName(m_LpwanReference.c_str(), logicalName);
            if (ret == 0)
            {
                value.Add(logicalName, 6);
            }
        }
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_CompressionDecompressionRules;
        break;
    case 4:
        ret = ToVariant(m_FragmentationReassemblyParameters, value);
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSSchcLpwanSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        if (value.GetSize() != 6)
        {
            return DLMS_ERROR_CODE_UNMATCH_TYPE;
        }
        GXHelpers::GetLogicalName(value.byteArr, m_LpwanReference);
        break;
    case 3:
        m_CompressionDecompressionRules = value.Arr;
        break;
    case 4:
        return SetFragmentationReassemblyParameters(value);
    }
    return 0;
}

void CGXDLMSSchcLpwanSetup::GetValues(std::vector<std::string>& values)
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
            values.push_back(m_LpwanReference);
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

int CGXDLMSSchcLpwanSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_SCHC_LPWAN_SETUP
