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
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_SCHC_LPWAN_SETUP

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
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0906000000000000", value);
    if (ret == 0)
    {
        m_LpwanReference.clear();
        if (value.GetSize() == 6)
        {
            GXHelpers::GetLogicalName(value.byteArr, m_LpwanReference);
        }
    }
    m_CompressionDecompressionRules.clear();
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0208160012000011001100120000030011000100", value);
    if (ret == 0)
    {
        m_FragmentationReassemblyParameters = value;
    }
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

CGXDLMSVariant& CGXDLMSSchcLpwanSetup::GetFragmentationReassemblyParameters()
{
    return m_FragmentationReassemblyParameters;
}

int CGXDLMSSchcLpwanSetup::SetFragmentationReassemblyParameters(const CGXDLMSVariant& value)
{
    CGXDLMSVariant normalized;
    int ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_FragmentationReassemblyParameters, normalized);
    if (ret == 0)
    {
        m_FragmentationReassemblyParameters = normalized;
    }
    return ret;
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
        value = m_FragmentationReassemblyParameters;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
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
    ret = CGXDLMSCosemCodec::Normalize(e.GetValue(), type, value);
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
        if ((ret = CGXDLMSCosemCodec::NormalizeStructure(value, m_FragmentationReassemblyParameters, value)) != 0)
        {
            return ret;
        }
        m_FragmentationReassemblyParameters = value;
        break;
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

int CGXDLMSSchcLpwanSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_SCHC_LPWAN_SETUP
