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

#include "../include/GXDLMSWiSunDiagnostic.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_WI_SUN_DIAGNOSTIC

CGXDLMSWiSunDiagnostic::CGXDLMSWiSunDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WI_SUN_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.34.1.0.255", m_LN);
    Initialize();
}

CGXDLMSWiSunDiagnostic::CGXDLMSWiSunDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WI_SUN_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSWiSunDiagnostic::CGXDLMSWiSunDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_WI_SUN_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSWiSunDiagnostic::Initialize()
{
    m_Version = 0;
    m_SystemDescription.Clear();
    m_InterfaceNumber = (signed char)1;
    m_InterfaceTable.clear();
    m_NeighbourTableInformation.clear();
    m_TransmissionInformation.clear();
}

CGXByteBuffer& CGXDLMSWiSunDiagnostic::GetSystemDescription()
{
    return m_SystemDescription;
}

int CGXDLMSWiSunDiagnostic::SetSystemDescription(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_SystemDescription = copy;
    }
    return ret;
}

signed char CGXDLMSWiSunDiagnostic::GetInterfaceNumber()
{
    return m_InterfaceNumber;
}

void CGXDLMSWiSunDiagnostic::SetInterfaceNumber(signed char value)
{
    m_InterfaceNumber = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSWiSunDiagnostic::GetInterfaceTable()
{
    return m_InterfaceTable;
}

int CGXDLMSWiSunDiagnostic::SetInterfaceTable(const std::vector<CGXDLMSVariant>& value)
{
    m_InterfaceTable = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSWiSunDiagnostic::GetNeighbourTableInformation()
{
    return m_NeighbourTableInformation;
}

int CGXDLMSWiSunDiagnostic::SetNeighbourTableInformation(const std::vector<CGXDLMSVariant>& value)
{
    m_NeighbourTableInformation = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSWiSunDiagnostic::GetTransmissionInformation()
{
    return m_TransmissionInformation;
}

int CGXDLMSWiSunDiagnostic::SetTransmissionInformation(const std::vector<CGXDLMSVariant>& value)
{
    m_TransmissionInformation = value;
    return 0;
}

int CGXDLMSWiSunDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSWiSunDiagnostic::GetAttributeCount()
{
    return 6;
}

int CGXDLMSWiSunDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSWiSunDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_INT8;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSWiSunDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSWiSunDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_SystemDescription;
        break;
    case 3:
        value = m_InterfaceNumber;
        break;
    case 4:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_InterfaceTable;
        break;
    case 5:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_NeighbourTableInformation;
        break;
    case 6:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_TransmissionInformation;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSWiSunDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_SystemDescription.Clear();
        if ((ret = m_SystemDescription.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 3:
        m_InterfaceNumber = (signed char)value.cVal;
        break;
    case 4:
        m_InterfaceTable = value.Arr;
        break;
    case 5:
        m_NeighbourTableInformation = value.Arr;
        break;
    case 6:
        m_TransmissionInformation = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSWiSunDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSWiSunDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() != 1 || GetMethodCount() == 0)
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    if (!CGXDLMSCosemCodec::IsResetParameter(e.GetParameters()))
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    m_InterfaceNumber = (signed char)0;
    m_SystemDescription.Clear();
    m_InterfaceTable.clear();
    return 0;
}

#endif //DLMS_IGNORE_WI_SUN_DIAGNOSTIC
