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

#include "../include/GXDLMSIsoIec14908Identification.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ISO_IEC_14908_IDENTIFICATION

CGXDLMSIsoIec14908Identification::CGXDLMSIsoIec14908Identification() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_IDENTIFICATION)
{
    GXHelpers::SetLogicalName("0.0.32.0.0.255", m_LN);
    Initialize();
}

CGXDLMSIsoIec14908Identification::CGXDLMSIsoIec14908Identification(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_IDENTIFICATION, ln, 0)
{
    Initialize();
}

CGXDLMSIsoIec14908Identification::CGXDLMSIsoIec14908Identification(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ISO_IEC_14908_IDENTIFICATION, ln, sn)
{
    Initialize();
}

void CGXDLMSIsoIec14908Identification::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    m_NodeId = (unsigned char)1;
    m_SubnetId = (unsigned char)1;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0903000000", value);
    if (ret == 0)
    {
        m_DomainId.Clear();
        ret = m_DomainId.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("09080000000000000000", value);
    if (ret == 0)
    {
        m_ProgramId.Clear();
        ret = m_ProgramId.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0906000000000000", value);
    if (ret == 0)
    {
        m_UniqueNodeId.Clear();
        ret = m_UniqueNodeId.Set(value.byteArr, value.GetSize());
        if (ret != 0)
        {
            return;
        }
    }
}

unsigned char CGXDLMSIsoIec14908Identification::GetNodeId()
{
    return m_NodeId;
}

void CGXDLMSIsoIec14908Identification::SetNodeId(unsigned char value)
{
    m_NodeId = value;
}

unsigned char CGXDLMSIsoIec14908Identification::GetSubnetId()
{
    return m_SubnetId;
}

void CGXDLMSIsoIec14908Identification::SetSubnetId(unsigned char value)
{
    m_SubnetId = value;
}

CGXByteBuffer& CGXDLMSIsoIec14908Identification::GetDomainId()
{
    return m_DomainId;
}

int CGXDLMSIsoIec14908Identification::SetDomainId(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_DomainId = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSIsoIec14908Identification::GetProgramId()
{
    return m_ProgramId;
}

int CGXDLMSIsoIec14908Identification::SetProgramId(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_ProgramId = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSIsoIec14908Identification::GetUniqueNodeId()
{
    return m_UniqueNodeId;
}

int CGXDLMSIsoIec14908Identification::SetUniqueNodeId(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_UniqueNodeId = copy;
    }
    return ret;
}

int CGXDLMSIsoIec14908Identification::GetAttributeCount()
{
    return 6;
}

int CGXDLMSIsoIec14908Identification::GetMethodCount()
{
    return 0;
}

int CGXDLMSIsoIec14908Identification::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSIsoIec14908Identification::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSIsoIec14908Identification::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_NodeId;
        break;
    case 3:
        value = m_SubnetId;
        break;
    case 4:
        value = m_DomainId;
        break;
    case 5:
        value = m_ProgramId;
        break;
    case 6:
        value = m_UniqueNodeId;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSIsoIec14908Identification::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_NodeId = (unsigned char)value.bVal;
        break;
    case 3:
        m_SubnetId = (unsigned char)value.bVal;
        break;
    case 4:
        m_DomainId.Clear();
        if ((ret = m_DomainId.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 5:
        m_ProgramId.Clear();
        if ((ret = m_ProgramId.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 6:
        m_UniqueNodeId.Clear();
        if ((ret = m_UniqueNodeId.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    }
    return 0;
}

void CGXDLMSIsoIec14908Identification::GetValues(std::vector<std::string>& values)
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

int CGXDLMSIsoIec14908Identification::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ISO_IEC_14908_IDENTIFICATION
