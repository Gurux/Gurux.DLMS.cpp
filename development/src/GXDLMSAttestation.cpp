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

#include "../include/GXDLMSAttestation.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_ATTESTATION

CGXDLMSAttestation::CGXDLMSAttestation() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ATTESTATION)
{
    GXHelpers::SetLogicalName("0.0.43.3.0.255", m_LN);
    Initialize();
}

CGXDLMSAttestation::CGXDLMSAttestation(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ATTESTATION, ln, 0)
{
    Initialize();
}

CGXDLMSAttestation::CGXDLMSAttestation(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_ATTESTATION, ln, sn)
{
    Initialize();
}

void CGXDLMSAttestation::Initialize()
{
    m_Version = 0;
    m_AttestationToken.Clear();
    m_Certificates.clear();
    m_QualificationDeclaration.Clear();
}

CGXByteBuffer& CGXDLMSAttestation::GetAttestationToken()
{
    return m_AttestationToken;
}

int CGXDLMSAttestation::SetAttestationToken(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_AttestationToken = copy;
    }
    return ret;
}

std::vector<CGXDLMSVariant>& CGXDLMSAttestation::GetCertificates()
{
    return m_Certificates;
}

int CGXDLMSAttestation::SetCertificates(const std::vector<CGXDLMSVariant>& value)
{
    m_Certificates = value;
    return 0;
}

CGXByteBuffer& CGXDLMSAttestation::GetQualificationDeclaration()
{
    return m_QualificationDeclaration;
}

int CGXDLMSAttestation::SetQualificationDeclaration(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_QualificationDeclaration = copy;
    }
    return ret;
}

int CGXDLMSAttestation::GenerateAttestationToken(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(data);
    CGXDLMSVariant parameters(argument0);
    return CGXDLMSCosemCodec::MethodRequest(client, this, 1, parameters, reply);
}

int CGXDLMSAttestation::GetAttributeCount()
{
    return 4;
}

int CGXDLMSAttestation::GetMethodCount()
{
    return 1;
}

int CGXDLMSAttestation::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_OCTET_STRING;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSAttestation::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSAttestation::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_AttestationToken;
        break;
    case 3:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_Certificates;
        break;
    case 4:
        value = m_QualificationDeclaration;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSAttestation::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_AttestationToken.Clear();
        if ((ret = m_AttestationToken.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 3:
        m_Certificates = value.Arr;
        break;
    case 4:
        m_QualificationDeclaration.Clear();
        if ((ret = m_QualificationDeclaration.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    }
    return 0;
}

void CGXDLMSAttestation::GetValues(std::vector<std::string>& values)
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

int CGXDLMSAttestation::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_ATTESTATION
