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

#include "../include/GXDLMSIEC6205541Attributes.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_IEC_62055_41_ATTRIBUTES

CGXDLMSMeterPrimaryAccountNumber::CGXDLMSMeterPrimaryAccountNumber() :
    m_IssuerId(0),
    m_DecoderReferenceNumber(0),
    m_PanCheckDigit(0)
{
}

unsigned int CGXDLMSMeterPrimaryAccountNumber::GetIssuerId() const
{
    return m_IssuerId;
}

void CGXDLMSMeterPrimaryAccountNumber::SetIssuerId(unsigned int value)
{
    m_IssuerId = value;
}

GXUInt64 CGXDLMSMeterPrimaryAccountNumber::GetDecoderReferenceNumber() const
{
    return m_DecoderReferenceNumber;
}

void CGXDLMSMeterPrimaryAccountNumber::SetDecoderReferenceNumber(GXUInt64 value)
{
    m_DecoderReferenceNumber = value;
}

unsigned char CGXDLMSMeterPrimaryAccountNumber::GetPanCheckDigit() const
{
    return m_PanCheckDigit;
}

void CGXDLMSMeterPrimaryAccountNumber::SetPanCheckDigit(unsigned char value)
{
    m_PanCheckDigit = value;
}

static int ToVariant(const CGXDLMSMeterPrimaryAccountNumber& data, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(3);
    value.Arr[0] = data.GetIssuerId();
    value.Arr[1] = data.GetDecoderReferenceNumber();
    value.Arr[2] = data.GetPanCheckDigit();
    return 0;
}

int CGXDLMSIEC6205541Attributes::Assign(CGXDLMSMeterPrimaryAccountNumber& data, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT64, DLMS_DATA_TYPE_UINT8
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    data.SetIssuerId((unsigned int)fields[0].ulVal);
    data.SetDecoderReferenceNumber(fields[1].ullVal);
    data.SetPanCheckDigit(fields[2].bVal);
    return 0;
}

CGXDLMSIEC6205541Attributes::CGXDLMSIEC6205541Attributes() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IEC_62055_41_ATTRIBUTES)
{
    GXHelpers::SetLogicalName("0.0.19.60.0.255", m_LN);
    Initialize();
}

CGXDLMSIEC6205541Attributes::CGXDLMSIEC6205541Attributes(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IEC_62055_41_ATTRIBUTES, ln, 0)
{
    Initialize();
}

CGXDLMSIEC6205541Attributes::CGXDLMSIEC6205541Attributes(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_IEC_62055_41_ATTRIBUTES, ln, sn)
{
    Initialize();
}

void CGXDLMSIEC6205541Attributes::Initialize()
{
    m_Version = 0;
    m_TokenCarrierTypes.clear();
    m_EncryptionAlgorithm = (unsigned char)0;
    m_SupplyGroupCode = (uint32_t)0;
    m_TariffIndex = (unsigned char)0;
    m_KeyRevisionNumber = (unsigned char)0;
    m_KeyType = (unsigned char)0;
    m_KeyExpiryNumber = (unsigned char)0;
    m_KctSupported = (unsigned char)0;
}

CGXDLMSMeterPrimaryAccountNumber& CGXDLMSIEC6205541Attributes::GetMeterPan()
{
    return m_MeterPan;
}

int CGXDLMSIEC6205541Attributes::SetMeterPan(const CGXDLMSMeterPrimaryAccountNumber& value)
{
    m_MeterPan = value;
    return 0;
}

int CGXDLMSIEC6205541Attributes::SetMeterPan(const CGXDLMSVariant& value)
{
    return Assign(m_MeterPan, value);
}

std::string& CGXDLMSIEC6205541Attributes::GetCommodity()
{
    return m_Commodity;
}

int CGXDLMSIEC6205541Attributes::SetCommodity(const std::string& value)
{
    m_Commodity = value;
    return 0;
}

std::vector<CGXDLMSVariant>& CGXDLMSIEC6205541Attributes::GetTokenCarrierTypes()
{
    return m_TokenCarrierTypes;
}

int CGXDLMSIEC6205541Attributes::SetTokenCarrierTypes(const std::vector<CGXDLMSVariant>& value)
{
    m_TokenCarrierTypes = value;
    return 0;
}

unsigned char CGXDLMSIEC6205541Attributes::GetEncryptionAlgorithm()
{
    return m_EncryptionAlgorithm;
}

void CGXDLMSIEC6205541Attributes::SetEncryptionAlgorithm(unsigned char value)
{
    m_EncryptionAlgorithm = value;
}

uint32_t CGXDLMSIEC6205541Attributes::GetSupplyGroupCode()
{
    return m_SupplyGroupCode;
}

void CGXDLMSIEC6205541Attributes::SetSupplyGroupCode(uint32_t value)
{
    m_SupplyGroupCode = value;
}

unsigned char CGXDLMSIEC6205541Attributes::GetTariffIndex()
{
    return m_TariffIndex;
}

void CGXDLMSIEC6205541Attributes::SetTariffIndex(unsigned char value)
{
    m_TariffIndex = value;
}

unsigned char CGXDLMSIEC6205541Attributes::GetKeyRevisionNumber()
{
    return m_KeyRevisionNumber;
}

void CGXDLMSIEC6205541Attributes::SetKeyRevisionNumber(unsigned char value)
{
    m_KeyRevisionNumber = value;
}

unsigned char CGXDLMSIEC6205541Attributes::GetKeyType()
{
    return m_KeyType;
}

void CGXDLMSIEC6205541Attributes::SetKeyType(unsigned char value)
{
    m_KeyType = value;
}

unsigned char CGXDLMSIEC6205541Attributes::GetKeyExpiryNumber()
{
    return m_KeyExpiryNumber;
}

void CGXDLMSIEC6205541Attributes::SetKeyExpiryNumber(unsigned char value)
{
    m_KeyExpiryNumber = value;
}

unsigned char CGXDLMSIEC6205541Attributes::GetKctSupported()
{
    return m_KctSupported;
}

void CGXDLMSIEC6205541Attributes::SetKctSupported(unsigned char value)
{
    m_KctSupported = value;
}

std::string& CGXDLMSIEC6205541Attributes::GetStsCertificate()
{
    return m_StsCertificate;
}

int CGXDLMSIEC6205541Attributes::SetStsCertificate(const std::string& value)
{
    m_StsCertificate = value;
    return 0;
}

int CGXDLMSIEC6205541Attributes::GetAttributeCount()
{
    return 12;
}

int CGXDLMSIEC6205541Attributes::GetMethodCount()
{
    return 0;
}

int CGXDLMSIEC6205541Attributes::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_STRING;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_STRING;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSIEC6205541Attributes::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSIEC6205541Attributes::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        ret = ToVariant(m_MeterPan, value);
        break;
    case 3:
        value = m_Commodity;
        break;
    case 4:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_TokenCarrierTypes;
        break;
    case 5:
        value = m_EncryptionAlgorithm;
        break;
    case 6:
        value = m_SupplyGroupCode;
        break;
    case 7:
        value = m_TariffIndex;
        break;
    case 8:
        value = m_KeyRevisionNumber;
        break;
    case 9:
        value = m_KeyType;
        break;
    case 10:
        value = m_KeyExpiryNumber;
        break;
    case 11:
        value = m_KctSupported;
        break;
    case 12:
        value = m_StsCertificate;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSIEC6205541Attributes::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        return SetMeterPan(value);
    case 3:
        m_Commodity = value.strVal;
        break;
    case 4:
        m_TokenCarrierTypes = value.Arr;
        break;
    case 5:
        m_EncryptionAlgorithm = (unsigned char)value.bVal;
        break;
    case 6:
        m_SupplyGroupCode = (uint32_t)value.ulVal;
        break;
    case 7:
        m_TariffIndex = (unsigned char)value.bVal;
        break;
    case 8:
        m_KeyRevisionNumber = (unsigned char)value.bVal;
        break;
    case 9:
        m_KeyType = (unsigned char)value.bVal;
        break;
    case 10:
        m_KeyExpiryNumber = (unsigned char)value.bVal;
        break;
    case 11:
        m_KctSupported = (unsigned char)value.bVal;
        break;
    case 12:
        m_StsCertificate = value.strVal;
        break;
    }
    return 0;
}

void CGXDLMSIEC6205541Attributes::GetValues(std::vector<std::string>& values)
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

int CGXDLMSIEC6205541Attributes::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_IEC_62055_41_ATTRIBUTES
