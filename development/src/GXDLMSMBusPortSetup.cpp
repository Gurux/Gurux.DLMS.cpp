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

#include "../include/GXDLMSMBusPortSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_MBUS_PORT_SETUP

CGXDLMSMBusPortSetup::CGXDLMSMBusPortSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MBUS_PORT_SETUP)
{
    GXHelpers::SetLogicalName("0.0.24.8.0.255", m_LN);
    Initialize();
}

CGXDLMSMBusPortSetup::CGXDLMSMBusPortSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MBUS_PORT_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSMBusPortSetup::CGXDLMSMBusPortSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_MBUS_PORT_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSMBusPortSetup::Initialize()
{
    CGXDLMSVariant value;
    int ret;
    m_Version = 0;
    value.Clear();
    ret = CGXDLMSCosemCodec::Decode("0906000000000000", value);
    if (ret == 0)
    {
        m_ProfileSelection.clear();
        if (value.GetSize() == 6)
        {
            GXHelpers::GetLogicalName(value.byteArr, m_ProfileSelection);
        }
    }
    m_PortCommunicationStatus = (DLMS_MBUS_PORT_COMMUNICATION_STATE)0;
    m_DataHeaderType = (DLMS_MBUS_DATA_HEADER_TYPE)0;
    m_PrimaryAddress = (unsigned char)0;
    m_IdentificationNumber = (uint32_t)0;
    m_ManufacturerId = (unsigned short)0;
    m_MBusVersion = (unsigned char)0;
    m_DeviceType = (DLMS_MBUS_DEVICE_TYPE)0;
    m_MaxPduSize = (unsigned short)0;
    m_ListeningWindow.clear();
}

std::string& CGXDLMSMBusPortSetup::GetProfileSelection()
{
    return m_ProfileSelection;
}

int CGXDLMSMBusPortSetup::SetProfileSelection(const std::string& value)
{
    unsigned char logicalName[6];
    int ret = GXHelpers::SetLogicalName(value.c_str(), logicalName);
    if (ret == 0)
    {
        m_ProfileSelection = value;
    }
    return ret;
}

DLMS_MBUS_PORT_COMMUNICATION_STATE CGXDLMSMBusPortSetup::GetPortCommunicationStatus()
{
    return m_PortCommunicationStatus;
}

void CGXDLMSMBusPortSetup::SetPortCommunicationStatus(DLMS_MBUS_PORT_COMMUNICATION_STATE value)
{
    m_PortCommunicationStatus = value;
}

DLMS_MBUS_DATA_HEADER_TYPE CGXDLMSMBusPortSetup::GetDataHeaderType()
{
    return m_DataHeaderType;
}

void CGXDLMSMBusPortSetup::SetDataHeaderType(DLMS_MBUS_DATA_HEADER_TYPE value)
{
    m_DataHeaderType = value;
}

unsigned char CGXDLMSMBusPortSetup::GetPrimaryAddress()
{
    return m_PrimaryAddress;
}

void CGXDLMSMBusPortSetup::SetPrimaryAddress(unsigned char value)
{
    m_PrimaryAddress = value;
}

uint32_t CGXDLMSMBusPortSetup::GetIdentificationNumber()
{
    return m_IdentificationNumber;
}

void CGXDLMSMBusPortSetup::SetIdentificationNumber(uint32_t value)
{
    m_IdentificationNumber = value;
}

unsigned short CGXDLMSMBusPortSetup::GetManufacturerId()
{
    return m_ManufacturerId;
}

void CGXDLMSMBusPortSetup::SetManufacturerId(unsigned short value)
{
    m_ManufacturerId = value;
}

unsigned char CGXDLMSMBusPortSetup::GetMBusVersion()
{
    return m_MBusVersion;
}

void CGXDLMSMBusPortSetup::SetMBusVersion(unsigned char value)
{
    m_MBusVersion = value;
}

DLMS_MBUS_DEVICE_TYPE CGXDLMSMBusPortSetup::GetDeviceType()
{
    return m_DeviceType;
}

void CGXDLMSMBusPortSetup::SetDeviceType(DLMS_MBUS_DEVICE_TYPE value)
{
    m_DeviceType = value;
}

unsigned short CGXDLMSMBusPortSetup::GetMaxPduSize()
{
    return m_MaxPduSize;
}

void CGXDLMSMBusPortSetup::SetMaxPduSize(unsigned short value)
{
    m_MaxPduSize = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSMBusPortSetup::GetListeningWindow()
{
    return m_ListeningWindow;
}

int CGXDLMSMBusPortSetup::SetListeningWindow(const std::vector<CGXDLMSVariant>& value)
{
    m_ListeningWindow = value;
    return 0;
}

int CGXDLMSMBusPortSetup::GetAttributeCount()
{
    return 11;
}

int CGXDLMSMBusPortSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSMBusPortSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_ENUM;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 8:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 9:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 10:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 11:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSMBusPortSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSMBusPortSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
            ret = GXHelpers::SetLogicalName(m_ProfileSelection.c_str(), logicalName);
            if (ret == 0)
            {
                value.Add(logicalName, 6);
            }
        }
        break;
    case 3:
        value = (unsigned char)m_PortCommunicationStatus;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 4:
        value = (unsigned char)m_DataHeaderType;
        value.vt = DLMS_DATA_TYPE_ENUM;
        break;
    case 5:
        value = m_PrimaryAddress;
        break;
    case 6:
        value = m_IdentificationNumber;
        break;
    case 7:
        value = m_ManufacturerId;
        break;
    case 8:
        value = m_MBusVersion;
        break;
    case 9:
        value = m_DeviceType;
        break;
    case 10:
        value = m_MaxPduSize;
        break;
    case 11:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_ListeningWindow;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSMBusPortSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        GXHelpers::GetLogicalName(value.byteArr, m_ProfileSelection);
        break;
    case 3:
        m_PortCommunicationStatus = (DLMS_MBUS_PORT_COMMUNICATION_STATE)value.bVal;
        break;
    case 4:
        m_DataHeaderType = (DLMS_MBUS_DATA_HEADER_TYPE)value.bVal;
        break;
    case 5:
        m_PrimaryAddress = (unsigned char)value.bVal;
        break;
    case 6:
        m_IdentificationNumber = (uint32_t)value.ulVal;
        break;
    case 7:
        m_ManufacturerId = (unsigned short)value.uiVal;
        break;
    case 8:
        m_MBusVersion = (unsigned char)value.bVal;
        break;
    case 9:
        m_DeviceType = (DLMS_MBUS_DEVICE_TYPE)value.bVal;
        break;
    case 10:
        m_MaxPduSize = (unsigned short)value.uiVal;
        break;
    case 11:
        m_ListeningWindow = value.Arr;
        break;
    }
    return 0;
}

void CGXDLMSMBusPortSetup::GetValues(std::vector<std::string>& values)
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
            values.push_back(m_ProfileSelection);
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

int CGXDLMSMBusPortSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_MBUS_PORT_SETUP
