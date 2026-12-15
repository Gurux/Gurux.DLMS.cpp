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

#include "../include/GXDLMSSmtpSetup.h"
#include "../include/GXDLMSCosemCodec.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_SMTP_SETUP

CGXDLMSSmtpSetup::CGXDLMSSmtpSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SMTP_SETUP)
{
    GXHelpers::SetLogicalName("0.0.25.5.0.255", m_LN);
    Initialize();
}

CGXDLMSSmtpSetup::CGXDLMSSmtpSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SMTP_SETUP, ln, 0)
{
    Initialize();
}

CGXDLMSSmtpSetup::CGXDLMSSmtpSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_SMTP_SETUP, ln, sn)
{
    Initialize();
}

void CGXDLMSSmtpSetup::Initialize()
{
    m_Version = 0;
    m_ServerPort = (unsigned short)25;
    m_UserName.Clear();
    m_LoginPassword.Clear();
    m_ServerAddress.Clear();
    m_SenderAddress.Clear();
}

unsigned short CGXDLMSSmtpSetup::GetServerPort()
{
    return m_ServerPort;
}

void CGXDLMSSmtpSetup::SetServerPort(unsigned short value)
{
    m_ServerPort = value;
}

CGXByteBuffer& CGXDLMSSmtpSetup::GetUserName()
{
    return m_UserName;
}

int CGXDLMSSmtpSetup::SetUserName(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_UserName = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSSmtpSetup::GetLoginPassword()
{
    return m_LoginPassword;
}

int CGXDLMSSmtpSetup::SetLoginPassword(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_LoginPassword = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSSmtpSetup::GetServerAddress()
{
    return m_ServerAddress;
}

int CGXDLMSSmtpSetup::SetServerAddress(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_ServerAddress = copy;
    }
    return ret;
}

CGXByteBuffer& CGXDLMSSmtpSetup::GetSenderAddress()
{
    return m_SenderAddress;
}

int CGXDLMSSmtpSetup::SetSenderAddress(const CGXByteBuffer& value)
{
    CGXByteBuffer copy;
    int ret = copy.Set(const_cast<CGXByteBuffer&>(value).GetData(), const_cast<CGXByteBuffer&>(value).GetSize());
    if (ret == 0)
    {
        m_SenderAddress = copy;
    }
    return ret;
}

int CGXDLMSSmtpSetup::GetAttributeCount()
{
    return 6;
}

int CGXDLMSSmtpSetup::GetMethodCount()
{
    return 0;
}

int CGXDLMSSmtpSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 3:
        type = DLMS_DATA_TYPE_OCTET_STRING;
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

void CGXDLMSSmtpSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSSmtpSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        value = m_ServerPort;
        break;
    case 3:
        value = m_UserName;
        break;
    case 4:
        value = m_LoginPassword;
        break;
    case 5:
        value = m_ServerAddress;
        break;
    case 6:
        value = m_SenderAddress;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return CGXDLMSCosemCodec::ReturnValue(settings, e, type, value);
}

int CGXDLMSSmtpSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        m_ServerPort = (unsigned short)value.uiVal;
        break;
    case 3:
        m_UserName.Clear();
        if ((ret = m_UserName.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 4:
        m_LoginPassword.Clear();
        if ((ret = m_LoginPassword.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 5:
        m_ServerAddress.Clear();
        if ((ret = m_ServerAddress.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    case 6:
        m_SenderAddress.Clear();
        if ((ret = m_SenderAddress.Set(value.byteArr, value.GetSize())) != 0)
        {
            return ret;
        }
        break;
    }
    return 0;
}

void CGXDLMSSmtpSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSSmtpSetup::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_SMTP_SETUP
