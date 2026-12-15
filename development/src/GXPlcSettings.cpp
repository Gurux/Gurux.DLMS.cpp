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

#include "../include/GXPlcSettings.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMS.h"

unsigned char CGXPlcSettings::GetInitialCredit()
{
    return m_InitialCredit;
}
void CGXPlcSettings::SetInitialCredit(unsigned char value)
{
    m_InitialCredit = value;
}


unsigned char CGXPlcSettings::GetCurrentCredit()
{
    return m_CurrentCredit;
}
void CGXPlcSettings::SetCurrentCredit(unsigned char value)
{
    m_CurrentCredit = value;
}

unsigned char CGXPlcSettings::GetDeltaCredit()
{
    return m_DeltaCredit;
}
void CGXPlcSettings::SetDeltaCredit(unsigned char value)
{
    m_DeltaCredit = value;
}

CGXByteBuffer& CGXPlcSettings::GetSystemTitle()
{
    if (m_Settings != NULL && m_Settings->GetInterfaceType() != DLMS_INTERFACE_TYPE_PLC && m_Settings->GetCipher() != NULL)
    {
        return m_Settings->GetCipher()->GetSystemTitle();
    }
    return m_SystemTitle;
}

void CGXPlcSettings::SetSystemTitle(CGXByteBuffer& value)
{
    if (m_Settings != NULL && m_Settings->GetInterfaceType() != DLMS_INTERFACE_TYPE_PLC && m_Settings->GetCipher() != NULL)
    {
        m_Settings->GetCipher()->SetSystemTitle(value);
    }
    m_SystemTitle = value;
}

uint16_t CGXPlcSettings::GetMacSourceAddress()
{
    return m_MacSourceAddress;
}

void CGXPlcSettings::SetMacSourceAddress(uint16_t value)
{
    m_MacSourceAddress = value;
}

uint16_t CGXPlcSettings::GetMacDestinationAddress()
{
    return m_MacDestinationAddress;
}

void CGXPlcSettings::SetMacDestinationAddress(uint16_t value)
{
    m_MacDestinationAddress = value;
}

unsigned char CGXPlcSettings::GetResponseProbability()
{
    return m_ResponseProbability;
}

void CGXPlcSettings::SetResponseProbability(unsigned char value)
{
    m_ResponseProbability = value;
}

uint16_t CGXPlcSettings::GetAllowedTimeSlots()
{
    return m_AllowedTimeSlots;
}

void CGXPlcSettings::SetAllowedTimeSlots(uint16_t value)
{
    m_AllowedTimeSlots = value;
}

CGXByteBuffer& CGXPlcSettings::GetClientSystemTitle()
{
    return m_ClientSystemTitle;
}
void CGXPlcSettings::SetClientSystemTitle(CGXByteBuffer& value)
{
    m_ClientSystemTitle = value;
}

void CGXPlcSettings::Reset()
{
    m_InitialCredit = 7;
    m_CurrentCredit = 7;
    m_DeltaCredit = 0;
    // New device addresses are used.
    if (m_Settings != NULL && m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC)
    {
        if (m_Settings != NULL && m_Settings->IsServer())
        {
            m_MacSourceAddress = DLMS_PLC_SOURCE_ADDRESS_NEW;
            m_MacDestinationAddress = DLMS_PLC_SOURCE_ADDRESS_INITIATOR;
        }
        else
        {
            m_MacSourceAddress = DLMS_PLC_SOURCE_ADDRESS_INITIATOR;
            m_MacDestinationAddress = DLMS_PLC_DESTINATION_ADDRESS_ALL_PHYSICAL;
        }
    }
    else
    {
        if (m_Settings != NULL && m_Settings->IsServer())
        {
            m_MacSourceAddress = DLMS_PLC_SOURCE_ADDRESS_NEW;
            m_MacDestinationAddress = DLMS_PLC_HDLC_SOURCE_ADDRESS_INITIATOR;
        }
        else
        {
            m_MacSourceAddress = DLMS_PLC_HDLC_SOURCE_ADDRESS_INITIATOR;
            m_MacDestinationAddress = DLMS_PLC_DESTINATION_ADDRESS_ALL_PHYSICAL;
        }
    }
    m_ResponseProbability = 100;
    if (m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC)
    {
        m_AllowedTimeSlots = 10;
    }
    else
    {
        m_AllowedTimeSlots = 0x14;
    }
}

CGXPlcSettings::CGXPlcSettings(CGXDLMSSettings* settings)
{
    m_Settings = settings;
    Reset();
}

/** Validate transport selection before a management operation changes state. */
static int CheckPlcSettings(CGXDLMSSettings* settings)
{
#ifdef DLMS_IGNORE_PLC
    return DLMS_ERROR_CODE_NOT_IMPLEMENTED;
#else
    if (settings == NULL || (settings->GetInterfaceType() != DLMS_INTERFACE_TYPE_PLC &&
        settings->GetInterfaceType() != DLMS_INTERFACE_TYPE_PLC_HDLC) ||
        settings->GetPlcSettings().GetInitialCredit() > 7 ||
        settings->GetPlcSettings().GetCurrentCredit() > 7 ||
        settings->GetPlcSettings().GetDeltaCredit() > 3)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    return 0;
#endif //DLMS_IGNORE_PLC
}

/** Restore temporary management addressing on every return path.
 * The session is borrowed and must outlive this scope; no I/O is performed. */
class PlcAddressScope
{
    CGXDLMSSettings& m_Settings;
    unsigned long m_Client;
    unsigned long m_Server;
    unsigned short m_Source;
    unsigned short m_Destination;
    PlcAddressScope(const PlcAddressScope&);
    PlcAddressScope& operator=(const PlcAddressScope&);
public:
    PlcAddressScope(CGXDLMSSettings& settings) : m_Settings(settings),
        m_Client(settings.GetClientAddress()), m_Server(settings.GetServerAddress()),
        m_Source(settings.GetPlcSettings().GetMacSourceAddress()),
        m_Destination(settings.GetPlcSettings().GetMacDestinationAddress())
    {
    }
    ~PlcAddressScope()
    {
        m_Settings.SetClientAddress(m_Client);
        m_Settings.SetServerAddress(m_Server);
        m_Settings.GetPlcSettings().SetMacSourceAddress(m_Source);
        m_Settings.GetPlcSettings().SetMacDestinationAddress(m_Destination);
    }
};

int CGXPlcSettings::DiscoverRequest(CGXByteBuffer& data)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    CGXByteBuffer payload;
    bool hdlc = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC;
    if (hdlc)
    {
        payload.Set(LLC_SEND_BYTES, 3);
    }
    payload.SetUInt8(DLMS_COMMAND_DISCOVER_REQUEST);
    payload.SetUInt8(m_ResponseProbability);
    payload.SetUInt16(m_AllowedTimeSlots);
    payload.SetUInt8(0);
    payload.SetUInt8(0);
    PlcAddressScope scope(*m_Settings);
    unsigned char credit = hdlc ? 0 : (unsigned char)((m_InitialCredit << 5) |
        (m_CurrentCredit << 2) | m_DeltaCredit);
    m_MacSourceAddress = hdlc ? (unsigned short)DLMS_PLC_HDLC_SOURCE_ADDRESS_INITIATOR : (unsigned short)DLMS_PLC_SOURCE_ADDRESS_INITIATOR;
    m_MacDestinationAddress = DLMS_PLC_DESTINATION_ADDRESS_ALL_PHYSICAL;
    m_Settings->SetClientAddress(hdlc ? 0x66 : 1);
    m_Settings->SetServerAddress(hdlc ? 0x33FF : 0);
    return CGXDLMS::GetMacFrame(*m_Settings, 0x13, credit, &payload, data);
}

int CGXPlcSettings::DiscoverReport(CGXByteBuffer& systemTitle, bool newMeter, CGXByteBuffer& data)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    bool hdlc = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC;
    if (&systemTitle == &data || systemTitle.GetSize() != (hdlc ? 8UL : 6UL))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer payload;
    if (hdlc)
    {
        payload.Set(LLC_REPLY_BYTES, 3);
    }
    payload.SetUInt8(DLMS_COMMAND_DISCOVER_REPORT);
    payload.SetUInt8(1);
    payload.Set(systemTitle.GetData(), systemTitle.GetSize());
    payload.SetUInt8(hdlc ? 0 : 1);
    if (!hdlc)
    {
        payload.SetUInt8(newMeter ? 1 : 0x82);
    }
    PlcAddressScope scope(*m_Settings);
    m_MacDestinationAddress = hdlc ? (unsigned short)DLMS_PLC_HDLC_SOURCE_ADDRESS_INITIATOR : (unsigned short)DLMS_PLC_SOURCE_ADDRESS_INITIATOR;
    if (hdlc)
    {
        m_Settings->SetClientAddress(0x66);
        m_Settings->SetServerAddress(0x33FF);
    }
    else
    {
        m_Settings->SetClientAddress(0);
        m_Settings->SetServerAddress(0xFD);
    }
    return CGXDLMS::GetMacFrame(*m_Settings, 0x13, 0, &payload, data);
}

int CGXPlcSettings::ParseDiscover(CGXByteBuffer& value, uint16_t sa, uint16_t da,
    std::vector<CGXDLMSPlcMeterInfo>& list)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    unsigned long start = value.GetPosition();
    if (value.Available() < 1)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    unsigned char count;
    value.GetUInt8(&count);
    unsigned long length = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC ? 8 : 6;
    std::vector<CGXDLMSPlcMeterInfo> meters;
    for (unsigned int index = 0; index != count; ++index)
    {
        if (value.Available() < length + 1)
        {
            value.SetPosition(start);
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        CGXDLMSPlcMeterInfo meter;
        meter.SetSourceAddress(sa);
        meter.SetDestinationAddress(da);
        meter.SetAlarmDescriptor(0);
        CGXByteBuffer title;
        ret = title.Set(value.GetData() + value.GetPosition(), length);
        if (ret != 0)
        {
            value.SetPosition(start);
            return ret;
        }
        value.SetPosition(value.GetPosition() + length);
        meter.SetSystemTitle(title);
        unsigned char flag;
        value.GetUInt8(&flag);
        if (flag > 1 || (flag != 0 && value.Available() < 1))
        {
            value.SetPosition(start);
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
        if (flag != 0)
        {
            unsigned char alarm;
            value.GetUInt8(&alarm);
            meter.SetAlarmDescriptor(alarm);
        }
        meters.push_back(meter);
    }
    list.insert(list.end(), meters.begin(), meters.end());
    return 0;
}

int CGXPlcSettings::RegisterRequest(CGXByteBuffer& initiatorSystemTitle,
    CGXByteBuffer& systemTitle, CGXByteBuffer& data)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    bool hdlc = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC;
    unsigned long length = hdlc ? 8 : 6;
    if (&data == &initiatorSystemTitle || &data == &systemTitle ||
        initiatorSystemTitle.GetSize() != length || systemTitle.GetSize() != length ||
        m_MacSourceAddress > 0xFFF)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer payload;
    if (hdlc)
    {
        payload.Set(LLC_SEND_BYTES, 3);
    }
    payload.SetUInt8(DLMS_COMMAND_REGISTER_REQUEST);
    payload.Set(initiatorSystemTitle.GetData(), length);
    payload.SetUInt8(1);
    payload.Set(systemTitle.GetData(), length);
    payload.SetUInt16(m_MacSourceAddress);
    PlcAddressScope scope(*m_Settings);
    unsigned char credit = hdlc ? 0 : (unsigned char)((m_InitialCredit << 5) |
        (m_CurrentCredit << 2) | m_DeltaCredit);
    m_MacSourceAddress = hdlc ? (unsigned short)DLMS_PLC_HDLC_SOURCE_ADDRESS_INITIATOR : (unsigned short)DLMS_PLC_SOURCE_ADDRESS_INITIATOR;
    m_MacDestinationAddress = DLMS_PLC_DESTINATION_ADDRESS_ALL_PHYSICAL;
    m_Settings->SetClientAddress(hdlc ? 0x66 : 1);
    m_Settings->SetServerAddress(hdlc ? 0x33FF : 0);
    return CGXDLMS::GetMacFrame(*m_Settings, 0x13, credit, &payload, data);
}

int CGXPlcSettings::ParseRegisterRequest(CGXByteBuffer& value)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    unsigned long length = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC ? 8 : 6;
    if (value.Available() < length + 1)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    unsigned long start = value.GetPosition();
    unsigned char count = value.GetData()[start + length];
    if (value.Available() != length + 1 + count * (length + 2))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    // Validate the entire list before publishing any assigned address or title.
    for (unsigned int index = 0; index != count; ++index)
    {
        unsigned long offset = start + length + 1 + index * (length + 2) + length;
        unsigned short address;
        value.GetUInt16(offset, &address);
        if (address > 0xFFF)
        {
            return DLMS_ERROR_CODE_INVALID_PARAMETER;
        }
    }
    CGXByteBuffer initiator;
    if ((ret = initiator.Set(value.GetData() + start, length)) != 0)
    {
        return ret;
    }
    if (count != 0)
    {
        unsigned long offset = start + length + 1 + (count - 1) * (length + 2);
        CGXByteBuffer title;
        if ((ret = title.Set(value.GetData() + offset, length)) != 0)
        {
            return ret;
        }
        unsigned short address;
        value.GetUInt16(offset + length, &address);
        SetSystemTitle(title);
        m_MacSourceAddress = address;
    }
    SetClientSystemTitle(initiator);
    value.SetPosition(value.GetSize());
    return 0;
}

int CGXPlcSettings::ParseDiscoverRequest(CGXByteBuffer& value, CGXDLMSPlcRegister& reg)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    if (value.Available() != 5)
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    const unsigned char* bytes = value.GetData() + value.GetPosition();
    reg.SetResponseProbability(bytes[0]);
    reg.SetAllowedTimeSlots((unsigned short)((bytes[1] << 8) | bytes[2]));
    reg.SetDiscoverReportInitialCredit(bytes[3]);
    reg.SetICEqualCredit(bytes[4]);
    value.SetPosition(value.GetSize());
    return 0;
}

int CGXPlcSettings::PingRequest(CGXByteBuffer& systemTitle, CGXByteBuffer& data)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    bool hdlc = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC;
    if (&systemTitle == &data || systemTitle.GetSize() != (hdlc ? 8UL : 6UL))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    CGXByteBuffer payload;
    if (hdlc)
    {
        payload.Set(LLC_SEND_BYTES, 3);
    }
    payload.SetUInt8(DLMS_COMMAND_PING_REQUEST);
    payload.Set(systemTitle.GetData(), systemTitle.GetSize());
    return CGXDLMS::GetMacFrame(*m_Settings, 0x13, 0, &payload, data);
}

int CGXPlcSettings::ParsePing(CGXByteBuffer& data, CGXByteBuffer& value)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    unsigned long length = m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC ? 8 : 6;
    unsigned long start = data.GetPosition();
    if (&data == &value || (data.Available() != length &&
        (data.Available() != length + 1 || data.GetData()[start] != DLMS_COMMAND_PING_RESPONSE)))
    {
        return DLMS_ERROR_CODE_INVALID_PARAMETER;
    }
    if (data.Available() == length + 1)
    {
        ++start;
    }
    CGXByteBuffer title;
    if ((ret = title.Set(data.GetData() + start, length)) != 0)
    {
        return ret;
    }
    value = title;
    data.SetPosition(start + length);
    return 0;
}

int CGXPlcSettings::RepeaterCallRequest(CGXByteBuffer& data)
{
    int ret = CheckPlcSettings(m_Settings);
    if (ret != 0)
    {
        return ret;
    }
    CGXByteBuffer payload;
    if (m_Settings->GetInterfaceType() == DLMS_INTERFACE_TYPE_PLC_HDLC)
    {
        payload.Set(LLC_SEND_BYTES, 3);
    }
    payload.SetUInt8(DLMS_COMMAND_REPEAT_CALL_REQUEST);
    payload.SetUInt16(0x63);
    payload.SetUInt8(0);
    payload.SetUInt8(0);
    return CGXDLMS::GetMacFrame(*m_Settings, 0x13, 0xFC, &payload, data);
}
