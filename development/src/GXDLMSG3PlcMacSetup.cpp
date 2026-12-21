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

#include "../include/GXDLMSG3PlcMacSetup.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_G3_PLC_MAC_SETUP

void CGXDLMSG3PlcMacSetup::InitVersion4()
{
    m_MacPosRecentEntryThreshold = CGXDLMSVariant((unsigned char)120);
    m_MacPosRecentEntryThreshold.vt = DLMS_DATA_TYPE_UINT8;
    m_MacPosRecentEntries = CGXDLMSVariant((unsigned short)1);
    m_MacPosRecentEntries.vt = DLMS_DATA_TYPE_UINT16;
    m_MacPreambleLength = CGXDLMSVariant((unsigned char)8);
    m_MacPreambleLength.vt = DLMS_DATA_TYPE_UINT8;
}

CGXDLMSG3PlcMacSetup::CGXDLMSG3PlcMacSetup() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_MAC_SETUP)
{
    InitVersion4();
    GXHelpers::SetLogicalName("0.0.29.1.0.255", m_LN);
    Initialize();
}

CGXDLMSG3PlcMacSetup::CGXDLMSG3PlcMacSetup(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_MAC_SETUP, ln, 0)
{
    InitVersion4();
    Initialize();
}

CGXDLMSG3PlcMacSetup::CGXDLMSG3PlcMacSetup(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_G3_PLC_MAC_SETUP, ln, sn)
{
    InitVersion4();
    Initialize();
}

void CGXDLMSG3PlcMacSetup::Initialize()
{
    m_Version = 3;
    m_ShortAddress = (unsigned short)65535;
    m_RcCoord = (unsigned short)65535;
    m_PANId = (unsigned short)65535;
    m_KeyTable.clear();
    m_FrameCounter = (uint32_t)0;
    m_TmrTtl = (unsigned char)2;
    m_MaxFrameRetries = (unsigned char)5;
    m_NeighbourTableEntryTtl = (unsigned char)255;
    m_NeighbourTable.clear();
    m_HighPriorityWindowSize = (unsigned char)7;
    m_CscmFairnessLimit = (unsigned char)25;
    m_BeaconRandomizationWindowLength = (unsigned char)12;
    m_A = (unsigned char)8;
    m_K = (unsigned char)5;
    m_MinCwAttempts = (unsigned char)10;
    m_CenelecLegacyMode = (unsigned char)1;
    m_FccLegacyMode = (unsigned char)1;
    m_MaxBe = (unsigned char)8;
    m_MaxCsmaBackoffs = (unsigned char)50;
    m_MinBe = (unsigned char)3;
    m_MacBroadcastMaxCwEnabled = (bool)0;
    m_MacTransmitAtten = (unsigned char)0;
    m_MacPosTable.clear();
    m_MacDuplicateDetectionTtl = (unsigned char)0;
}

unsigned short CGXDLMSG3PlcMacSetup::GetShortAddress()
{
    return m_ShortAddress;
}

void CGXDLMSG3PlcMacSetup::SetShortAddress(unsigned short value)
{
    m_ShortAddress = value;
}

unsigned short CGXDLMSG3PlcMacSetup::GetRcCoord()
{
    return m_RcCoord;
}

void CGXDLMSG3PlcMacSetup::SetRcCoord(unsigned short value)
{
    m_RcCoord = value;
}

unsigned short CGXDLMSG3PlcMacSetup::GetPANId()
{
    return m_PANId;
}

void CGXDLMSG3PlcMacSetup::SetPANId(unsigned short value)
{
    m_PANId = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcMacSetup::GetKeyTable()
{
    return m_KeyTable;
}

int CGXDLMSG3PlcMacSetup::SetKeyTable(const std::vector<CGXDLMSVariant>& value)
{
    m_KeyTable = value;
    return 0;
}

uint32_t CGXDLMSG3PlcMacSetup::GetFrameCounter()
{
    return m_FrameCounter;
}

void CGXDLMSG3PlcMacSetup::SetFrameCounter(uint32_t value)
{
    m_FrameCounter = value;
}

const std::string& CGXDLMSG3PlcMacSetup::GetToneMask() const
{
    return m_ToneMask.ToString();
}

int CGXDLMSG3PlcMacSetup::SetToneMask(const std::string& value)
{
    m_ToneMask = CGXBitString(value);
    return 0;
}

unsigned char CGXDLMSG3PlcMacSetup::GetTmrTtl()
{
    return m_TmrTtl;
}

void CGXDLMSG3PlcMacSetup::SetTmrTtl(unsigned char value)
{
    m_TmrTtl = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMaxFrameRetries()
{
    return m_MaxFrameRetries;
}

void CGXDLMSG3PlcMacSetup::SetMaxFrameRetries(unsigned char value)
{
    m_MaxFrameRetries = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetNeighbourTableEntryTtl()
{
    return m_NeighbourTableEntryTtl;
}

void CGXDLMSG3PlcMacSetup::SetNeighbourTableEntryTtl(unsigned char value)
{
    m_NeighbourTableEntryTtl = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcMacSetup::GetNeighbourTable()
{
    return m_NeighbourTable;
}

int CGXDLMSG3PlcMacSetup::SetNeighbourTable(const std::vector<CGXDLMSVariant>& value)
{
    m_NeighbourTable = value;
    return 0;
}

unsigned char CGXDLMSG3PlcMacSetup::GetHighPriorityWindowSize()
{
    return m_HighPriorityWindowSize;
}

void CGXDLMSG3PlcMacSetup::SetHighPriorityWindowSize(unsigned char value)
{
    m_HighPriorityWindowSize = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetCscmFairnessLimit()
{
    return m_CscmFairnessLimit;
}

void CGXDLMSG3PlcMacSetup::SetCscmFairnessLimit(unsigned char value)
{
    m_CscmFairnessLimit = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetBeaconRandomizationWindowLength()
{
    return m_BeaconRandomizationWindowLength;
}

void CGXDLMSG3PlcMacSetup::SetBeaconRandomizationWindowLength(unsigned char value)
{
    m_BeaconRandomizationWindowLength = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetA()
{
    return m_A;
}

void CGXDLMSG3PlcMacSetup::SetA(unsigned char value)
{
    m_A = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetK()
{
    return m_K;
}

void CGXDLMSG3PlcMacSetup::SetK(unsigned char value)
{
    m_K = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMinCwAttempts()
{
    return m_MinCwAttempts;
}

void CGXDLMSG3PlcMacSetup::SetMinCwAttempts(unsigned char value)
{
    m_MinCwAttempts = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetCenelecLegacyMode()
{
    return m_CenelecLegacyMode;
}

void CGXDLMSG3PlcMacSetup::SetCenelecLegacyMode(unsigned char value)
{
    m_CenelecLegacyMode = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetFccLegacyMode()
{
    return m_FccLegacyMode;
}

void CGXDLMSG3PlcMacSetup::SetFccLegacyMode(unsigned char value)
{
    m_FccLegacyMode = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMaxBe()
{
    return m_MaxBe;
}

void CGXDLMSG3PlcMacSetup::SetMaxBe(unsigned char value)
{
    m_MaxBe = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMaxCsmaBackoffs()
{
    return m_MaxCsmaBackoffs;
}

void CGXDLMSG3PlcMacSetup::SetMaxCsmaBackoffs(unsigned char value)
{
    m_MaxCsmaBackoffs = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMinBe()
{
    return m_MinBe;
}

void CGXDLMSG3PlcMacSetup::SetMinBe(unsigned char value)
{
    m_MinBe = value;
}

bool CGXDLMSG3PlcMacSetup::GetMacBroadcastMaxCwEnabled()
{
    return m_MacBroadcastMaxCwEnabled;
}

void CGXDLMSG3PlcMacSetup::SetMacBroadcastMaxCwEnabled(bool value)
{
    m_MacBroadcastMaxCwEnabled = value;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMacTransmitAtten()
{
    return m_MacTransmitAtten;
}

void CGXDLMSG3PlcMacSetup::SetMacTransmitAtten(unsigned char value)
{
    m_MacTransmitAtten = value;
}

std::vector<CGXDLMSVariant>& CGXDLMSG3PlcMacSetup::GetMacPosTable()
{
    return m_MacPosTable;
}

int CGXDLMSG3PlcMacSetup::SetMacPosTable(const std::vector<CGXDLMSVariant>& value)
{
    m_MacPosTable = value;
    return 0;
}

unsigned char CGXDLMSG3PlcMacSetup::GetMacDuplicateDetectionTtl()
{
    return m_MacDuplicateDetectionTtl;
}

void CGXDLMSG3PlcMacSetup::SetMacDuplicateDetectionTtl(unsigned char value)
{
    m_MacDuplicateDetectionTtl = value;
}

int CGXDLMSG3PlcMacSetup::GetNeighbourTableEntry(CGXDLMSClient* client, unsigned short address, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(address);
    CGXDLMSVariant parameters(argument0);
    return MethodRequest(client, 1, parameters, reply);
}

int CGXDLMSG3PlcMacSetup::GetPosTableEntry(CGXDLMSClient* client, unsigned short address, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant argument0(address);
    CGXDLMSVariant parameters(argument0);
    return MethodRequest(client, 2, parameters, reply);
}

int CGXDLMSG3PlcMacSetup::GetAttributeCount()
{
    if (m_Version >= 4) return 29;
    switch (m_Version)
    {
    case 0:
    case 1:
    {
        return 22;
    }
    case 2:
    {
        return 25;
    }
    case 3:
    default:
    {
        return 26;
    }
    }
}

int CGXDLMSG3PlcMacSetup::GetMethodCount()
{
    switch (m_Version)
    {
    case 0:
    case 1:
    case 2:
    {
        return 1;
    }
    case 3:
    default:
    {
        return 2;
    }
    }
}

int CGXDLMSG3PlcMacSetup::GetDataType(int index, DLMS_DATA_TYPE& type)
{
    if (m_Version >= 4)
    {
        switch (index)
        {
        case 27: type = DLMS_DATA_TYPE_UINT8; return 0;
        case 28: type = DLMS_DATA_TYPE_UINT16; return 0;
        case 29: type = DLMS_DATA_TYPE_UINT8; return 0;
        }
    }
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
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_UINT16;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 6:
        type = DLMS_DATA_TYPE_UINT32;
        return 0;
    case 7:
        type = DLMS_DATA_TYPE_BIT_STRING;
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
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 12:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 13:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 14:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 15:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 16:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 17:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 18:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 19:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 20:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 21:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 22:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 23:
        type = DLMS_DATA_TYPE_BOOLEAN;
        return 0;
    case 24:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    case 25:
        type = DLMS_DATA_TYPE_ARRAY;
        return 0;
    case 26:
        type = DLMS_DATA_TYPE_UINT8;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSG3PlcMacSetup::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSG3PlcMacSetup::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (m_Version >= 4)
    {
        switch (e.GetIndex())
        {
        case 27: e.SetValue(m_MacPosRecentEntryThreshold); return 0;
        case 28: e.SetValue(m_MacPosRecentEntries); return 0;
        case 29: e.SetValue(m_MacPreambleLength); return 0;
        }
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
        value = m_ShortAddress;
        break;
    case 3:
        value = m_RcCoord;
        break;
    case 4:
        value = m_PANId;
        break;
    case 5:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_KeyTable;
        break;
    case 6:
        value = m_FrameCounter;
        break;
    case 7:
        value = m_ToneMask.ToString();
        value.vt = DLMS_DATA_TYPE_BIT_STRING;
        break;
    case 8:
        value = m_TmrTtl;
        break;
    case 9:
        value = m_MaxFrameRetries;
        break;
    case 10:
        value = m_NeighbourTableEntryTtl;
        break;
    case 11:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_NeighbourTable;
        break;
    case 12:
        value = m_HighPriorityWindowSize;
        break;
    case 13:
        value = m_CscmFairnessLimit;
        break;
    case 14:
        value = m_BeaconRandomizationWindowLength;
        break;
    case 15:
        value = m_A;
        break;
    case 16:
        value = m_K;
        break;
    case 17:
        value = m_MinCwAttempts;
        break;
    case 18:
        value = m_CenelecLegacyMode;
        break;
    case 19:
        value = m_FccLegacyMode;
        break;
    case 20:
        value = m_MaxBe;
        break;
    case 21:
        value = m_MaxCsmaBackoffs;
        break;
    case 22:
        value = m_MinBe;
        break;
    case 23:
        value = m_MacBroadcastMaxCwEnabled;
        break;
    case 24:
        value = m_MacTransmitAtten;
        break;
    case 25:
        value.vt = DLMS_DATA_TYPE_ARRAY;
        value.Arr = m_MacPosTable;
        break;
    case 26:
        value = m_MacDuplicateDetectionTtl;
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSG3PlcMacSetup::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    if (m_Version >= 4)
    {
        switch (e.GetIndex())
        {
        case 27:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_MacPosRecentEntryThreshold = e.GetValue();
            return 0;
        case 28:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT16) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_MacPosRecentEntries = e.GetValue();
            return 0;
        case 29:
            if (e.GetValue().vt != DLMS_DATA_TYPE_UINT8) return DLMS_ERROR_CODE_UNMATCH_TYPE;
            m_MacPreambleLength = e.GetValue();
            return 0;
        }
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
        m_ShortAddress = (unsigned short)value.uiVal;
        break;
    case 3:
        m_RcCoord = (unsigned short)value.uiVal;
        break;
    case 4:
        m_PANId = (unsigned short)value.uiVal;
        break;
    case 5:
        m_KeyTable = value.Arr;
        break;
    case 6:
        m_FrameCounter = (uint32_t)value.ulVal;
        break;
    case 7:
        m_ToneMask = CGXBitString(value.strVal);
        break;
    case 8:
        m_TmrTtl = (unsigned char)value.bVal;
        break;
    case 9:
        m_MaxFrameRetries = (unsigned char)value.bVal;
        break;
    case 10:
        m_NeighbourTableEntryTtl = (unsigned char)value.bVal;
        break;
    case 11:
        m_NeighbourTable = value.Arr;
        break;
    case 12:
        m_HighPriorityWindowSize = (unsigned char)value.bVal;
        break;
    case 13:
        m_CscmFairnessLimit = (unsigned char)value.bVal;
        break;
    case 14:
        m_BeaconRandomizationWindowLength = (unsigned char)value.bVal;
        break;
    case 15:
        m_A = (unsigned char)value.bVal;
        break;
    case 16:
        m_K = (unsigned char)value.bVal;
        break;
    case 17:
        m_MinCwAttempts = (unsigned char)value.bVal;
        break;
    case 18:
        m_CenelecLegacyMode = (unsigned char)value.bVal;
        break;
    case 19:
        m_FccLegacyMode = (unsigned char)value.bVal;
        break;
    case 20:
        m_MaxBe = (unsigned char)value.bVal;
        break;
    case 21:
        m_MaxCsmaBackoffs = (unsigned char)value.bVal;
        break;
    case 22:
        m_MinBe = (unsigned char)value.bVal;
        break;
    case 23:
        m_MacBroadcastMaxCwEnabled = (bool)value.boolVal;
        break;
    case 24:
        m_MacTransmitAtten = (unsigned char)value.bVal;
        break;
    case 25:
        m_MacPosTable = value.Arr;
        break;
    case 26:
        m_MacDuplicateDetectionTtl = (unsigned char)value.bVal;
        break;
    }
    return 0;
}

void CGXDLMSG3PlcMacSetup::GetValues(std::vector<std::string>& values)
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

int CGXDLMSG3PlcMacSetup::Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
{
    if (e.GetIndex() < 1 || e.GetIndex() > GetMethodCount())
    {
        e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
        return 0;
    }
    CGXDLMSVariant address;
    if (Normalize(e.GetParameters(), DLMS_DATA_TYPE_UINT16, address) != 0)
    {
        e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
        return 0;
    }
    std::vector<CGXDLMSVariant>& table = e.GetIndex() == 1 ? m_NeighbourTable : m_MacPosTable;
    CGXDLMSVariant result;
    result.vt = DLMS_DATA_TYPE_ARRAY;
    for (std::vector<CGXDLMSVariant>::iterator it = table.begin(); it != table.end(); ++it)
    {
        if (it->vt != DLMS_DATA_TYPE_STRUCTURE || it->Arr.empty())
        {
            e.SetError(DLMS_ERROR_CODE_UNMATCH_TYPE);
            return 0;
        }
        if (it->Arr[0].ToInteger() == address.uiVal)
        {
            result.Arr.push_back(*it);
        }
    }
    return e.SetTypedValue(settings, DLMS_DATA_TYPE_ARRAY, result);
}

#endif //DLMS_IGNORE_G3_PLC_MAC_SETUP
