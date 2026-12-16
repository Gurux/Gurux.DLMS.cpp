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

#include "../include/GXDLMSCoAPDiagnostic.h"
#include "../include/GXDLMSSettings.h"
#include "../include/GXDLMSClient.h"

#ifndef DLMS_IGNORE_COAP_DIAGNOSTIC

CGXCoapMessagesCounter::CGXCoapMessagesCounter() :
    m_Tx(0),
    m_Rx(0),
    m_TxResend(0),
    m_TxReset(0),
    m_RxReset(0),
    m_TxAck(0),
    m_RxAck(0),
    m_RxDrop(0),
    m_TxNonPiggybacked(0),
    m_MaxRtxExceeded(0)
{
}

unsigned int CGXCoapMessagesCounter::GetTx() const
{
    return m_Tx;
}

void CGXCoapMessagesCounter::SetTx(unsigned int value)
{
    m_Tx = value;
}

unsigned int CGXCoapMessagesCounter::GetRx() const
{
    return m_Rx;
}

void CGXCoapMessagesCounter::SetRx(unsigned int value)
{
    m_Rx = value;
}

unsigned int CGXCoapMessagesCounter::GetTxResend() const
{
    return m_TxResend;
}

void CGXCoapMessagesCounter::SetTxResend(unsigned int value)
{
    m_TxResend = value;
}

unsigned int CGXCoapMessagesCounter::GetTxReset() const
{
    return m_TxReset;
}

void CGXCoapMessagesCounter::SetTxReset(unsigned int value)
{
    m_TxReset = value;
}

unsigned int CGXCoapMessagesCounter::GetRxReset() const
{
    return m_RxReset;
}

void CGXCoapMessagesCounter::SetRxReset(unsigned int value)
{
    m_RxReset = value;
}

unsigned int CGXCoapMessagesCounter::GetTxAck() const
{
    return m_TxAck;
}

void CGXCoapMessagesCounter::SetTxAck(unsigned int value)
{
    m_TxAck = value;
}

unsigned int CGXCoapMessagesCounter::GetRxAck() const
{
    return m_RxAck;
}

void CGXCoapMessagesCounter::SetRxAck(unsigned int value)
{
    m_RxAck = value;
}

unsigned int CGXCoapMessagesCounter::GetRxDrop() const
{
    return m_RxDrop;
}

void CGXCoapMessagesCounter::SetRxDrop(unsigned int value)
{
    m_RxDrop = value;
}

unsigned int CGXCoapMessagesCounter::GetTxNonPiggybacked() const
{
    return m_TxNonPiggybacked;
}

void CGXCoapMessagesCounter::SetTxNonPiggybacked(unsigned int value)
{
    m_TxNonPiggybacked = value;
}

unsigned int CGXCoapMessagesCounter::GetMaxRtxExceeded() const
{
    return m_MaxRtxExceeded;
}

void CGXCoapMessagesCounter::SetMaxRtxExceeded(unsigned int value)
{
    m_MaxRtxExceeded = value;
}

CGXCoapRequestResponseCounter::CGXCoapRequestResponseCounter() :
    m_RxRequests(0),
    m_TxRequests(0),
    m_RxResponse(0),
    m_TxResponse(0),
    m_TxClientError(0),
    m_RxClientError(0),
    m_TxServerError(0),
    m_RxServerError(0)
{
}

unsigned int CGXCoapRequestResponseCounter::GetRxRequests() const
{
    return m_RxRequests;
}

void CGXCoapRequestResponseCounter::SetRxRequests(unsigned int value)
{
    m_RxRequests = value;
}

unsigned int CGXCoapRequestResponseCounter::GetTxRequests() const
{
    return m_TxRequests;
}

void CGXCoapRequestResponseCounter::SetTxRequests(unsigned int value)
{
    m_TxRequests = value;
}

unsigned int CGXCoapRequestResponseCounter::GetRxResponse() const
{
    return m_RxResponse;
}

void CGXCoapRequestResponseCounter::SetRxResponse(unsigned int value)
{
    m_RxResponse = value;
}

unsigned int CGXCoapRequestResponseCounter::GetTxResponse() const
{
    return m_TxResponse;
}

void CGXCoapRequestResponseCounter::SetTxResponse(unsigned int value)
{
    m_TxResponse = value;
}

unsigned int CGXCoapRequestResponseCounter::GetTxClientError() const
{
    return m_TxClientError;
}

void CGXCoapRequestResponseCounter::SetTxClientError(unsigned int value)
{
    m_TxClientError = value;
}

unsigned int CGXCoapRequestResponseCounter::GetRxClientError() const
{
    return m_RxClientError;
}

void CGXCoapRequestResponseCounter::SetRxClientError(unsigned int value)
{
    m_RxClientError = value;
}

unsigned int CGXCoapRequestResponseCounter::GetTxServerError() const
{
    return m_TxServerError;
}

void CGXCoapRequestResponseCounter::SetTxServerError(unsigned int value)
{
    m_TxServerError = value;
}

unsigned int CGXCoapRequestResponseCounter::GetRxServerError() const
{
    return m_RxServerError;
}

void CGXCoapRequestResponseCounter::SetRxServerError(unsigned int value)
{
    m_RxServerError = value;
}

CGXCoapBtCounter::CGXCoapBtCounter() :
    m_BlockWiseTransferStarted(0),
    m_BlockWiseTransferCompleted(0),
    m_BlockWiseTransferTimeout(0)
{
}

unsigned int CGXCoapBtCounter::GetBlockWiseTransferStarted() const
{
    return m_BlockWiseTransferStarted;
}

void CGXCoapBtCounter::SetBlockWiseTransferStarted(unsigned int value)
{
    m_BlockWiseTransferStarted = value;
}

unsigned int CGXCoapBtCounter::GetBlockWiseTransferCompleted() const
{
    return m_BlockWiseTransferCompleted;
}

void CGXCoapBtCounter::SetBlockWiseTransferCompleted(unsigned int value)
{
    m_BlockWiseTransferCompleted = value;
}

unsigned int CGXCoapBtCounter::GetBlockWiseTransferTimeout() const
{
    return m_BlockWiseTransferTimeout;
}

void CGXCoapBtCounter::SetBlockWiseTransferTimeout(unsigned int value)
{
    m_BlockWiseTransferTimeout = value;
}

static int ToVariant(const CGXCoapMessagesCounter& counter, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(10);
    value.Arr[0] = counter.GetTx();
    value.Arr[1] = counter.GetRx();
    value.Arr[2] = counter.GetTxResend();
    value.Arr[3] = counter.GetTxReset();
    value.Arr[4] = counter.GetRxReset();
    value.Arr[5] = counter.GetTxAck();
    value.Arr[6] = counter.GetRxAck();
    value.Arr[7] = counter.GetRxDrop();
    value.Arr[8] = counter.GetTxNonPiggybacked();
    value.Arr[9] = counter.GetMaxRtxExceeded();
    return 0;
}

int CGXDLMSCoAPDiagnostic::Assign(CGXCoapMessagesCounter& counter, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32,
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32,
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32,
        DLMS_DATA_TYPE_UINT32
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    counter.SetTx((unsigned int)fields[0].ulVal);
    counter.SetRx((unsigned int)fields[1].ulVal);
    counter.SetTxResend((unsigned int)fields[2].ulVal);
    counter.SetTxReset((unsigned int)fields[3].ulVal);
    counter.SetRxReset((unsigned int)fields[4].ulVal);
    counter.SetTxAck((unsigned int)fields[5].ulVal);
    counter.SetRxAck((unsigned int)fields[6].ulVal);
    counter.SetRxDrop((unsigned int)fields[7].ulVal);
    counter.SetTxNonPiggybacked((unsigned int)fields[8].ulVal);
    counter.SetMaxRtxExceeded((unsigned int)fields[9].ulVal);
    return 0;
}

static int ToVariant(const CGXCoapRequestResponseCounter& counter, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(8);
    value.Arr[0] = counter.GetRxRequests();
    value.Arr[1] = counter.GetTxRequests();
    value.Arr[2] = counter.GetRxResponse();
    value.Arr[3] = counter.GetTxResponse();
    value.Arr[4] = counter.GetTxClientError();
    value.Arr[5] = counter.GetRxClientError();
    value.Arr[6] = counter.GetTxServerError();
    value.Arr[7] = counter.GetRxServerError();
    return 0;
}

int CGXDLMSCoAPDiagnostic::Assign(CGXCoapRequestResponseCounter& counter, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32,
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32,
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    counter.SetRxRequests((unsigned int)fields[0].ulVal);
    counter.SetTxRequests((unsigned int)fields[1].ulVal);
    counter.SetRxResponse((unsigned int)fields[2].ulVal);
    counter.SetTxResponse((unsigned int)fields[3].ulVal);
    counter.SetTxClientError((unsigned int)fields[4].ulVal);
    counter.SetRxClientError((unsigned int)fields[5].ulVal);
    counter.SetTxServerError((unsigned int)fields[6].ulVal);
    counter.SetRxServerError((unsigned int)fields[7].ulVal);
    return 0;
}

static int ToVariant(const CGXCoapBtCounter& counter, CGXDLMSVariant& value)
{
    value.Clear();
    value.vt = DLMS_DATA_TYPE_STRUCTURE;
    value.Arr.resize(3);
    value.Arr[0] = counter.GetBlockWiseTransferStarted();
    value.Arr[1] = counter.GetBlockWiseTransferCompleted();
    value.Arr[2] = counter.GetBlockWiseTransferTimeout();
    return 0;
}

int CGXDLMSCoAPDiagnostic::Assign(CGXCoapBtCounter& counter, const CGXDLMSVariant& value)
{
    static const DLMS_DATA_TYPE types[] = {
        DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32, DLMS_DATA_TYPE_UINT32
    };
    std::vector<CGXDLMSVariant> fields;
    int ret = GetFields(value, types, sizeof(types) / sizeof(types[0]), fields);
    if (ret != 0)
    {
        return ret;
    }
    counter.SetBlockWiseTransferStarted((unsigned int)fields[0].ulVal);
    counter.SetBlockWiseTransferCompleted((unsigned int)fields[1].ulVal);
    counter.SetBlockWiseTransferTimeout((unsigned int)fields[2].ulVal);
    return 0;
}

CGXDLMSCoAPDiagnostic::CGXDLMSCoAPDiagnostic() :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_DIAGNOSTIC)
{
    GXHelpers::SetLogicalName("0.0.25.17.0.255", m_LN);
    Initialize();
}

CGXDLMSCoAPDiagnostic::CGXDLMSCoAPDiagnostic(std::string ln) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_DIAGNOSTIC, ln, 0)
{
    Initialize();
}

CGXDLMSCoAPDiagnostic::CGXDLMSCoAPDiagnostic(std::string ln, unsigned short sn) :
    CGXDLMSObject(DLMS_OBJECT_TYPE_COAP_DIAGNOSTIC, ln, sn)
{
    Initialize();
}

void CGXDLMSCoAPDiagnostic::Initialize()
{
    m_Version = 0;
}

CGXCoapMessagesCounter& CGXDLMSCoAPDiagnostic::GetMessagesCounter()
{
    return m_MessagesCounter;
}

int CGXDLMSCoAPDiagnostic::SetMessagesCounter(const CGXCoapMessagesCounter& value)
{
    m_MessagesCounter = value;
    return 0;
}

int CGXDLMSCoAPDiagnostic::SetMessagesCounter(const CGXDLMSVariant& value)
{
    return Assign(m_MessagesCounter, value);
}

CGXCoapRequestResponseCounter& CGXDLMSCoAPDiagnostic::GetRequestResponseCounter()
{
    return m_RequestResponseCounter;
}

int CGXDLMSCoAPDiagnostic::SetRequestResponseCounter(const CGXCoapRequestResponseCounter& value)
{
    m_RequestResponseCounter = value;
    return 0;
}

int CGXDLMSCoAPDiagnostic::SetRequestResponseCounter(const CGXDLMSVariant& value)
{
    return Assign(m_RequestResponseCounter, value);
}

CGXCoapBtCounter& CGXDLMSCoAPDiagnostic::GetBtCounter()
{
    return m_BtCounter;
}

int CGXDLMSCoAPDiagnostic::SetBtCounter(const CGXCoapBtCounter& value)
{
    m_BtCounter = value;
    return 0;
}

int CGXDLMSCoAPDiagnostic::SetBtCounter(const CGXDLMSVariant& value)
{
    return Assign(m_BtCounter, value);
}

CGXDLMSCaptureTime& CGXDLMSCoAPDiagnostic::GetCaptureTime()
{
    return m_CaptureTime;
}

int CGXDLMSCoAPDiagnostic::SetCaptureTime(const CGXDLMSCaptureTime& value)
{
    m_CaptureTime = value;
    return 0;
}

int CGXDLMSCoAPDiagnostic::SetCaptureTime(const CGXDLMSVariant& value)
{
    return AssignCaptureTime(m_CaptureTime, value);
}

int CGXDLMSCoAPDiagnostic::Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply)
{
    CGXDLMSVariant parameters((char)0);
    return MethodRequest(client, 1, parameters, reply);
}

int CGXDLMSCoAPDiagnostic::GetAttributeCount()
{
    return 5;
}

int CGXDLMSCoAPDiagnostic::GetMethodCount()
{
    return 1;
}

int CGXDLMSCoAPDiagnostic::GetDataType(int index, DLMS_DATA_TYPE& type)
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
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 4:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    case 5:
        type = DLMS_DATA_TYPE_STRUCTURE;
        return 0;
    }
    return DLMS_ERROR_CODE_INVALID_PARAMETER;
}

void CGXDLMSCoAPDiagnostic::GetAttributeIndexToRead(bool all, std::vector<int>& attributes)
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

int CGXDLMSCoAPDiagnostic::GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e)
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
        ret = ToVariant(m_MessagesCounter, value);
        break;
    case 3:
        ret = ToVariant(m_RequestResponseCounter, value);
        break;
    case 4:
        ret = ToVariant(m_BtCounter, value);
        break;
    case 5:
        ret = m_CaptureTime.ToVariant(value);
        break;
    }
    if (ret != 0)
    {
        return ret;
    }
    return e.SetTypedValue(settings, type, value);
}

int CGXDLMSCoAPDiagnostic::SetValue(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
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
        return SetMessagesCounter(value);
    case 3:
        return SetRequestResponseCounter(value);
    case 4:
        return SetBtCounter(value);
    case 5:
        return SetCaptureTime(value);
    }
    return 0;
}

void CGXDLMSCoAPDiagnostic::GetValues(std::vector<std::string>& values)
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

int CGXDLMSCoAPDiagnostic::Invoke(CGXDLMSSettings& /*settings*/, CGXDLMSValueEventArg& e)
{
    e.SetError(DLMS_ERROR_CODE_READ_WRITE_DENIED);
    return 0;
}

#endif //DLMS_IGNORE_COAP_DIAGNOSTIC
