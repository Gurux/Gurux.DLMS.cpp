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

#ifndef GXDLMSCOAPDIAGNOSTIC_H
#define GXDLMSCOAPDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCaptureTime.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_COAP_DIAGNOSTIC

class CGXCoapMessagesCounter
{
    unsigned int m_Tx;
    unsigned int m_Rx;
    unsigned int m_TxResend;
    unsigned int m_TxReset;
    unsigned int m_RxReset;
    unsigned int m_TxAck;
    unsigned int m_RxAck;
    unsigned int m_RxDrop;
    unsigned int m_TxNonPiggybacked;
    unsigned int m_MaxRtxExceeded;

public:
    CGXCoapMessagesCounter();

    unsigned int GetTx() const;
    void SetTx(unsigned int value);

    unsigned int GetRx() const;
    void SetRx(unsigned int value);

    unsigned int GetTxResend() const;
    void SetTxResend(unsigned int value);

    unsigned int GetTxReset() const;
    void SetTxReset(unsigned int value);

    unsigned int GetRxReset() const;
    void SetRxReset(unsigned int value);

    unsigned int GetTxAck() const;
    void SetTxAck(unsigned int value);

    unsigned int GetRxAck() const;
    void SetRxAck(unsigned int value);

    unsigned int GetRxDrop() const;
    void SetRxDrop(unsigned int value);

    unsigned int GetTxNonPiggybacked() const;
    void SetTxNonPiggybacked(unsigned int value);

    unsigned int GetMaxRtxExceeded() const;
    void SetMaxRtxExceeded(unsigned int value);
};

class CGXCoapRequestResponseCounter
{
    unsigned int m_RxRequests;
    unsigned int m_TxRequests;
    unsigned int m_RxResponse;
    unsigned int m_TxResponse;
    unsigned int m_TxClientError;
    unsigned int m_RxClientError;
    unsigned int m_TxServerError;
    unsigned int m_RxServerError;

public:
    CGXCoapRequestResponseCounter();

    unsigned int GetRxRequests() const;
    void SetRxRequests(unsigned int value);

    unsigned int GetTxRequests() const;
    void SetTxRequests(unsigned int value);

    unsigned int GetRxResponse() const;
    void SetRxResponse(unsigned int value);

    unsigned int GetTxResponse() const;
    void SetTxResponse(unsigned int value);

    unsigned int GetTxClientError() const;
    void SetTxClientError(unsigned int value);

    unsigned int GetRxClientError() const;
    void SetRxClientError(unsigned int value);

    unsigned int GetTxServerError() const;
    void SetTxServerError(unsigned int value);

    unsigned int GetRxServerError() const;
    void SetRxServerError(unsigned int value);
};

class CGXCoapBtCounter
{
    unsigned int m_BlockWiseTransferStarted;
    unsigned int m_BlockWiseTransferCompleted;
    unsigned int m_BlockWiseTransferTimeout;

public:
    CGXCoapBtCounter();

    unsigned int GetBlockWiseTransferStarted() const;
    void SetBlockWiseTransferStarted(unsigned int value);

    unsigned int GetBlockWiseTransferCompleted() const;
    void SetBlockWiseTransferCompleted(unsigned int value);

    unsigned int GetBlockWiseTransferTimeout() const;
    void SetBlockWiseTransferTimeout(unsigned int value);
};

/**
 * @brief COSEM interface class 153: CoAPDiagnostic.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSCoAPDiagnostic : public CGXDLMSObject
{
    static int Assign(CGXCoapMessagesCounter& counter, const CGXDLMSVariant& value);
    static int Assign(CGXCoapRequestResponseCounter& counter, const CGXDLMSVariant& value);
    static int Assign(CGXCoapBtCounter& counter, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM STRUCTURE value for MessagesCounter. */
    CGXCoapMessagesCounter m_MessagesCounter;
    /** COSEM STRUCTURE value for RequestResponseCounter. */
    CGXCoapRequestResponseCounter m_RequestResponseCounter;
    /** COSEM STRUCTURE value for BtCounter. */
    CGXCoapBtCounter m_BtCounter;
    /** COSEM STRUCTURE value for CaptureTime. */
    CGXDLMSCaptureTime m_CaptureTime;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSCoAPDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSCoAPDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSCoAPDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns MessagesCounter (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXCoapMessagesCounter& GetMessagesCounter();
    /** @brief Updates MessagesCounter.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMessagesCounter(const CGXDLMSVariant& value);
    /** Copy the typed MessagesCounter without constructing a protocol value. */
    int SetMessagesCounter(const CGXCoapMessagesCounter& value);

    /** @brief Returns RequestResponseCounter (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXCoapRequestResponseCounter& GetRequestResponseCounter();
    /** @brief Updates RequestResponseCounter.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetRequestResponseCounter(const CGXDLMSVariant& value);
    /** Copy the typed RequestResponseCounter without constructing a protocol value. */
    int SetRequestResponseCounter(const CGXCoapRequestResponseCounter& value);

    /** @brief Returns BtCounter (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXCoapBtCounter& GetBtCounter();
    /** @brief Updates BtCounter.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetBtCounter(const CGXDLMSVariant& value);
    /** Copy the typed BtCounter without constructing a protocol value. */
    int SetBtCounter(const CGXCoapBtCounter& value);

    /** @brief Returns CaptureTime (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSCaptureTime& GetCaptureTime();
    /** @brief Updates CaptureTime.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCaptureTime(const CGXDLMSVariant& value);
    /** Copy the typed CaptureTime without constructing a protocol value. */
    int SetCaptureTime(const CGXDLMSCaptureTime& value);

    /** @brief Encodes COSEM action 1: Reset; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int Reset(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Number of attributes in the selected version. */
    int GetAttributeCount();
    /** @brief Number of methods in the selected version. */
    int GetMethodCount();
    /** @brief Replaces values with the attribute values in protocol order. */
    void GetValues(std::vector<std::string>& values);
    /** @brief Appends all attributes, or only readable attributes when all is false. */
    void GetAttributeIndexToRead(bool all, std::vector<int>& attributes);
    /** @brief Returns the wire type; rejects unsupported attribute indices. */
    int GetDataType(int index, DLMS_DATA_TYPE& type);
    /** @brief Reads an attribute; composite values are returned as encoded A-XDR. */
    int GetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Updates a decoded attribute after checking its protocol type. */
    int SetValue(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
    /** @brief Executes a supported COSEM action; reports access errors in e. */
    int Invoke(CGXDLMSSettings& settings, CGXDLMSValueEventArg& e);
};

#endif //DLMS_IGNORE_COAP_DIAGNOSTIC
#endif //GXDLMSCOAPDIAGNOSTIC_H
