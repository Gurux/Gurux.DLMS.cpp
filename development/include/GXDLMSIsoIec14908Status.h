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

#ifndef GXDLMSISOIEC14908STATUS_H
#define GXDLMSISOIEC14908STATUS_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_ISO_IEC_14908_STATUS

/**
 * @brief COSEM interface class 132: IsoIec14908Status.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSIsoIec14908Status : public CGXDLMSObject
{
    void Initialize();
    /** Configured reset values in counter-attribute order. */
    std::vector<uint32_t> m_ResetDefaults;
    /** COSEM UINT16 value for TransmissionErrors. */
    unsigned short m_TransmissionErrors;
    /** COSEM UINT16 value for TransmitTxFailure. */
    unsigned short m_TransmitTxFailure;
    /** COSEM UINT16 value for TransmitTxRetries. */
    unsigned short m_TransmitTxRetries;
    /** COSEM UINT16 value for ReceiveTxFull. */
    unsigned short m_ReceiveTxFull;
    /** COSEM UINT16 value for LostMessages. */
    unsigned short m_LostMessages;
    /** COSEM UINT16 value for MissedMessages. */
    unsigned short m_MissedMessages;
    /** COSEM UINT16 value for Layer2Received. */
    unsigned short m_Layer2Received;
    /** COSEM UINT16 value for Layer3Received. */
    unsigned short m_Layer3Received;
    /** COSEM UINT32 value for MessagesReceived. */
    uint32_t m_MessagesReceived;
    /** COSEM UINT32 value for MessagesValidated. */
    uint32_t m_MessagesValidated;

public:
    /** @brief Returns application-configured reset defaults. */
    std::vector<uint32_t>& GetResetDefaults();
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSIsoIec14908Status();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSIsoIec14908Status(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSIsoIec14908Status(std::string ln, unsigned short sn);

    /** @brief Returns TransmissionErrors (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetTransmissionErrors();
    /** @brief Updates TransmissionErrors.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTransmissionErrors(unsigned short value);

    /** @brief Returns TransmitTxFailure (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetTransmitTxFailure();
    /** @brief Updates TransmitTxFailure.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTransmitTxFailure(unsigned short value);

    /** @brief Returns TransmitTxRetries (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetTransmitTxRetries();
    /** @brief Updates TransmitTxRetries.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTransmitTxRetries(unsigned short value);

    /** @brief Returns ReceiveTxFull (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetReceiveTxFull();
    /** @brief Updates ReceiveTxFull.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetReceiveTxFull(unsigned short value);

    /** @brief Returns LostMessages (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetLostMessages();
    /** @brief Updates LostMessages.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetLostMessages(unsigned short value);

    /** @brief Returns MissedMessages (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMissedMessages();
    /** @brief Updates MissedMessages.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMissedMessages(unsigned short value);

    /** @brief Returns Layer2Received (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetLayer2Received();
    /** @brief Updates Layer2Received.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetLayer2Received(unsigned short value);

    /** @brief Returns Layer3Received (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetLayer3Received();
    /** @brief Updates Layer3Received.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetLayer3Received(unsigned short value);

    /** @brief Returns MessagesReceived (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMessagesReceived();
    /** @brief Updates MessagesReceived.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMessagesReceived(uint32_t value);

    /** @brief Returns MessagesValidated (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMessagesValidated();
    /** @brief Updates MessagesValidated.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMessagesValidated(uint32_t value);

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

#endif //DLMS_IGNORE_ISO_IEC_14908_STATUS
#endif //GXDLMSISOIEC14908STATUS_H
