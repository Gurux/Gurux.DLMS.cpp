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

#ifndef GXDLMSLORAWANDIAGNOSTIC_H
#define GXDLMSLORAWANDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_LORA_WAN_DIAGNOSTIC

/**
 * @brief COSEM interface class 129: LoRaWanDiagnostic.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSLoRaWanDiagnostic : public CGXDLMSObject
{
    void Initialize();
    /** COSEM ENUM value for InternalErrorCode. */
    unsigned char m_InternalErrorCode;
    /** COSEM UINT32 value for OutFramesUnconfirmedCounter. */
    uint32_t m_OutFramesUnconfirmedCounter;
    /** COSEM UINT32 value for OutFramesConfirmedCounter. */
    uint32_t m_OutFramesConfirmedCounter;
    /** COSEM UINT32 value for InFramesUnconfirmedCounter. */
    uint32_t m_InFramesUnconfirmedCounter;
    /** COSEM UINT32 value for InFramesConfirmedCounter. */
    uint32_t m_InFramesConfirmedCounter;
    /** COSEM UINT32 value for InMacCommandCounter. */
    uint32_t m_InMacCommandCounter;
    /** COSEM UINT32 value for InMacAnswerErrorCounter. */
    uint32_t m_InMacAnswerErrorCounter;
    /** COSEM UINT32 value for InMacIgnoredCounter. */
    uint32_t m_InMacIgnoredCounter;
    /** COSEM INT8 value for PacketErrorRate. */
    signed char m_PacketErrorRate;
    /** COSEM INT8 value for MeanRssiRx1. */
    signed char m_MeanRssiRx1;
    /** COSEM INT8 value for MeanSnrRx1. */
    signed char m_MeanSnrRx1;
    /** COSEM INT8 value for MeanRssiRx2. */
    signed char m_MeanRssiRx2;
    /** COSEM INT8 value for MeanSnrRx2. */
    signed char m_MeanSnrRx2;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSLoRaWanDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSLoRaWanDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSLoRaWanDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns InternalErrorCode (COSEM ENUM).
     * @return Current protocol value. */
    unsigned char GetInternalErrorCode();
    /** @brief Updates InternalErrorCode.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInternalErrorCode(unsigned char value);

    /** @brief Returns OutFramesUnconfirmedCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetOutFramesUnconfirmedCounter();
    /** @brief Updates OutFramesUnconfirmedCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetOutFramesUnconfirmedCounter(uint32_t value);

    /** @brief Returns OutFramesConfirmedCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetOutFramesConfirmedCounter();
    /** @brief Updates OutFramesConfirmedCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetOutFramesConfirmedCounter(uint32_t value);

    /** @brief Returns InFramesUnconfirmedCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetInFramesUnconfirmedCounter();
    /** @brief Updates InFramesUnconfirmedCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInFramesUnconfirmedCounter(uint32_t value);

    /** @brief Returns InFramesConfirmedCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetInFramesConfirmedCounter();
    /** @brief Updates InFramesConfirmedCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInFramesConfirmedCounter(uint32_t value);

    /** @brief Returns InMacCommandCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetInMacCommandCounter();
    /** @brief Updates InMacCommandCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInMacCommandCounter(uint32_t value);

    /** @brief Returns InMacAnswerErrorCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetInMacAnswerErrorCounter();
    /** @brief Updates InMacAnswerErrorCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInMacAnswerErrorCounter(uint32_t value);

    /** @brief Returns InMacIgnoredCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetInMacIgnoredCounter();
    /** @brief Updates InMacIgnoredCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetInMacIgnoredCounter(uint32_t value);

    /** @brief Returns PacketErrorRate (COSEM INT8).
     * @return Current protocol value. */
    signed char GetPacketErrorRate();
    /** @brief Updates PacketErrorRate.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPacketErrorRate(signed char value);

    /** @brief Returns MeanRssiRx1 (COSEM INT8).
     * @return Current protocol value. */
    signed char GetMeanRssiRx1();
    /** @brief Updates MeanRssiRx1.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMeanRssiRx1(signed char value);

    /** @brief Returns MeanSnrRx1 (COSEM INT8).
     * @return Current protocol value. */
    signed char GetMeanSnrRx1();
    /** @brief Updates MeanSnrRx1.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMeanSnrRx1(signed char value);

    /** @brief Returns MeanRssiRx2 (COSEM INT8).
     * @return Current protocol value. */
    signed char GetMeanRssiRx2();
    /** @brief Updates MeanRssiRx2.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMeanRssiRx2(signed char value);

    /** @brief Returns MeanSnrRx2 (COSEM INT8).
     * @return Current protocol value. */
    signed char GetMeanSnrRx2();
    /** @brief Updates MeanSnrRx2.
     * @param value INT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMeanSnrRx2(signed char value);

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

#endif //DLMS_IGNORE_LORA_WAN_DIAGNOSTIC
#endif //GXDLMSLORAWANDIAGNOSTIC_H
