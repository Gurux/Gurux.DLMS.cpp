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

#ifndef GXDLMSSCHCLPWANDIAGNOSTIC_H
#define GXDLMSSCHCLPWANDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_SCHC_LPWAN_DIAGNOSTIC

/**
 * @brief COSEM interface class 127: SchcLpwanDiagnostic.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSSchcLpwanDiagnostic : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT32 value for PacketsTxCounter. */
    uint32_t m_PacketsTxCounter;
    /** COSEM UINT32 value for PacketsRxCounter. */
    uint32_t m_PacketsRxCounter;
    /** COSEM UINT32 value for FragmentsTxCounter. */
    uint32_t m_FragmentsTxCounter;
    /** COSEM UINT32 value for FragmentsRxCounter. */
    uint32_t m_FragmentsRxCounter;
    /** COSEM UINT32 value for AckTxCounter. */
    uint32_t m_AckTxCounter;
    /** COSEM UINT32 value for AckRxCounter. */
    uint32_t m_AckRxCounter;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSSchcLpwanDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSSchcLpwanDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSSchcLpwanDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns PacketsTxCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetPacketsTxCounter();
    /** @brief Updates PacketsTxCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPacketsTxCounter(uint32_t value);

    /** @brief Returns PacketsRxCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetPacketsRxCounter();
    /** @brief Updates PacketsRxCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPacketsRxCounter(uint32_t value);

    /** @brief Returns FragmentsTxCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetFragmentsTxCounter();
    /** @brief Updates FragmentsTxCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetFragmentsTxCounter(uint32_t value);

    /** @brief Returns FragmentsRxCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetFragmentsRxCounter();
    /** @brief Updates FragmentsRxCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetFragmentsRxCounter(uint32_t value);

    /** @brief Returns AckTxCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetAckTxCounter();
    /** @brief Updates AckTxCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAckTxCounter(uint32_t value);

    /** @brief Returns AckRxCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetAckRxCounter();
    /** @brief Updates AckRxCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAckRxCounter(uint32_t value);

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

#endif //DLMS_IGNORE_SCHC_LPWAN_DIAGNOSTIC
#endif //GXDLMSSCHCLPWANDIAGNOSTIC_H
