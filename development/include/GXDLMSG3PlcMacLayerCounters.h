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

#ifndef GXDLMSG3PLCMACLAYERCOUNTERS_H
#define GXDLMSG3PLCMACLAYERCOUNTERS_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_G3_PLC_MAC_LAYER_COUNTERS

/**
 * @brief COSEM interface class 90: G3PlcMacLayerCounters.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSG3PlcMacLayerCounters : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT32 value for TxDataPacketCount. */
    uint32_t m_TxDataPacketCount;
    /** COSEM UINT32 value for RxDataPacketCount. */
    uint32_t m_RxDataPacketCount;
    /** COSEM UINT32 value for TxCmdPacketCount. */
    uint32_t m_TxCmdPacketCount;
    /** COSEM UINT32 value for RxCmdPacketCount. */
    uint32_t m_RxCmdPacketCount;
    /** COSEM UINT32 value for CSMAFailCount. */
    uint32_t m_CSMAFailCount;
    /** COSEM UINT32 value for CSMANoAckCount. */
    uint32_t m_CSMANoAckCount;
    /** COSEM UINT32 value for BadCrcCount. */
    uint32_t m_BadCrcCount;
    /** COSEM UINT32 value for TxDataBroadcastCount. */
    uint32_t m_TxDataBroadcastCount;
    /** COSEM UINT32 value for RxDataBroadcastCount. */
    uint32_t m_RxDataBroadcastCount;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSG3PlcMacLayerCounters();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSG3PlcMacLayerCounters(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSG3PlcMacLayerCounters(std::string ln, unsigned short sn);

    /** @brief Returns TxDataPacketCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetTxDataPacketCount();
    /** @brief Updates TxDataPacketCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTxDataPacketCount(uint32_t value);

    /** @brief Returns RxDataPacketCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetRxDataPacketCount();
    /** @brief Updates RxDataPacketCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRxDataPacketCount(uint32_t value);

    /** @brief Returns TxCmdPacketCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetTxCmdPacketCount();
    /** @brief Updates TxCmdPacketCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTxCmdPacketCount(uint32_t value);

    /** @brief Returns RxCmdPacketCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetRxCmdPacketCount();
    /** @brief Updates RxCmdPacketCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRxCmdPacketCount(uint32_t value);

    /** @brief Returns CSMAFailCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetCSMAFailCount();
    /** @brief Updates CSMAFailCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetCSMAFailCount(uint32_t value);

    /** @brief Returns CSMANoAckCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetCSMANoAckCount();
    /** @brief Updates CSMANoAckCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetCSMANoAckCount(uint32_t value);

    /** @brief Returns BadCrcCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetBadCrcCount();
    /** @brief Updates BadCrcCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetBadCrcCount(uint32_t value);

    /** @brief Returns TxDataBroadcastCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetTxDataBroadcastCount();
    /** @brief Updates TxDataBroadcastCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTxDataBroadcastCount(uint32_t value);

    /** @brief Returns RxDataBroadcastCount (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetRxDataBroadcastCount();
    /** @brief Updates RxDataBroadcastCount.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRxDataBroadcastCount(uint32_t value);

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

#endif //DLMS_IGNORE_G3_PLC_MAC_LAYER_COUNTERS
#endif //GXDLMSG3PLCMACLAYERCOUNTERS_H
