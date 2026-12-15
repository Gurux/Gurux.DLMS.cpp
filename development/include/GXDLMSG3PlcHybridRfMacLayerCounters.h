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

#ifndef GXDLMSG3PLCHYBRIDRFMACLAYERCOUNTERS_H
#define GXDLMSG3PLCHYBRIDRFMACLAYERCOUNTERS_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS

/**
 * @brief COSEM interface class 160: G3PlcHybridRfMacLayerCounters.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSG3PlcHybridRfMacLayerCounters : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT32 value for MacRetryCountRf. */
    uint32_t m_MacRetryCountRf;
    /** COSEM UINT32 value for MacMultipleRetryCountRf. */
    uint32_t m_MacMultipleRetryCountRf;
    /** COSEM UINT32 value for MacTxFailCountRf. */
    uint32_t m_MacTxFailCountRf;
    /** COSEM UINT32 value for MacTxSuccessCountRf. */
    uint32_t m_MacTxSuccessCountRf;
    /** COSEM UINT32 value for MacFcsErrorCountRf. */
    uint32_t m_MacFcsErrorCountRf;
    /** COSEM UINT32 value for MacSecurityFailureCountRf. */
    uint32_t m_MacSecurityFailureCountRf;
    /** COSEM UINT32 value for MacDuplicateFrameCountRf. */
    uint32_t m_MacDuplicateFrameCountRf;
    /** COSEM UINT32 value for MacRxSuccessCountRf. */
    uint32_t m_MacRxSuccessCountRf;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSG3PlcHybridRfMacLayerCounters();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSG3PlcHybridRfMacLayerCounters(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSG3PlcHybridRfMacLayerCounters(std::string ln, unsigned short sn);

    /** @brief Returns MacRetryCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacRetryCountRf();
    /** @brief Updates MacRetryCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacRetryCountRf(uint32_t value);

    /** @brief Returns MacMultipleRetryCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacMultipleRetryCountRf();
    /** @brief Updates MacMultipleRetryCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacMultipleRetryCountRf(uint32_t value);

    /** @brief Returns MacTxFailCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacTxFailCountRf();
    /** @brief Updates MacTxFailCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacTxFailCountRf(uint32_t value);

    /** @brief Returns MacTxSuccessCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacTxSuccessCountRf();
    /** @brief Updates MacTxSuccessCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacTxSuccessCountRf(uint32_t value);

    /** @brief Returns MacFcsErrorCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacFcsErrorCountRf();
    /** @brief Updates MacFcsErrorCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacFcsErrorCountRf(uint32_t value);

    /** @brief Returns MacSecurityFailureCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacSecurityFailureCountRf();
    /** @brief Updates MacSecurityFailureCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacSecurityFailureCountRf(uint32_t value);

    /** @brief Returns MacDuplicateFrameCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacDuplicateFrameCountRf();
    /** @brief Updates MacDuplicateFrameCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDuplicateFrameCountRf(uint32_t value);

    /** @brief Returns MacRxSuccessCountRf (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetMacRxSuccessCountRf();
    /** @brief Updates MacRxSuccessCountRf.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacRxSuccessCountRf(uint32_t value);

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

#endif //DLMS_IGNORE_G3_PLC_HYBRID_RF_MAC_LAYER_COUNTERS
#endif //GXDLMSG3PLCHYBRIDRFMACLAYERCOUNTERS_H
