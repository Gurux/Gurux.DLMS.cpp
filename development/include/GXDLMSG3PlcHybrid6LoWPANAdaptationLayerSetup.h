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

#ifndef GXDLMSG3PLCHYBRID6LOWPANADAPTATIONLAYERSETUP_H
#define GXDLMSG3PLCHYBRID6LOWPANADAPTATIONLAYERSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP

/**
 * @brief COSEM interface class 162: G3PlcHybrid6LoWPANAdaptationLayerSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM ARRAY value for AdpRoutingTable. */
    std::vector<CGXDLMSVariant> m_AdpRoutingTable;
    /** COSEM ARRAY value for AdpBlacklistTable. */
    std::vector<CGXDLMSVariant> m_AdpBlacklistTable;
    /** COSEM UINT8 value for AdpLowLqiValueRf. */
    unsigned char m_AdpLowLqiValueRf;
    /** COSEM UINT8 value for AdpHighLqiValueRf. */
    unsigned char m_AdpHighLqiValueRf;
    /** COSEM ARRAY value for AdpRoutingConfigurationRf. */
    std::vector<CGXDLMSVariant> m_AdpRoutingConfigurationRf;
    /** COSEM BOOLEAN value for AdpUseBackupMedia. */
    bool m_AdpUseBackupMedia;
    /** COSEM UINT8 value for AdpWeakLqiValueRf. */
    unsigned char m_AdpWeakLqiValueRf;
    /** COSEM UINT8 value for AdpTrickleLqiThresholdLowRf. */
    unsigned char m_AdpTrickleLqiThresholdLowRf;
    /** COSEM UINT16 value for AdpDelayLowLqiRf. */
    unsigned short m_AdpDelayLowLqiRf;
    /** COSEM UINT16 value for AdpDelayHighLqiRf. */
    unsigned short m_AdpDelayHighLqiRf;
    /** COSEM UINT8 value for AdpRreqJitterLowLqiRf. */
    unsigned char m_AdpRreqJitterLowLqiRf;
    /** COSEM UINT8 value for AdpRreqJitterHighLqiRf. */
    unsigned char m_AdpRreqJitterHighLqiRf;
    /** COSEM UINT16 value for AdpClusterTrickleIRf. */
    unsigned short m_AdpClusterTrickleIRf;
    /** COSEM UINT8 value for AdpClusterTrickleKRf. */
    unsigned char m_AdpClusterTrickleKRf;
    /** COSEM UINT8 value for AdpClusterMinLqiRf. */
    unsigned char m_AdpClusterMinLqiRf;
    /** COSEM BOOLEAN value for AdpLastGasp. */
    bool m_AdpLastGasp;
    /** COSEM UINT8 value for AdpProbingInterval. */
    unsigned char m_AdpProbingInterval;
    /** COSEM UINT8 value for AdpTrickleLqiThresholdHighRf. */
    unsigned char m_AdpTrickleLqiThresholdHighRf;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSG3PlcHybrid6LoWPANAdaptationLayerSetup(std::string ln, unsigned short sn);

    /** @brief Returns AdpRoutingTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetAdpRoutingTable();
    /** @brief Updates AdpRoutingTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetAdpRoutingTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns AdpBlacklistTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetAdpBlacklistTable();
    /** @brief Updates AdpBlacklistTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetAdpBlacklistTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns AdpLowLqiValueRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpLowLqiValueRf();
    /** @brief Updates AdpLowLqiValueRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpLowLqiValueRf(unsigned char value);

    /** @brief Returns AdpHighLqiValueRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpHighLqiValueRf();
    /** @brief Updates AdpHighLqiValueRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpHighLqiValueRf(unsigned char value);

    /** @brief Returns AdpRoutingConfigurationRf (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetAdpRoutingConfigurationRf();
    /** @brief Updates AdpRoutingConfigurationRf.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetAdpRoutingConfigurationRf(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns AdpUseBackupMedia (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetAdpUseBackupMedia();
    /** @brief Updates AdpUseBackupMedia.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpUseBackupMedia(bool value);

    /** @brief Returns AdpWeakLqiValueRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpWeakLqiValueRf();
    /** @brief Updates AdpWeakLqiValueRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpWeakLqiValueRf(unsigned char value);

    /** @brief Returns AdpTrickleLqiThresholdLowRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpTrickleLqiThresholdLowRf();
    /** @brief Updates AdpTrickleLqiThresholdLowRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpTrickleLqiThresholdLowRf(unsigned char value);

    /** @brief Returns AdpDelayLowLqiRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetAdpDelayLowLqiRf();
    /** @brief Updates AdpDelayLowLqiRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpDelayLowLqiRf(unsigned short value);

    /** @brief Returns AdpDelayHighLqiRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetAdpDelayHighLqiRf();
    /** @brief Updates AdpDelayHighLqiRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpDelayHighLqiRf(unsigned short value);

    /** @brief Returns AdpRreqJitterLowLqiRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpRreqJitterLowLqiRf();
    /** @brief Updates AdpRreqJitterLowLqiRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpRreqJitterLowLqiRf(unsigned char value);

    /** @brief Returns AdpRreqJitterHighLqiRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpRreqJitterHighLqiRf();
    /** @brief Updates AdpRreqJitterHighLqiRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpRreqJitterHighLqiRf(unsigned char value);

    /** @brief Returns AdpClusterTrickleIRf (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetAdpClusterTrickleIRf();
    /** @brief Updates AdpClusterTrickleIRf.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpClusterTrickleIRf(unsigned short value);

    /** @brief Returns AdpClusterTrickleKRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpClusterTrickleKRf();
    /** @brief Updates AdpClusterTrickleKRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpClusterTrickleKRf(unsigned char value);

    /** @brief Returns AdpClusterMinLqiRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpClusterMinLqiRf();
    /** @brief Updates AdpClusterMinLqiRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpClusterMinLqiRf(unsigned char value);

    /** @brief Returns AdpLastGasp (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetAdpLastGasp();
    /** @brief Updates AdpLastGasp.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpLastGasp(bool value);

    /** @brief Returns AdpProbingInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpProbingInterval();
    /** @brief Updates AdpProbingInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpProbingInterval(unsigned char value);

    /** @brief Returns AdpTrickleLqiThresholdHighRf (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetAdpTrickleLqiThresholdHighRf();
    /** @brief Updates AdpTrickleLqiThresholdHighRf.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetAdpTrickleLqiThresholdHighRf(unsigned char value);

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

#endif //DLMS_IGNORE_G3_PLC_HYBRID_6LOWPAN_ADAPTATION_LAYER_SETUP
#endif //GXDLMSG3PLCHYBRID6LOWPANADAPTATIONLAYERSETUP_H
