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

#ifndef GXDLMSZIGBEENETWORKCONTROL_H
#define GXDLMSZIGBEENETWORKCONTROL_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_ZIG_BEE_NETWORK_CONTROL

/**
 * @brief COSEM interface class 104: ZigBeeNetworkControl.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSZigBeeNetworkControl : public CGXDLMSObject
{
    void Initialize();
    /** COSEM BOOLEAN value for EnableDisableJoining. */
    bool m_EnableDisableJoining;
    /** COSEM UINT16 value for JoinTimeout. */
    unsigned short m_JoinTimeout;
    /** COSEM ARRAY value for ActiveDevices. */
    std::vector<CGXDLMSVariant> m_ActiveDevices;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSZigBeeNetworkControl();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSZigBeeNetworkControl(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSZigBeeNetworkControl(std::string ln, unsigned short sn);

    /** @brief Returns EnableDisableJoining (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetEnableDisableJoining();
    /** @brief Updates EnableDisableJoining.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetEnableDisableJoining(bool value);

    /** @brief Returns JoinTimeout (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetJoinTimeout();
    /** @brief Updates JoinTimeout.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetJoinTimeout(unsigned short value);

    /** @brief Returns ActiveDevices (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetActiveDevices();
    /** @brief Updates ActiveDevices.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetActiveDevices(const std::vector<CGXDLMSVariant>& value);

    /** @brief Encodes COSEM action 1: RegisterDevice; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param ieeeAddress Protocol argument (byte[]).
     * @param keyType Protocol argument (byte).
     * @param key Protocol argument (byte[]).
     * @param deviceType Protocol argument (byte).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int RegisterDevice(CGXDLMSClient* client, CGXByteBuffer& ieeeAddress, unsigned char keyType, CGXByteBuffer& key, unsigned char deviceType, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 2: UnregisterDevice; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param data Protocol argument (byte[]).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int UnregisterDevice(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 3: UnregisterAllDevices; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int UnregisterAllDevices(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 4: BackupPan; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int BackupPan(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 5: RestorePan; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param extendedPanId Protocol argument (byte[]).
     * @param devices Decoded COSEM array entries.
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int RestorePan(CGXDLMSClient* client, CGXByteBuffer& extendedPanId, const std::vector<CGXDLMSVariant>& devices, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 6: IdentifyDevice; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param data Protocol argument (byte[]).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int IdentifyDevice(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 7: RemoveMirror; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param macAddress Protocol argument (byte[]).
     * @param mirrorControl Protocol bit string in most-significant-bit order.
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int RemoveMirror(CGXDLMSClient* client, CGXByteBuffer& macAddress, const std::string& mirrorControl, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 8: UpdateNetworkKey; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int UpdateNetworkKey(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 9: UpdateLinkKey; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param data Protocol argument (byte[]).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int UpdateLinkKey(CGXDLMSClient* client, CGXByteBuffer& data, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 10: CreatePan; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int CreatePan(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 11: RemovePan; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.

     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int RemovePan(CGXDLMSClient* client, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_ZIG_BEE_NETWORK_CONTROL
#endif //GXDLMSZIGBEENETWORKCONTROL_H
