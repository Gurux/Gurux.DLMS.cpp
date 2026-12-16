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

#ifndef GXDLMSMBUSDIAGNOSTIC_H
#define GXDLMSMBUSDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCaptureTime.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_MBUS_DIAGNOSTIC

/**
 * @brief COSEM interface class 77: MBusDiagnostic.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSMBusDiagnostic : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT8 value for ReceivedSignalStrength. */
    unsigned char m_ReceivedSignalStrength;
    /** COSEM UINT8 value for ChannelId. */
    unsigned char m_ChannelId;
    /** COSEM ENUM value for LinkStatus. */
    DLMS_MBUS_LINK_STATUS m_LinkStatus;
    /** COSEM ARRAY value for BroadcastFrames. */
    std::vector<CGXDLMSVariant> m_BroadcastFrames;
    /** COSEM UINT32 value for Transmissions. */
    uint32_t m_Transmissions;
    /** COSEM UINT32 value for ReceivedFrames. */
    uint32_t m_ReceivedFrames;
    /** COSEM UINT32 value for FailedReceivedFrames. */
    uint32_t m_FailedReceivedFrames;
    /** COSEM STRUCTURE value for CaptureTime. */
    CGXDLMSCaptureTime m_CaptureTime;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSMBusDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSMBusDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSMBusDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns ReceivedSignalStrength (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetReceivedSignalStrength();
    /** @brief Updates ReceivedSignalStrength.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetReceivedSignalStrength(unsigned char value);

    /** @brief Returns ChannelId (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetChannelId();
    /** @brief Updates ChannelId.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetChannelId(unsigned char value);

    /** @brief Returns LinkStatus (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_MBUS_LINK_STATUS GetLinkStatus();
    /** @brief Updates LinkStatus.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetLinkStatus(DLMS_MBUS_LINK_STATUS value);

    /** @brief Returns BroadcastFrames (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetBroadcastFrames();
    /** @brief Updates BroadcastFrames.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetBroadcastFrames(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns Transmissions (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetTransmissions();
    /** @brief Updates Transmissions.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTransmissions(uint32_t value);

    /** @brief Returns ReceivedFrames (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetReceivedFrames();
    /** @brief Updates ReceivedFrames.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetReceivedFrames(uint32_t value);

    /** @brief Returns FailedReceivedFrames (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetFailedReceivedFrames();
    /** @brief Updates FailedReceivedFrames.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetFailedReceivedFrames(uint32_t value);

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

#endif //DLMS_IGNORE_MBUS_DIAGNOSTIC
#endif //GXDLMSMBUSDIAGNOSTIC_H
