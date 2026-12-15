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

#ifndef GXDLMSMPLDIAGNOSTIC_H
#define GXDLMSMPLDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_MPL_DIAGNOSTIC

/**
 * @brief COSEM interface class 98: MplDiagnostic.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSMplDiagnostic : public CGXDLMSObject
{
    void Initialize();
    /** COSEM BOOLEAN value for ProactiveForwarding. */
    bool m_ProactiveForwarding;
    /** COSEM UINT8 value for Z. */
    unsigned char m_Z;
    /** COSEM UINT8 value for TimeUnit. */
    unsigned char m_TimeUnit;
    /** COSEM UINT16 value for SeedEntryLifetime. */
    unsigned short m_SeedEntryLifetime;
    /** COSEM UINT8 value for DataMessageK. */
    unsigned char m_DataMessageK;
    /** COSEM UINT16 value for DataMessageMinimumInterval. */
    unsigned short m_DataMessageMinimumInterval;
    /** COSEM UINT8 value for DataMessageMaximumInterval. */
    unsigned char m_DataMessageMaximumInterval;
    /** COSEM UINT16 value for DataMessageTimerExpirations. */
    unsigned short m_DataMessageTimerExpirations;
    /** COSEM UINT8 value for ControlMessageK. */
    unsigned char m_ControlMessageK;
    /** COSEM UINT16 value for ControlMessageMinimumInterval. */
    unsigned short m_ControlMessageMinimumInterval;
    /** COSEM UINT8 value for ControlMessageMaximumInterval. */
    unsigned char m_ControlMessageMaximumInterval;
    /** COSEM UINT16 value for ControlMessageTimerExpirations. */
    unsigned short m_ControlMessageTimerExpirations;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSMplDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSMplDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSMplDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns ProactiveForwarding (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetProactiveForwarding();
    /** @brief Updates ProactiveForwarding.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetProactiveForwarding(bool value);

    /** @brief Returns Z (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetZ();
    /** @brief Updates Z.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetZ(unsigned char value);

    /** @brief Returns TimeUnit (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetTimeUnit();
    /** @brief Updates TimeUnit.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTimeUnit(unsigned char value);

    /** @brief Returns SeedEntryLifetime (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetSeedEntryLifetime();
    /** @brief Updates SeedEntryLifetime.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSeedEntryLifetime(unsigned short value);

    /** @brief Returns DataMessageK (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDataMessageK();
    /** @brief Updates DataMessageK.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataMessageK(unsigned char value);

    /** @brief Returns DataMessageMinimumInterval (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetDataMessageMinimumInterval();
    /** @brief Updates DataMessageMinimumInterval.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataMessageMinimumInterval(unsigned short value);

    /** @brief Returns DataMessageMaximumInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDataMessageMaximumInterval();
    /** @brief Updates DataMessageMaximumInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataMessageMaximumInterval(unsigned char value);

    /** @brief Returns DataMessageTimerExpirations (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetDataMessageTimerExpirations();
    /** @brief Updates DataMessageTimerExpirations.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataMessageTimerExpirations(unsigned short value);

    /** @brief Returns ControlMessageK (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetControlMessageK();
    /** @brief Updates ControlMessageK.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetControlMessageK(unsigned char value);

    /** @brief Returns ControlMessageMinimumInterval (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetControlMessageMinimumInterval();
    /** @brief Updates ControlMessageMinimumInterval.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetControlMessageMinimumInterval(unsigned short value);

    /** @brief Returns ControlMessageMaximumInterval (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetControlMessageMaximumInterval();
    /** @brief Updates ControlMessageMaximumInterval.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetControlMessageMaximumInterval(unsigned char value);

    /** @brief Returns ControlMessageTimerExpirations (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetControlMessageTimerExpirations();
    /** @brief Updates ControlMessageTimerExpirations.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetControlMessageTimerExpirations(unsigned short value);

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

#endif //DLMS_IGNORE_MPL_DIAGNOSTIC
#endif //GXDLMSMPLDIAGNOSTIC_H
