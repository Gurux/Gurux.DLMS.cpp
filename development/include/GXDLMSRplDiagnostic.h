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

#ifndef GXDLMSRPLDIAGNOSTIC_H
#define GXDLMSRPLDIAGNOSTIC_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_RPL_DIAGNOSTIC

/**
 * @brief COSEM interface class 97: RplDiagnostic.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSRplDiagnostic : public CGXDLMSObject
{
    void Initialize();
    /** COSEM UINT8 value for RplInstanceId. */
    unsigned char m_RplInstanceId;
    /** COSEM UINT8 value for DodagVersionNumber. */
    unsigned char m_DodagVersionNumber;
    /** COSEM INT16 value for DodagRank. */
    short m_DodagRank;
    /** COSEM BOOLEAN value for Grounded. */
    bool m_Grounded;
    /** COSEM ENUM value for ModeOfOperation. */
    DLMS_RPL_MODE_OF_OPERATION m_ModeOfOperation;
    /** COSEM UINT8 value for DodagPreference. */
    unsigned char m_DodagPreference;
    /** COSEM UINT8 value for DodagDestinationAdvertisementTriggerSequenceNumber. */
    unsigned char m_DodagDestinationAdvertisementTriggerSequenceNumber;
    /** COSEM OCTET_STRING value for DodagId. */
    CGXByteBuffer m_DodagId;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSRplDiagnostic();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSRplDiagnostic(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSRplDiagnostic(std::string ln, unsigned short sn);

    /** @brief Returns RplInstanceId (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetRplInstanceId();
    /** @brief Updates RplInstanceId.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRplInstanceId(unsigned char value);

    /** @brief Returns DodagVersionNumber (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDodagVersionNumber();
    /** @brief Updates DodagVersionNumber.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDodagVersionNumber(unsigned char value);

    /** @brief Returns DodagRank (COSEM INT16).
     * @return Current protocol value. */
    short GetDodagRank();
    /** @brief Updates DodagRank.
     * @param value INT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDodagRank(short value);

    /** @brief Returns Grounded (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetGrounded();
    /** @brief Updates Grounded.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetGrounded(bool value);

    /** @brief Returns ModeOfOperation (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_RPL_MODE_OF_OPERATION GetModeOfOperation();
    /** @brief Updates ModeOfOperation.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetModeOfOperation(DLMS_RPL_MODE_OF_OPERATION value);

    /** @brief Returns DodagPreference (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDodagPreference();
    /** @brief Updates DodagPreference.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDodagPreference(unsigned char value);

    /** @brief Returns DodagDestinationAdvertisementTriggerSequenceNumber (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetDodagDestinationAdvertisementTriggerSequenceNumber();
    /** @brief Updates DodagDestinationAdvertisementTriggerSequenceNumber.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDodagDestinationAdvertisementTriggerSequenceNumber(unsigned char value);

    /** @brief Returns DodagId (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    CGXByteBuffer& GetDodagId();
    /** @brief Updates DodagId.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetDodagId(const CGXByteBuffer& value);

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

#endif //DLMS_IGNORE_RPL_DIAGNOSTIC
#endif //GXDLMSRPLDIAGNOSTIC_H
