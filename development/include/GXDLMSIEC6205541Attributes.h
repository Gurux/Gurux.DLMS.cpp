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

#ifndef GXDLMSIEC6205541ATTRIBUTES_H
#define GXDLMSIEC6205541ATTRIBUTES_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_IEC_62055_41_ATTRIBUTES

class CGXDLMSMeterPrimaryAccountNumber
{
    unsigned int m_IssuerId;
    GXUInt64 m_DecoderReferenceNumber;
    unsigned char m_PanCheckDigit;

public:
    CGXDLMSMeterPrimaryAccountNumber();

    unsigned int GetIssuerId() const;
    void SetIssuerId(unsigned int value);

    GXUInt64 GetDecoderReferenceNumber() const;
    void SetDecoderReferenceNumber(GXUInt64 value);

    unsigned char GetPanCheckDigit() const;
    void SetPanCheckDigit(unsigned char value);
};

/**
 * @brief COSEM interface class 116: IEC6205541Attributes.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSIEC6205541Attributes : public CGXDLMSObject
{
    static int Assign(CGXDLMSMeterPrimaryAccountNumber& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM STRUCTURE value for MeterPan. */
    CGXDLMSMeterPrimaryAccountNumber m_MeterPan;
    /** COSEM STRING value for Commodity. */
    std::string m_Commodity;
    /** COSEM ARRAY value for TokenCarrierTypes. */
    std::vector<CGXDLMSVariant> m_TokenCarrierTypes;
    /** COSEM UINT8 value for EncryptionAlgorithm. */
    unsigned char m_EncryptionAlgorithm;
    /** COSEM UINT32 value for SupplyGroupCode. */
    uint32_t m_SupplyGroupCode;
    /** COSEM UINT8 value for TariffIndex. */
    unsigned char m_TariffIndex;
    /** COSEM UINT8 value for KeyRevisionNumber. */
    unsigned char m_KeyRevisionNumber;
    /** COSEM UINT8 value for KeyType. */
    unsigned char m_KeyType;
    /** COSEM UINT8 value for KeyExpiryNumber. */
    unsigned char m_KeyExpiryNumber;
    /** COSEM UINT8 value for KctSupported. */
    unsigned char m_KctSupported;
    /** COSEM STRING value for StsCertificate. */
    std::string m_StsCertificate;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSIEC6205541Attributes();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSIEC6205541Attributes(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSIEC6205541Attributes(std::string ln, unsigned short sn);

    /** @brief Returns MeterPan (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXDLMSMeterPrimaryAccountNumber& GetMeterPan();
    /** @brief Updates MeterPan.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMeterPan(const CGXDLMSVariant& value);
    /** Copy the typed MeterPan without constructing a protocol value. */
    int SetMeterPan(const CGXDLMSMeterPrimaryAccountNumber& value);

    /** @brief Returns Commodity (COSEM STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetCommodity();
    /** @brief Updates Commodity.
     * @param value STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCommodity(const std::string& value);

    /** @brief Returns TokenCarrierTypes (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetTokenCarrierTypes();
    /** @brief Updates TokenCarrierTypes.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetTokenCarrierTypes(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns EncryptionAlgorithm (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetEncryptionAlgorithm();
    /** @brief Updates EncryptionAlgorithm.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetEncryptionAlgorithm(unsigned char value);

    /** @brief Returns SupplyGroupCode (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetSupplyGroupCode();
    /** @brief Updates SupplyGroupCode.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetSupplyGroupCode(uint32_t value);

    /** @brief Returns TariffIndex (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetTariffIndex();
    /** @brief Updates TariffIndex.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTariffIndex(unsigned char value);

    /** @brief Returns KeyRevisionNumber (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetKeyRevisionNumber();
    /** @brief Updates KeyRevisionNumber.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetKeyRevisionNumber(unsigned char value);

    /** @brief Returns KeyType (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetKeyType();
    /** @brief Updates KeyType.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetKeyType(unsigned char value);

    /** @brief Returns KeyExpiryNumber (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetKeyExpiryNumber();
    /** @brief Updates KeyExpiryNumber.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetKeyExpiryNumber(unsigned char value);

    /** @brief Returns KctSupported (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetKctSupported();
    /** @brief Updates KctSupported.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetKctSupported(unsigned char value);

    /** @brief Returns StsCertificate (COSEM STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetStsCertificate();
    /** @brief Updates StsCertificate.
     * @param value STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetStsCertificate(const std::string& value);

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

#endif //DLMS_IGNORE_IEC_62055_41_ATTRIBUTES
#endif //GXDLMSIEC6205541ATTRIBUTES_H
