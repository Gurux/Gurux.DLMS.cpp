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

#ifndef GXDLMSSCHCLPWANSETUP_H
#define GXDLMSSCHCLPWANSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_SCHC_LPWAN_SETUP

class CGXSchcFragmentationParameters
{
    unsigned char m_RuleIdScheme;
    unsigned short m_MaximumPacketSize;
    unsigned char m_PaddingLayer2WordSize;
    unsigned char m_PaddingBitsValue;
    unsigned short m_DelayAfterTransmission;
    bool m_InterleavedPacketTransmission;
    unsigned char m_WindowSize;
    std::vector<CGXDLMSVariant> m_RuleParameters;

public:
    CGXSchcFragmentationParameters();

    unsigned char GetRuleIdScheme() const;
    void SetRuleIdScheme(unsigned char value);

    unsigned short GetMaximumPacketSize() const;
    void SetMaximumPacketSize(unsigned short value);

    unsigned char GetPaddingLayer2WordSize() const;
    void SetPaddingLayer2WordSize(unsigned char value);

    unsigned char GetPaddingBitsValue() const;
    void SetPaddingBitsValue(unsigned char value);

    unsigned short GetDelayAfterTransmission() const;
    void SetDelayAfterTransmission(unsigned short value);

    bool GetInterleavedPacketTransmission() const;
    void SetInterleavedPacketTransmission(bool value);

    unsigned char GetWindowSize() const;
    void SetWindowSize(unsigned char value);

    const std::vector<CGXDLMSVariant>& GetRuleParameters() const;
    std::vector<CGXDLMSVariant>& GetRuleParameters();
    void SetRuleParameters(const std::vector<CGXDLMSVariant>& value);
};

/**
 * @brief COSEM interface class 126: SchcLpwanSetup.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSSchcLpwanSetup : public CGXDLMSObject
{
    static int Assign(CGXSchcFragmentationParameters& data, const CGXDLMSVariant& value);

    void Initialize();
    /** COSEM OCTET_STRING value for LpwanReference. */
    std::string m_LpwanReference;
    /** COSEM ARRAY value for CompressionDecompressionRules. */
    std::vector<CGXDLMSVariant> m_CompressionDecompressionRules;
    /** COSEM STRUCTURE value for FragmentationReassemblyParameters. */
    CGXSchcFragmentationParameters m_FragmentationReassemblyParameters;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSSchcLpwanSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSSchcLpwanSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSSchcLpwanSetup(std::string ln, unsigned short sn);

    /** @brief Returns LpwanReference (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetLpwanReference();
    /** @brief Updates LpwanReference.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetLpwanReference(const std::string& value);

    /** @brief Returns CompressionDecompressionRules (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetCompressionDecompressionRules();
    /** @brief Updates CompressionDecompressionRules.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetCompressionDecompressionRules(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns FragmentationReassemblyParameters (COSEM STRUCTURE).
     * @return Object-owned value; the reference expires with this instance. */
    CGXSchcFragmentationParameters& GetFragmentationReassemblyParameters();
    /** @brief Updates FragmentationReassemblyParameters.
     * @param value STRUCTURE protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetFragmentationReassemblyParameters(const CGXDLMSVariant& value);
    /** Copy the typed FragmentationReassemblyParameters without constructing a protocol value. */
    int SetFragmentationReassemblyParameters(const CGXSchcFragmentationParameters& value);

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

#endif //DLMS_IGNORE_SCHC_LPWAN_SETUP
#endif //GXDLMSSCHCLPWANSETUP_H
