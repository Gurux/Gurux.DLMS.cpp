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

#ifndef GXDLMSG3PLCMACSETUP_H
#define GXDLMSG3PLCMACSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXBitString.h"
#include "GXDLMSCosemEnums.h"

class CGXDLMSClient;

#ifndef DLMS_IGNORE_G3_PLC_MAC_SETUP

/**
 * @brief COSEM interface class 91: G3PlcMacSetup.
 * @note Instances own their values. Callers synchronize concurrent access.
 */
class CGXDLMSG3PlcMacSetup : public CGXDLMSObject
{
private:
    void InitVersion4();
    CGXDLMSVariant m_MacPosRecentEntryThreshold;
    CGXDLMSVariant m_MacPosRecentEntries;
    CGXDLMSVariant m_MacPreambleLength;
public:
    // COSEM attribute 27, version 4 and later.
    const CGXDLMSVariant& GetMacPosRecentEntryThreshold() const { return m_MacPosRecentEntryThreshold; }
    // COSEM attribute 28, version 4 and later.
    const CGXDLMSVariant& GetMacPosRecentEntries() const { return m_MacPosRecentEntries; }
    // COSEM attribute 29, version 4 and later.
    const CGXDLMSVariant& GetMacPreambleLength() const { return m_MacPreambleLength; }
private:
    void Initialize();
    /** COSEM UINT16 value for ShortAddress. */
    unsigned short m_ShortAddress;
    /** COSEM UINT16 value for RcCoord. */
    unsigned short m_RcCoord;
    /** COSEM UINT16 value for PANId. */
    unsigned short m_PANId;
    /** COSEM ARRAY value for KeyTable. */
    std::vector<CGXDLMSVariant> m_KeyTable;
    /** COSEM UINT32 value for FrameCounter. */
    uint32_t m_FrameCounter;
    /** COSEM BIT_STRING value for ToneMask. */
    CGXBitString m_ToneMask;
    /** COSEM UINT8 value for TmrTtl. */
    unsigned char m_TmrTtl;
    /** COSEM UINT8 value for MaxFrameRetries. */
    unsigned char m_MaxFrameRetries;
    /** COSEM UINT8 value for NeighbourTableEntryTtl. */
    unsigned char m_NeighbourTableEntryTtl;
    /** COSEM ARRAY value for NeighbourTable. */
    std::vector<CGXDLMSVariant> m_NeighbourTable;
    /** COSEM UINT8 value for HighPriorityWindowSize. */
    unsigned char m_HighPriorityWindowSize;
    /** COSEM UINT8 value for CscmFairnessLimit. */
    unsigned char m_CscmFairnessLimit;
    /** COSEM UINT8 value for BeaconRandomizationWindowLength. */
    unsigned char m_BeaconRandomizationWindowLength;
    /** COSEM UINT8 value for A. */
    unsigned char m_A;
    /** COSEM UINT8 value for K. */
    unsigned char m_K;
    /** COSEM UINT8 value for MinCwAttempts. */
    unsigned char m_MinCwAttempts;
    /** COSEM UINT8 value for CenelecLegacyMode. */
    unsigned char m_CenelecLegacyMode;
    /** COSEM UINT8 value for FccLegacyMode. */
    unsigned char m_FccLegacyMode;
    /** COSEM UINT8 value for MaxBe. */
    unsigned char m_MaxBe;
    /** COSEM UINT8 value for MaxCsmaBackoffs. */
    unsigned char m_MaxCsmaBackoffs;
    /** COSEM UINT8 value for MinBe. */
    unsigned char m_MinBe;
    /** COSEM BOOLEAN value for MacBroadcastMaxCwEnabled. */
    bool m_MacBroadcastMaxCwEnabled;
    /** COSEM UINT8 value for MacTransmitAtten. */
    unsigned char m_MacTransmitAtten;
    /** COSEM ARRAY value for MacPosTable. */
    std::vector<CGXDLMSVariant> m_MacPosTable;
    /** COSEM UINT8 value for MacDuplicateDetectionTtl. */
    unsigned char m_MacDuplicateDetectionTtl;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSG3PlcMacSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSG3PlcMacSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSG3PlcMacSetup(std::string ln, unsigned short sn);

    /** @brief Returns ShortAddress (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetShortAddress();
    /** @brief Updates ShortAddress.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetShortAddress(unsigned short value);

    /** @brief Returns RcCoord (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetRcCoord();
    /** @brief Updates RcCoord.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetRcCoord(unsigned short value);

    /** @brief Returns PANId (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetPANId();
    /** @brief Updates PANId.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPANId(unsigned short value);

    /** @brief Returns KeyTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetKeyTable();
    /** @brief Updates KeyTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetKeyTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns FrameCounter (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetFrameCounter();
    /** @brief Updates FrameCounter.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetFrameCounter(uint32_t value);

    /** @brief Returns ToneMask (COSEM BIT_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    const std::string& GetToneMask() const;
    /** @brief Updates ToneMask.
     * @param value BIT_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetToneMask(const std::string& value);

    /** @brief Returns TmrTtl (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetTmrTtl();
    /** @brief Updates TmrTtl.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetTmrTtl(unsigned char value);

    /** @brief Returns MaxFrameRetries (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMaxFrameRetries();
    /** @brief Updates MaxFrameRetries.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxFrameRetries(unsigned char value);

    /** @brief Returns NeighbourTableEntryTtl (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetNeighbourTableEntryTtl();
    /** @brief Updates NeighbourTableEntryTtl.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetNeighbourTableEntryTtl(unsigned char value);

    /** @brief Returns NeighbourTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetNeighbourTable();
    /** @brief Updates NeighbourTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetNeighbourTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns HighPriorityWindowSize (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetHighPriorityWindowSize();
    /** @brief Updates HighPriorityWindowSize.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetHighPriorityWindowSize(unsigned char value);

    /** @brief Returns CscmFairnessLimit (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetCscmFairnessLimit();
    /** @brief Updates CscmFairnessLimit.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetCscmFairnessLimit(unsigned char value);

    /** @brief Returns BeaconRandomizationWindowLength (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetBeaconRandomizationWindowLength();
    /** @brief Updates BeaconRandomizationWindowLength.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetBeaconRandomizationWindowLength(unsigned char value);

    /** @brief Returns A (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetA();
    /** @brief Updates A.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetA(unsigned char value);

    /** @brief Returns K (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetK();
    /** @brief Updates K.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetK(unsigned char value);

    /** @brief Returns MinCwAttempts (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMinCwAttempts();
    /** @brief Updates MinCwAttempts.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMinCwAttempts(unsigned char value);

    /** @brief Returns CenelecLegacyMode (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetCenelecLegacyMode();
    /** @brief Updates CenelecLegacyMode.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetCenelecLegacyMode(unsigned char value);

    /** @brief Returns FccLegacyMode (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetFccLegacyMode();
    /** @brief Updates FccLegacyMode.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetFccLegacyMode(unsigned char value);

    /** @brief Returns MaxBe (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMaxBe();
    /** @brief Updates MaxBe.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxBe(unsigned char value);

    /** @brief Returns MaxCsmaBackoffs (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMaxCsmaBackoffs();
    /** @brief Updates MaxCsmaBackoffs.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxCsmaBackoffs(unsigned char value);

    /** @brief Returns MinBe (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMinBe();
    /** @brief Updates MinBe.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMinBe(unsigned char value);

    /** @brief Returns MacBroadcastMaxCwEnabled (COSEM BOOLEAN).
     * @return Current protocol value. */
    bool GetMacBroadcastMaxCwEnabled();
    /** @brief Updates MacBroadcastMaxCwEnabled.
     * @param value BOOLEAN protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacBroadcastMaxCwEnabled(bool value);

    /** @brief Returns MacTransmitAtten (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacTransmitAtten();
    /** @brief Updates MacTransmitAtten.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacTransmitAtten(unsigned char value);

    /** @brief Returns MacPosTable (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetMacPosTable();
    /** @brief Updates MacPosTable.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetMacPosTable(const std::vector<CGXDLMSVariant>& value);

    /** @brief Returns MacDuplicateDetectionTtl (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMacDuplicateDetectionTtl();
    /** @brief Updates MacDuplicateDetectionTtl.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMacDuplicateDetectionTtl(unsigned char value);

    /** @brief Encodes COSEM action 1: GetNeighbourTableEntry; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param address Protocol argument (UInt16).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int GetNeighbourTableEntry(CGXDLMSClient* client, unsigned short address, std::vector<CGXByteBuffer>& reply);

    /** @brief Encodes COSEM action 2: GetPosTableEntry; performs no I/O.
     * @param client Client used to frame the request; must not be NULL.
     * @param address Protocol argument (UInt16).
     * @param reply Receives the request frames that the application sends.
     * @return Zero on success, or a DLMS validation/encoding error. */
    int GetPosTableEntry(CGXDLMSClient* client, unsigned short address, std::vector<CGXByteBuffer>& reply);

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

#endif //DLMS_IGNORE_G3_PLC_MAC_SETUP
#endif //GXDLMSG3PLCMACSETUP_H
