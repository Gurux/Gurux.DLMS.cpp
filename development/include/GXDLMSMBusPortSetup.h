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

#ifndef GXDLMSMBUSPORTSETUP_H
#define GXDLMSMBUSPORTSETUP_H

#include "GXIgnore.h"
#include "GXDLMSObject.h"
#include "GXDLMSCosemEnums.h"

#ifndef DLMS_IGNORE_MBUS_PORT_SETUP

/**
 * @brief COSEM interface class 76: MBusPortSetup.
 * @note Composite attributes retain their decoded COSEM array/structure types.
 *       Instances own their values; callers synchronize concurrent access.
 */
class CGXDLMSMBusPortSetup : public CGXDLMSObject
{
    void Initialize();
    /** COSEM OCTET_STRING value for ProfileSelection. */
    std::string m_ProfileSelection;
    /** COSEM ENUM value for PortCommunicationStatus. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE m_PortCommunicationStatus;
    /** COSEM ENUM value for DataHeaderType. */
    DLMS_MBUS_DATA_HEADER_TYPE m_DataHeaderType;
    /** COSEM UINT8 value for PrimaryAddress. */
    unsigned char m_PrimaryAddress;
    /** COSEM UINT32 value for IdentificationNumber. */
    uint32_t m_IdentificationNumber;
    /** COSEM UINT16 value for ManufacturerId. */
    unsigned short m_ManufacturerId;
    /** COSEM UINT8 value for MBusVersion. */
    unsigned char m_MBusVersion;
    /** COSEM UINT8 value for DeviceType. */
    DLMS_MBUS_DEVICE_TYPE m_DeviceType;
    /** COSEM UINT16 value for MaxPduSize. */
    unsigned short m_MaxPduSize;
    /** COSEM ARRAY value for ListeningWindow. */
    std::vector<CGXDLMSVariant> m_ListeningWindow;

public:
    /** @brief Initializes the standard logical-name instance. */
    CGXDLMSMBusPortSetup();
    /** @brief Initializes a logical-name instance. @param ln Six-component OBIS name. */
    CGXDLMSMBusPortSetup(std::string ln);
    /** @brief Initializes an instance. @param ln OBIS name. @param sn Short-name base address. */
    CGXDLMSMBusPortSetup(std::string ln, unsigned short sn);

    /** @brief Returns ProfileSelection (COSEM OCTET_STRING).
     * @return Object-owned value; the reference expires with this instance. */
    std::string& GetProfileSelection();
    /** @brief Updates ProfileSelection.
     * @param value OCTET_STRING protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetProfileSelection(const std::string& value);

    /** @brief Returns PortCommunicationStatus (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE GetPortCommunicationStatus();
    /** @brief Updates PortCommunicationStatus.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPortCommunicationStatus(DLMS_MBUS_PORT_COMMUNICATION_STATE value);

    /** @brief Returns DataHeaderType (COSEM ENUM).
     * @return Current protocol value. */
    DLMS_MBUS_DATA_HEADER_TYPE GetDataHeaderType();
    /** @brief Updates DataHeaderType.
     * @param value ENUM protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDataHeaderType(DLMS_MBUS_DATA_HEADER_TYPE value);

    /** @brief Returns PrimaryAddress (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetPrimaryAddress();
    /** @brief Updates PrimaryAddress.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetPrimaryAddress(unsigned char value);

    /** @brief Returns IdentificationNumber (COSEM UINT32).
     * @return Current protocol value. */
    uint32_t GetIdentificationNumber();
    /** @brief Updates IdentificationNumber.
     * @param value UINT32 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetIdentificationNumber(uint32_t value);

    /** @brief Returns ManufacturerId (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetManufacturerId();
    /** @brief Updates ManufacturerId.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetManufacturerId(unsigned short value);

    /** @brief Returns MBusVersion (COSEM UINT8).
     * @return Current protocol value. */
    unsigned char GetMBusVersion();
    /** @brief Updates MBusVersion.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMBusVersion(unsigned char value);

    /** @brief Returns DeviceType (COSEM UINT8).
     * @return Current protocol value. */
    DLMS_MBUS_DEVICE_TYPE GetDeviceType();
    /** @brief Updates DeviceType.
     * @param value UINT8 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetDeviceType(DLMS_MBUS_DEVICE_TYPE value);

    /** @brief Returns MaxPduSize (COSEM UINT16).
     * @return Current protocol value. */
    unsigned short GetMaxPduSize();
    /** @brief Updates MaxPduSize.
     * @param value UINT16 protocol value.
     * @note The argument uses the protocol representation and units. */
    void SetMaxPduSize(unsigned short value);

    /** @brief Returns ListeningWindow (COSEM ARRAY).
     * @return Object-owned value; the reference expires with this instance. */
    std::vector<CGXDLMSVariant>& GetListeningWindow();
    /** @brief Updates ListeningWindow.
     * @param value ARRAY protocol value.
     * @return Zero on success, or a DLMS validation/allocation error. */
    int SetListeningWindow(const std::vector<CGXDLMSVariant>& value);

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

#endif //DLMS_IGNORE_MBUS_PORT_SETUP
#endif //GXDLMSMBUSPORTSETUP_H
