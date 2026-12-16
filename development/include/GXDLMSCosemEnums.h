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

#ifndef GXDLMSCOSEMENUMS_H
#define GXDLMSCOSEMENUMS_H

#include "enums.h"

/** Recurring holiday masks for the Italian tariff plan (UNI/TS 11291-11-2:2017, Table I.4). */
typedef enum
{
    /** No holidays enabled. */
    DLMS_WEEKLY_ACTIVATION_NONE = 0,
    /** January 1. */
    DLMS_WEEKLY_ACTIVATION_JANUARY_1 = 1 << 0,
    /** January 6. */
    DLMS_WEEKLY_ACTIVATION_JANUARY_6 = 1 << 1,
    /** Easter Monday. */
    DLMS_WEEKLY_ACTIVATION_EASTER_MONDAY = 1 << 2,
    /** April 25. */
    DLMS_WEEKLY_ACTIVATION_APRIL_25 = 1 << 3,
    /** May 1. */
    DLMS_WEEKLY_ACTIVATION_MAY_1 = 1 << 4,
    /** June 2. */
    DLMS_WEEKLY_ACTIVATION_JUNE_2 = 1 << 5,
    /** August 15. */
    DLMS_WEEKLY_ACTIVATION_AUGUST_15 = 1 << 6,
    /** November 1. */
    DLMS_WEEKLY_ACTIVATION_NOVEMBER_1 = 1 << 7,
    /** December 8. */
    DLMS_WEEKLY_ACTIVATION_DECEMBER_8 = 1 << 8,
    /** December 25. */
    DLMS_WEEKLY_ACTIVATION_DECEMBER_25 = 1 << 9,
    /** December 26. */
    DLMS_WEEKLY_ACTIVATION_DECEMBER_26 = 1 << 10
} DLMS_WEEKLY_ACTIVATION;

/** @brief Protocol values for TransportMode. */
typedef enum
{
    /** Reliable. */
    DLMS_TRANSPORT_MODE_RELIABLE = 1,
    /** Unreliable. */
    DLMS_TRANSPORT_MODE_UNRELIABLE = 2,
    /** ReliableUnreliable. */
    DLMS_TRANSPORT_MODE_RELIABLE_UNRELIABLE = 3
} DLMS_TRANSPORT_MODE;

/** @brief Protocol values for DeviceType. */
typedef enum
{
    /** PanDevice. */
    DLMS_DEVICE_TYPE_PAN_DEVICE = 0,
    /** PanCoordinator. */
    DLMS_DEVICE_TYPE_PAN_COORDINATOR = 1,
    /** NotDefined. */
    DLMS_DEVICE_TYPE_NOT_DEFINED = 2
} DLMS_DEVICE_TYPE;

/** @brief Protocol values for HsplcIpHeaderCompression. */
typedef enum
{
    /** Ipv4. */
    DLMS_HS_PLC_IP_HEADER_COMPRESSION_IPV4 = 0,
    /** Ipv6. */
    DLMS_HS_PLC_IP_HEADER_COMPRESSION_IPV6 = 1,
    /** VanJacobson. */
    DLMS_HS_PLC_IP_HEADER_COMPRESSION_VAN_JACOBSON = 2,
    /** IpHeader. */
    DLMS_HS_PLC_IP_HEADER_COMPRESSION_IP_HEADER = 3,
    /** Rohc. */
    DLMS_HS_PLC_IP_HEADER_COMPRESSION_ROHC = 4
} DLMS_HS_PLC_IP_HEADER_COMPRESSION;

/** @brief Protocol values for HsplcEncryptionMode. */
typedef enum
{
    /** Aes128. */
    DLMS_HS_PLC_ENCRYPTION_MODE_AES128 = 0,
    /** Reserved. */
    DLMS_HS_PLC_ENCRYPTION_MODE_RESERVED = 1
} DLMS_HS_PLC_ENCRYPTION_MODE;

/** @brief Protocol values for IsoIec14908SignalQuality. */
typedef enum
{
    /** NoTraffic. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_NO_TRAFFIC = 0,
    /** OtherTraffic. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_OTHER_TRAFFIC = 1,
    /** LowMargin. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_LOW_MARGIN = 2,
    /** MediumMargin. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_MEDIUM_MARGIN = 3,
    /** HighMargin. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_HIGH_MARGIN = 4,
    /** ExpiredLowMargin. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_EXPIRED_LOW_MARGIN = 5,
    /** ExpiredMediumMargin. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_EXPIRED_MEDIUM_MARGIN = 6,
    /** ExpiredHighMargin. */
    DLMS_ISO_IEC_14908_SIGNAL_QUALITY_EXPIRED_HIGH_MARGIN = 7
} DLMS_ISO_IEC_14908_SIGNAL_QUALITY;

/** @brief Protocol values for IsoIec14908ModuleState. */
typedef enum
{
    /** Invalid. */
    DLMS_ISO_IEC_14908_MODULE_STATE_INVALID = 0,
    /** Unconfigured. */
    DLMS_ISO_IEC_14908_MODULE_STATE_UNCONFIGURED = 2,
    /** Applicationless. */
    DLMS_ISO_IEC_14908_MODULE_STATE_APPLICATIONLESS = 3,
    /** Configured. */
    DLMS_ISO_IEC_14908_MODULE_STATE_CONFIGURED = 4,
    /** HardOffline. */
    DLMS_ISO_IEC_14908_MODULE_STATE_HARD_OFFLINE = 6,
    /** SoftOffline. */
    DLMS_ISO_IEC_14908_MODULE_STATE_SOFT_OFFLINE = 12,
    /** Bypass. */
    DLMS_ISO_IEC_14908_MODULE_STATE_BYPASS = 140,
    /** NoReply. */
    DLMS_ISO_IEC_14908_MODULE_STATE_NO_REPLY = 255
} DLMS_ISO_IEC_14908_MODULE_STATE;

/** @brief Protocol values for LoRaWanClass. */
typedef enum
{
    /** A. */
    DLMS_LORA_WAN_CLASS_A = 0,
    /** B. */
    DLMS_LORA_WAN_CLASS_B = 1,
    /** C. */
    DLMS_LORA_WAN_CLASS_C = 2
} DLMS_LORA_WAN_CLASS;

/** @brief Protocol values for LoRaWanState. */
typedef enum
{
    /** NotConnected. */
    DLMS_LORA_WAN_STATE_NOT_CONNECTED = 0,
    /** Joining. */
    DLMS_LORA_WAN_STATE_JOINING = 1,
    /** PreviouslyConnected. */
    DLMS_LORA_WAN_STATE_PREVIOUSLY_CONNECTED = 2,
    /** Connected. */
    DLMS_LORA_WAN_STATE_CONNECTED = 3,
    /** JoinError. */
    DLMS_LORA_WAN_STATE_JOIN_ERROR = 4
} DLMS_LORA_WAN_STATE;

/** @brief Protocol values for LoRaWanRegion. */
typedef enum
{
    /** Eu868. */
    DLMS_LORA_WAN_REGION_EU868 = 0,
    /** Us915. */
    DLMS_LORA_WAN_REGION_US915 = 1,
    /** Cn779. */
    DLMS_LORA_WAN_REGION_CN779 = 2,
    /** Eu433. */
    DLMS_LORA_WAN_REGION_EU433 = 3,
    /** Au915. */
    DLMS_LORA_WAN_REGION_AU915 = 4,
    /** Cn470. */
    DLMS_LORA_WAN_REGION_CN470 = 5,
    /** As923_1. */
    DLMS_LORA_WAN_REGION_AS923_1 = 6,
    /** As923_2. */
    DLMS_LORA_WAN_REGION_AS923_2 = 7,
    /** As923_3. */
    DLMS_LORA_WAN_REGION_AS923_3 = 8,
    /** Kr920. */
    DLMS_LORA_WAN_REGION_KR920 = 9,
    /** In865. */
    DLMS_LORA_WAN_REGION_IN865 = 10,
    /** Ru864. */
    DLMS_LORA_WAN_REGION_RU864 = 11
} DLMS_LORA_WAN_REGION;

/** @brief Protocol values for MBusLinkStatus. */
typedef enum
{
    /** None. */
    DLMS_MBUS_LINK_STATUS_NONE = 0,
    /** Normal. */
    DLMS_MBUS_LINK_STATUS_NORMAL = 1,
    /** TemporarilyInterrupted. */
    DLMS_MBUS_LINK_STATUS_TEMPORARILY_INTERRUPTED = 2,
    /** PermanentlyInterrupted. */
    DLMS_MBUS_LINK_STATUS_PERMANENTLY_INTERRUPTED = 3
} DLMS_MBUS_LINK_STATUS;

/** @brief Protocol values for MBusPortCommunicationState. */
typedef enum
{
    /** NoAccess. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE_NO_ACCESS = 0,
    /** TemporaryNoAccess. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE_TEMPORARY_NO_ACCESS = 1,
    /** LimitedAccess. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE_LIMITED_ACCESS = 2,
    /** UnlimitedAccess. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE_UNLIMITED_ACCESS = 3,
    /** wMBus. */
    DLMS_MBUS_PORT_COMMUNICATION_STATE_W_M_BUS = 4
} DLMS_MBUS_PORT_COMMUNICATION_STATE;

/** @brief Protocol values for MBusDataHeaderType. */
typedef enum
{
    /** None. */
    DLMS_MBUS_DATA_HEADER_TYPE_NONE = 0,
    /** Short. */
    DLMS_MBUS_DATA_HEADER_TYPE_SHORT = 1,
    /** Long. */
    DLMS_MBUS_DATA_HEADER_TYPE_LONG = 2
} DLMS_MBUS_DATA_HEADER_TYPE;

/** @brief Protocol values for MBusDeviceType. */
typedef enum
{
    /** Other. */
    DLMS_MBUS_DEVICE_TYPE_OTHER = 0,
    /** Oil. */
    DLMS_MBUS_DEVICE_TYPE_OIL = 1,
    /** Electricity. */
    DLMS_MBUS_DEVICE_TYPE_ELECTRICITY = 2,
    /** Gas. */
    DLMS_MBUS_DEVICE_TYPE_GAS = 3,
    /** Heat. */
    DLMS_MBUS_DEVICE_TYPE_HEAT = 4,
    /** Steam. */
    DLMS_MBUS_DEVICE_TYPE_STEAM = 5,
    /** HotWater. */
    DLMS_MBUS_DEVICE_TYPE_HOT_WATER = 6,
    /** Water. */
    DLMS_MBUS_DEVICE_TYPE_WATER = 7,
    /** HeatCostAllocator. */
    DLMS_MBUS_DEVICE_TYPE_HEAT_COST_ALLOCATOR = 8,
    /** Reserved. */
    DLMS_MBUS_DEVICE_TYPE_RESERVED = 9,
    /** GasMode2. */
    DLMS_MBUS_DEVICE_TYPE_GAS_MODE2 = 10,
    /** HeatMode2. */
    DLMS_MBUS_DEVICE_TYPE_HEAT_MODE2 = 11,
    /** HotWaterMode2. */
    DLMS_MBUS_DEVICE_TYPE_HOT_WATER_MODE2 = 12,
    /** WaterMode2. */
    DLMS_MBUS_DEVICE_TYPE_WATER_MODE2 = 13,
    /** HeatCostAllocatorMode2. */
    DLMS_MBUS_DEVICE_TYPE_HEAT_COST_ALLOCATOR_MODE2 = 14,
    /** Reserved2. */
    DLMS_MBUS_DEVICE_TYPE_RESERVED2 = 15
} DLMS_MBUS_DEVICE_TYPE;

/** @brief Protocol values for RplModeOfOperation. */
typedef enum
{
    /** NoDownwardRoutes. */
    DLMS_RPL_MODE_OF_OPERATION_NO_DOWNWARD_ROUTES = 0,
    /** NonStoring. */
    DLMS_RPL_MODE_OF_OPERATION_NON_STORING = 1,
    /** StoringWithoutMulticast. */
    DLMS_RPL_MODE_OF_OPERATION_STORING_WITHOUT_MULTICAST = 2,
    /** StoringWithMulticast. */
    DLMS_RPL_MODE_OF_OPERATION_STORING_WITH_MULTICAST = 3
} DLMS_RPL_MODE_OF_OPERATION;

/** @brief Protocol values for SensorOutputType. */
typedef enum
{
    /** NotSpecified. */
    DLMS_SENSOR_OUTPUT_TYPE_NOT_SPECIFIED = 0,
    /** Current4To20Milliampere. */
    DLMS_SENSOR_OUTPUT_TYPE_CURRENT4_TO20_MILLIAMPERE = 1,
    /** Current0To20Milliampere. */
    DLMS_SENSOR_OUTPUT_TYPE_CURRENT0_TO20_MILLIAMPERE = 2,
    /** Voltage0To5Volt. */
    DLMS_SENSOR_OUTPUT_TYPE_VOLTAGE0_TO5_VOLT = 3,
    /** Voltage0To10Volt. */
    DLMS_SENSOR_OUTPUT_TYPE_VOLTAGE0_TO10_VOLT = 4,
    /** Pt100. */
    DLMS_SENSOR_OUTPUT_TYPE_PT100 = 5,
    /** Pt500. */
    DLMS_SENSOR_OUTPUT_TYPE_PT500 = 6,
    /** Pt1000. */
    DLMS_SENSOR_OUTPUT_TYPE_PT1000 = 7,
    /** Hart. */
    DLMS_SENSOR_OUTPUT_TYPE_HART = 8,
    /** ManufacturerSpecific. */
    DLMS_SENSOR_OUTPUT_TYPE_MANUFACTURER_SPECIFIC = 128
} DLMS_SENSOR_OUTPUT_TYPE;

/** @brief Protocol values for SensorSealingMethod. */
typedef enum
{
    /** None. */
    DLMS_SENSOR_SEALING_METHOD_NONE = 0,
    /** Mechanical. */
    DLMS_SENSOR_SEALING_METHOD_MECHANICAL = 1,
    /** Electronic. */
    DLMS_SENSOR_SEALING_METHOD_ELECTRONIC = 2,
    /** Software. */
    DLMS_SENSOR_SEALING_METHOD_SOFTWARE = 3
} DLMS_SENSOR_SEALING_METHOD;

/** @brief Protocol values for WiSunRoutingMethod. */
typedef enum
{
    /** Layer2. */
    DLMS_WI_SUN_ROUTING_METHOD_LAYER2 = 0,
    /** Layer3. */
    DLMS_WI_SUN_ROUTING_METHOD_LAYER3 = 1
} DLMS_WI_SUN_ROUTING_METHOD;

/** @brief Protocol values for WiSunChannelFunction. */
typedef enum
{
    /** Fixed. */
    DLMS_WI_SUN_CHANNEL_FUNCTION_FIXED = 0,
    /** Tr51Cf. */
    DLMS_WI_SUN_CHANNEL_FUNCTION_TR51_CF = 1,
    /** Dh1Cf. */
    DLMS_WI_SUN_CHANNEL_FUNCTION_DH1_CF = 2,
    /** VendorDefined. */
    DLMS_WI_SUN_CHANNEL_FUNCTION_VENDOR_DEFINED = 3
} DLMS_WI_SUN_CHANNEL_FUNCTION;

/** @brief Protocol values for WiSunJoinState. */
typedef enum
{
    /** Initialization. */
    DLMS_WI_SUN_JOIN_STATE_INITIALIZATION = 0,
    /** SelectPan. */
    DLMS_WI_SUN_JOIN_STATE_SELECT_PAN = 1,
    /** Authenticate. */
    DLMS_WI_SUN_JOIN_STATE_AUTHENTICATE = 2,
    /** AcquirePanConfiguration. */
    DLMS_WI_SUN_JOIN_STATE_ACQUIRE_PAN_CONFIGURATION = 3,
    /** ConfigureRouting. */
    DLMS_WI_SUN_JOIN_STATE_CONFIGURE_ROUTING = 4,
    /** Operational. */
    DLMS_WI_SUN_JOIN_STATE_OPERATIONAL = 5
} DLMS_WI_SUN_JOIN_STATE;

#endif //GXDLMSCOSEMENUMS_H
